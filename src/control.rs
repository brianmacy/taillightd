//! The daemon's local socket, only for root: `taillightd status` asks it how things are, and the SSH
//! service whom it may let in. One JSON value a line, both ways.

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tailscale::{AuthState, Device, NodeStatus, PeerPath, SshAction, TailnetLockState};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{UnixListener, UnixStream, unix::OwnedReadHalf, unix::OwnedWriteHalf},
    sync::watch,
    time::timeout,
};

use crate::{
    config::{Config, EXIT_ROUTES},
    forward::Counters,
    host,
    policy::{self, Caller},
};

/// How often a connection that was let in is checked against the policy again.
const RECHECK: Duration = Duration::from_secs(5);
/// How long control may take to decide, as long as somebody needs to sign in again.
const DECISION: Duration = Duration::from_secs(30 * 60);
/// How long a daemon that has just started may take to hear of the tailnet again.
const NETMAP: Duration = Duration::from_secs(60);
/// How long the node may take to answer a question for the status.
pub const ANSWER: Duration = Duration::from_secs(2);
/// How long `down` and `up` wait for control to hear of the routes: with the status after it, well
/// within what the command waits for.
const SETTLE: Duration = Duration::from_secs(6);
/// The longest request.
const LONGEST: u64 = 16 << 10;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Offers no routes until `Up`, as before the machine shuts down. Answered with the [`Status`].
    Down,
    /// Offers the routes again. Answered with the [`Status`].
    Up,
    /// Reads the settings again, as SIGHUP does: answered with [`Reloaded`].
    Reload,
    /// Puts back what the settings it follows now place before the exit node is there, under
    /// `when_gone: block`, without reading them again, as after nftables was reloaded (#43):
    /// answered with [`Reloaded`]. A daemon older than 0.3.4 closes the connection unanswered.
    PutBack,
    /// May this device log in as this user? The answer is [`Verdict`]s up to a final one.
    Ssh {
        peer: IpAddr,
        user: String,
    },
    /// Which device has this address: answered with its IPv4 address in the tailnet, or `null`
    /// when it isn't known.
    Device {
        peer: IpAddr,
    },
    /// Says when a login that was allowed no longer is: one [`Verdict::No`]. With `keep_alive`, a
    /// [`Verdict::Still`] each time a check finds that it still is.
    SshWatch {
        peer: IpAddr,
        user: String,
        local_user: String,
        /// Older SSH services did not ask for it, and could not read it.
        #[serde(default)]
        keep_alive: bool,
    },
}

/// What [`Request::Reload`] and [`Request::PutBack`] ask of the task that reads the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    Reload,
    PutBack,
}

/// A [`Request::Reload`] or [`Request::PutBack`], with where its answer goes.
pub type Asking = (Asked, tokio::sync::oneshot::Sender<Reloaded>);

/// What came of a [`Request::Reload`] or a [`Request::PutBack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reloaded {
    /// Whether taillightd does as the settings say now.
    pub followed: bool,
    pub message: String,
}

impl Reloaded {
    pub fn new(followed: bool, message: impl Into<String>) -> Self {
        Self {
            followed,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Not yet: the user first has to do what the message says.
    Wait {
        message: String,
    },
    Yes {
        local_user: String,
        message: String,
        /// After this the session ends; 0 means never.
        session_secs: u64,
        /// The rule's patterns for the client's variables that the session gets (`acceptEnv`).
        /// Older daemons did not send them, nor the forwarding below: none of it is allowed then.
        #[serde(default)]
        accept_env: Vec<String>,
        /// Whether the client may forward ports here to elsewhere (`ssh -L`).
        #[serde(default)]
        local_forwarding: bool,
        /// Whether the client may have ports here forwarded to it (`ssh -R`).
        #[serde(default)]
        remote_forwarding: bool,
    },
    No {
        reason: String,
    },
    /// The login was checked just now, and is still allowed.
    Still,
}

impl Verdict {
    fn no(reason: impl Into<String>) -> Self {
        Self::No {
            reason: reason.into(),
        }
    }
}

/// How the node is. Fields that an older daemon does not send are empty.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub version: String,
    pub state: State,
    /// Where to sign in, while it needs that.
    pub sign_in_url: Option<String>,
    /// Why it does not work, if it does not.
    pub problem: Option<String>,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub tags: Vec<String>,
    pub up_secs: u64,
    /// When the node has to sign in again, if it does.
    pub key_expires: Option<String>,
    /// Whether it is meant to be an exit node.
    pub exit_node: bool,
    /// The exit node this host uses, if it uses one.
    pub using: Option<Using>,
    /// What it offers now.
    pub offered: Vec<IpNet>,
    /// What of that an admin has approved.
    pub approved: Vec<IpNet>,
    /// Whether it reaches the internet; nothing while it does not forward.
    pub uplink: Option<bool>,
    /// What keeps exit node clients from DNS through the peer API, if anything does.
    pub dns: Option<String>,
    pub to_tailnet_packets: u64,
    pub from_tailnet_packets: u64,
    /// What the tailscale-rs device dropped since it started; nothing until there is one.
    pub dropped: Option<Dropped>,
    /// The TUN's queue as taillightd bounds it; nothing until it has (`tun.queue_ms`).
    pub tun_queue: Option<TunQueue>,
    pub ssh: bool,
    /// Whether `taillightd down` holds back its routes.
    pub held_down: bool,
    /// Whether that hold is kept in the runtime folder, so that it outlasts a crash of the daemon
    /// (#45); it never outlasts a restart or a reboot.
    pub hold_kept: bool,
    /// Why the hold couldn't be written, removed or read there, if it couldn't.
    pub hold_problem: Option<String>,
    /// What Tailnet Lock does; nothing while it is off.
    pub tailnet_lock: Option<TailnetLock>,
    /// What control says is wrong with this node, such as why it sent no addresses.
    pub control_messages: Vec<Message>,
    pub peers: Vec<Peer>,
}

/// The TUN's queue as its bound last saw it (`forward::BoundCounters`), in the kernel's packets.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunQueue {
    pub limit: u64,
    pub floor: u64,
    pub longest_run: u64,
    pub standing: bool,
}

impl TunQueue {
    fn from_counters(bound: &crate::forward::BoundCounters) -> Option<Self> {
        let limit = bound.limit.load(Relaxed);
        (limit > 0).then(|| Self {
            limit,
            floor: bound.floor.load(Relaxed),
            longest_run: bound.longest_run.load(Relaxed),
            standing: bound.standing.load(Relaxed),
        })
    }
}

/// What the tailscale-rs device dropped, by where (`tailscale::DroppedPackets`).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Dropped {
    pub to_underlay: u64,
    pub to_overlay: u64,
    pub from_underlay: u64,
    pub without_session: u64,
    pub disco: u64,
    pub stun: u64,
    /// In a direct socket's receive buffer, before the device read it. The kernel counts a GRO
    /// bundle of datagrams there as one.
    pub in_socket: u64,
}

impl Dropped {
    fn from_device(dropped: &tailscale::DroppedPackets) -> Self {
        Self {
            to_underlay: dropped.to_underlay,
            to_overlay: dropped.to_overlay,
            from_underlay: dropped.from_underlay,
            without_session: dropped.without_session,
            disco: dropped.disco,
            stun: dropped.stun,
            in_socket: dropped.in_socket,
        }
    }

    fn text(&self) -> String {
        let counts = [
            ("to_underlay", self.to_underlay),
            ("to_overlay", self.to_overlay),
            ("from_underlay", self.from_underlay),
            ("without_session", self.without_session),
            ("disco", self.disco),
            ("stun", self.stun),
            ("in_socket", self.in_socket),
        ];
        let counts: Vec<String> = counts
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect();
        match counts.is_empty() {
            true => "nothing by the device".into(),
            false => format!("by the device: {}", counts.join(", ")),
        }
    }
}

/// One thing that control says is wrong with this node, cleaned for a terminal and a log: each
/// control character, such as a line break or the start of an escape sequence, is a space, and
/// each field is cut to a length that can be shown. A link is kept whole or dropped, never cut,
/// and only an https one is kept.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Message {
    pub title: String,
    pub text: String,
    /// How much it matters, as control says: `high`, `medium` or `low`.
    pub severity: String,
    /// Whether it affects this node's connections.
    pub impacts_connectivity: bool,
    /// What to do about it, if control says and its link may be shown: where to go.
    pub link: Option<String>,
    /// The link's text, such as "Learn more".
    pub link_label: Option<String>,
}

impl Message {
    pub fn from_control(message: &tailscale::DisplayMessage) -> Self {
        let action = message.primary_action.as_ref();
        let link = action.and_then(|action| link(&action.url));
        Self {
            title: cut(&message.title, 200),
            text: cut(&message.text, 1000),
            severity: cut(&message.severity, 20),
            impacts_connectivity: message.impacts_connectivity,
            link_label: link
                .as_ref()
                .and(action)
                .map(|action| cut(&action.label, 60))
                .filter(|label| !label.is_empty()),
            link,
        }
    }

    fn text(&self) -> String {
        let mut text = match self.severity.is_empty() {
            true => self.title.clone(),
            false => format!("{} ({})", self.title, self.severity),
        };
        if !self.text.is_empty() {
            text = format!("{text}: {}", self.text);
        }
        if let Some(link) = &self.link {
            let label = self.link_label.as_deref().unwrap_or("see");
            text = format!("{text}; {label}: {link}");
        }
        text
    }
}

/// Control's text with each control character as a space and, past `most` characters, cut, with
/// "…" in their place.
fn cut(text: &str, most: usize) -> String {
    let clean: String = text
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() <= most {
        return clean;
    }
    let mut cut: String = clean.chars().take(most - 1).collect();
    cut.push('…');
    cut
}

/// Control's link whole, or none: one that isn't https, has a space or a control character in
/// it, or is longer than 2048 bytes is dropped rather than cut.
fn link(url: &str) -> Option<String> {
    let fine = url.len() <= 2048
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && url::Url::parse(url).is_ok_and(|url| url.scheme() == "https" && url.host().is_some());
    fine.then(|| url.to_owned())
}

/// The exit node this host uses (ADR 0002).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Using {
    /// As the configuration names them, in the order they are tried.
    pub node: String,
    /// The name of the exit node in use, if one is.
    pub chosen: Option<String>,
    /// Why it was chosen, such as `nas (first choice)`.
    pub label: Option<String>,
    /// Every exit node that offers itself, in the order they are tried, with its score.
    pub candidates: Vec<taillight_exitnodes::Candidate>,
    /// Whether it is there and offers itself: then the host's traffic goes through it.
    pub there: bool,
    /// Whether the host's traffic goes out directly while it isn't, instead of nowhere.
    pub direct_when_gone: bool,
    /// The interfaces whose strict reverse-path check keeps machines on their networks from
    /// reaching this one (ADR 0002, 5).
    pub strict_rp_filter: Vec<String>,
    /// Those of them whose gateway's ARP requests aren't let through, so that the tunnel itself
    /// may stall there.
    pub stalling: Vec<String>,
    /// Why this machine's traffic isn't kept from going out directly before the TUN device is
    /// there, under `when_gone: block`: the rules couldn't be put in place at the start.
    pub not_blocked: Option<String>,
    /// The rules or routes of the exit node's table that something else took away, put back.
    pub put_back: PutBack,
    /// Why the connection marks can't be installed, while they can't: connections from this
    /// machine's networks get no answers meanwhile (#43).
    pub marks_missing: Option<String>,
}

/// How often the exit node's rules or routes were found taken away and put back, and what was
/// missing the last time, as `ip` writes it (#40).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PutBack {
    pub times: u64,
    pub last: Vec<String>,
}

impl PutBack {
    /// For `status`, if anything was put back.
    pub fn text(&self) -> Option<String> {
        let what = match self.times {
            0 => return None,
            1 => "once".to_owned(),
            n => format!("{n} times"),
        };
        Some(format!(
            "rules or routes taken away by something else, put back {what}; last missing: {}",
            self.last.join(", ")
        ))
    }
}

impl Using {
    /// The exit nodes that offer themselves, for status: each with its score, or why it has none.
    fn candidates_text(&self) -> Option<String> {
        if self.candidates.is_empty() {
            return None;
        }
        let each = self.candidates.iter().map(|node| {
            let mut text = match node.score_ms {
                Some(score) => format!("{} {score} ms", node.name),
                None => format!("{} unmeasured", node.name),
            };
            if !node.direct {
                text.push_str(" by relay");
            }
            if node.loss_percent > 0 {
                text.push_str(&format!(", {} % lost", node.loss_percent));
            }
            if node.failed_recently {
                text.push_str(", failed recently");
            }
            text
        });
        Some(each.collect::<Vec<_>>().join("; "))
    }

    fn text(&self) -> String {
        if let Some(why) = &self.not_blocked {
            return format!(
                "{} is not there, and this machine goes out directly though it shouldn't: {why}",
                self.node
            );
        }
        match (self.there, self.direct_when_gone) {
            (true, _) => format!(
                "{}: this machine's traffic goes through it",
                self.label.as_deref().unwrap_or(&self.node)
            ),
            (false, false) => format!(
                "{} is not there: this machine reaches the internet only once it is",
                self.node
            ),
            (false, true) => format!(
                "{} is not there: this machine goes out directly until it is",
                self.node
            ),
        }
    }
}

/// Tailnet Lock, as far as this node is concerned. The fork checks the signatures and leaves out
/// the peers without a good one.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailnetLock {
    /// This node's key has no signature, so clients that check leave it out: nobody can use it.
    pub locked_out: bool,
    /// Why it has no chain to check peers against, so that it leaves out every peer that needs a
    /// signature.
    pub problem: Option<String>,
    /// Peers that control sent but that are left out.
    pub left_out: Vec<String>,
}

impl TailnetLock {
    fn from_state(state: &TailnetLockState) -> Option<Self> {
        (state.enabled || state.problem.is_some()).then(|| Self {
            locked_out: state.locked_out,
            problem: state.problem.clone(),
            left_out: state
                .filtered_peers
                .iter()
                .map(|peer| peer.hostname.clone())
                .collect(),
        })
    }

    fn text(&self) -> String {
        let mut text = vec!["on".to_owned()];
        if self.locked_out {
            text.push(
                "this node is not signed, so no client can use it: sign it with \
                 `tailscale lock sign` on a signing device"
                    .into(),
            );
        }
        if let Some(problem) = &self.problem {
            text.push(format!(
                "cannot check signatures ({problem}), so every peer is left out"
            ));
        }
        if !self.left_out.is_empty() {
            text.push(format!(
                "left out for lack of a good signature: {}",
                self.left_out.join(", ")
            ));
        }
        text.join("; ")
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Starting,
    NeedsSignIn,
    NeedsApproval,
    Running,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub name: String,
    pub address: Option<IpAddr>,
    pub os: String,
    pub online: Option<bool>,
    /// How it is reached: an address, `relay` and the DERP region, or `peer relay` and the relay
    /// server. Nothing while it is idle.
    pub path: Option<String>,
    /// Whether `path` is a direct one that takes small packets only, so that what goes to the peer
    /// is kept small (tailscale-rs fork #69). An older daemon doesn't send it: full size then; an
    /// older client ignores it.
    pub small_packets: bool,
}

/// The file in the runtime folder that keeps `taillightd down`'s hold over a crash (#45).
pub const HOLD_FILE: &str = "held-down";
/// A hold file older than this was left by a daemon that ended long before this one started: this
/// is not a restart after a crash, which comes within seconds, or a few minutes with a slow core
/// dump, but a start that the owner asked for while no daemon ran, which a hold doesn't outlast
/// (#43, #49). A daemon that holds keeps its file younger.
const HOLD_FRESH: Duration = Duration::from_secs(300);

/// What a hold file says of when it was written: the boot, and the seconds since it as
/// `/proc/uptime` counts them (`CLOCK_BOOTTIME`), which a step of the wall clock doesn't change
/// (#49). Nothing where they can't be read.
fn hold_stamp() -> String {
    match (boot_id(), uptime()) {
        (Some(boot), Some(up)) => format!("boot {boot} uptime {}\n", up.as_secs()),
        _ => String::new(),
    }
}

/// What a hold file holds: what it is, and when it was written.
fn hold_content() -> String {
    format!("held down by `taillightd down`\n{}", hold_stamp())
}

fn boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(id.trim().to_owned()).filter(|id| !id.is_empty() && !id.contains(char::is_whitespace))
}

fn uptime() -> Option<Duration> {
    let up = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = up.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_secs_f64(secs))
}

/// How old a hold file is, by its stamp (`content`) in this boot: as old as can be from another
/// boot. Without a stamp, or where this boot's can't be read, by `modified`, the file's time.
fn hold_age(
    content: &str,
    boot: Option<&str>,
    up: Option<Duration>,
    modified: Option<Duration>,
) -> Option<Duration> {
    let stamp = content.lines().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["boot", boot, "uptime", secs] => Some((boot, secs.parse::<u64>().ok()?)),
            _ => None,
        }
    });
    match (stamp, boot, up) {
        (Some((then, _)), Some(now), _) if then != now => Some(Duration::MAX),
        (Some((_, secs)), Some(_), Some(up)) => Some(up.saturating_sub(Duration::from_secs(secs))),
        _ => modified,
    }
}

/// What the daemon knows of itself, for the status.
pub struct Daemon {
    started: Instant,
    name: String,
    exit_node: bool,
    ssh: bool,
    pub counters: Arc<Counters>,
    now: Mutex<Now>,
    /// Whether `taillightd down` holds back the routes.
    held: watch::Sender<bool>,
    /// The file that keeps that hold over a crash, if there is one (#45).
    hold_file: Option<PathBuf>,
    /// Why it couldn't be written, removed or read, if it couldn't.
    hold_problem: Mutex<Option<String>>,
    /// Whether control was last told of the routes as held back, or not; nothing until it was told
    /// at all.
    told: watch::Sender<Option<bool>>,
    /// Rounds of the uplink watcher: while they come, the daemon makes progress.
    rounds: std::sync::atomic::AtomicU64,
    /// [`Request::Reload`]s, each with where its answer goes, for the task that reads the settings
    /// again; it takes the receiver.
    reloads: tokio::sync::mpsc::Sender<Asking>,
    reload_requests: Mutex<Option<tokio::sync::mpsc::Receiver<Asking>>>,
    /// Whether the exit node's own round follows the settings, as once the device is up; until
    /// then a reload does (#42). Held while either changes the host.
    pub exit_node_followed: tokio::sync::Mutex<bool>,
}

#[derive(Default)]
struct Now {
    device: Option<Arc<Device>>,
    problem: Option<String>,
    offered: Vec<IpNet>,
    uplink: Option<bool>,
    dns: Option<String>,
    using: Option<Using>,
}

impl Daemon {
    pub fn new(config: &Config, name: String) -> Self {
        let (reloads, reload_requests) = tokio::sync::mpsc::channel(4);
        Self {
            started: Instant::now(),
            name,
            exit_node: config.exit_node.offer,
            ssh: config.ssh.is_some(),
            counters: Arc::default(),
            now: Mutex::default(),
            held: watch::Sender::new(false),
            hold_file: None,
            hold_problem: Mutex::new(None),
            told: watch::Sender::new(None),
            rounds: Default::default(),
            reloads,
            reload_requests: Mutex::new(Some(reload_requests)),
            exit_node_followed: tokio::sync::Mutex::new(false),
        }
    }

    /// The [`Request::Reload`]s, for the one task that answers them; `None` after the first call.
    pub fn reload_requests(&self) -> Option<tokio::sync::mpsc::Receiver<Asking>> {
        self.reload_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    async fn reload(&self, asked: Asked) -> Reloaded {
        let (answer, answered) = tokio::sync::oneshot::channel();
        if self.reloads.send((asked, answer)).await.is_err() {
            return Reloaded::new(false, "taillightd is stopping");
        }
        answered.await.unwrap_or_else(|_| {
            Reloaded::new(
                false,
                "taillightd stopped before it read its settings again",
            )
        })
    }

    /// One more round of the uplink watcher.
    pub fn round(&self) {
        self.rounds.fetch_add(1, Relaxed);
    }

    pub fn rounds(&self) -> u64 {
        self.rounds.load(Relaxed)
    }

    fn change(&self, change: impl FnOnce(&mut Now)) {
        change(&mut self.now.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub fn set_device(&self, device: Arc<Device>) {
        self.change(|now| now.device = Some(device));
    }

    /// The node, to stop it. From now on nobody else gets it.
    pub fn take_device(&self) -> Option<Arc<Device>> {
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        now.device.take()
    }

    /// What keeps it from working, or that nothing does.
    pub fn problem(&self, problem: Option<String>) {
        self.change(|now| now.problem = problem);
    }

    /// What keeps clients from DNS, or that nothing does.
    pub fn dns(&self, problem: Option<String>) {
        self.change(|now| now.dns = problem);
    }

    pub fn offers(&self, routes: &[IpNet]) {
        self.change(|now| now.offered = routes.to_vec());
    }

    /// Control has been told of the routes, as held back or not.
    pub fn told(&self, held_down: bool) {
        self.told.send_replace(Some(held_down));
    }

    /// Keeps `taillightd down`'s hold in `file`, in the runtime folder, so that a daemon that
    /// starts again after a crash holds back the routes too (#45). Read here, before anything
    /// offers a route: a file that is there holds them back, also if it can't be read.
    pub fn keeping_hold_in(mut self, file: PathBuf) -> Self {
        let age = |content: &[u8]| {
            let modified = std::fs::metadata(&file).and_then(|meta| meta.modified());
            let modified = modified.ok().and_then(|at| at.elapsed().ok());
            let content = String::from_utf8_lossy(content);
            hold_age(&content, boot_id().as_deref(), uptime(), modified)
        };
        match std::fs::read(&file) {
            Ok(content) if age(&content).is_some_and(|age| age > HOLD_FRESH) => {
                tracing::info!(
                    file = %file.display(),
                    "`taillightd down`'s hold was left by a daemon that ended long before this start, which is not a restart after a crash: offering again"
                );
                if let Err(e) = std::fs::remove_file(&file) {
                    tracing::warn!(file = %file.display(), error = %e, "taking `taillightd down`'s hold away");
                }
            }
            Ok(_) => {
                tracing::warn!(
                    file = %file.display(),
                    "held down by `taillightd down` before the daemon ended unexpectedly: offering nothing until `taillightd up`"
                );
                self.held.send_replace(true);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                let problem = format!(
                    "{} is there but can't be read ({e}), so the routes are held back as by `taillightd down`",
                    file.display()
                );
                tracing::warn!("{problem}");
                *self
                    .hold_problem
                    .get_mut()
                    .unwrap_or_else(|e| e.into_inner()) = Some(problem);
                self.held.send_replace(true);
            }
        }
        self.hold_file = Some(file);
        self
    }

    /// While the routes are held back, their hold file kept younger than [`HOLD_FRESH`], so that a
    /// restart after a crash finds it fresh. Never ends.
    pub async fn keep_hold_fresh(&self) {
        let mut every = tokio::time::interval(HOLD_FRESH / 4);
        loop {
            every.tick().await;
            self.freshen_hold();
        }
    }

    fn freshen_hold(&self) {
        if let Some(file) = &self.hold_file
            && *self.held.borrow()
            && file.exists()
            && let Err(e) = std::fs::write(file, hold_content())
            && e.kind() != ErrorKind::NotFound
        {
            tracing::debug!(file = %file.display(), error = %e, "keeping `taillightd down`'s hold fresh");
        }
    }

    /// At an orderly stop: the hold doesn't outlast a restart that the owner asks for (#45).
    pub fn forget_hold(&self) {
        if let Some(file) = &self.hold_file
            && let Err(e) = std::fs::remove_file(file)
            && e.kind() != ErrorKind::NotFound
        {
            tracing::warn!(file = %file.display(), error = %e, "taking `taillightd down`'s hold away");
        }
    }

    /// Writes the hold to its file, or takes it away, before the routes follow it (#45).
    fn keep_hold(&self, down: bool) {
        let Some(file) = &self.hold_file else {
            return;
        };
        let problem = match down {
            true => std::fs::write(file, hold_content()).err().map(|e| {
                format!(
                    "the hold couldn't be written to {} ({e}), so it lasts only while the daemon runs",
                    file.display()
                )
            }),
            false => match std::fs::remove_file(file) {
                Err(e) if e.kind() != ErrorKind::NotFound => Some(format!(
                    "the hold couldn't be taken out of {} ({e}), so a daemon that starts again after a crash holds the routes back",
                    file.display()
                )),
                _ => None,
            },
        };
        if let Some(problem) = &problem {
            tracing::warn!("{problem}");
        }
        *self.hold_problem.lock().unwrap_or_else(|e| e.into_inner()) = problem;
    }

    /// Holds back the routes, or no longer, and waits until control has been told; unless nothing
    /// has told it of any routes yet, which then tells it so from the start.
    async fn hold_down(&self, down: bool) {
        self.keep_hold(down);
        self.held.send_replace(down);
        let mut told = self.told.subscribe();
        if told.borrow().is_none() {
            return;
        }
        let settled = timeout(SETTLE, told.wait_for(|told| *told == Some(down))).await;
        if !matches!(settled, Ok(Ok(_))) {
            tracing::warn!(
                down,
                "control hasn't been told yet; the status says what it has"
            );
        }
    }

    /// Whether `taillightd down` holds back the routes, and when that changes.
    pub fn held_down(&self) -> watch::Receiver<bool> {
        self.held.subscribe()
    }

    /// The problem it reports, as `taillightd status` shows it.
    #[cfg(all(test, target_os = "linux"))]
    pub fn status_problem(&self) -> Option<String> {
        let now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        now.problem.clone()
    }

    pub fn uplink(&self, up: bool) {
        self.change(|now| now.uplink = Some(up));
    }

    /// How the exit node that this host uses is.
    pub fn using(&self, using: Using) {
        self.change(|now| now.using = Some(using));
    }

    /// This host uses no exit node any more.
    pub fn not_using(&self) {
        self.change(|now| now.using = None);
    }

    fn current_device(&self) -> Option<Arc<Device>> {
        let now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        now.device.clone()
    }

    async fn status(&self) -> Status {
        let mut status = Status {
            version: env!("CARGO_PKG_VERSION").into(),
            name: self.name.clone(),
            up_secs: self.started.elapsed().as_secs(),
            exit_node: self.exit_node,
            ssh: self.ssh,
            held_down: *self.held.borrow(),
            // Kept where its file is there, also one that can't be read.
            hold_kept: *self.held.borrow()
                && self
                    .hold_file
                    .as_ref()
                    .is_some_and(|file| file.symlink_metadata().is_ok()),
            hold_problem: self
                .hold_problem
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            to_tailnet_packets: self.counters.to_tailnet.load(Relaxed),
            from_tailnet_packets: self.counters.from_tailnet.load(Relaxed),
            tun_queue: TunQueue::from_counters(&self.counters.bound),
            ..Default::default()
        };
        self.change(|now| {
            status.problem = now.problem.clone();
            status.offered = now.offered.clone();
            status.uplink = now.uplink;
            status.dns.clone_from(&now.dns);
            status.using.clone_from(&now.using);
        });
        let Some(device) = self.current_device() else {
            return status;
        };
        // All at once: a node that is slow to answer holds the status up for one wait, not for
        // one for each source.
        let (authorized, node, lock, peers, paths, health, messages, dropped) = tokio::join!(
            timeout(ANSWER, device.is_authorized()),
            timeout(ANSWER, device.self_node()),
            timeout(ANSWER, device.tailnet_lock_status()),
            timeout(ANSWER, device.peers()),
            timeout(ANSWER, device.peer_paths()),
            timeout(ANSWER, device.peer_health()),
            timeout(ANSWER, device.control_messages()),
            timeout(ANSWER, device.dropped_packets()),
        );
        if let Ok(Ok(dropped)) = dropped {
            status.dropped = Some(Dropped::from_device(&dropped));
        }
        if let Ok(Ok(messages)) = messages {
            let messages = messages.borrow().clone();
            status.control_messages = messages.values().map(Message::from_control).collect();
        }
        match authorized {
            Ok(Ok(AuthState::Authorized)) => status.state = State::Running,
            Ok(Ok(AuthState::NotAuthorized(url))) => {
                status.state = State::NeedsSignIn;
                status.sign_in_url = Some(url.to_string());
            }
            Ok(Ok(AuthState::NeedsApproval)) => status.state = State::NeedsApproval,
            Ok(Err(e)) => status.problem = Some(e.to_string()),
            Err(_) => {
                let problem = "there is no answer from the control server";
                status.problem.get_or_insert(problem.into());
            }
        }
        if let Ok(Ok(node)) = node {
            let address = &node.tailnet_address;
            // Control may send a node without an address of a family, or with none (#59).
            let v4 = address.ipv4.map(|net| IpAddr::from(net.addr()));
            let v6 = address.ipv6.map(|net| IpAddr::from(net.addr()));
            status.addresses = v4.into_iter().chain(v6).collect();
            status.name = node.hostname.clone();
            status.tags = node.tags.clone();
            status.key_expires = node.node_key_expiry.map(|at| at.to_string());
            let offered = status.offered.iter().copied();
            status.approved = offered
                .filter(|route| node.accepted_routes.contains(route))
                .collect();
        }
        if let Ok(Ok(lock)) = lock {
            status.tailnet_lock = TailnetLock::from_state(&lock);
        }
        if let Ok(Ok(peers)) = peers {
            let paths: HashMap<_, _> = paths
                .ok()
                .and_then(Result::ok)
                .into_iter()
                .flatten()
                .collect();
            let small: std::collections::HashSet<_> = health
                .ok()
                .and_then(Result::ok)
                .into_iter()
                .flatten()
                .filter(|(_, health)| health.small_packets)
                .map(|(key, _)| key)
                .collect();
            status.peers = peers
                .iter()
                .map(|peer| Peer {
                    name: peer.hostname.clone(),
                    address: peer.tailnet_address.ipv4.map(|net| net.addr().into()),
                    os: peer.os.clone(),
                    online: match peer.status {
                        NodeStatus::Unknown => None,
                        NodeStatus::Online => Some(true),
                        NodeStatus::Offline(_) => Some(false),
                    },
                    path: paths.get(&peer.node_key).map(|path| match path {
                        PeerPath::Direct(address) => address.to_string(),
                        PeerPath::Relay(region) => format!("relay {region}").trim_end().to_owned(),
                        PeerPath::PeerRelay { server, .. } => format!("peer relay {server}"),
                    }),
                    small_packets: matches!(paths.get(&peer.node_key), Some(PeerPath::Direct(_)))
                        && small.contains(&peer.node_key),
                })
                .collect();
        }
        status
    }

    /// The device that has `peer`, by its IPv4 address in the tailnet.
    async fn device_of(&self, peer: IpAddr) -> Option<IpAddr> {
        let device = self.current_device()?;
        let node = timeout(ANSWER, device.peer_by_tailnet_ip(peer))
            .await
            .ok()?
            .ok()??;
        Some(node.tailnet_address.ipv4?.addr().into())
    }

    /// The rules' answer now. The outer `None` means that the node doesn't know the tailnet yet.
    async fn rules(&self, peer: IpAddr, user: &str) -> anyhow::Result<Option<Option<Allowed>>> {
        let Some(device) = self.current_device() else {
            return Ok(None);
        };
        let Some(rules) = timeout(ANSWER, device.ssh_policy()).await?? else {
            return Ok(None);
        };
        let Some(node) = device.peer_by_tailnet_ip(peer).await? else {
            return Ok(Some(None));
        };
        let profile = device.user_by_tailnet_ip(peer).await?;
        let caller = Caller {
            stable_id: node.stable_id.0.clone(),
            ip: peer,
            login: profile.map(|user| user.login_name).unwrap_or_default(),
        };
        let uid = host::uid_of(user).await?;
        let uid_of = |_: &str| uid;
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
        let now = i64::try_from(now.as_millis())?;
        let found = policy::evaluate(&rules, &caller, user, now, uid_of);
        Ok(Some(found.map(|(action, local_user, accept_env)| {
            Allowed {
                action: action.clone(),
                local_user,
                peer_id: node.id.to_string(),
                accept_env: accept_env.to_vec(),
            }
        })))
    }

    /// Decides about a login, telling the user what to do meanwhile.
    async fn decide(
        &self,
        peer: IpAddr,
        user: &str,
        out: &mut OwnedWriteHalf,
    ) -> anyhow::Result<Verdict> {
        let Some(found) = self.rules(peer, user).await? else {
            return Ok(Verdict::no(
                "this machine has no SSH rules from the tailnet",
            ));
        };
        let Some(Allowed {
            mut action,
            local_user,
            peer_id,
            accept_env,
        }) = found
        else {
            return Ok(Verdict::no(format!(
                "the tailnet's policy does not let this device log in as {user:?}"
            )));
        };
        let deadline = tokio::time::Instant::now() + DECISION;
        loop {
            if action.reject {
                return Ok(Verdict::no(if action.message.is_empty() {
                    "the tailnet's policy refuses it".to_owned()
                } else {
                    action.message
                }));
            }
            if !action.recorders.is_empty() {
                let why =
                    "the tailnet's policy wants the session recorded, which taillightd can't do";
                return Ok(Verdict::no(why));
            }
            if action.accept {
                if host::uid_of(&local_user).await?.is_none() {
                    return Ok(Verdict::no(format!("there is no user {local_user:?} here")));
                }
                return Ok(Verdict::Yes {
                    local_user,
                    message: action.message,
                    session_secs: u64::try_from(action.session_duration)?.div_ceil(1_000_000_000),
                    accept_env,
                    local_forwarding: action.allow_local_port_forwarding,
                    remote_forwarding: action.allow_remote_port_forwarding,
                });
            }
            if action.hold_and_delegate.is_empty() {
                return Ok(Verdict::no("the tailnet's rule says neither yes nor no"));
            }
            let device = self.current_device().context("the node has stopped")?;
            let node = device.self_node().await?;
            let own = match peer {
                IpAddr::V4(_) => node.tailnet_address.ipv4.map(|net| net.addr().to_string()),
                IpAddr::V6(_) => node.tailnet_address.ipv6.map(|net| net.addr().to_string()),
            };
            let Some(own) = own else {
                return Ok(Verdict::no(
                    "this node has no tailnet address of the peer's family",
                ));
            };
            let url = policy::expand(
                &action.hold_and_delegate,
                &[
                    ("SRC_NODE_IP", &peer.to_string()),
                    ("SRC_NODE_ID", &peer_id),
                    ("DST_NODE_IP", &own),
                    ("DST_NODE_ID", &node.id.to_string()),
                    ("SSH_USER", user),
                    ("LOCAL_USER", &local_user),
                ],
            );
            let message = action.message;
            send(out, &Verdict::Wait { message }).await?;
            let url = url.parse()?;
            let next = ask_control(&device, &url);
            let Ok(next) = tokio::time::timeout_at(deadline, next).await else {
                return Ok(Verdict::no("nobody signed in in time"));
            };
            action = next;
        }
    }

    /// Returns why the login is no longer allowed, once that is so. With `still`, says there each
    /// time a check finds that it still is.
    async fn revoked(
        &self,
        peer: IpAddr,
        user: &str,
        local_user: &str,
        still: Option<&mut OwnedWriteHalf>,
    ) -> anyhow::Result<String> {
        let rules = || self.rules(peer, user);
        follow_rules(rules, local_user, RECHECK, NETMAP, still).await
    }
}

/// Checks a login every `recheck` with `rules` (as [`Daemon::rules`]) until it is no longer allowed,
/// and returns why; rules that stay unknown for `netmap` end it too.
async fn follow_rules<F>(
    mut rules: impl FnMut() -> F,
    local_user: &str,
    recheck: Duration,
    netmap: Duration,
    mut still: Option<&mut OwnedWriteHalf>,
) -> anyhow::Result<String>
where
    F: Future<Output = anyhow::Result<Option<Option<Allowed>>>>,
{
    let mut unknown_since = None;
    loop {
        match rules().await? {
            None => {
                let since = *unknown_since.get_or_insert_with(Instant::now);
                if since.elapsed() > netmap {
                    return Ok("the tailnet's rules are out of reach".into());
                }
            }
            Some(Some(now)) if now.still_allows(local_user) => {
                unknown_since = None;
                if let Some(out) = still.as_deref_mut() {
                    send(out, &Verdict::Still).await?;
                }
            }
            Some(_) => return Ok("the tailnet's policy no longer allows it".into()),
        }
        tokio::time::sleep(recheck).await;
    }
}

struct Allowed {
    action: SshAction,
    local_user: String,
    peer_id: String,
    accept_env: Vec<String>,
}

impl Allowed {
    /// A rule that wants a sign-in first allows the logins that had one, as in Go.
    fn still_allows(&self, local_user: &str) -> bool {
        let action = &self.action;
        !action.reject
            && action.recorders.is_empty()
            && (action.accept || !action.hold_and_delegate.is_empty())
            && self.local_user == local_user
    }
}

/// Asks until there is an answer.
async fn ask_control(device: &Device, url: &url::Url) -> SshAction {
    let mut wait = Duration::from_secs(1);
    loop {
        match device.ssh_action(url).await {
            Ok(action) => return action,
            Err(e) => tracing::warn!(error = %e, "asking about an SSH connection again"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(10));
    }
}

/// `text` as it may go to a terminal: names, operating systems and problems come from other devices,
/// and a control character or a change of writing direction in them would act on the terminal or
/// make the lines say what they don't.
pub fn shown(text: &str) -> String {
    let acts = |c: char| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.chars()
        .map(|c| if acts(c) { '?' } else { c })
        .collect()
}

/// Opens the socket. One that is left from an earlier run is replaced.
pub fn listen(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("replacing {}", path.display()));
        }
        _ => {}
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn serve(listener: UnixListener, daemon: Arc<Daemon>) -> anyhow::Result<()> {
    loop {
        let conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            // As when there are too many open files: the daemon goes on, and so do its sessions.
            Err(e) => {
                tracing::warn!(error = %e, "accepting on the local socket");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // The folder may be open to others, and there is a moment before the socket's mode is set.
        match conn.peer_cred() {
            Ok(cred) if cred.uid() == rustix::process::geteuid().as_raw() => {}
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!(error = %e, "who is on the local socket");
                continue;
            }
        }
        let daemon = daemon.clone();
        tokio::spawn(async move {
            if let Err(e) = answer(conn, &daemon).await {
                tracing::debug!(error = format!("{e:#}"), "a request on the local socket");
            }
        });
    }
}

async fn answer(conn: UnixStream, daemon: &Daemon) -> anyhow::Result<()> {
    let (read, mut out) = conn.into_split();
    let mut read = BufReader::new(read.take(LONGEST));
    let mut line = String::new();
    read.read_line(&mut line).await?;
    let request: Request = serde_json::from_str(&line)?;
    // Who asks says nothing more: its end is that it has gone, and with it the question.
    let mut rest = Vec::new();
    let gone = read.read_to_end(&mut rest);
    let work = async {
        match request {
            Request::Status => send(&mut out, &daemon.status().await).await,
            Request::Down | Request::Up => {
                let down = matches!(request, Request::Down);
                tracing::info!(down, "asked to hold back the routes, or no longer");
                daemon.hold_down(down).await;
                send(&mut out, &daemon.status().await).await
            }
            Request::Ssh { peer, user } => {
                let verdict = daemon.decide(peer, &user, &mut out).await;
                let verdict = verdict.unwrap_or_else(|e| {
                    tracing::error!(error = format!("{e:#}"), "deciding about an SSH connection");
                    Verdict::no("taillightd could not decide; its log says why")
                });
                tracing::info!(%peer, ?user, ?verdict, "SSH");
                send(&mut out, &verdict).await
            }
            Request::Device { peer } => send(&mut out, &daemon.device_of(peer).await).await,
            Request::Reload => send(&mut out, &daemon.reload(Asked::Reload).await).await,
            Request::PutBack => send(&mut out, &daemon.reload(Asked::PutBack).await).await,
            Request::SshWatch {
                peer,
                user,
                local_user,
                keep_alive,
            } => {
                let still = keep_alive.then_some(&mut out);
                let revoked = daemon.revoked(peer, &user, &local_user, still).await;
                let verdict = revocation(revoked);
                tracing::info!(%peer, ?user, ?verdict, "SSH login revoked");
                send(&mut out, &verdict).await
            }
        }
    };
    tokio::select! {
        result = work => result,
        _ = gone => Ok(()),
    }
}

/// A login that can't be checked any more ends, as one that is no longer allowed.
fn revocation(revoked: anyhow::Result<String>) -> Verdict {
    match revoked {
        Ok(reason) => Verdict::No { reason },
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "checking an SSH login");
            Verdict::no("taillightd could not check the login; its log says why")
        }
    }
}

async fn send<T: Serialize>(out: &mut OwnedWriteHalf, value: &T) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    out.write_all(&line).await?;
    Ok(())
}

/// The other end: asks the daemon.
pub struct Client {
    answers: Lines<BufReader<OwnedReadHalf>>,
    /// Closing it would take the question back.
    _out: OwnedWriteHalf,
}

impl Client {
    pub async fn ask(socket: &Path, request: &Request) -> anyhow::Result<Self> {
        let conn = match UnixStream::connect(socket).await {
            Ok(conn) => conn,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                bail!("only root may ask taillightd: use sudo")
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                bail!("taillightd is not running: systemctl status taillightd")
            }
            Err(e) => return Err(e).with_context(|| format!("asking at {}", socket.display())),
        };
        let (read, mut out) = conn.into_split();
        send(&mut out, request).await?;
        Ok(Self {
            answers: BufReader::new(read).lines(),
            _out: out,
        })
    }

    /// The next answer; `None` if the daemon has gone.
    pub async fn next<T: DeserializeOwned>(&mut self) -> anyhow::Result<Option<T>> {
        match self.answers.next_line().await? {
            Some(line) => Ok(Some(serde_json::from_str(&line)?)),
            None => Ok(None),
        }
    }
}

/// Asks the daemon to put back its block, as [`Request::PutBack`]: what came of it, or `None`
/// when it closed the connection unanswered, as one older than 0.3.4 does.
pub async fn put_back(socket: &Path) -> anyhow::Result<Option<Reloaded>> {
    let mut client = Client::ask(socket, &Request::PutBack).await?;
    timeout(ANSWER * 5, client.next())
        .await
        .context("taillightd does not answer")?
}

/// Asks the daemon to read its settings again, as [`Request::Reload`]: what came of it.
pub async fn reload(socket: &Path) -> anyhow::Result<Reloaded> {
    let mut client = Client::ask(socket, &Request::Reload).await?;
    let answer = timeout(ANSWER * 5, client.next()).await;
    answer
        .context("taillightd does not answer")??
        .context("taillightd has just stopped")
}

/// Whether a daemon answers at `socket`.
pub fn runs(socket: &Path) -> bool {
    !matches!(
        std::os::unix::net::UnixStream::connect(socket),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
    )
}

/// The device that has `peer`, as [`Request::Device`]; `None` also when the daemon can't say.
pub async fn device(socket: &Path, peer: IpAddr) -> Option<IpAddr> {
    let ask = async {
        let mut client = Client::ask(socket, &Request::Device { peer }).await?;
        client.next::<Option<IpAddr>>().await
    };
    timeout(ANSWER, ask).await.ok()?.ok()?.flatten()
}

pub async fn status(socket: &Path) -> anyhow::Result<Status> {
    ask_status(socket, &Request::Status).await
}

/// Asks the daemon something that it answers with its status.
pub async fn ask_status(socket: &Path, request: &Request) -> anyhow::Result<Status> {
    let mut client = Client::ask(socket, request).await?;
    let status = timeout(ANSWER * 5, client.next()).await;
    status
        .context("taillightd does not answer")??
        .context("taillightd has just stopped")
}

impl Status {
    /// What `taillightd status` prints.
    pub fn text(&self) -> String {
        let mut lines = Vec::new();
        let mut line = |label: &str, text: String| lines.push(format!("{label:<11}{text}"));
        let state = match self.state {
            State::Starting => "starting",
            State::NeedsSignIn => "waiting for somebody to sign in",
            State::NeedsApproval => "waiting for an admin to approve this machine",
            State::Running => "connected",
        };
        line("State", format!("{state}, up {}", duration(self.up_secs)));
        if let Some(url) = &self.sign_in_url {
            line("Sign in", url.clone());
        }
        if let Some(problem) = &self.problem {
            line("Problem", problem.clone());
        }
        for message in &self.control_messages {
            line("Control", message.text());
        }
        let name = std::iter::once(&self.name).chain(&self.tags);
        line("Name", join(name));
        if !self.addresses.is_empty() {
            line("Addresses", join(&self.addresses));
        }
        line("Exit node", self.exit_node_text());
        if let Some(using) = &self.using {
            line("Using", using.text());
            if let Some(candidates) = using.candidates_text() {
                line("Exits", candidates);
            }
            if let Some(put_back) = using.put_back.text() {
                line("Routing", put_back);
            }
            if let Some(why) = &using.marks_missing {
                line(
                    "Marks",
                    format!(
                        "missing, so connections from this machine's networks get no answers: {why}"
                    ),
                );
            }
            if !using.strict_rp_filter.is_empty() {
                line(
                    "Neighbours",
                    crate::exit_use::strict_rp_filter_text(
                        &using.strict_rp_filter,
                        &using.stalling,
                    ),
                );
            }
        }
        if self.held_down {
            line(
                "Down",
                match self.hold_kept {
                    true => "offers nothing until `taillightd up`, also if the daemon crashes; not over a restart or a reboot",
                    false => "offers nothing until `taillightd up`, while the daemon runs",
                }
                .into(),
            );
        }
        if let Some(problem) = &self.hold_problem {
            line("Hold", problem.clone());
        }
        let is_subnet = |route: &&IpNet| route.prefix_len() != 0;
        let subnets: Vec<String> = self
            .offered
            .iter()
            .filter(is_subnet)
            .map(|route| match self.approved.contains(route) {
                true => route.to_string(),
                false => format!("{route} (not approved yet)"),
            })
            .collect();
        if !subnets.is_empty() {
            line("Subnets", join(&subnets));
        }
        if let Some(up) = self.uplink {
            let up = if up { "reachable" } else { "out of reach" };
            line("Internet", up.into());
        }
        if let Some(dns) = &self.dns {
            line("DNS", format!("clients get no answers: {dns}"));
        }
        line(
            "Packets",
            format!(
                "{} from the tailnet, {} to it",
                self.from_tailnet_packets, self.to_tailnet_packets
            ),
        );
        if let Some(dropped) = &self.dropped {
            line("Dropped", dropped.text());
        }
        line("SSH", if self.ssh { "on" } else { "off" }.into());
        if let Some(lock) = &self.tailnet_lock {
            line("Lock", lock.text());
        }
        if let Some(at) = &self.key_expires {
            line(
                "Key",
                format!("expires {at}; turn that off in the admin console"),
            );
        }
        line("Version", self.version.clone());
        if !self.peers.is_empty() {
            lines.push(String::new());
            let width = |text: fn(&Peer) -> usize| self.peers.iter().map(text).max().unwrap_or(0);
            let name = width(|peer| peer.name.len());
            let os = width(|peer| peer.os.len());
            lines.extend(self.peers.iter().map(|peer| {
                let address = peer.address.map(|ip| ip.to_string()).unwrap_or_default();
                let path = match (&peer.path, peer.online) {
                    (_, Some(false)) => "offline".to_owned(),
                    (Some(path), _) if peer.small_packets => {
                        format!("direct (small packets) {path}")
                    }
                    (Some(path), _) => path.clone(),
                    (None, _) => "idle".to_owned(),
                };
                format!(
                    "{:<name$}  {address:<15}  {:<os$}  {path}",
                    peer.name, peer.os
                )
            }));
        }
        lines.push(String::new());
        lines
            .iter()
            .map(|line| shown(line))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn exit_node_text(&self) -> String {
        let has_both = |routes: &[IpNet]| {
            let mut exit = EXIT_ROUTES
                .iter()
                .map(|route| route.parse().expect("valid"));
            exit.all(|route: IpNet| routes.contains(&route))
        };
        if !self.exit_node {
            "off".into()
        } else if !has_both(&self.offered) {
            "not offered now".into()
        } else if has_both(&self.approved) {
            "offered and approved".into()
        } else {
            "offered; an admin has to approve it in the admin console".into()
        }
    }
}

fn join<T: ToString>(values: impl IntoIterator<Item = T>) -> String {
    let values: Vec<String> = values.into_iter().map(|value| value.to_string()).collect();
    values.join(", ")
}

fn duration(secs: u64) -> String {
    match (secs / 86400, secs / 3600 % 24, secs / 60 % 60) {
        (0, 0, 0) => format!("{secs} s"),
        (0, 0, minutes) => format!("{minutes} min"),
        (0, hours, minutes) => format!("{hours} h {minutes} min"),
        (days, hours, _) => format!("{days} d {hours} h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hold file left long before the daemon starts is the owner's start with no daemon
    /// running, not a restart after a crash: it holds nothing, and goes; a fresh one holds, and
    /// is kept fresh while it does (#43).
    #[test]
    fn an_old_hold_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        let file = dir.path().join(HOLD_FILE);
        let aged = |age: Duration| {
            std::fs::write(&file, "held down by `taillightd down`\n").unwrap();
            let at = SystemTime::now() - age;
            std::fs::File::options()
                .write(true)
                .open(&file)
                .unwrap()
                .set_modified(at)
                .unwrap();
        };
        aged(HOLD_FRESH * 2);
        let daemon = Daemon::new(&config, "egress-1".into()).keeping_hold_in(file.clone());
        assert!(!*daemon.held_down().borrow());
        assert!(!file.exists());
        aged(HOLD_FRESH / 2);
        let daemon = Daemon::new(&config, "egress-1".into()).keeping_hold_in(file.clone());
        assert!(*daemon.held_down().borrow());
        let age = || {
            let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
            modified.elapsed().unwrap()
        };
        assert!(age() >= HOLD_FRESH / 2);
        daemon.freshen_hold();
        assert!(age() < HOLD_FRESH / 4, "{:?}", age());
    }

    /// A hold's age is told by its stamp, in this boot's uptime, not by the wall clock, which may
    /// step; from another boot it is as old as can be; without a stamp, by the file's time (#49).
    #[test]
    fn a_hold_is_aged_by_its_stamp() {
        let up = Some(Duration::from_secs(1000));
        let stamped = "held down by `taillightd down`\nboot b-1 uptime 900\n";
        let mtime = Some(Duration::from_secs(86_400));
        assert_eq!(
            hold_age(stamped, Some("b-1"), up, mtime),
            Some(Duration::from_secs(100))
        );
        assert_eq!(
            hold_age(stamped, Some("b-2"), up, mtime),
            Some(Duration::MAX)
        );
        assert_eq!(hold_age(stamped, None, up, mtime), mtime);
        assert_eq!(
            hold_age("held down by `taillightd down`\n", Some("b-1"), up, mtime),
            mtime
        );
        // Written at this host's uptime now: fresh, whatever the file's time says.
        if let (Some(boot), Some(_)) = (boot_id(), uptime()) {
            let content = hold_content();
            assert!(content.contains(&boot));
            let age = hold_age(&content, Some(&boot), uptime(), mtime).unwrap();
            assert!(age < Duration::from_secs(5), "{age:?}");
        }
    }

    /// A hold that can't be written says so, and holds back the routes all the same (#45).
    #[tokio::test]
    async fn a_hold_that_can_t_be_kept_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        let daemon = Daemon::new(&config, "egress-1".into())
            .keeping_hold_in(dir.path().join("gone").join(HOLD_FILE));
        daemon.hold_down(true).await;
        let status = daemon.status().await;
        assert!(status.held_down && !status.hold_kept, "{status:?}");
        assert!(
            status
                .hold_problem
                .as_ref()
                .unwrap()
                .contains("couldn't be written"),
            "nothing said"
        );
        assert!(status.text().contains("while the daemon runs"));
        // Taking away a hold that isn't there is no problem.
        daemon.hold_down(false).await;
        assert!(daemon.status().await.hold_problem.is_none());
    }

    fn daemon() -> Arc<Daemon> {
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        Arc::new(Daemon::new(&config, "egress-1".into()))
    }

    /// A node whose control server takes connections and never answers asks each of its sources
    /// at once: `status` takes about one wait, not one for each source in turn.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_node_holds_up_status_once() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let held = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = silent.accept().await {
                held.push(conn);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let mut ts = tailscale::Config::default_with_key_file(dir.path().join("key"))
            .await
            .unwrap();
        ts.control_server_url = url.parse().unwrap();
        let device = Arc::new(Device::new(&ts, None).await.unwrap());
        let daemon = daemon();
        daemon.set_device(device);
        let asked = Instant::now();
        let status = daemon.status().await;
        let took = asked.elapsed();
        assert_eq!(
            status.problem.as_deref(),
            Some("there is no answer from the control server")
        );
        assert!(took < ANSWER + Duration::from_secs(1), "{took:?}");
        held.abort();
    }

    /// The daemon's socket in a folder that goes away with the test.
    fn started(daemon: Arc<Daemon>) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("run").join("control.sock");
        tokio::spawn(serve(listen(&socket).unwrap(), daemon));
        (dir, socket)
    }

    #[tokio::test]
    async fn down_answers_once_control_has_been_told() {
        let daemon = daemon();
        let (_dir, socket) = started(daemon.clone());
        // Before anything offers routes, there is nothing to wait for.
        let asked = Instant::now();
        let status = ask_status(&socket, &Request::Down).await.unwrap();
        assert!(status.held_down);
        assert!(asked.elapsed() < Duration::from_secs(1));

        // Once control has been told of routes, `up` answers when it has been told of these.
        daemon.told(true);
        let up = tokio::spawn({
            let socket = socket.clone();
            async move { ask_status(&socket, &Request::Up).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!up.is_finished());
        daemon.told(false);
        let status = timeout(Duration::from_secs(1), up)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!status.held_down);
    }

    /// Fills this process's table of open files so that the socket's accept fails, and sees the
    /// daemon's socket live through it. Run by `the_socket_outlives_failed_accepts`.
    #[tokio::test]
    #[ignore = "lowers the process's limit of open files: run by the_socket_outlives_failed_accepts"]
    async fn socket_accept_errors_in_this_process() {
        if !crate::testing::own_process() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        let task = tokio::spawn(serve(listen(&socket).unwrap(), daemon()));
        let full = crate::testing::FilesFull::new();
        let refused = UnixStream::connect(&socket).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!task.is_finished(), "{:?}", task.await);
        drop((full, refused));
        let status = tokio::time::timeout(Duration::from_secs(3), status(&socket));
        assert_eq!(status.await.expect("answered").unwrap().name, "egress-1");
    }

    #[test]
    fn the_socket_outlives_failed_accepts() {
        crate::testing::in_own_process("control::tests::socket_accept_errors_in_this_process");
    }

    /// docs/status.md lists every field of the status, and its example is one.
    #[test]
    fn the_status_is_as_documented() {
        let doc = include_str!("../docs/status.md");
        let documented: std::collections::BTreeSet<&str> = doc
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
            .collect();
        let value = serde_json::to_value(Status::default()).unwrap();
        let fields: std::collections::BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(documented, fields);
        let example = doc
            .split("```json\n")
            .nth(1)
            .unwrap()
            .split("```")
            .next()
            .unwrap();
        let status: Status = serde_json::from_str(example).unwrap();
        assert_eq!(status.state, State::Running);
        assert_eq!(status.peers[0].path.as_deref(), Some("relay nyc"));
    }

    #[tokio::test]
    async fn down_holds_back_the_routes_until_up() {
        let daemon = daemon();
        let mut held = daemon.held_down();
        let (_dir, socket) = started(daemon.clone());
        assert!(!status(&socket).await.unwrap().held_down);
        let status = ask_status(&socket, &Request::Down).await.unwrap();
        assert!(status.held_down);
        assert!(
            status
                .text()
                .contains("Down       offers nothing until `taillightd up`")
        );
        held.changed().await.unwrap();
        assert!(*held.borrow_and_update());
        assert!(!ask_status(&socket, &Request::Up).await.unwrap().held_down);
        held.changed().await.unwrap();
        assert!(!*held.borrow());
    }

    #[tokio::test]
    async fn status_is_there_before_the_node_is() {
        let daemon = daemon();
        daemon.problem(Some("no way".into()));
        let (_dir, socket) = started(daemon);
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let status = status(&socket).await.unwrap();
        assert_eq!(status.state, State::Starting);
        assert_eq!(status.name, "egress-1");
        assert!(
            status.text().contains("Problem    no way"),
            "{}",
            status.text()
        );
    }

    #[tokio::test]
    async fn without_the_tailnet_s_rules_nobody_logs_in() {
        let (_dir, socket) = started(daemon());
        let request = Request::Ssh {
            peer: "100.64.0.7".parse().unwrap(),
            user: "root".into(),
        };
        let mut client = Client::ask(&socket, &request).await.unwrap();
        let verdict = client.next::<Verdict>().await.unwrap().unwrap();
        assert!(matches!(verdict, Verdict::No { .. }), "{verdict:?}");
    }

    #[test]
    fn a_login_that_can_t_be_checked_is_revoked() {
        let verdict = revocation(Err(anyhow::anyhow!("getent failed")));
        assert!(matches!(verdict, Verdict::No { reason } if reason.contains("could not check")));
        let verdict = revocation(Ok("gone".into()));
        assert_eq!(verdict, Verdict::no("gone"));
    }

    #[tokio::test]
    async fn a_daemon_that_is_not_there_is_said_so() {
        let dir = tempfile::tempdir().unwrap();
        let error = status(&dir.path().join("none.sock")).await.unwrap_err();
        assert!(error.to_string().contains("not running"), "{error}");
    }

    #[test]
    fn status_says_what_an_admin_has_to_do() {
        let routes: Vec<IpNet> = ["0.0.0.0/0", "::/0", "192.168.7.0/24"]
            .map(|route| route.parse().unwrap())
            .into();
        let mut status = Status {
            state: State::Running,
            name: "egress-1".into(),
            tags: vec!["tag:exit".into()],
            up_secs: 3700,
            exit_node: true,
            offered: routes.clone(),
            uplink: Some(true),
            peers: vec![Peer {
                name: "macbook".into(),
                address: Some("100.64.0.7".parse().unwrap()),
                os: "macOS".into(),
                online: Some(true),
                path: Some("relay nyc".into()),
                small_packets: false,
            }],
            ..Default::default()
        };
        let text = status.text();
        for expected in [
            "State      connected, up 1 h 1 min",
            "Name       egress-1, tag:exit",
            "Exit node  offered; an admin has to approve it",
            "Subnets    192.168.7.0/24 (not approved yet)",
            "macbook  100.64.0.7       macOS  relay nyc",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        status.approved = routes;
        assert!(status.text().contains("offered and approved"));
        status.offered.remove(0);
        assert!(status.text().contains("not offered now"));
    }

    #[test]
    fn status_says_which_exit_node_is_used() {
        let mut status = Status {
            using: Some(Using {
                node: "egress-2".into(),
                there: true,
                direct_when_gone: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        let using = |status: &Status| {
            let text = status.text();
            let line = text.lines().find(|line| line.starts_with("Using"));
            line.map(str::to_owned).unwrap_or_default()
        };
        assert!(using(&status).ends_with("egress-2: this machine's traffic goes through it"));
        let gone = status.using.as_mut().unwrap();
        gone.there = false;
        assert!(using(&status).contains("reaches the internet only once it is"));
        status.using.as_mut().unwrap().direct_when_gone = true;
        assert!(using(&status).contains("goes out directly until it is"));
        // Under `block`, the rules not in place at the start.
        let early = status.using.as_mut().unwrap();
        early.direct_when_gone = false;
        early.not_blocked = Some("making the drop link: no TUN driver".into());
        assert!(using(&status).ends_with(
            "goes out directly though it shouldn't: making the drop link: no TUN driver"
        ));
        // Rules taken away by something else and put back (#40).
        let routing = |status: &Status| {
            let text = status.text();
            let line = text.lines().find(|line| line.starts_with("Routing"));
            line.map(str::to_owned)
        };
        assert_eq!(routing(&status), None);
        status.using.as_mut().unwrap().put_back = PutBack {
            times: 2,
            last: vec!["-4 rule pref 5270 lookup 52".into()],
        };
        assert!(
            routing(&status)
                .unwrap()
                .ends_with("put back 2 times; last missing: -4 rule pref 5270 lookup 52")
        );
        status.using = None;
        assert_eq!(using(&status), "");
    }

    /// A list with `auto`: which one is in use and why, and each exit node with its score.
    #[test]
    fn status_says_how_the_exit_nodes_are_chosen() {
        let candidate =
            |name: &str, score: Option<u32>, direct: bool| taillight_exitnodes::Candidate {
                id: format!("id-{name}"),
                name: name.into(),
                score_ms: score,
                round_trip_ms: score,
                direct,
                ..Default::default()
            };
        let mut far = candidate("egress-3", Some(140), false);
        far.loss_percent = 20;
        far.failed_recently = true;
        let status = Status {
            using: Some(Using {
                node: "egress-2, auto".into(),
                chosen: Some("egress-2".into()),
                label: Some("egress-2 (first choice)".into()),
                candidates: vec![
                    candidate("egress-2", Some(12), true),
                    far,
                    candidate("egress-4", None, true),
                ],
                there: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let text = status.text();
        assert!(
            text.contains(
                "Using      egress-2 (first choice): this machine's traffic goes through it"
            ),
            "{text}"
        );
        assert!(
            text.contains("Exits      egress-2 12 ms; egress-3 140 ms by relay, 20 % lost, failed recently; egress-4 unmeasured"),
            "{text}"
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["using"]["chosen"], "egress-2");
        assert_eq!(json["using"]["candidates"][1]["score_ms"], 140);
        let back: Status = serde_json::from_value(json).unwrap();
        assert_eq!(back, status);
    }

    #[test]
    fn status_says_which_neighbours_may_not_reach_this_machine() {
        let mut status = Status {
            using: Some(Using {
                node: "egress-2".into(),
                there: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!status.text().contains("Neighbours"));
        status.using.as_mut().unwrap().strict_rp_filter = vec!["eth0".into()];
        let text = status.text();
        let line = text
            .lines()
            .find(|line| line.starts_with("Neighbours"))
            .unwrap();
        assert!(line.contains("same network as eth0"), "{line}");
        assert!(
            line.contains("`sysctl -w net.ipv4.conf.eth0.rp_filter=2`"),
            "{line}"
        );
    }

    #[test]
    fn status_says_what_the_device_dropped() {
        let mut device = tailscale::DroppedPackets::default();
        device.from_underlay = 2;
        device.in_socket = 37;
        let dropped = Dropped::from_device(&device);
        assert_eq!((dropped.from_underlay, dropped.in_socket), (2, 37));
        let status = Status {
            dropped: Some(dropped),
            ..Default::default()
        };
        let text = status.text();
        assert!(
            text.contains("Dropped    by the device: from_underlay 2, in_socket 37"),
            "{text}"
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["dropped"]["in_socket"], 37);
        let none = Status {
            dropped: Some(Dropped::default()),
            ..Default::default()
        };
        assert!(none.text().contains("Dropped    nothing by the device"));
        assert!(!Status::default().text().contains("Dropped"));
    }

    #[test]
    fn status_shows_the_tun_queue_once_it_is_bounded() {
        let bound = crate::forward::BoundCounters::default();
        assert_eq!(TunQueue::from_counters(&bound), None, "not bounded yet");
        bound.limit.store(200, Relaxed);
        bound.floor.store(200, Relaxed);
        bound.longest_run.store(340, Relaxed);
        let status = Status {
            tun_queue: TunQueue::from_counters(&bound),
            ..Default::default()
        };
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["tun_queue"]["limit"], 200);
        assert_eq!(json["tun_queue"]["longest_run"], 340);
        assert_eq!(json["tun_queue"]["standing"], false);
    }

    #[test]
    fn status_says_what_tailnet_lock_does() {
        assert_eq!(TailnetLock::from_state(&TailnetLockState::default()), None);
        let left_out = tailscale::FilteredPeer {
            id: 7,
            stable_id: tailscale::StableNodeId("n7".into()),
            hostname: "stranger".into(),
            node_key: tailscale::keys::NodePublicKey::random(),
            reason: "no signature".into(),
        };
        let on = TailnetLockState {
            enabled: true,
            filtered_peers: vec![left_out],
            ..Default::default()
        };
        let lock = TailnetLock::from_state(&on).unwrap();
        assert_eq!(lock.left_out, ["stranger"]);
        let status = Status {
            tailnet_lock: Some(lock),
            ..Default::default()
        };
        let text = status.text();
        assert!(
            text.contains("Lock       on; left out for lack of a good signature: stranger"),
            "{text}"
        );
        assert!(!text.contains("not signed"), "{text}");

        // A name that would act on the terminal is shown harmless.
        let status = Status {
            peers: vec![Peer {
                name: "evil\u{1b}]0;owned\u{7}\u{202e}gpj".into(),
                os: "linux\r\n".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = status.text();
        assert!(text.contains("evil?]0;owned??gpj"), "{text:?}");
        assert!(text.contains("linux??"), "{text:?}");
        let status = Status {
            dns: Some("no resolver answers: 192.0.2.53:53: timed out".into()),
            ..Default::default()
        };
        assert!(
            status
                .text()
                .contains("DNS        clients get no answers: no resolver answers"),
            "{}",
            status.text()
        );
        // The Arabic letter mark changes the direction of what follows, as the others do.
        assert_eq!(shown("a\u{061c}b\u{2067}c"), "a?b?c");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );

        let locked_out = TailnetLockState {
            locked_out: true,
            ..on
        };
        let text = TailnetLock::from_state(&locked_out).unwrap().text();
        assert!(text.contains("no client can use it"), "{text}");
        // A chain that can't be used is said even when the lock no longer counts as on.
        let broken = TailnetLockState {
            problem: Some("the stored chain can't be read".into()),
            ..Default::default()
        };
        let text = TailnetLock::from_state(&broken).unwrap().text();
        assert!(text.contains("the stored chain can't be read"), "{text}");
        // An older daemon's status, without the field, still reads.
        let old: Status = serde_json::from_str(r#"{"version":"0.1.0","state":"running"}"#).unwrap();
        assert_eq!(old.tailnet_lock, None);
    }

    /// A peer whose direct path takes small packets only (tailscale-rs fork #69): the text says so, a status of
    /// 0.3.1, without the field, reads as full size, and 0.3.1's reader, whose `Peer` is copied here as it was,
    /// leaves the new field.
    #[test]
    fn small_packets_is_shown_and_optional() {
        let small = Peer {
            name: "pppoe".into(),
            address: Some("100.64.0.9".parse().unwrap()),
            os: "linux".into(),
            online: Some(true),
            path: Some("198.51.100.7:41641".into()),
            small_packets: true,
        };
        let status = Status {
            peers: vec![small.clone()],
            ..Default::default()
        };
        let text = status.text();
        assert!(
            text.contains(
                "pppoe  100.64.0.9       linux  direct (small packets) 198.51.100.7:41641"
            ),
            "{text}"
        );

        let from_0_3_1 = r#"{"version":"0.3.1","state":"running","peers":[{"name":"pppoe","address":"100.64.0.9",
            "os":"linux","online":true,"path":"198.51.100.7:41641"}]}"#;
        let read: Status = serde_json::from_str(from_0_3_1).unwrap();
        assert_eq!(read.peers[0].path.as_deref(), Some("198.51.100.7:41641"));
        assert!(!read.peers[0].small_packets);

        /// `Peer` as 0.3.1 has it.
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Peer031 {
            name: String,
            address: Option<IpAddr>,
            os: String,
            online: Option<bool>,
            path: Option<String>,
        }
        let ours = serde_json::to_string(&small).unwrap();
        assert!(ours.contains(r#""small_packets":true"#), "{ours}");
        let old: Peer031 = serde_json::from_str(&ours).unwrap();
        assert_eq!(old.name, "pppoe");
        assert_eq!(old.address, small.address);
        assert_eq!((old.os.as_str(), old.online), ("linux", Some(true)));
        assert_eq!(old.path.as_deref(), Some("198.51.100.7:41641"));
    }

    /// What control says reaches the status and the log without line breaks or escape
    /// sequences, cut to a length that can be shown, with its link whole, https, or not at all.
    #[test]
    fn controls_messages_are_cleaned_before_they_are_shown() {
        let message = |url: &str| tailscale::DisplayMessage {
            title: "Sign in\x1b]0;x\x07 again".into(),
            text: format!("line one\nline two {}", "x".repeat(2000)),
            severity: "high".into(),
            impacts_connectivity: true,
            primary_action: Some(tailscale::DisplayMessageAction {
                url: url.into(),
                label: "Re\rauthenticate".into(),
            }),
        };
        let kept = Message::from_control(&message("https://login.example.com/a/1"));
        assert_eq!(kept.title, "Sign in ]0;x  again");
        assert!(kept.text.starts_with("line one line two xxx"), "{kept:?}");
        assert_eq!(kept.text.chars().count(), 1000);
        assert!(kept.text.ends_with('…'));
        assert_eq!(kept.link.as_deref(), Some("https://login.example.com/a/1"));
        assert_eq!(kept.link_label.as_deref(), Some("Re authenticate"));

        let long = format!("https://login.example.com/{}", "a".repeat(3000));
        let dropped = [
            "https://login.example.com/\x1b[2J",
            "https://login.example.com/a b",
            "http://login.example.com/a",
            "javascript:alert(1)",
            "",
            &long,
        ];
        for url in dropped {
            let message = Message::from_control(&message(url));
            assert_eq!(
                (&message.link, &message.link_label),
                (&None, &None),
                "{url:?}"
            );
        }

        let status = Status {
            control_messages: vec![kept],
            ..Default::default()
        };
        let text = status.text();
        let shown: Vec<&str> = text.lines().filter(|l| l.starts_with("Control")).collect();
        assert_eq!(shown.len(), 1, "{text}");
        assert!(
            shown[0].starts_with("Control    Sign in ]0;x  again (high): line one line two x"),
            "{text}"
        );
        assert!(
            shown[0].ends_with("…; Re authenticate: https://login.example.com/a/1"),
            "{text}"
        );
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
    }

    #[test]
    fn a_login_stays_allowed_only_under_the_same_terms() {
        let allowed = |action| Allowed {
            action,
            local_user: "alice".into(),
            peer_id: "1".into(),
            accept_env: Vec::new(),
        };
        let accept = SshAction {
            accept: true,
            ..Default::default()
        };
        let checked = SshAction {
            hold_and_delegate: "https://unused/".into(),
            ..Default::default()
        };
        assert!(allowed(accept.clone()).still_allows("alice"));
        assert!(allowed(checked).still_allows("alice"));
        assert!(!allowed(accept.clone()).still_allows("root"));
        let reject = SshAction {
            reject: true,
            ..accept
        };
        assert!(!allowed(reject).still_allows("alice"));
        assert!(!allowed(SshAction::default()).still_allows("alice"));
    }

    #[test]
    fn an_older_ssh_service_s_watch_is_understood() {
        let line = r#"{"ssh_watch":{"peer":"100.64.0.7","user":"a","local_user":"b"}}"#;
        let request: Request = serde_json::from_str(line).unwrap();
        assert!(matches!(
            request,
            Request::SshWatch {
                keep_alive: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_watch_hears_of_each_check_that_found_the_login_allowed() {
        let allowed = || Allowed {
            action: SshAction {
                accept: true,
                ..Default::default()
            },
            local_user: "alice".into(),
            peer_id: "1".into(),
            accept_env: Vec::new(),
        };
        // No rules yet, allowed twice, then no longer.
        let answers = std::sync::Mutex::new(vec![
            Some(None),
            Some(Some(allowed())),
            Some(Some(allowed())),
            None,
        ]);
        let rules = || {
            let next = answers.lock().unwrap().pop().unwrap();
            async move { anyhow::Ok(next) }
        };
        let (watcher, daemon) = UnixStream::pair().unwrap();
        let (_, mut out) = daemon.into_split();
        let short = Duration::from_millis(10);
        let reason = follow_rules(
            rules,
            "alice",
            short,
            Duration::from_secs(60),
            Some(&mut out),
        );
        assert_eq!(
            reason.await.unwrap(),
            "the tailnet's policy no longer allows it"
        );
        drop(out);
        let mut heard = String::new();
        watcher
            .into_split()
            .0
            .read_to_string(&mut heard)
            .await
            .unwrap();
        assert_eq!(heard, "\"still\"\n\"still\"\n");
    }

    /// A daemon older than 0.3.4 doesn't know [`Request::PutBack`] and closes the connection
    /// unanswered: that is told apart from an answer (#43).
    #[tokio::test]
    async fn a_put_back_that_an_older_daemon_doesn_t_know() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("old.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let old = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(conn).read_line(&mut line).await.unwrap();
            line
        });
        assert_eq!(put_back(&socket).await.unwrap(), None);
        assert_eq!(old.await.unwrap(), "\"put_back\"\n");
    }
}
