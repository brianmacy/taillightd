//! Logging in from the tailnet with SSH, as Go's Tailscale SSH: no passwords or keys, as WireGuard already
//! says who connects and the tailnet's policy says as whom they may log in. The daemon decides
//! ([`crate::control`]); this only asks it and runs the sessions, in a process and a service of its own. So
//! the daemon keeps its sandbox, which a login shell could not live in.
//!
//! `su` starts the sessions: it knows the machine's PAM rules, groups and login shells.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, bail};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    MethodKind, MethodSet, Sig,
    keys::{Algorithm, PrivateKey, ssh_key::LineEnding},
    server::{Auth, ChannelOpenHandle, Handle, Handler, Msg, Session},
};
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};

use crate::{
    config::{Config, SFTP_SERVERS, Ssh},
    control::{self, Client, Request, Verdict},
    host,
    peers::Peers,
    policy,
    ssh_socket::{self, Op},
};

const OPENSSH_HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";
const HOST_KEY: &str = "ssh_host_ed25519_key";
/// Connections at once, from the whole tailnet.
const CONNECTIONS: usize = 64;
/// Connections at once from one device, so that one can't keep the others out.
const PER_PEER: usize = 8;
/// Of `CONNECTIONS`, those whose login waits for its check, which may take `CHECK`: so that
/// devices whose logins wait can't keep the allowed ones out (#43).
const CHECKING: usize = 16;
/// Of those, from one device.
const CHECKING_PER_PEER: usize = 2;
/// Sessions at once in one connection, OpenSSH's `MaxSessions`.
const SESSIONS: usize = 10;
/// Forwarded connections at once in one connection, both ways.
const FORWARDED: usize = 64;
/// Ports listened on for one connection (`ssh -R`).
const LISTENING: usize = 16;
/// How long a client may take to log in and start its first session.
const LOGIN: Duration = Duration::from_secs(60);
/// How long a login may wait for its check, from the connection's start: a sign-in with a second
/// factor, perhaps on another device, may take minutes (#35). Meanwhile the connection holds a
/// place, of `PER_PEER` for its device.
const CHECK: Duration = Duration::from_secs(10 * 60);
/// How long a connection whose login was refused has to end by itself, with the sessions' last words.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// Why a login that would wait for its check is refused while others of its device wait (#43).
const TOO_MANY_WAIT: &str =
    "too many logins from this device wait for their check: try again once one of them is done";
/// How long sessions live on without the daemon, such as while it restarts for an update that somebody
/// installs in one.
const WITHOUT_DAEMON: Duration = Duration::from_secs(60);
/// How long the rest of a terminal's output may take once its program has ended.
const LAST_OUTPUT: Duration = Duration::from_secs(10);
/// SSH's number for what goes to standard error.
const STDERR: u32 = 1;

/// The host key, made if there is none.
pub fn host_key(config: &Config, ssh: &Ssh) -> anyhow::Result<PrivateKey> {
    let path = match &ssh.host_key_file {
        Some(path) => path.clone(),
        None if Path::new(OPENSSH_HOST_KEY).exists() => OPENSSH_HOST_KEY.into(),
        None => config.key_file.with_file_name(HOST_KEY),
    };
    if path.exists() {
        return russh::keys::load_secret_key(&path, None)
            .with_context(|| format!("reading {}", path.display()));
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Only its owner may read the file.
    key.write_openssh_file(&path, LineEnding::LF)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(key)
}

/// The host key's public half as clients see it, without a comment.
pub fn public_key(key: &PrivateKey) -> anyhow::Result<String> {
    let line = key.public_key().to_openssh()?;
    Ok(line.split(' ').take(2).collect::<Vec<_>>().join(" "))
}

/// Serves until it fails.
pub async fn run(config: &Config) -> anyhow::Result<()> {
    let Some(ssh) = &config.ssh else {
        tracing::info!("SSH is off: there is no `ssh` in the settings");
        return Ok(());
    };
    let sftp_server = ssh.sftp_server(&SFTP_SERVERS);
    match &sftp_server {
        Some(path) => tracing::info!(?path, "sftp and scp run this"),
        None => tracing::warn!("no sftp server here, so no sftp or scp: install OpenSSH's"),
    }
    let settings = Arc::new(Settings {
        socket: config.socket.clone(),
        sftp_server,
        without_daemon: WITHOUT_DAEMON,
        login: LOGIN,
        check: CHECK,
    });
    let addresses = tailnet_addresses(&settings.socket).await;
    let server = Arc::new(server_config(host_key(config, ssh)?));
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    let counts = Arc::new(Counts::default());
    let mut listeners = JoinSet::new();
    for ip in addresses {
        let listener = listen((ip, ssh.port).into()).await;
        tracing::info!(%ip, port = ssh.port, "waiting for SSH connections");
        let (settings, server) = (settings.clone(), server.clone());
        listeners.spawn(accept(
            listener,
            settings,
            server,
            places.clone(),
            counts.clone(),
        ));
    }
    match listeners.join_next().await {
        Some(result) => result?,
        None => bail!("the node has no addresses"),
    }
}

struct Settings {
    socket: PathBuf,
    sftp_server: Option<PathBuf>,
    /// How long sessions go on while the daemon can't check them.
    without_daemon: Duration,
    /// How long a client may take to log in and start its first session.
    login: Duration,
    /// How long a login may wait for its check, from the connection's start.
    check: Duration,
}

fn server_config(key: PrivateKey) -> russh::server::Config {
    russh::server::Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        auth_rejection_time: Duration::ZERO,
        keys: vec![key],
        inactivity_timeout: None,
        // Notices within two minutes that a client has gone.
        keepalive_interval: Some(Duration::from_secs(30)),
        nodelay: true,
        ..Default::default()
    }
}

/// Waits until the node is in the tailnet.
async fn tailnet_addresses(socket: &Path) -> Vec<IpAddr> {
    let mut said = false;
    loop {
        match control::status(socket).await {
            Ok(status) if !status.addresses.is_empty() => return status.addresses,
            Ok(_) => {}
            Err(e) if !said => {
                said = true;
                tracing::warn!(error = format!("{e:#}"), "waiting for taillightd");
            }
            Err(_) => {}
        }
        sleep(Duration::from_secs(2)).await;
    }
}

/// Waits until the address is there: the daemon gives it to the tunnel only once it forwards.
async fn listen(address: SocketAddr) -> TcpListener {
    let mut said = false;
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => return listener,
            Err(e) if !said => {
                said = true;
                tracing::warn!(%address, error = %e, "can't listen yet");
            }
            Err(_) => {}
        }
        sleep(Duration::from_secs(1)).await;
    }
}

/// Connections counted by the address they come from and by the device that has it, over both
/// listeners, so that no device takes all the places.
struct Counts {
    /// Taken before the daemon is asked which device it is, so that while it is slow to answer no
    /// address holds more than a few places for nothing.
    addresses: Arc<Peers>,
    /// Over both of a device's addresses. Apart from `addresses`, as the daemon names a device by
    /// its IPv4 address, which would count its connections from there twice.
    devices: Arc<Peers>,
    /// The logins that wait for their check, by device, or by address where the daemon can't
    /// place it, and in all.
    checking: Arc<Peers>,
    checks: Arc<Semaphore>,
}

impl Counts {
    /// A place of `device`'s; for a source `from` that the daemon can't place, one of its own,
    /// but all of IPv4's loopback range counts as one source: a local user could connect from
    /// as many of its addresses as it likes, and take every place (#49).
    fn device_place(
        &self,
        device: Option<IpAddr>,
        from: IpAddr,
    ) -> Option<crate::peers::PeerPlace> {
        let unplaced = match from {
            IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if v4.is_loopback() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                _ => from,
            },
            other => other,
        };
        self.devices.enter(device.unwrap_or(unplaced), PER_PEER)
    }
}

impl Default for Counts {
    fn default() -> Self {
        Self {
            addresses: Arc::default(),
            devices: Arc::default(),
            checking: Arc::default(),
            checks: Arc::new(Semaphore::new(CHECKING)),
        }
    }
}

async fn accept(
    listener: TcpListener,
    settings: Arc<Settings>,
    server: Arc<russh::server::Config>,
    places: Arc<Semaphore>,
    counts: Arc<Counts>,
) -> anyhow::Result<()> {
    loop {
        let place = places.clone().acquire_owned().await?;
        let (conn, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // As when the client has already gone, or there are too many open files.
            Err(e) => {
                tracing::warn!(error = %e, "accepting an SSH connection");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(address_place) = counts.addresses.enter(peer.ip(), PER_PEER) else {
            tracing::debug!(%peer, "too many SSH connections from one address");
            continue;
        };
        let (settings, server, counts) = (settings.clone(), server.clone(), counts.clone());
        tokio::spawn(async move {
            // A device's addresses are counted together too.
            let device = control::device(&settings.socket, peer.ip()).await;
            let Some(device_place) = counts.device_place(device, peer.ip()) else {
                tracing::debug!(%peer, ?device, "too many SSH connections from one device");
                return;
            };
            let who = device.unwrap_or(peer.ip());
            if let Err(e) = connection(conn, peer, settings, server, &counts, who).await {
                tracing::debug!(%peer, error = format!("{e:#}"), "an SSH connection ended");
            }
            drop((place, address_place, device_place));
        });
    }
}

async fn connection(
    conn: TcpStream,
    peer: SocketAddr,
    settings: Arc<Settings>,
    server: Arc<russh::server::Config>,
    counts: &Counts,
    who: IpAddr,
) -> anyhow::Result<()> {
    let (login, mut told) = watch::channel(None);
    let refuse = login.clone();
    let (started, mut sessions) = watch::channel(false);
    let wait = settings.login;
    let deadline = Instant::now() + settings.check.max(wait);
    let handler = Connection {
        peer,
        own: conn.local_addr()?,
        settings,
        login,
        started,
        channels: JoinSet::new(),
        forwarded: Arc::new(Semaphore::new(FORWARDED)),
        listening: HashMap::new(),
        unshown: Unshown::default(),
        variables: Arc::default(),
    };
    let mut running = std::pin::pin!(async {
        // Not spawned: the connection ends with this.
        let (_, session) = russh::server::start_stream(server, conn, handler).await?;
        session.await
    });
    tokio::select! {
        result = &mut running => return result,
        // Until then it holds a place, with nothing to show for it.
        result = timeout(wait, sessions.wait_for(|started| *started)) => {
            result.context("the client did not log in and start a session in time")?.ok();
        }
    }
    // A login that waits for its check holds one of fewer places meanwhile, or ends now.
    let waiting = matches!(&*told.borrow(), Some(Login::Waiting(_)));
    let checking = match waiting {
        true => match (
            counts.checks.clone().try_acquire_owned(),
            counts.checking.enter(who, CHECKING_PER_PEER),
        ) {
            (Ok(all), Some(own)) => Some((all, own)),
            // Said to the client as any refusal is, in its session, before the connection ends.
            _ => {
                refuse.send_replace(Some(Login::Refused(TOO_MANY_WAIT.into())));
                return match timeout(LAST_WORDS, running).await {
                    Ok(result) => result,
                    Err(_) => bail!("{TOO_MANY_WAIT}"),
                };
            }
        },
        false => None,
    };
    // It keeps its place while its login is allowed: a check is done by `deadline`, and a login
    // refused, at first or later, ends the connection, not only its sessions.
    let refused = async {
        let decided =
            |login: &Option<Login>| matches!(login, Some(Login::Allowed(_) | Login::Refused(_)));
        let ended = match timeout_at(deadline, told.wait_for(decided)).await {
            Err(_) => return "the login was not allowed in time",
            Ok(decided) => decided.is_err(),
        };
        drop(checking);
        let refused = |login: &Option<Login>| matches!(login, Some(Login::Refused(_)));
        if ended || told.wait_for(refused).await.is_err() {
            // The connection has ended.
            return std::future::pending().await;
        }
        "the login was refused"
    };
    let why = tokio::select! {
        result = &mut running => return result,
        why = refused => why,
    };
    match timeout(LAST_WORDS, running).await {
        Ok(result) => result,
        Err(_) => bail!("{why}"),
    }
}

/// Where a login stands. It changes while the connection lasts.
#[derive(Debug, Clone)]
enum Login {
    /// Until the user has done what the message says.
    Waiting(String),
    Allowed(Grant),
    Refused(String),
}

#[derive(Debug, Clone)]
struct Grant {
    local_user: String,
    message: String,
    /// How long the login may last, from `allowed_at`.
    limit: Option<Duration>,
    /// When the login was allowed: forwarding, which isn't a session, ends at this and `limit`.
    allowed_at: Instant,
    /// The patterns of the client's variables that the session gets.
    accept_env: Vec<String>,
    local_forwarding: bool,
    remote_forwarding: bool,
}

impl From<Verdict> for Login {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Wait { message } => Self::Waiting(message),
            Verdict::Yes {
                local_user,
                message,
                session_secs,
                accept_env,
                local_forwarding,
                remote_forwarding,
            } => Self::Allowed(Grant {
                local_user,
                message,
                limit: (session_secs > 0).then(|| Duration::from_secs(session_secs)),
                allowed_at: Instant::now(),
                accept_env,
                local_forwarding,
                remote_forwarding,
            }),
            Verdict::No { reason } => Self::Refused(reason),
            // Only for watches.
            Verdict::Still => Self::Refused("taillightd answered a login as a watch".into()),
        }
    }
}

struct Connection {
    peer: SocketAddr,
    own: SocketAddr,
    settings: Arc<Settings>,
    /// `None` until the client has asked to log in.
    login: watch::Sender<Option<Login>>,
    /// Whether the client has started a session.
    started: watch::Sender<bool>,
    /// Ends with the connection: the sessions, what watches the login, the forwarded
    /// connections and the ports listened on.
    channels: JoinSet<()>,
    /// Places for forwarded connections, both ways.
    forwarded: Arc<Semaphore>,
    /// The ports listened on for the client, by the address and port it asked for.
    listening: HashMap<(String, u32), tokio::task::AbortHandle>,
    /// The last check's message, until a session has shown it.
    unshown: Unshown,
    /// The client's variables, over all sessions.
    variables: Arc<std::sync::Mutex<VariableBudget>>,
}

/// A check's message that no session has shown yet. The login may be allowed before any session
/// opens, as when the check is done elsewhere or quickly, or a client sends its `-R` requests
/// first; the first session then shows it all the same, once for the connection, as Go's
/// Tailscale SSH shows it in a banner before the login is done.
#[derive(Clone, Default)]
struct Unshown(Arc<std::sync::Mutex<Option<String>>>);

impl Unshown {
    fn set(&self, login: &Login) {
        if let Login::Waiting(message) = login {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(message.clone());
        }
    }

    fn take(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// `message` has been shown: unless a later check's has come since.
    fn shown(&self, message: &str) {
        let mut unshown = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if unshown.as_deref() == Some(message) {
            *unshown = None;
        }
    }
}

impl Grant {
    /// Until when the policy lets the login go on, if it limits it, from when it was allowed: the
    /// sessions, the forwarded connections and the ports listened on end then.
    fn forwarding_until(&self) -> Option<Instant> {
        self.limit.map(|limit| self.allowed_at + limit)
    }
}

/// Waits until `until`, or for ever without one.
async fn until(until: Option<Instant>) {
    match until {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The grant once the login is decided, if it is allowed.
async fn granted(login: &mut watch::Receiver<Option<Login>>) -> Option<Grant> {
    let decided =
        |login: &Option<Login>| matches!(login, Some(Login::Allowed(_) | Login::Refused(_)));
    match login.wait_for(decided).await.ok()?.as_ref()? {
        Login::Allowed(grant) => Some(grant.clone()),
        _ => None,
    }
}

/// Carries a forwarded connection until either end closes it, the login is no longer allowed, or
/// the policy's time for it is up (`ends`).
async fn carry(
    channel: Channel<Msg>,
    stream: TcpStream,
    mut login: watch::Receiver<Option<Login>>,
    ends: Option<Instant>,
) {
    let mut channel = channel.into_stream();
    let mut stream = stream;
    let refused = login.wait_for(|login| matches!(login, Some(Login::Refused(_))));
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut channel, &mut stream) => {}
        _ = refused => {}
        () = until(ends) => {}
    }
}

/// The local user's socket for `op`, opened as that user.
async fn opened_as(local_user: &str, op: &Op) -> anyhow::Result<(std::os::fd::OwnedFd, String)> {
    let user = host::user(local_user)
        .await?
        .with_context(|| format!("there is no user {local_user:?} here"))?;
    ssh_socket::open_as(&user, op).await
}

impl Handler for Connection {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        // Each connection gets one answer: what it may do hangs on the user it asked for.
        if self.login.borrow().is_some() {
            return Ok(Auth::reject());
        }
        let (peer, user) = (self.peer.ip(), user.to_owned());
        let request = Request::Ssh {
            peer,
            user: user.clone(),
        };
        let mut client = Client::ask(&self.settings.socket, &request).await?;
        let first: Verdict = client.next().await?.context("taillightd has stopped")?;
        let first = Login::from(first);
        if let Login::Refused(reason) = &first {
            tracing::info!(%peer, ?user, reason, "SSH login refused");
            return Ok(Auth::reject());
        }
        self.unshown.set(&first);
        self.login.send_replace(Some(first));
        let (login, settings) = (self.login.clone(), self.settings.clone());
        let unshown = self.unshown.clone();
        self.channels.spawn(async move {
            let reason = match follow(client, &login, &unshown, &settings, peer, user).await {
                Ok(reason) => reason,
                Err(e) => format!("{e:#}"),
            };
            login.send_replace(Some(Login::Refused(reason)));
        });
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        while self.channels.try_join_next().is_some() {}
        // One of them watches the login.
        if self.channels.len() > SESSIONS {
            // Dropping `reply` refuses the channel.
            return Ok(());
        }
        reply.accept().await;
        self.started.send_replace(true);
        let task = SessionTask {
            id: channel.id(),
            handle: session.handle(),
            login: self.login.subscribe(),
            unshown: self.unshown.clone(),
            settings: self.settings.clone(),
            variables: VariableShare::new(self.variables.clone()),
            peer: self.peer,
            own: self.own,
        };
        self.channels.spawn(async move {
            let id = task.id;
            if let Err(e) = task.run(channel).await {
                tracing::debug!(%id, error = format!("{e:#}"), "an SSH session ended");
            }
        });
        Ok(())
    }

    /// `ssh -L`: a connection from here to elsewhere, made as the local user, if the policy allows
    /// local forwarding.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        while self.channels.try_join_next().is_some() {}
        let (Ok(place), Ok(port)) = (
            self.forwarded.clone().try_acquire_owned(),
            u16::try_from(port_to_connect),
        ) else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        // `ssh -N` starts no session: a forwarded connection counts as one.
        self.started.send_replace(true);
        let mut login = self.login.subscribe();
        let (host, peer) = (host_to_connect.to_owned(), self.peer);
        self.channels.spawn(async move {
            let _place = place;
            let Some(grant) = granted(&mut login).await.filter(|g| g.local_forwarding) else {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return;
            };
            let op = Op::Dial { host, port };
            let stream = opened_as(&grant.local_user, &op).await.and_then(|(fd, _)| {
                let stream = std::net::TcpStream::from(fd);
                stream.set_nonblocking(true)?;
                Ok(TcpStream::from_std(stream)?)
            });
            match stream {
                Ok(stream) => {
                    reply.accept().await;
                    carry(channel, stream, login, grant.forwarding_until()).await;
                }
                Err(e) => {
                    tracing::info!(%peer, ?op, error = format!("{e:#}"), "SSH forwarding refused");
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
        Ok(())
    }

    /// `ssh -R`: a port here that the local user listens on, on loopback only, if the policy
    /// allows remote forwarding. Only for a login that is allowed already: russh answers a request
    /// when this returns, and the protocol answers them in order, so a wait here would hold up the
    /// whole connection. OpenSSH sends its `-R` requests before it opens the session that shows
    /// a check's message, which would then never show. So a login that still waits for a check
    /// gets its `-R` refused at once (OpenSSH warns, or ends with `ExitOnForwardFailure`); the
    /// session goes on, and a new connection after the check gets it.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        while self.channels.try_join_next().is_some() {}
        self.listening.retain(|_, task| !task.is_finished());
        let (Some(bind), Ok(asked)) = (ssh_socket::loopback(address), u16::try_from(*port)) else {
            return Ok(false);
        };
        if self.listening.len() >= LISTENING {
            return Ok(false);
        }
        let login = self.login.subscribe();
        let grant = match &*login.borrow() {
            Some(Login::Allowed(grant)) if grant.remote_forwarding => grant.clone(),
            Some(Login::Waiting(_)) => {
                tracing::info!(peer = %self.peer, "SSH remote forwarding refused: the login waits for a check");
                return Ok(false);
            }
            _ => return Ok(false),
        };
        self.started.send_replace(true);
        let op = Op::Listen {
            address: bind.to_owned(),
            port: asked,
        };
        let listener = opened_as(&grant.local_user, &op).await.and_then(|(fd, _)| {
            let listener = std::net::TcpListener::from(fd);
            listener.set_nonblocking(true)?;
            Ok(TcpListener::from_std(listener)?)
        });
        let listener = match listener {
            Ok(listener) => listener,
            Err(e) => {
                tracing::info!(peer = %self.peer, ?op, error = format!("{e:#}"), "SSH forwarding refused");
                return Ok(false);
            }
        };
        let bound = u32::from(listener.local_addr()?.port());
        *port = bound;
        let (handle, places, address) =
            (session.handle(), self.forwarded.clone(), address.to_owned());
        let key = (
            address.clone(),
            if asked == 0 { bound } else { u32::from(asked) },
        );
        let ends = grant.forwarding_until();
        let task = self.channels.spawn(async move {
            let mut carried = JoinSet::new();
            let refused = login.clone();
            let accepting = async {
                loop {
                    let Ok((stream, from)) = listener.accept().await else {
                        return;
                    };
                    while carried.try_join_next().is_some() {}
                    // Too many already: this one is closed.
                    let Ok(place) = places.clone().try_acquire_owned() else {
                        continue;
                    };
                    let channel = handle
                        .channel_open_forwarded_tcpip(
                            address.clone(),
                            bound,
                            from.ip().to_string(),
                            u32::from(from.port()),
                        )
                        .await;
                    let Ok(channel) = channel else { continue };
                    let login = refused.clone();
                    carried.spawn(async move {
                        let _place = place;
                        carry(channel, stream, login, ends).await;
                    });
                }
            };
            let mut ended = login;
            // The listener and what it carries end with this.
            tokio::select! {
                () = accepting => {}
                _ = ended.wait_for(|login| matches!(login, Some(Login::Refused(_)))) => {}
                () = until(ends) => {}
            }
        });
        self.listening.insert(key, task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(match self.listening.remove(&(address.to_owned(), port)) {
            Some(task) => {
                task.abort();
                true
            }
            None => false,
        })
    }
}

/// Follows the daemon's decision, then watches that the login stays allowed. Returns why it is not.
async fn follow(
    mut client: Client,
    login: &watch::Sender<Option<Login>>,
    unshown: &Unshown,
    settings: &Settings,
    peer: IpAddr,
    user: String,
) -> anyhow::Result<String> {
    let (socket, without_daemon) = (&settings.socket, settings.without_daemon);
    let grant = loop {
        let now = login.borrow().clone();
        match now {
            Some(Login::Allowed(grant)) => break grant,
            Some(Login::Refused(reason)) => return Ok(reason),
            _ => {}
        }
        let next: Verdict = client.next().await?.context("taillightd has stopped")?;
        let next = Login::from(next);
        unshown.set(&next);
        // A refusal of the connection's own, as for too many that wait, stays.
        let mut next = Some(next);
        login.send_if_modified(|now| match now {
            Some(Login::Refused(_)) => false,
            _ => {
                *now = next.take();
                true
            }
        });
    };
    tracing::info!(%peer, ?user, local_user = grant.local_user, "SSH login");

    let request = Request::SshWatch {
        peer,
        user,
        local_user: grant.local_user,
        keep_alive: true,
    };
    Ok(watch(socket, &request, without_daemon).await)
}

/// Asks the daemon to watch a login until it is no longer allowed, and returns why. A daemon that
/// does not answer, or ends the watch without saying why, gets `without_daemon` to check it again, as
/// through a restart; then the login ends too. Only a check that the daemon says it made counts: one
/// that restarts without the tailnet's rules has not checked anything.
async fn watch(socket: &Path, request: &Request, without_daemon: Duration) -> String {
    let mut unchecked_since = Instant::now();
    loop {
        if let Ok(mut client) = Client::ask(socket, request).await {
            loop {
                match client.next::<Verdict>().await {
                    Ok(Some(Verdict::Still)) => unchecked_since = Instant::now(),
                    Ok(Some(Verdict::No { reason })) => return reason,
                    Ok(Some(other)) => return format!("taillightd answered {other:?} to a watch"),
                    Ok(None) | Err(_) => break,
                }
            }
        }
        if unchecked_since.elapsed() > without_daemon {
            return "taillightd can't check the login any more".into();
        }
        sleep(Duration::from_secs(1).min(without_daemon)).await;
    }
}

/// The most variables kept from one connection, over all its sessions: OpenSSH's own server
/// keeps 1000 a session.
const MOST_VARIABLES: usize = 1000;
/// The longest value kept of a variable the client sends.
const LONGEST_VALUE: usize = 8 << 10;
/// The most bytes of names and values kept from one connection, over all its sessions.
const MOST_VARIABLE_BYTES: usize = 256 << 10;

/// What is kept of the variables that a connection's clients send, over all its sessions, before
/// the login is decided (#48): only those some rule could pass on, and of those only what is
/// within [`LONGEST_VALUE`], [`MOST_VARIABLES`] and [`MOST_VARIABLE_BYTES`].
#[derive(Default)]
struct VariableBudget {
    count: usize,
    bytes: usize,
}

impl VariableBudget {
    /// Whether to keep `name`, taking its place if so. `accept`: the login's patterns, once it
    /// is allowed.
    fn take(&mut self, name: &str, value: &str, accept: Option<&[String]>) -> bool {
        let bytes = name.len() + value.len();
        let keep = value.len() <= LONGEST_VALUE
            && policy::may_keep(name, value)
            && accept.is_none_or(|accept| policy::accepts(accept, name))
            && self.count < MOST_VARIABLES
            && self.bytes + bytes <= MOST_VARIABLE_BYTES;
        if keep {
            self.count += 1;
            self.bytes += bytes;
        }
        keep
    }
}

/// A session's share of its connection's [`VariableBudget`]: what it took is given back when it
/// ends, or its task is dropped, so that a connection that opens many sessions one after another
/// (OpenSSH's `ControlMaster`, Ansible) keeps their variables, while those open at once stay within
/// the connection's bounds.
struct VariableShare {
    budget: Arc<std::sync::Mutex<VariableBudget>>,
    count: usize,
    bytes: usize,
}

impl VariableShare {
    fn new(budget: Arc<std::sync::Mutex<VariableBudget>>) -> Self {
        Self {
            budget,
            count: 0,
            bytes: 0,
        }
    }

    /// As [`VariableBudget::take`], counted as this session's.
    fn take(&mut self, name: &str, value: &str, accept: Option<&[String]>) -> bool {
        let keep = self
            .budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(name, value, accept);
        if keep {
            self.count += 1;
            self.bytes += name.len() + value.len();
        }
        keep
    }
}

impl Drop for VariableShare {
    fn drop(&mut self) {
        let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        budget.count -= self.count;
        budget.bytes -= self.bytes;
    }
}

/// The terminal that a client asked for.
#[derive(Debug, Clone)]
struct Terminal {
    term: String,
    columns: u16,
    rows: u16,
}

impl Terminal {
    fn new(term: &str, columns: u32, rows: u32) -> Self {
        let plain = |c: char| c.is_ascii_alphanumeric() || "-+._".contains(c);
        let term = match !term.is_empty() && term.len() <= 64 && term.chars().all(plain) {
            true => term,
            false => "dumb",
        };
        let cells = |count: u32| u16::try_from(count).unwrap_or(u16::MAX);
        Self {
            term: term.to_owned(),
            columns: cells(columns),
            rows: cells(rows),
        }
    }

    fn size(&self) -> pty_process::Size {
        pty_process::Size::new(self.rows, self.columns)
    }
}

/// What a session runs.
enum Program {
    Shell,
    /// A command line for the user's shell.
    Command(String),
}

/// One session: a shell, a command or a file transfer.
struct SessionTask {
    id: ChannelId,
    handle: Handle,
    login: watch::Receiver<Option<Login>>,
    unshown: Unshown,
    settings: Arc<Settings>,
    variables: VariableShare,
    peer: SocketAddr,
    own: SocketAddr,
}

impl SessionTask {
    async fn run(mut self, channel: Channel<Msg>) -> anyhow::Result<()> {
        let (mut requests, out) = channel.split();
        let mut sent_env = Vec::new();
        let Some((program, terminal)) = self.wanted(&mut requests, &mut sent_env).await? else {
            return Ok(());
        };
        let status = match self.allowed(&out, terminal.is_some()).await? {
            Ok(grant) => {
                self.session(requests, &out, program, terminal, grant, &sent_env)
                    .await?
            }
            Err(reason) => {
                say(&out, &format!("taillightd: {reason}"), terminal.is_some()).await?;
                255
            }
        };
        out.eof().await?;
        out.exit_status(status).await?;
        out.close().await?;
        Ok(())
    }

    /// What the client wants to run, and the variables it sent meanwhile (which the policy
    /// decides about later). `None` if it goes away before it says so.
    async fn wanted(
        &mut self,
        requests: &mut ChannelReadHalf,
        sent_env: &mut Vec<(String, String)>,
    ) -> anyhow::Result<Option<(Program, Option<Terminal>)>> {
        let mut terminal = None;
        while let Some(message) = requests.wait().await {
            let (program, want_reply) = match message {
                ChannelMsg::RequestPty {
                    want_reply,
                    term,
                    col_width,
                    row_height,
                    ..
                } => {
                    terminal = Some(Terminal::new(&term, col_width, row_height));
                    self.reply(want_reply, true).await?;
                    continue;
                }
                ChannelMsg::RequestShell { want_reply } => (Program::Shell, want_reply),
                ChannelMsg::Exec {
                    want_reply,
                    command,
                } => match String::from_utf8(command) {
                    Ok(command) if !command.contains('\0') => {
                        (Program::Command(command), want_reply)
                    }
                    _ => {
                        self.reply(want_reply, false).await?;
                        continue;
                    }
                },
                ChannelMsg::RequestSubsystem { want_reply, name } => {
                    let server = self.settings.sftp_server.as_ref();
                    let Some(server) = server.filter(|server| name == "sftp" && server.exists())
                    else {
                        self.reply(want_reply, false).await?;
                        continue;
                    };
                    let server = quoted(&server.to_string_lossy());
                    (Program::Command(format!("exec {server}")), want_reply)
                }
                // Kept for the policy, which decides once the login is, if some rule could
                // pass it on: OpenSSH's client does not wait for an answer.
                ChannelMsg::SetEnv {
                    want_reply,
                    variable_name,
                    variable_value,
                } => {
                    let accept = match &*self.login.borrow() {
                        Some(Login::Allowed(grant)) => Some(grant.accept_env.clone()),
                        _ => None,
                    };
                    let keep =
                        self.variables
                            .take(&variable_name, &variable_value, accept.as_deref());
                    if keep {
                        sent_env.push((variable_name, variable_value));
                    }
                    self.reply(want_reply, keep).await?;
                    continue;
                }
                // The agent and X11 are not passed on.
                ChannelMsg::AgentForward { want_reply }
                | ChannelMsg::RequestX11 { want_reply, .. } => {
                    self.reply(want_reply, false).await?;
                    continue;
                }
                ChannelMsg::WindowChange {
                    col_width,
                    row_height,
                    ..
                } => {
                    if let Some(terminal) = &mut terminal {
                        *terminal = Terminal::new(&terminal.term, col_width, row_height);
                    }
                    continue;
                }
                ChannelMsg::Close => return Ok(None),
                _ => continue,
            };
            self.reply(want_reply, true).await?;
            return Ok(Some((program, terminal)));
        }
        Ok(None)
    }

    async fn reply(&self, wanted: bool, success: bool) -> anyhow::Result<()> {
        if wanted {
            let sent = match success {
                true => self.handle.channel_success(self.id).await,
                false => self.handle.channel_failure(self.id).await,
            };
            sent.map_err(|()| anyhow::anyhow!("the connection has ended"))?;
        }
        Ok(())
    }

    /// Waits for the decision, and passes on what the user has to do for it.
    async fn allowed(
        &mut self,
        out: &ChannelWriteHalf<Msg>,
        terminal: bool,
    ) -> anyhow::Result<Result<Grant, String>> {
        loop {
            let login = self.login.borrow_and_update().clone();
            match login {
                Some(Login::Allowed(grant)) => {
                    if let Some(check) = self.unshown.take() {
                        say(out, &check, terminal).await?;
                    }
                    say(out, &grant.message, terminal).await?;
                    return Ok(Ok(grant));
                }
                Some(Login::Refused(reason)) => return Ok(Err(reason)),
                Some(Login::Waiting(message)) => {
                    self.unshown.shown(&message);
                    say(out, &message, terminal).await?;
                }
                None => {}
            }
            self.login.changed().await?;
        }
    }

    /// Runs the program to its end, or until the login is no longer allowed. Returns its exit status.
    async fn session(
        mut self,
        requests: ChannelReadHalf,
        out: &ChannelWriteHalf<Msg>,
        program: Program,
        terminal: Option<Terminal>,
        grant: Grant,
        sent_env: &[(String, String)],
    ) -> anyhow::Result<u32> {
        let has_terminal = terminal.is_some();
        let accepted = policy::accepted_env(&grant.accept_env, sent_env);
        let mut running = self.start(&program, terminal.as_ref(), &grant.local_user, &accepted)?;
        let group = Group::of(&running.child)?;

        let mut output = JoinSet::new();
        if let Some(from) = running.stdout.take() {
            output.spawn(copy(from, out.make_writer()));
        }
        if let Some(from) = running.stderr.take() {
            output.spawn(copy(from, out.make_writer_ext(Some(STDERR))));
        }
        let input = feed(
            requests,
            running.stdin.take(),
            running.resize.take(),
            &group,
        );
        let ended = async {
            let status = running.child.wait().await?;
            // As OpenSSH: without a terminal, until nothing writes any more.
            let last = async { while output.join_next().await.is_some() {} };
            match has_terminal {
                true => _ = timeout(LAST_OUTPUT, last).await,
                false => last.await,
            }
            anyhow::Ok(status)
        };
        let refused = async {
            let refused = |login: &Option<Login>| matches!(login, Some(Login::Refused(_)));
            match self.login.wait_for(refused).await.as_deref() {
                Ok(Some(Login::Refused(reason))) => reason.clone(),
                _ => "the connection has ended".into(),
            }
        };
        // From the login, not from this session: else one checked connection could open fresh
        // sessions for ever (#49).
        let too_long = until(grant.forwarding_until());
        let why = tokio::select! {
            status = ended => {
                group.ended();
                return Ok(exit_status(status?));
            }
            () = input => bail!("the client has gone"),
            why = refused => why,
            () = too_long => "the session has lasted as long as the tailnet's policy allows".into(),
        };
        tracing::info!(peer = %self.peer, why, "ending an SSH session");
        say(out, &format!("\ntaillightd: {why}"), has_terminal).await?;
        Ok(255)
    }

    fn start(
        &self,
        program: &Program,
        terminal: Option<&Terminal>,
        local_user: &str,
        accepted: &[&(String, String)],
    ) -> anyhow::Result<Running> {
        let (args, environment) = self.su(program, terminal, local_user, accepted);
        let Some(terminal) = terminal else {
            let mut child = Command::new("su")
                .args(args)
                .env_clear()
                .envs(environment)
                .current_dir("/")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .context("running su")?;
            return Ok(Running {
                stdin: child.stdin.take().map(|to| Box::new(to) as _),
                stdout: child.stdout.take().map(|from| Box::new(from) as _),
                stderr: child.stderr.take().map(|from| Box::new(from) as _),
                resize: None,
                child,
            });
        };
        let (pty, pts) = pty_process::open().context("opening a terminal")?;
        pty.resize(terminal.size())?;
        // This makes it the leader of a session of its own, with the terminal as its own.
        let child = pty_process::Command::new("su")
            .args(args)
            .env_clear()
            .envs(environment)
            .current_dir("/")
            .spawn(pts)
            .context("running su")?;
        let (from, to) = pty.into_split();
        let to = Arc::new(tokio::sync::Mutex::new(to));
        Ok(Running {
            stdin: None,
            stdout: Some(Box::new(from)),
            stderr: None,
            resize: Some(to),
            child,
        })
    }

    /// `su`'s arguments and environment. It clears the environment but for what it is told to keep:
    /// `SSH_CONNECTION`, and the client's variables that the policy accepts, which can't replace
    /// those set here.
    fn su(
        &self,
        program: &Program,
        terminal: Option<&Terminal>,
        local_user: &str,
        accepted: &[&(String, String)],
    ) -> (Vec<String>, HashMap<String, String>) {
        let (peer, own) = (self.peer, self.own);
        // Clients connect to port 22, whatever the port here is.
        let connection = format!("{} {} {} 22", peer.ip(), peer.port(), own.ip());
        let mut environment = HashMap::from([
            ("PATH".to_owned(), std::env::var("PATH").unwrap_or_default()),
            ("SSH_CONNECTION".to_owned(), connection),
        ]);
        if let Some(terminal) = terminal {
            environment.insert("TERM".to_owned(), terminal.term.clone());
        }
        let mut kept = vec!["SSH_CONNECTION".to_owned()];
        for (name, value) in accepted {
            if !environment.contains_key(name) {
                environment.insert(name.clone(), value.clone());
                kept.push(name.clone());
            }
        }
        let mut args = vec![
            "--login".to_owned(),
            format!("--whitelist-environment={}", kept.join(",")),
        ];
        if let Program::Command(command) = program {
            // Unlike `--command`, this keeps the terminal and the process group.
            args.push(format!("--session-command={command}"));
        }
        args.extend(["--".to_owned(), local_user.to_owned()]);
        (args, environment)
    }
}

type Input = Box<dyn AsyncWrite + Send + Unpin>;
type Output = Box<dyn AsyncRead + Send + Unpin>;
type TerminalInput = Arc<tokio::sync::Mutex<pty_process::OwnedWritePty>>;

/// A program that has been started, and the ways to it.
struct Running {
    child: Child,
    stdin: Option<Input>,
    stdout: Option<Output>,
    stderr: Option<Output>,
    /// With a terminal, its input and size instead of `stdin`.
    resize: Option<TerminalInput>,
}

/// The session's processes. They are told to end when this goes before they have.
struct Group(Mutex<Option<Pid>>);

impl Group {
    fn of(child: &Child) -> anyhow::Result<Self> {
        let id = child.id().context("the program has already ended")?;
        let pid = Pid::from_raw(i32::try_from(id)?).context("a process has the number 0")?;
        Ok(Self(Mutex::new(Some(pid))))
    }

    fn signal(&self, signal: Signal) {
        if let Some(pid) = *self.0.lock().unwrap_or_else(|e| e.into_inner())
            && let Err(e) = kill_process_group(pid, signal)
        {
            tracing::debug!(error = %e, "signalling a session");
        }
    }

    /// Its number may soon be that of others.
    fn ended(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.signal(Signal::HUP);
        // `su` takes this one to end what it has started.
        self.signal(Signal::TERM);
    }
}

/// Passes on what the client sends. Returns when it closes the channel.
async fn feed(
    mut requests: ChannelReadHalf,
    mut stdin: Option<Input>,
    terminal: Option<TerminalInput>,
    group: &Group,
) {
    while let Some(message) = requests.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                let written = match (&mut stdin, &terminal) {
                    (Some(stdin), _) => stdin.write_all(&data).await,
                    (None, Some(terminal)) => terminal.lock().await.write_all(&data).await,
                    (None, None) => Ok(()),
                };
                // The program reads no more; it may still write.
                if written.is_err() {
                    stdin = None;
                }
            }
            ChannelMsg::Eof => stdin = None,
            ChannelMsg::WindowChange {
                col_width,
                row_height,
                ..
            } => {
                if let Some(terminal) = &terminal {
                    let size = Terminal::new("", col_width, row_height).size();
                    if let Err(e) = terminal.lock().await.resize(size) {
                        tracing::debug!(error = %e, "resizing a terminal");
                    }
                }
            }
            ChannelMsg::Signal { signal } => {
                if let Some(signal) = known(&signal) {
                    group.signal(signal);
                }
            }
            ChannelMsg::Close => return,
            _ => {}
        }
    }
}

fn known(signal: &Sig) -> Option<Signal> {
    Some(match signal {
        Sig::HUP => Signal::HUP,
        Sig::INT => Signal::INT,
        Sig::KILL => Signal::KILL,
        Sig::QUIT => Signal::QUIT,
        Sig::TERM => Signal::TERM,
        Sig::USR1 => Signal::USR1,
        _ => return None,
    })
}

/// Copies until either end has gone. A terminal's end shows as an error on Linux.
async fn copy(mut from: Output, to: impl AsyncWrite) {
    let mut to = std::pin::pin!(to);
    let mut buffer = vec![0; 32 << 10];
    while let Ok(count @ 1..) = from.read(&mut buffer).await {
        if to.write_all(&buffer[..count]).await.is_err() || to.flush().await.is_err() {
            break;
        }
    }
}

/// Shows text to the user. A terminal needs the cursor moved to the line's start.
async fn say(out: &ChannelWriteHalf<Msg>, text: &str, terminal: bool) -> anyhow::Result<()> {
    if text.is_empty() {
        return Ok(());
    }
    let mut text = text.to_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if terminal {
        text = text.replace('\n', "\r\n");
    }
    out.extended_data_bytes(STDERR, text.into_bytes()).await?;
    Ok(())
}

/// As shells number it: the status, or 128 and the signal.
fn exit_status(status: ExitStatus) -> u32 {
    use std::os::unix::process::ExitStatusExt;
    let code = status.code().or(status.signal().map(|signal| 128 + signal));
    code.and_then(|code| code.try_into().ok()).unwrap_or(255)
}

/// One word for a shell.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loopback sources that the daemon can't place share one source's places, whatever their
    /// addresses; a device and other sources keep their own (#49).
    #[test]
    fn unplaced_loopback_sources_share_one_source_s_places() {
        let counts = Counts::default();
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let unplaced: Vec<_> = (0..PER_PEER)
            .map(|i| {
                counts
                    .device_place(None, ip(&format!("127.0.0.{}", i + 2)))
                    .expect("a place")
            })
            .collect();
        assert!(counts.device_place(None, ip("127.9.9.9")).is_none());
        assert!(counts.device_place(None, ip("::ffff:127.0.0.5")).is_none());
        assert!(counts.device_place(None, ip("::1")).is_some());
        assert!(
            counts
                .device_place(Some(ip("100.64.0.3")), ip("127.0.0.3"))
                .is_some()
        );
        drop(unplaced);
        assert!(counts.device_place(None, ip("127.0.0.2")).is_some());
    }

    #[test]
    fn variables_are_kept_within_bounds_before_the_login() {
        let accept = vec!["LC_*".to_string()];
        let big = "x".repeat(64 << 10);
        // Names the login's rule doesn't accept, once it is allowed: none kept.
        let mut budget = VariableBudget::default();
        for i in 0..1000 {
            assert!(!budget.take(&format!("FOO{i}"), "1", Some(&accept)));
        }
        // Values over the limit, before the login is decided: none kept, whatever the name.
        for i in 0..1000 {
            assert!(!budget.take(&format!("LC_{i}"), &big, None));
        }
        // Names no rule could pass on, or a NUL: not kept either.
        assert!(!budget.take("LD_PRELOAD", "/tmp/x.so", None));
        assert!(!budget.take("LC_A", "a\0b", None));
        assert_eq!((budget.count, budget.bytes), (0, 0));
        // Fitting ones until the connection's total, which its sessions share: one budget.
        let value = "y".repeat(LONGEST_VALUE - 8);
        let fit = MOST_VARIABLE_BYTES / LONGEST_VALUE;
        for i in 0..fit {
            assert!(budget.take(&format!("LC_{i:05}"), &value, None), "{i}");
        }
        assert!(!budget.take("LC_LAST", &value, None));
        assert!(budget.bytes <= MOST_VARIABLE_BYTES);
        // And no more than MOST_VARIABLES of small ones.
        let mut budget = VariableBudget::default();
        let kept = (0..2000)
            .filter(|i| budget.take(&format!("LC_{i}"), "", None))
            .count();
        assert_eq!(kept, MOST_VARIABLES);
    }

    /// A session's variables count against its connection only while it lasts: many sessions one
    /// after another over one connection keep theirs, and those open at once stay within the
    /// connection's bound (#48).
    #[test]
    fn a_session_gives_its_variables_back_when_it_ends() {
        let budget = Arc::new(std::sync::Mutex::new(super::VariableBudget::default()));
        for session in 0..3000 {
            let mut share = super::VariableShare::new(budget.clone());
            for name in ["LANG", "LC_ALL", "LC_CTYPE"] {
                assert!(share.take(name, "C.UTF-8", None), "session {session}");
            }
        }
        let left = budget.lock().unwrap();
        assert_eq!((left.count, left.bytes), (0, 0));
        drop(left);
        let mut open: Vec<_> = (0..2000)
            .map(|_| super::VariableShare::new(budget.clone()))
            .collect();
        let kept = open
            .iter_mut()
            .map(|share| share.take("LANG", "C.UTF-8", None))
            .filter(|kept| *kept)
            .count();
        assert_eq!(kept, super::MOST_VARIABLES);
        open.truncate(10);
        assert!(super::VariableShare::new(budget.clone()).take("LANG", "C", None));
    }

    #[test]
    fn the_host_key_stays_the_same_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        config.key_file = dir.path().join("state").join("keys.json");
        let path = dir.path().join("state").join(HOST_KEY);
        let ssh = Ssh {
            port: 5253,
            host_key_file: Some(path.clone()),
            sftp_server: None,
        };
        let first = public_key(&host_key(&config, &ssh).unwrap()).unwrap();
        assert!(first.starts_with("ssh-ed25519 AAAA"), "{first}");
        assert_eq!(first.split(' ').count(), 2);
        assert_eq!(
            public_key(&host_key(&config, &ssh).unwrap()).unwrap(),
            first
        );
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn terminals_have_harmless_names() {
        assert_eq!(
            Terminal::new("xterm-256color", 80, 24).term,
            "xterm-256color"
        );
        for bad in ["", "a b", "../../x", "x\n"] {
            assert_eq!(Terminal::new(bad, 80, 24).term, "dumb", "{bad:?}");
        }
        assert_eq!(Terminal::new("vt100", 1 << 20, 24).columns, u16::MAX);
    }

    #[test]
    fn words_are_quoted() {
        assert_eq!(quoted("/a b/it's"), r"'/a b/it'\''s'");
    }

    /// An SSH server on this host's loopback, with the test daemon, that clients must log in to within
    /// `login`.
    async fn serving(dir: &Path, login: Duration) -> SocketAddr {
        let (at, allow) = serving_on(dir, login, &["127.0.0.1:0"]).await;
        tokio::spawn(async move {
            let _allow = allow;
            std::future::pending::<()>().await;
        });
        at[0]
    }

    /// As [`serving`], at each of `addresses`, as on a node's two; and what lets logins go on.
    async fn serving_on(
        dir: &Path,
        login: Duration,
        addresses: &[&str],
    ) -> (Vec<SocketAddr>, watch::Sender<bool>) {
        let socket = dir.join("control.sock");
        let (allow, allowed) = watch::channel(true);
        tokio::spawn(daemon(control::listen(&socket).unwrap(), allowed));
        (listening(socket, login, addresses).await, allow)
    }

    /// The SSH service at each of `addresses`, with the daemon at `socket`.
    async fn listening(socket: PathBuf, login: Duration, addresses: &[&str]) -> Vec<SocketAddr> {
        let settings = Arc::new(Settings {
            socket,
            sftp_server: None,
            without_daemon: WITHOUT_DAEMON,
            login,
            // Longer than the login, as in the service.
            check: login * 3,
        });
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let server = Arc::new(server_config(key));
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        let counts = Arc::new(Counts::default());
        let mut at = Vec::new();
        for address in addresses {
            let listener = TcpListener::bind(address).await.unwrap();
            at.push(listener.local_addr().unwrap());
            let (settings, server) = (settings.clone(), server.clone());
            tokio::spawn(accept(
                listener,
                settings,
                server,
                places.clone(),
                counts.clone(),
            ));
        }
        at
    }

    /// Whether the server closes the connection within `wait`, after its greeting.
    async fn closed(stream: &mut TcpStream, wait: Duration) -> bool {
        let mut buf = [0; 256];
        loop {
            match timeout(wait, stream.read(&mut buf)).await {
                Err(_) => return false,
                Ok(Ok(0) | Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }

    #[tokio::test]
    async fn one_peer_can_hold_only_a_few_connections() {
        let dir = tempfile::tempdir().unwrap();
        let addr = serving(dir.path(), LOGIN).await;
        let mut held = Vec::new();
        for _ in 0..PER_PEER {
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        let mut one_more = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut one_more, Duration::from_secs(2)).await);
        assert!(!closed(&mut held[0], Duration::from_millis(300)).await);
        // Once one has gone, there is room again.
        held.pop();
        sleep(Duration::from_millis(100)).await;
        let mut again = TcpStream::connect(addr).await.unwrap();
        assert!(!closed(&mut again, Duration::from_millis(300)).await);
    }

    /// A device's two addresses share its few places.
    #[tokio::test]
    async fn one_device_holds_only_a_few_connections_over_both_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let (at, _allow) = serving_on(dir.path(), LOGIN, &["127.0.0.1:0", "[::1]:0"]).await;
        let mut held = Vec::new();
        for i in 0..PER_PEER {
            held.push(TcpStream::connect(at[i % 2]).await.unwrap());
        }
        for addr in &at {
            let mut one_more = TcpStream::connect(addr).await.unwrap();
            assert!(
                closed(&mut one_more, Duration::from_secs(2)).await,
                "{addr}"
            );
        }
        assert!(!closed(&mut held[0], Duration::from_millis(300)).await);
    }

    /// Whether the server greets `stream` within `wait`.
    async fn greeted(stream: &mut TcpStream, wait: Duration) -> bool {
        let mut buf = [0; 4];
        matches!(timeout(wait, stream.read_exact(&mut buf)).await, Ok(Ok(_)) if &buf == b"SSH-")
    }

    /// While the daemon doesn't say which device an address is, each address still holds only a
    /// few places: one can't take them all, and another still gets in.
    #[tokio::test]
    async fn a_slow_daemon_lets_no_address_take_all_places() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        // Takes requests and never answers.
        let _silent = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let at = listening(socket, LOGIN, &["127.0.0.1:0", "[::1]:0"]).await;
        let mut held = Vec::new();
        for _ in 0..CONNECTIONS {
            held.push(TcpStream::connect(at[0]).await.unwrap());
        }
        let start = Instant::now();
        let mut one_more = TcpStream::connect(at[0]).await.unwrap();
        assert!(closed(&mut one_more, Duration::from_secs(1)).await);
        let mut other = TcpStream::connect(at[1]).await.unwrap();
        // Once the daemon's answer is given up on.
        assert!(
            greeted(&mut other, control::ANSWER + Duration::from_secs(1)).await,
            "another address is not let in after {:?}",
            start.elapsed()
        );
    }

    /// A client logged in as `user`, with a session open.
    async fn logged_in(
        addr: SocketAddr,
        user: &str,
    ) -> (russh::client::Handle<Trusting>, Channel<russh::client::Msg>) {
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, addr, Trusting)
            .await
            .unwrap();
        assert!(client.authenticate_none(user).await.unwrap().success());
        let channel = client.channel_open_session().await.unwrap();
        (client, channel)
    }

    /// Whether the server lets `client` go within `within`.
    async fn gone(client: &russh::client::Handle<Trusting>, within: Duration) -> bool {
        let start = Instant::now();
        while !client.is_closed() {
            if start.elapsed() > within {
                return false;
            }
            sleep(Duration::from_millis(50)).await;
        }
        true
    }

    /// A connection keeps its place only while its login is allowed: one still waiting for a check
    /// at the end of its time for that, or refused later, is closed, sessions or not. A check may
    /// take longer than the login itself (#35).
    #[tokio::test]
    async fn a_login_not_allowed_lets_its_connection_go() {
        let dir = tempfile::tempdir().unwrap();
        let login = Duration::from_millis(500);
        let (at, allow) = serving_on(dir.path(), login, &["127.0.0.1:0"]).await;
        let (slow, _channel) = logged_in(at[0], "slow-check").await;
        let (waiting, _channel) = logged_in(at[0], "waits").await;
        assert!(
            !gone(&waiting, login * 2).await,
            "a check let go in the login's time"
        );
        assert!(
            gone(&waiting, Duration::from_secs(3)).await,
            "a check nobody did keeps its place"
        );
        assert!(
            !slow.is_closed(),
            "a check done after the login's time was let go"
        );
        let (allowed, _channel) = logged_in(at[0], "root").await;
        assert!(
            !gone(&allowed, login * 2).await,
            "an allowed login was let go"
        );
        allow.send_replace(false);
        assert!(
            gone(&allowed, LAST_WORDS + Duration::from_secs(2)).await,
            "a revoked login keeps its place"
        );
    }

    /// Only a few logins that wait for their check hold places, from one device and in all; an
    /// allowed one still gets in (#43).
    #[tokio::test]
    async fn logins_that_wait_for_their_check_hold_few_places() {
        let dir = tempfile::tempdir().unwrap();
        let login = Duration::from_secs(2);
        let (at, _allow) = serving_on(dir.path(), login, &["127.0.0.1:0"]).await;
        let mut waiting = Vec::new();
        for _ in 0..CHECKING_PER_PEER {
            waiting.push(logged_in(at[0], "waits").await);
        }
        // One more is told why in its session, then let go (#43).
        let (one_more, mut channel) = logged_in(at[0], "waits").await;
        channel.exec(true, "true").await.unwrap();
        let mut said = Vec::new();
        let read = async {
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        said.extend_from_slice(&data)
                    }
                    ChannelMsg::ExitStatus { exit_status } => assert_eq!(exit_status, 255),
                    _ => {}
                }
            }
        };
        timeout(Duration::from_secs(5), read).await.expect("ends");
        assert!(
            String::from_utf8_lossy(&said).contains(TOO_MANY_WAIT),
            "{}",
            String::from_utf8_lossy(&said)
        );
        assert!(
            gone(&one_more, Duration::from_secs(3)).await,
            "one more login that waits for its check kept a place"
        );
        assert!(waiting.iter().all(|(client, _)| !client.is_closed()));
        let (allowed, _channel) = logged_in(at[0], "root").await;
        assert!(
            !gone(&allowed, Duration::from_secs(1)).await,
            "an allowed login was let go"
        );
    }

    struct Trusting;

    impl russh::client::Handler for Trusting {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn a_client_that_starts_nothing_is_let_go() {
        let dir = tempfile::tempdir().unwrap();
        let addr = serving(dir.path(), Duration::from_millis(500)).await;
        // One that says nothing at all.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut silent, Duration::from_secs(3)).await);
        // One that logs in and stops there.
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, addr, Trusting)
            .await
            .unwrap();
        let auth = client.authenticate_none("alice").await.unwrap();
        assert!(auth.success());
        for _ in 0..50 {
            if client.is_closed() {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("a logged-in client without a session is still connected");
    }

    /// A daemon that ends each watch at once without saying why, as one whose check fails.
    async fn breaking(listener: tokio::net::UnixListener) {
        loop {
            let (conn, _) = listener.accept().await.unwrap();
            drop(conn);
        }
    }

    #[tokio::test]
    async fn a_login_that_can_t_be_checked_ends() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        let request = Request::SshWatch {
            peer: "100.64.0.7".parse().unwrap(),
            user: "alice".into(),
            local_user: "root".into(),
            keep_alive: true,
        };
        // Nobody there at all.
        let short = Duration::from_millis(300);
        let reason = timeout(Duration::from_secs(5), watch(&socket, &request, short));
        assert!(reason.await.expect("ends").contains("can't check"));
        // A daemon that answers but never checks.
        tokio::spawn(breaking(control::listen(&socket).unwrap()));
        let reason = timeout(Duration::from_secs(5), watch(&socket, &request, short));
        assert!(reason.await.expect("ends").contains("can't check"));
    }

    /// A daemon that holds each watch for a while and then drops it, as one that restarts over and
    /// over; with `checked`, it says while it holds it that it checked the login.
    async fn restarting(listener: tokio::net::UnixListener, checked: bool) {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                // As the daemon, which checks every few seconds.
                for _ in 0..5 {
                    if checked {
                        let line = serde_json::to_string(&Verdict::Still).unwrap() + "\n";
                        _ = conn.write_all(line.as_bytes()).await;
                    }
                    sleep(Duration::from_millis(500)).await;
                }
            });
        }
    }

    #[tokio::test]
    async fn a_daemon_that_never_checks_does_not_keep_a_login() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        tokio::spawn(restarting(control::listen(&socket).unwrap(), false));
        let request = Request::SshWatch {
            peer: "100.64.0.7".parse().unwrap(),
            user: "alice".into(),
            local_user: "root".into(),
            keep_alive: true,
        };
        let short = Duration::from_secs(1);
        let reason = timeout(Duration::from_secs(10), watch(&socket, &request, short));
        assert!(reason.await.expect("ends").contains("can't check"));
        // One that checks keeps it, through its restarts.
        let socket = dir.path().join("checking.sock");
        tokio::spawn(restarting(control::listen(&socket).unwrap(), true));
        let watching = watch(&socket, &request, short);
        assert!(timeout(Duration::from_secs(6), watching).await.is_err());
    }

    #[tokio::test]
    async fn a_watch_ends_with_the_daemon_s_reason() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        let (allow, allowed) = watch::channel(true);
        tokio::spawn(daemon(control::listen(&socket).unwrap(), allowed));
        let request = Request::SshWatch {
            peer: "100.64.0.7".parse().unwrap(),
            user: "alice".into(),
            local_user: "root".into(),
            keep_alive: true,
        };
        let watching =
            tokio::spawn(async move { watch(&socket, &request, Duration::from_millis(300)).await });
        // Held, so not ended by the short grace.
        sleep(Duration::from_secs(1)).await;
        assert!(!watching.is_finished());
        allow.send_replace(false);
        assert_eq!(watching.await.unwrap(), "revoked");
    }

    /// A daemon that lets everybody in as root, and `late` only after a sign-in, until it is told to
    /// stop. `waits` never gets an answer but to wait. All loopback addresses are one device.
    async fn daemon(listener: tokio::net::UnixListener, mut allowed: watch::Receiver<bool>) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        loop {
            let (conn, _) = listener.accept().await.unwrap();
            let mut changes = allowed.clone();
            allowed.borrow_and_update();
            tokio::spawn(async move {
                let (read, mut out) = conn.into_split();
                let line = BufReader::new(read).lines().next_line().await.unwrap();
                let yes = Verdict::Yes {
                    local_user: "root".into(),
                    message: String::new(),
                    session_secs: 0,
                    accept_env: vec!["LC_*".into()],
                    local_forwarding: false,
                    remote_forwarding: false,
                };
                let no = |reason: &str| Verdict::No {
                    reason: reason.into(),
                };
                let request = serde_json::from_str(&line.unwrap()).unwrap();
                let wait = || Verdict::Wait {
                    message: "open https://example.com/a/2".into(),
                };
                let answers = match request {
                    Request::Device { .. } => {
                        let device: Option<IpAddr> = Some("100.64.0.7".parse().unwrap());
                        let line = serde_json::to_string(&device).unwrap() + "\n";
                        out.write_all(line.as_bytes()).await.unwrap();
                        return;
                    }
                    Request::Ssh { user, .. } if user == "waits" => {
                        let line = serde_json::to_string(&wait()).unwrap() + "\n";
                        out.write_all(line.as_bytes()).await.unwrap();
                        // Never more, and never gone.
                        return std::future::pending().await;
                    }
                    Request::Ssh { user, .. } if user == "stranger" => vec![no("strangers")],
                    Request::Ssh { user, .. } if user == "forwarder" => vec![Verdict::Yes {
                        local_user: "nobody".into(),
                        message: String::new(),
                        session_secs: 0,
                        accept_env: Vec::new(),
                        local_forwarding: true,
                        remote_forwarding: true,
                    }],
                    Request::Ssh { user, .. } if user == "late-forwarder" => vec![
                        Verdict::Wait {
                            message: "open https://example.com/a/3".into(),
                        },
                        Verdict::Yes {
                            local_user: "root".into(),
                            message: String::new(),
                            session_secs: 0,
                            accept_env: Vec::new(),
                            local_forwarding: true,
                            remote_forwarding: true,
                        },
                    ],
                    // Forwarding that the policy lets last a second.
                    Request::Ssh { user, .. } if user == "brief" => vec![Verdict::Yes {
                        local_user: "nobody".into(),
                        message: String::new(),
                        session_secs: 1,
                        accept_env: Vec::new(),
                        local_forwarding: true,
                        remote_forwarding: true,
                    }],
                    // Sessions that the policy lets last a second from the login (#49).
                    Request::Ssh { user, .. } if user == "brief-session" => vec![Verdict::Yes {
                        local_user: "root".into(),
                        message: String::new(),
                        session_secs: 1,
                        accept_env: Vec::new(),
                        local_forwarding: false,
                        remote_forwarding: false,
                    }],
                    // Done after twice the tests' login time, within the time for a check.
                    Request::Ssh { user, .. } if user == "slow-check" => {
                        let line = serde_json::to_string(&wait()).unwrap() + "\n";
                        out.write_all(line.as_bytes()).await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        vec![yes]
                    }
                    Request::Ssh { user, .. } if user == "late-mux" => vec![
                        Verdict::Wait {
                            message: "open https://example.com/a/4".into(),
                        },
                        yes.clone(),
                    ],
                    Request::Ssh { user, .. } if user == "late" => vec![
                        Verdict::Wait {
                            message: "open https://example.com/a/1".into(),
                        },
                        yes,
                    ],
                    Request::Ssh { .. } => vec![yes],
                    Request::SshWatch { .. } => {
                        changes.wait_for(|allowed| !allowed).await.unwrap();
                        vec![no("revoked")]
                    }
                    Request::Status
                    | Request::Down
                    | Request::Up
                    | Request::Reload
                    | Request::PutBack => vec![],
                };
                for answer in answers {
                    let line = serde_json::to_string(&answer).unwrap() + "\n";
                    // Who watched a session has gone with it.
                    if out.write_all(line.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    }

    struct Client {
        port: u16,
    }

    impl Client {
        async fn run(&self, options: &[&str], user: &str, command: &str, input: &str) -> Ran {
            let mut child = Command::new("ssh")
                .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
                .args(["-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"])
                .args(["-o", "BatchMode=yes", "-p", &self.port.to_string()])
                .args(options)
                .arg(format!("{user}@127.0.0.1"))
                .args((!command.is_empty()).then_some(command))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input.as_bytes()).await.unwrap();
            drop(stdin);
            let out = timeout(Duration::from_secs(20), child.wait_with_output());
            let out = out.await.expect("ssh ends").unwrap();
            Ran {
                code: out.status.code().unwrap(),
                out: String::from_utf8_lossy(&out.stdout).into_owned(),
                err: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
        }
    }

    #[derive(Debug)]
    struct Ran {
        code: i32,
        out: String,
        err: String,
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs root, util-linux's su and OpenSSH's client: only in a throwaway Linux"]
    async fn openssh_s_client_gets_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        let (allow, allowed) = watch::channel(true);
        tokio::spawn(daemon(control::listen(&socket).unwrap(), allowed));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let settings = Settings {
            socket,
            sftp_server: SFTP_SERVERS
                .iter()
                .map(PathBuf::from)
                .find(|path| path.exists()),
            without_daemon: WITHOUT_DAEMON,
            login: LOGIN,
            check: CHECK,
        };
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let server = Arc::new(server_config(key));
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        let counts = Arc::new(Counts::default());
        tokio::spawn(accept(listener, Arc::new(settings), server, places, counts));
        let client = Client { port };

        // A command: its output, errors, input and status, in a login environment.
        let ran = client
            .run(
                &[],
                "root",
                "cat; echo err >&2; id -un; echo $HOME; exit 7",
                "in\n",
            )
            .await;
        assert_eq!(
            (ran.code, ran.out.as_str()),
            (7, "in\nroot\n/root\n"),
            "{ran:?}"
        );
        assert_eq!(ran.err, "err\n");
        let ran = client.run(&[], "root", "echo $SSH_CONNECTION", "").await;
        assert!(ran.out.starts_with("127.0.0.1 "), "{ran:?}");
        assert!(ran.out.ends_with(" 127.0.0.1 22\n"), "{ran:?}");
        // Much output arrives whole.
        let ran = client
            .run(&[], "root", "head -c 20000000 /dev/zero | tr '\\0' x", "")
            .await;
        assert_eq!((ran.code, ran.out.len()), (0, 20_000_000));

        // A terminal, and a shell in it.
        let ran = client
            .run(&["-tt"], "root", "tty; echo $TERM; exit 3", "")
            .await;
        assert_eq!(ran.code, 3, "{ran:?}");
        assert!(ran.out.starts_with("/dev/pts/"), "{ran:?}");
        let ran = client
            .run(&["-tt"], "root", "", "echo a$((1+1))b\nexit 4\n")
            .await;
        assert_eq!(ran.code, 4, "{ran:?}");
        assert!(ran.out.contains("a2b"), "{ran:?}");

        // Refused, and after a sign-in.
        let ran = client.run(&[], "stranger", "id", "").await;
        assert_eq!((ran.code, ran.out.as_str()), (255, ""), "{ran:?}");
        let ran = client.run(&[], "late", "id -un", "").await;
        assert_eq!(ran.out, "root\n", "{ran:?}");
        assert!(ran.err.contains("https://example.com/a/1"), "{ran:?}");
        // `-R` while the login waits for its check: refused at once, so the session's message
        // shows and the session runs, instead of the connection hanging on the request.
        let options = ["-R", "127.0.0.1:0:127.0.0.1:9"];
        let ran = client.run(&options, "late-forwarder", "echo ran", "").await;
        assert_eq!(ran.out, "ran\n", "{ran:?}");
        assert!(ran.err.contains("https://example.com/a/3"), "{ran:?}");
        // A check done before the first session opens, as through a connection that OpenSSH
        // shares (`ControlMaster`): the first session shows its message all the same, and only
        // the first.
        let mux = dir.path().join("mux.sock");
        let mux_option = format!("ControlPath={}", mux.display());
        let mut master = Command::new("ssh")
            .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"])
            .args(["-o", "BatchMode=yes", "-p", &port.to_string()])
            .args(["-M", "-N", "-o", &mux_option, "late-mux@127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !mux.exists() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(mux.exists(), "the shared connection is up");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let options = ["-o", &mux_option];
        let ran = client.run(&options, "late-mux", "echo ran", "").await;
        assert_eq!(ran.out, "ran\n", "{ran:?}");
        assert!(ran.err.contains("https://example.com/a/4"), "{ran:?}");
        let ran = client.run(&options, "late-mux", "echo again", "").await;
        assert_eq!(
            (ran.out.as_str(), ran.err.as_str()),
            ("again\n", ""),
            "{ran:?}"
        );
        master.kill().await.unwrap();
        // The policy's time limit counts from the login, not from each session: a session opened
        // later over the same connection ends once that time is up (#49).
        let brief_mux = dir.path().join("brief.sock");
        let brief_option = format!("ControlPath={}", brief_mux.display());
        let mut master = Command::new("ssh")
            .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"])
            .args(["-o", "BatchMode=yes", "-p", &port.to_string()])
            .args(["-M", "-N", "-o", &brief_option, "brief-session@127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !brief_mux.exists() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(brief_mux.exists(), "the shared connection is up");
        let options = ["-o", &brief_option];
        let ran = client
            .run(&options, "brief-session", "echo first", "")
            .await;
        assert_eq!(ran.out, "first\n", "{ran:?}");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let started = Instant::now();
        let ran = client
            .run(&options, "brief-session", "sleep 3; echo late", "")
            .await;
        assert!(!ran.out.contains("late"), "{ran:?}");
        assert!(started.elapsed() < Duration::from_secs(3), "{ran:?}");
        master.kill().await.unwrap();

        // A file transfer.
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        std::fs::write(&from, vec![7; 3_000_000]).unwrap();
        let status = Command::new("scp")
            .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=no", "-P", &port.to_string()])
            .arg(&from)
            .arg(format!("root@127.0.0.1:{}", to.display()))
            .status();
        assert!(status.await.unwrap().success());
        assert_eq!(std::fs::read(&to).unwrap(), vec![7; 3_000_000]);

        // The client's variables that the rule accepts go through, and the dangerous ones never.
        let options = ["-o", "SetEnv=LC_TL=yes LD_PRELOAD=/nowhere OTHER=no"];
        let command = "echo \"$LC_TL/$LD_PRELOAD/$OTHER\"";
        let ran = client.run(&options, "root", command, "").await;
        assert_eq!(ran.out, "yes//\n", "{ran:?}");

        forwarding_as_the_user(&client, port).await;
        forwarding_ends_with_the_policy_s_time(&client, port).await;

        // Forwarding is refused: TCP and Unix sockets, either way (Go's TS-2026-004 and -014).
        let ran = client.run(&["-W", "127.0.0.1:9"], "root", "", "").await;
        assert_eq!(ran.code, 255, "{ran:?}");
        let sock = dir.path().join("forwarded.sock");
        let remote = format!("{}:127.0.0.1:9", sock.display());
        for forward in ["0:127.0.0.1:9", &remote] {
            let options = ["-N", "-o", "ExitOnForwardFailure=yes", "-R", forward];
            let ran = client.run(&options, "root", "", "").await;
            assert_eq!(ran.code, 255, "{forward}: {ran:?}");
        }
        assert!(!sock.exists());

        // When the login is revoked, the session ends with all it has started.
        let mark = dir.path().join("pid");
        let command = format!("sleep 300 & echo $! > {}; wait", mark.display());
        let session = tokio::spawn(async move { client.run(&[], "root", &command, "").await });
        while !mark.exists() {
            sleep(Duration::from_millis(50)).await;
        }
        allow.send_replace(false);
        let ran = session.await.unwrap();
        assert_eq!(ran.code, 255, "{ran:?}");
        assert!(ran.err.contains("revoked"), "{ran:?}");
        let pid = std::fs::read_to_string(&mark).unwrap();
        let process = PathBuf::from(format!("/proc/{}", pid.trim()));
        for _ in 0..40 {
            if !runs(&process) {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("the session's program still runs");
    }

    /// The uid that owns the TCP socket bound to `port` on loopback in `state` (`/proc/net/tcp`'s
    /// hex: 01 connected, 0A listening).
    fn owner(port: u16, state: &str) -> Option<u32> {
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        table.lines().skip(1).find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let local = format!("0100007F:{port:04X}");
            (fields[1] == local && fields[3] == state).then(|| fields[7].parse().unwrap())
        })
    }

    /// Where the policy allows it, `ssh -W` (as `-L`) and `-R` carry connections, with sockets
    /// that the local user owns; `-R` listens on loopback only, and as the user (a privileged
    /// port fails where the kernel keeps them for root).
    async fn forwarding_as_the_user(client: &Client, ssh_port: u16) {
        let nobody = host::user("nobody").await.unwrap().expect("a user nobody");
        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = target.local_addr().unwrap().port();
        let answering = std::thread::spawn(move || {
            let mut owners = Vec::new();
            for _ in 0..2 {
                let (mut stream, from) = target.accept().unwrap();
                owners.push(owner(from.port(), "01"));
                let mut line = String::new();
                std::io::BufRead::read_line(&mut std::io::BufReader::new(&stream), &mut line)
                    .unwrap();
                std::io::Write::write_all(&mut stream, format!("got {line}").as_bytes()).unwrap();
            }
            owners
        });

        let ran = client
            .run(
                &["-W", &format!("127.0.0.1:{to}")],
                "forwarder",
                "",
                "hello\n",
            )
            .await;
        assert_eq!(ran.out, "got hello\n", "{ran:?}");

        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listened = free.local_addr().unwrap().port();
        drop(free);
        let mut forward = Command::new("ssh")
            .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"])
            .args(["-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes"])
            .args(["-p", &ssh_port.to_string(), "-N", "-R"])
            .arg(format!("127.0.0.1:{listened}:127.0.0.1:{to}"))
            .arg("forwarder@127.0.0.1")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stream = None;
        for _ in 0..100 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", listened)).await {
                stream = Some(s);
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let mut stream = stream.expect("ssh -R listens");
        assert_eq!(
            owner(listened, "0A"),
            Some(nobody.uid),
            "the listener's owner"
        );
        stream.write_all(b"again\n").await.unwrap();
        let mut back = String::new();
        stream.read_to_string(&mut back).await.unwrap();
        assert_eq!(back, "got again\n");
        forward.kill().await.unwrap();
        let owners = answering.join().unwrap();
        // `-W`'s connection is the user's; `-R`'s reaches the target from the client, here root.
        let client_uid = rustix::process::getuid().as_raw();
        assert_eq!(
            owners,
            [Some(nobody.uid), Some(client_uid)],
            "the connections' owners"
        );

        let unprivileged: u16 =
            std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
                .map_or(1024, |s| s.trim().parse().unwrap());
        let mut refused = vec![format!("0.0.0.0:{listened}:127.0.0.1:{to}")];
        if unprivileged > 80 {
            refused.push(format!("127.0.0.1:80:127.0.0.1:{to}"));
        }
        for forward in refused {
            let options = ["-N", "-o", "ExitOnForwardFailure=yes", "-R", &forward];
            let ran = client.run(&options, "forwarder", "", "").await;
            assert_eq!(ran.code, 255, "{forward}: {ran:?}");
        }
    }

    /// The policy's time for a login ends what it forwards, with `ssh -N` too: `-W`'s connection
    /// and `-R`'s port, counted from when the login was allowed.
    async fn forwarding_ends_with_the_policy_s_time(client: &Client, ssh_port: u16) {
        // A target that holds every connection open and says nothing.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = target.accept().await {
                held.push(stream);
            }
        });
        let start = Instant::now();
        let ran = client
            .run(&["-W", &format!("127.0.0.1:{to}")], "brief", "", "")
            .await;
        let took = start.elapsed();
        assert!(took < Duration::from_secs(8), "{took:?} {ran:?}");

        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listened = free.local_addr().unwrap().port();
        drop(free);
        let mut forward = Command::new("ssh")
            .args(["-F", "none", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"])
            .args(["-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes"])
            .args(["-p", &ssh_port.to_string(), "-N", "-R"])
            .arg(format!("127.0.0.1:{listened}:127.0.0.1:{to}"))
            .arg("brief@127.0.0.1")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut listening = false;
        for _ in 0..40 {
            if TcpStream::connect(("127.0.0.1", listened)).await.is_ok() {
                listening = true;
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
        assert!(listening, "ssh -R listens");
        sleep(Duration::from_secs(2)).await;
        assert!(
            TcpStream::connect(("127.0.0.1", listened)).await.is_err(),
            "the port is still listened on after the policy's time"
        );
        forward.kill().await.unwrap();
    }

    /// Many window changes leave one size, the last (as Go's TS-2026-015, where they piled up).
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs root and util-linux's su: only in a throwaway Linux"]
    async fn window_changes_replace_the_size() {
        let dir = tempfile::tempdir().unwrap();
        let addr = serving(dir.path(), LOGIN).await;
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, addr, Trusting)
            .await
            .unwrap();
        assert!(client.authenticate_none("root").await.unwrap().success());
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_pty(false, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
        // Before the program starts, and while it runs.
        for size in 1..=500 {
            channel.window_change(size, size, 0, 0).await.unwrap();
        }
        channel.exec(false, "sleep 2; stty size").await.unwrap();
        for size in 501..=5000 {
            channel.window_change(size, 7, 0, 0).await.unwrap();
        }
        let mut out = Vec::new();
        let read = async {
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => out.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { .. } => break,
                    _ => {}
                }
            }
        };
        timeout(Duration::from_secs(20), read).await.expect("ends");
        assert_eq!(String::from_utf8_lossy(&out).trim(), "7 5000");
    }

    /// Whether the process of a `/proc` folder runs. One that has ended but is not reaped yet is a
    /// zombie: where no init reaps orphans, as with `sleep` as a container's first process, it stays one.
    fn runs(process: &Path) -> bool {
        let Ok(stat) = std::fs::read_to_string(process.join("stat")) else {
            return false;
        };
        // The state follows the name, which is in parentheses and may hold anything.
        let state = stat.rsplit_once(") ").map(|(_, rest)| rest.chars().next());
        state.flatten().is_some_and(|state| state != 'Z')
    }
}
