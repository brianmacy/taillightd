//! The daemon's settings, from YAML.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, bail};
use ipnet::IpNet;
use serde::Deserialize;

/// The routes an exit node offers, as Go's `--advertise-exit-node` does: both or neither.
pub const EXIT_ROUTES: [&str; 2] = ["0.0.0.0/0", "::/0"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub key_file: PathBuf,
    #[serde(default)]
    pub auth_key_file: Option<PathBuf>,
    #[serde(default)]
    pub oauth: OAuth,
    #[serde(default)]
    pub control_url: Option<url::Url>,
    /// The machine's own name unless given.
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Offering this node as an exit node, or using another one.
    #[serde(default, deserialize_with = "ExitNode::from_yaml")]
    pub exit_node: ExitNode,
    #[serde(default)]
    pub advertise_routes: Vec<IpNet>,
    #[serde(default)]
    pub tun: Tun,
    #[serde(default = "yes")]
    pub clamp_mss: bool,
    /// Who keeps the firewall rules and the forwarding sysctls.
    #[serde(default)]
    pub firewall: Firewall,
    #[serde(default)]
    pub uplink: Uplink,
    #[serde(default)]
    pub changes: Changes,
    #[serde(default)]
    pub peer_api: Option<PeerApi>,
    /// SSH under the tailnet's rules; off without it.
    #[serde(default)]
    pub ssh: Option<Ssh>,
    /// Where `taillightd status` and the SSH service ask the daemon.
    #[serde(default = "Config::default_socket")]
    pub socket: PathBuf,
    /// The UDP port for WireGuard. A fixed one, as Go's `tailscaled --port`, so that peers that
    /// still send to it reach the node again as soon as it restarts. 0 means any.
    #[serde(default = "Config::default_udp_port")]
    pub udp_port: u16,
}

/// Whether this node offers itself as an exit node, or uses another one (ADR 0002). Not both, as
/// Go refuses that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNode {
    pub offer: bool,
    /// The exit nodes to use, in the order they are tried: names, tailnet addresses, and `auto`
    /// for any other that offers itself (Taillight's ADR 0007). Empty for none.
    pub use_nodes: Vec<String>,
    /// Whether `auto` moves from a working exit node to a clearly better one.
    pub auto_switch: AutoSwitch,
    /// Whether the host's LANs stay off the tunnel.
    pub allow_lan: bool,
    pub when_gone: WhenGone,
    /// Under `when_gone: block`, whether the host's traffic is blocked also when the connection
    /// marks can't be installed, at the cost of no answers to connections from other interfaces,
    /// an admin's SSH among them (#43). Off: it goes out directly then.
    pub block_without_marks: bool,
    /// While using an exit node, the links whose new connections the host forwards into the
    /// tunnel: containers' and VMs' bridges. Left out, the virtual Ethernet links that carry no
    /// default route, not taps or bridges with a tap as a port (a VM's or a layer 2 VPN's); never
    /// an uplink then, where a neighbour could send through this host as the node (#47).
    pub forward_from: Option<Vec<String>>,
    /// The routing table for the default routes, Go's 52.
    pub table: u32,
    /// With `firewall: external`: the host's firewall marks connections as ADR 0002 says.
    pub external_marks: bool,
    /// With systemd-resolved, the resolvers that the machine's names are looked up with, through
    /// the exit node; none leaves the machine's DNS as it is.
    pub resolvers: Vec<std::net::IpAddr>,
    /// Given as the old `exit_node: true` or `false`, which means `offer` until 1.0.
    pub old_form: bool,
}

impl Default for ExitNode {
    fn default() -> Self {
        Self {
            offer: true,
            use_nodes: Vec::new(),
            auto_switch: AutoSwitch::WhenIdle,
            allow_lan: false,
            when_gone: WhenGone::Block,
            block_without_marks: false,
            forward_from: None,
            table: 52,
            external_marks: false,
            resolvers: QUAD9
                .iter()
                .map(|ip| ip.parse().expect("an address"))
                .collect(),
            old_form: false,
        }
    }
}

/// Quad9's resolvers, the default `exit_node.resolvers`.
const QUAD9: [&str; 4] = ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"];

/// Whether `auto` moves from a working exit node to a clearly better one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoSwitch {
    /// Only while the host's traffic through it is quiet, so no busy flow is cut.
    #[default]
    WhenIdle,
    /// Only when the exit node in use fails.
    Never,
}

impl From<AutoSwitch> for taillight_exitnodes::AutoSwitch {
    fn from(value: AutoSwitch) -> Self {
        match value {
            AutoSwitch::WhenIdle => Self::WhenIdle,
            AutoSwitch::Never => Self::Never,
        }
    }
}

impl From<WhenGone> for taillight_exitnodes::WhenNone {
    fn from(value: WhenGone) -> Self {
        match value {
            WhenGone::Block => Self::Block,
            WhenGone::Direct => Self::Direct,
        }
    }
}

impl ExitNode {
    /// Whether the settings use an exit node.
    pub fn uses(&self) -> bool {
        !self.use_nodes.is_empty()
    }

    /// What the settings want of the exit nodes, for the choice.
    pub fn wanted(&self) -> taillight_exitnodes::Wanted<'_> {
        taillight_exitnodes::Wanted {
            list: &self.use_nodes,
            when_none: self.when_gone.into(),
            auto_switch: self.auto_switch.into(),
        }
    }
}

/// `exit_node.use`: one name, or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum UseNodes {
    One(String),
    List(Vec<String>),
}

/// What happens to the host's traffic while the exit node it uses is gone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhenGone {
    /// It is dropped: nothing leaves directly.
    #[default]
    Block,
    /// It leaves directly until the exit node is back.
    Direct,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitNodeTable {
    #[serde(default)]
    offer: Option<bool>,
    #[serde(default, rename = "use")]
    use_nodes: Option<UseNodes>,
    #[serde(default)]
    auto_switch: AutoSwitch,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default)]
    when_gone: WhenGone,
    #[serde(default)]
    block_without_marks: bool,
    #[serde(default)]
    forward_from: Option<Vec<String>>,
    #[serde(default)]
    table: Option<u32>,
    #[serde(default)]
    external_marks: bool,
    #[serde(default)]
    resolvers: Option<Vec<std::net::IpAddr>>,
}

impl ExitNode {
    fn from_yaml<'de, D: serde::Deserializer<'de>>(yaml: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Form {
            Old(bool),
            Table(ExitNodeTable),
        }
        Ok(match Form::deserialize(yaml)? {
            Form::Old(offer) => Self {
                offer,
                old_form: true,
                ..Self::default()
            },
            Form::Table(table) => {
                let use_nodes = match table.use_nodes {
                    None => Vec::new(),
                    // An empty name is none.
                    Some(UseNodes::One(name)) if name.trim().is_empty() => Vec::new(),
                    Some(UseNodes::One(name)) => vec![name.trim().to_owned()],
                    Some(UseNodes::List(names)) => {
                        names.iter().map(|name| name.trim().to_owned()).collect()
                    }
                };
                Self {
                    // Offering is the default only for a node that uses none.
                    offer: table.offer.unwrap_or(use_nodes.is_empty()),
                    use_nodes,
                    auto_switch: table.auto_switch,
                    allow_lan: table.allow_lan,
                    when_gone: table.when_gone,
                    block_without_marks: table.block_without_marks,
                    forward_from: table.forward_from,
                    table: table.table.unwrap_or(52),
                    external_marks: table.external_marks,
                    resolvers: table.resolvers.unwrap_or_else(|| Self::default().resolvers),
                    old_form: false,
                }
            }
        })
    }
}

/// Who keeps the rules that an exit node needs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firewall {
    /// taillightd: its nftables table, rules in an iptables firewall, the forwarding sysctls.
    #[default]
    Own,
    /// The host's own firewall, as docs/firewall.md says: taillightd changes none of it, and only
    /// checks that forwarding is on.
    External,
}

/// What the auth key is like that an OAuth client's secret in `auth_key_file` gets.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OAuth {
    /// Whether the tailnet forgets the node once it has been offline for a while.
    pub ephemeral: bool,
    /// Whether the node needs no approval in a tailnet where an admin approves new devices.
    pub preauthorized: bool,
    pub api_url: url::Url,
}

impl Default for OAuth {
    fn default() -> Self {
        Self {
            ephemeral: false,
            preauthorized: false,
            api_url: "https://api.tailscale.com".parse().expect("a valid URL"),
        }
    }
}

/// Logging in from the tailnet with SSH, as `tailscale set --ssh`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    /// The port where the SSH service listens. Clients use port 22, which is redirected to this one, so
    /// that another SSH server can have port 22 for the other networks.
    #[serde(default = "Ssh::default_port")]
    pub port: u16,
    /// The host key. Without one, the machine's own is used if it has OpenSSH's, so that clients
    /// that know it don't see another, or else one is made beside `key_file`.
    #[serde(default)]
    pub host_key_file: Option<PathBuf>,
    /// For `scp` and `sftp`. Without one, the first of [`SFTP_SERVERS`] that is there.
    #[serde(default)]
    pub sftp_server: Option<PathBuf>,
}

/// Where Linux systems keep OpenSSH's sftp server.
pub const SFTP_SERVERS: [&str; 5] = [
    // Debian and Ubuntu.
    "/usr/lib/openssh/sftp-server",
    // Alpine and Arch.
    "/usr/lib/ssh/sftp-server",
    // Fedora, RHEL and openSUSE.
    "/usr/libexec/openssh/sftp-server",
    "/usr/libexec/ssh/sftp-server",
    // Gentoo.
    "/usr/lib/misc/sftp-server",
];

impl Ssh {
    fn default_port() -> u16 {
        5253
    }

    /// The sftp server to run: the one given, or the first known one that is there.
    pub fn sftp_server(&self, known: &[&str]) -> Option<PathBuf> {
        match &self.sftp_server {
            Some(path) => Some(path.clone()),
            None => known.iter().map(PathBuf::from).find(|path| path.exists()),
        }
    }
}

/// The peer API, through which Go clients of an exit node send it their DNS queries.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerApi {
    /// Its TCP port on the node's tailnet addresses.
    pub port: u16,
    /// Where the name servers to ask are.
    #[serde(default = "PeerApi::default_resolv_conf")]
    pub resolv_conf: PathBuf,
}

impl PeerApi {
    pub fn default_resolv_conf() -> PathBuf {
        "/etc/resolv.conf".into()
    }
}

/// How the node finds out whether it can reach the internet, to stop offering the exit routes
/// while it cannot (ADR 0001, fail-over).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uplink {
    /// Addresses to open TCP connections to. The uplink works while any of them answers. Without
    /// any, the node takes the uplink to work.
    #[serde(default)]
    pub targets: Vec<SocketAddr>,
    #[serde(default = "Uplink::default_interval")]
    pub interval_secs: u64,
    /// Time between rounds after one has failed, until the uplink works again.
    #[serde(default = "Uplink::default_retry")]
    pub retry_secs: u64,
    #[serde(default = "Uplink::default_timeout")]
    pub timeout_secs: u64,
    /// Rounds in a row that must fail before the exit routes are withdrawn.
    #[serde(default = "Uplink::default_down_after")]
    pub down_after: u32,
    /// Rounds in a row that must succeed before they are offered again; twice as many each time
    /// the uplink fails again within `hold_down_secs` of coming back.
    #[serde(default = "Uplink::default_up_after")]
    pub up_after: u32,
    #[serde(default = "Uplink::default_hold_down")]
    pub hold_down_secs: u64,
}

impl Uplink {
    fn default_interval() -> u64 {
        5
    }

    fn default_retry() -> u64 {
        1
    }

    fn default_timeout() -> u64 {
        2
    }

    fn default_hold_down() -> u64 {
        60
    }

    fn default_down_after() -> u32 {
        2
    }

    fn default_up_after() -> u32 {
        1
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs)
    }

    pub fn retry(&self) -> Duration {
        Duration::from_secs(self.retry_secs)
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }

    pub fn hold_down(&self) -> Duration {
        Duration::from_secs(self.hold_down_secs)
    }
}

impl Default for Uplink {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            interval_secs: Self::default_interval(),
            retry_secs: Self::default_retry(),
            timeout_secs: Self::default_timeout(),
            down_after: Self::default_down_after(),
            up_after: Self::default_up_after(),
            hold_down_secs: Self::default_hold_down(),
        }
    }
}

/// How the rules follow the host. The kernel reports changes to its addresses and links, and `nft
/// monitor` to the ruleset; a round of the rules follows each burst of them. A slow check backs them up
/// where nothing reports: iptables-legacy, or while a report is lost.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    /// How long a burst of reports may go on before its round, which then sees all of them.
    #[serde(default = "Changes::default_settle")]
    pub settle_ms: u64,
    /// Between slow checks, where one is needed: with iptables-legacy.
    #[serde(default = "Changes::default_check")]
    pub check_secs: u64,
    /// Between rounds while the kernel's reports of the ruleset or the networks are gone, until they
    /// are back.
    #[serde(default = "Changes::default_unwatched")]
    pub unwatched_secs: u64,
}

impl Changes {
    fn default_settle() -> u64 {
        200
    }

    fn default_check() -> u64 {
        300
    }

    fn default_unwatched() -> u64 {
        5
    }

    pub fn unwatched(&self) -> Duration {
        Duration::from_secs(self.unwatched_secs)
    }

    pub fn settle(&self) -> Duration {
        Duration::from_millis(self.settle_ms)
    }

    pub fn check(&self) -> Duration {
        Duration::from_secs(self.check_secs)
    }
}

impl Default for Changes {
    fn default() -> Self {
        Self {
            settle_ms: Self::default_settle(),
            check_secs: Self::default_check(),
            unwatched_secs: Self::default_unwatched(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    #[serde(default = "Tun::default_name")]
    pub name: String,
    #[serde(default = "Tun::default_mtu")]
    pub mtu: u16,
    /// Segmentation offload: the kernel hands over and takes TCP, and from Linux 6.2 on UDP, in
    /// packets of up to 64 KiB.
    #[serde(default = "yes")]
    pub offload: bool,
    /// Queues of the TUN device, each read on its own task; left out, one per two cores, from
    /// one on a machine of up to two cores to eight.
    #[serde(default)]
    pub queues: Option<usize>,
    /// How long, in milliseconds, a packet may wait in the TUN device's queue to the reader at the
    /// rate it reads: the kernel bounds that queue by a count of packets, which with offload may
    /// each be 64 KiB, so its length follows the rate. 0 leaves the kernel's length.
    #[serde(default = "Tun::default_queue_ms")]
    pub queue_ms: u64,
}

impl Tun {
    fn default_queue_ms() -> u64 {
        5
    }

    pub fn queue_time(&self) -> Duration {
        Duration::from_millis(self.queue_ms)
    }

    fn default_name() -> String {
        "taillight0".into()
    }

    fn default_mtu() -> u16 {
        1280
    }

    /// How many queues to open, `queues` or one per two cores.
    pub fn queues(&self) -> usize {
        self.queues.unwrap_or_else(|| {
            let cores = std::thread::available_parallelism().map_or(1, usize::from);
            if cores <= 2 { 1 } else { (cores / 2).min(8) }
        })
    }
}

impl Default for Tun {
    fn default() -> Self {
        Self {
            name: Self::default_name(),
            mtu: Self::default_mtu(),
            offload: true,
            queues: None,
            queue_ms: Self::default_queue_ms(),
        }
    }
}

fn yes() -> bool {
    true
}

impl Config {
    /// Go's `tailscaled` default.
    fn default_udp_port() -> u16 {
        41641
    }

    fn default_socket() -> PathBuf {
        "/run/taillightd/control.sock".into()
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let config: Self = serde_saphyr::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        // Linux limits interface names to 15 bytes. The name also goes into nft's rules and paths
        // under /proc/sys, so it holds nothing that means something there: no quote, space, `/`
        // or `..`, nor a name the kernel gives a meaning of its own.
        let name = &self.tun.name;
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || matches!(name.as_str(), "." | ".." | "all" | "default")
        {
            bail!(
                "tun.name must be 1 to 15 letters, digits, '_', '.' or '-', and not all or default"
            );
        }
        if self
            .tun
            .queues
            .is_some_and(|n| !(1..=crate::forward::MOST_QUEUES).contains(&n))
        {
            bail!(
                "tun.queues must be between 1 and {}",
                crate::forward::MOST_QUEUES
            );
        }
        // IPv6 needs at least 1280 bytes; more than Tailscale's own path can carry is lost.
        if !(1280..=1500).contains(&self.tun.mtu) {
            bail!("tun.mtu must be between 1280 and 1500");
        }
        for route in &self.advertise_routes {
            if route.prefix_len() == 0 {
                bail!("{route}: offer default routes with `exit_node: true`, as Go does");
            }
            if route.trunc() != *route {
                bail!("{route} has host bits set; did you mean {}?", route.trunc());
            }
        }
        let uplink = &self.uplink;
        if uplink.interval_secs == 0 || uplink.retry_secs == 0 || uplink.timeout_secs == 0 {
            bail!("uplink.interval_secs, retry_secs and timeout_secs must be above 0");
        }
        if uplink.timeout_secs > uplink.interval_secs {
            bail!("uplink.timeout_secs must not be longer than uplink.interval_secs");
        }
        if self.changes.check_secs == 0 || self.changes.unwatched_secs == 0 {
            bail!("changes.check_secs and unwatched_secs must be above 0");
        }
        if self.changes.settle_ms > 10_000 {
            bail!(
                "changes.settle_ms must be at most 10000: the rules would follow the host that late"
            );
        }
        if uplink.down_after == 0 || uplink.up_after == 0 {
            bail!("uplink.down_after and uplink.up_after must be above 0");
        }
        if self.peer_api.as_ref().is_some_and(|api| api.port == 0) {
            bail!("peer_api.port must be above 0: clients find it in the netmap");
        }
        if self.oauth.api_url.scheme() != "https" {
            bail!("oauth.api_url must start with https://: the secret is sent there");
        }
        if let Some(ssh) = &self.ssh
            && (ssh.port == 0 || self.peer_api.as_ref().is_some_and(|a| a.port == ssh.port))
        {
            bail!("ssh.port must be above 0 and differ from peer_api.port");
        }
        let exit_node = &self.exit_node;
        if exit_node.offer && exit_node.uses() {
            bail!(
                "exit_node: offering and using an exit node at once is refused, as Go refuses it"
            );
        }
        if let Err(why) = taillight_exitnodes::validate(&exit_node.use_nodes) {
            bail!("exit_node.use: {why}");
        }
        if let Some(link) = exit_node
            .forward_from
            .iter()
            .flatten()
            .find(|link| !crate::firewall::plain_link(link))
        {
            bail!("exit_node.forward_from: {link:?} is not a link's name");
        }
        // 0 is none, 253 to 255 are the kernel's default, main and local tables.
        if exit_node.table == 0 || (253..=255).contains(&exit_node.table) {
            bail!("exit_node.table must not be 0, 253, 254 or 255: those are the kernel's");
        }
        if exit_node.uses() && self.firewall == Firewall::External && !exit_node.external_marks {
            bail!(
                "exit_node.use with `firewall: external` needs the host's firewall to mark connections \
                 as docs/adr/0002-using-an-exit-node.md says, and `exit_node.external_marks: true`"
            );
        }
        // `exit_node: { offer: false }` with nothing else is a machine that is only in the tailnet,
        // as `taillightd exit-node off` leaves one; the old `exit_node: false` says nothing of that.
        if exit_node.old_form
            && !exit_node.offer
            && !exit_node.uses()
            && self.advertise_routes.is_empty()
        {
            bail!("nothing to do: set `exit_node.offer`, `exit_node.use` or `advertise_routes`");
        }
        Ok(())
    }

    /// Everything this node offers, for `HostInfo.RoutableIPs`.
    pub fn routes(&self) -> Vec<IpNet> {
        self.routes_with(true)
    }

    /// What it offers while the uplink is down: the subnets, which don't need it.
    pub fn routes_without_uplink(&self) -> Vec<IpNet> {
        self.routes_with(false)
    }

    fn routes_with(&self, uplink: bool) -> Vec<IpNet> {
        let exit = EXIT_ROUTES.map(|route| route.parse().expect("a valid route"));
        let exit = (self.exit_node.offer && uplink)
            .then_some(exit)
            .into_iter()
            .flatten();
        exit.chain(self.advertise_routes.iter().copied()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/taillightd.example.yaml");

    #[test]
    fn the_example_is_valid() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.tun.name, "taillight0");
        assert_eq!(config.tun.mtu, 1280);
        assert!(config.clamp_mss);
        assert_eq!(
            config.routes(),
            ["0.0.0.0/0", "::/0"].map(|r| r.parse::<IpNet>().unwrap())
        );
        assert_eq!(config.uplink.targets.len(), 3);
        assert_eq!(config.uplink.interval(), Duration::from_secs(5));
        let peer_api = config.peer_api.unwrap();
        assert_eq!(peer_api.port, 5252);
        assert_eq!(peer_api.resolv_conf, Path::new("/etc/resolv.conf"));
        assert_eq!(config.udp_port, 41641);
    }

    #[test]
    fn the_udp_port_is_fixed_unless_told_otherwise() {
        let without = EXAMPLE.replace("udp_port: 41641\n", "");
        assert_ne!(without, EXAMPLE);
        assert_eq!(Config::parse(&without).unwrap().udp_port, 41641);
        let any = EXAMPLE.replace("udp_port: 41641", "udp_port: 0");
        assert_eq!(Config::parse(&any).unwrap().udp_port, 0);
    }

    #[test]
    fn ssh_is_off_unless_asked_for() {
        assert!(Config::parse(EXAMPLE).unwrap().ssh.is_none());
        let ssh = Config::parse(&EXAMPLE.replace("# ssh: {}", "ssh: {}"))
            .unwrap()
            .ssh;
        assert_eq!(ssh.unwrap().port, 5253);
    }

    #[test]
    fn without_uplink_only_the_subnets_are_offered() {
        let text = EXAMPLE.replace("advertise_routes: []", "advertise_routes: [192.168.7.0/24]");
        let config = Config::parse(&text).unwrap();
        assert_eq!(
            config.routes_without_uplink(),
            ["192.168.7.0/24".parse::<IpNet>().unwrap()]
        );
    }

    #[test]
    fn subnets_follow_the_exit_routes() {
        let text = EXAMPLE.replace("advertise_routes: []", "advertise_routes: [192.168.7.0/24]");
        let routes = Config::parse(&text).unwrap().routes();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[2], "192.168.7.0/24".parse::<IpNet>().unwrap());
    }

    #[test]
    fn the_sftp_server_is_found_where_the_system_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let (debian, alpine) = (dir.path().join("debian"), dir.path().join("alpine"));
        let known = [debian.to_str().unwrap(), alpine.to_str().unwrap()];
        let text = EXAMPLE.replace("# ssh: {}", "ssh: {}");
        let ssh = Config::parse(&text).unwrap().ssh.unwrap();
        assert_eq!(ssh.sftp_server(&known), None);
        std::fs::write(&alpine, "").unwrap();
        assert_eq!(ssh.sftp_server(&known), Some(alpine.clone()));
        std::fs::write(&debian, "").unwrap();
        assert_eq!(ssh.sftp_server(&known), Some(debian.clone()));
        // One that is given is taken as it is.
        let text = EXAMPLE.replace("# ssh: {}", "ssh: { sftp_server: /opt/sftp }");
        let ssh = Config::parse(&text).unwrap().ssh.unwrap();
        assert_eq!(ssh.sftp_server(&known), Some("/opt/sftp".into()));
    }

    #[test]
    fn the_firewall_is_ours_unless_said_otherwise() {
        assert_eq!(Config::parse(EXAMPLE).unwrap().firewall, Firewall::Own);
        let text = EXAMPLE.replace("firewall: own", "");
        assert_eq!(Config::parse(&text).unwrap().firewall, Firewall::Own);
        let text = EXAMPLE.replace("firewall: own", "firewall: external");
        assert_eq!(Config::parse(&text).unwrap().firewall, Firewall::External);
    }

    #[test]
    fn changes_settle_briefly_and_are_checked_slowly() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.changes.settle(), Duration::from_millis(200));
        assert_eq!(config.changes.check(), Duration::from_secs(300));
        assert_eq!(config.changes.unwatched(), Duration::from_secs(5));
        let text = EXAMPLE.replace(
            "changes:\n  settle_ms: 200\n  check_secs: 300\n  unwatched_secs: 5\n",
            "",
        );
        assert_ne!(text, EXAMPLE);
        assert_eq!(Config::parse(&text).unwrap().changes.check_secs, 300);
    }

    /// `exit_node` as the boolean of before (`offer`), or as a table; using another node turns
    /// offering off unless it is asked for, which is refused.
    #[test]
    fn exit_node_takes_both_forms() {
        let with = |exit_node: &str| {
            let text = EXAMPLE.replace(
                &EXAMPLE[EXAMPLE.find("exit_node:\n").unwrap()..EXAMPLE.find("# Subnets").unwrap()],
                exit_node,
            );
            Config::parse(&text).map(|c| c.exit_node)
        };
        let old = with("exit_node: true\n").unwrap();
        assert!(old.offer && old.old_form && !old.uses());
        let routes = with("exit_node: false\n").map(|_| ());
        assert!(routes.is_err(), "nothing to do");
        let only_in_the_tailnet = with("exit_node:\n  offer: false\n").unwrap();
        assert!(!only_in_the_tailnet.offer && !only_in_the_tailnet.uses());
        let using = with("exit_node:\n  use: egress-2\n  allow_lan: true\n").unwrap();
        assert_eq!(
            using,
            ExitNode {
                offer: false,
                use_nodes: vec!["egress-2".into()],
                allow_lan: true,
                ..ExitNode::default()
            }
        );
        // A list, tried in order, with `auto` for any other.
        let list =
            with("exit_node:\n  use: [egress-2, \" 100.64.0.9 \", auto]\n  auto_switch: never\n");
        let list = list.unwrap();
        assert_eq!(list.use_nodes, ["egress-2", "100.64.0.9", "auto"]);
        assert_eq!(list.auto_switch, AutoSwitch::Never);
        assert_eq!(
            with("exit_node:\n  use: auto\n").unwrap().use_nodes,
            ["auto"]
        );
        for twice in ["[egress-2, EGRESS-2]", "[auto, auto]", "[egress-2, \"\"]"] {
            let refused = with(&format!("exit_node:\n  use: {twice}\n")).unwrap_err();
            assert!(
                format!("{refused:#}").contains("exit_node.use"),
                "{refused:#}"
            );
        }
        let direct = with("exit_node:\n  use: 100.64.0.9\n  when_gone: direct\n  table: 60\n");
        let direct = direct.unwrap();
        assert_eq!((direct.when_gone, direct.table), (WhenGone::Direct, 60));
        // An empty name is none.
        assert!(with("exit_node:\n  use: \"\"\n").unwrap().offer);
        let both = with("exit_node:\n  offer: true\n  use: egress-2\n").unwrap_err();
        assert!(format!("{both:#}").contains("at once"), "{both:#}");
        let external = |exit_node: &str| {
            let text = EXAMPLE
                .replace("firewall: own", "firewall: external")
                .replace(
                    &EXAMPLE
                        [EXAMPLE.find("exit_node:\n").unwrap()..EXAMPLE.find("# Subnets").unwrap()],
                    exit_node,
                );
            Config::parse(&text).map(|c| c.exit_node)
        };
        assert!(external("exit_node:\n  use: egress-2\n").is_err());
        assert!(external("exit_node:\n  use: egress-2\n  external_marks: true\n").is_ok());
    }

    #[test]
    fn mistakes_are_refused() {
        for (from, to) in [
            ("advertise_routes: []", "advertise_routes: [0.0.0.0/0]"),
            ("advertise_routes: []", "advertise_routes: [192.168.7.1/24]"),
            ("mtu: 1280", "mtu: 1200"),
            ("name: taillight0", "name: a-name-that-is-too-long"),
            ("name: taillight0", "name: \"tl0\\\" accept\""),
            ("name: taillight0", "name: tl/../x"),
            ("name: taillight0", "name: tl 0"),
            ("name: taillight0", "name: .."),
            ("name: taillight0", "name: default"),
            ("  # use: egress-2", "  use: egress-2"),
            ("  offer: true", "  offer: false\n  use: [auto, auto]"),
            (
                "  offer: true",
                "  offer: false\n  use: auto\n  auto_switch: always",
            ),
            (
                "  offer: true",
                "  offer: false\n  use: egress-2\n  table: 254",
            ),
            (
                "  offer: true",
                "  offer: false\n  use: egress-2\n  table: 0",
            ),
            ("  offer: true", "  offer: true\n  exit: true"),
            (
                "  offer: true",
                "  offer: false\n  use: egress-2\n  when_gone: leak",
            ),
            ("clamp_mss: true", "clamp_mss: true\nunknown: 1"),
            ("firewall: own", "firewall: none"),
            ("down_after: 2", "down_after: 0"),
            ("timeout_secs: 2", "timeout_secs: 9"),
            ("interval_secs: 5", "interval_secs: 0"),
            ("port: 5252", "port: 0"),
            ("check_secs: 300", "check_secs: 0"),
            ("unwatched_secs: 5", "unwatched_secs: 0"),
            ("settle_ms: 200", "settle_ms: 60000"),
            ("settle_ms: 200", "settle_ms: 200\n  every_secs: 5"),
            ("# ssh: {}", "ssh: { port: 5252 }"),
            ("# ssh: {}", "ssh: { port: 0 }"),
            (
                "tags: []",
                "tags: []\noauth: { api_url: 'http://api.example.com' }",
            ),
        ] {
            let text = EXAMPLE.replace(from, to);
            assert_ne!(text, EXAMPLE, "{from}");
            assert!(Config::parse(&text).is_err(), "{to} was accepted");
        }
    }
}
