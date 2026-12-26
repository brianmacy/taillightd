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
    #[serde(default = "yes")]
    pub exit_node: bool,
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
    fn default_resolv_conf() -> PathBuf {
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
}

impl Tun {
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
        if !self.exit_node && self.advertise_routes.is_empty() {
            bail!("nothing to offer: set `exit_node: true` or `advertise_routes`");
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
        let exit = (self.exit_node && uplink)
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
            ("exit_node: true", "exit_node: false"),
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
