//! Using another node as this host's exit node (ADR 0002): the host's traffic goes into the TUN by
//! a table of its own, as Go's table 52, and the node's own sockets, which have [`MARK`], go past
//! it by the main table.
//!
//! Applied without a gap: rules and routes that are missing are added, and only those that are no
//! longer wanted are taken away, so the table never stands empty while the host's traffic is
//! looked up in it.

use std::collections::BTreeSet;

use anyhow::Context;
use ipnet::IpNet;

/// The mark of the node's own sockets, and the bits of it that are ours: Go's.
pub const MARK: u32 = 0x80000;
pub const MASK: u32 = 0xff0000;

/// The rules, at Go's preferences: the marked go by the main table (then the default one) or
/// nowhere, the rest meet the exit node's table first.
fn rules(table: u32) -> [(u32, String); 4] {
    let mark = format!("{MARK:#x}/{MASK:#x}");
    [
        (5210, format!("fwmark {mark} lookup main")),
        (5230, format!("fwmark {mark} lookup default")),
        (5250, format!("fwmark {mark} unreachable")),
        (5270, format!("lookup {table}")),
    ]
}

/// What never enters the tunnel, whatever `allow_lan` says: link-local (with a cloud's metadata
/// address, 169.254.169.254), multicast and the limited broadcast.
pub const NEVER_TUNNELED: [&str; 5] = [
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fe80::/10",
    "ff00::/8",
];

/// The metric of the `unreachable` default, behind the TUN's: when the TUN goes, at a stop or a
/// crash, its routes go with it and this one stays.
const UNREACHABLE_METRIC: u32 = 4_000_000_000;

/// A route of the exit node's table, as `ip route` writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub kind: Kind,
    pub dst: IpNet,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Into the TUN.
    Tun(String),
    /// Nowhere: behind the TUN's default.
    Unreachable,
    /// Back to the rules after this table: to the main table.
    Throw,
}

/// The routes that the table is to have: the defaults into the TUN with `unreachable` behind
/// them, unless the host's traffic is to leave directly now (`when_gone: direct` while the exit
/// node is gone); and the throws, for what never enters the tunnel and for the LANs in `lan`.
pub fn wanted(tun: &str, direct: bool, lan: &[IpNet]) -> BTreeSet<Route> {
    let mut routes = BTreeSet::new();
    if !direct {
        for dst in ["0.0.0.0/0", "::/0"] {
            let dst: IpNet = dst.parse().expect("a valid prefix");
            routes.insert(Route {
                kind: Kind::Tun(tun.to_owned()),
                dst,
            });
            routes.insert(Route {
                kind: Kind::Unreachable,
                dst,
            });
        }
    }
    let never = NEVER_TUNNELED.map(|p| p.parse::<IpNet>().expect("a valid prefix"));
    for dst in never.into_iter().chain(lan.iter().map(IpNet::trunc)) {
        routes.insert(Route {
            kind: Kind::Throw,
            dst,
        });
    }
    routes
}

/// The `ip route` arguments that add `route` to `table`, or replace it.
fn adding(route: &Route, table: u32) -> Vec<String> {
    let family = family(route.dst);
    let table = table.to_string();
    let dst = route.dst.to_string();
    let mut args = vec![family.into(), "route".into(), "replace".into()];
    match &route.kind {
        Kind::Tun(tun) => {
            args.extend([dst, "dev".into(), tun.clone(), "metric".into(), "0".into()])
        }
        Kind::Unreachable => args.extend([
            "unreachable".into(),
            dst,
            "metric".into(),
            UNREACHABLE_METRIC.to_string(),
        ]),
        Kind::Throw => args.extend(["throw".into(), dst]),
    }
    args.extend(["table".into(), table]);
    args
}

fn family(net: IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-4",
        IpNet::V6(_) => "-6",
    }
}

/// The routes of a table as `ip -j route show` lists them, of the family asked for: it lists the
/// default route as `default`, without one.
fn parse_routes(json: &str, ipv6: bool) -> anyhow::Result<BTreeSet<Route>> {
    #[derive(serde::Deserialize)]
    struct Listed {
        #[serde(default, rename = "type")]
        kind: Option<String>,
        dst: String,
        #[serde(default)]
        dev: Option<String>,
    }
    let mut routes = BTreeSet::new();
    for route in listed::<Listed>(json).context("reading ip's routes")? {
        let dst = match route.dst.as_str() {
            "default" if ipv6 => "::/0".parse(),
            "default" => "0.0.0.0/0".parse(),
            dst if dst.contains('/') => dst.parse(),
            dst => format!("{dst}/{}", if dst.contains(':') { 128 } else { 32 }).parse(),
        };
        routes.extend(dst.ok().and_then(|dst| {
            kind(route.kind.as_deref(), route.dev).map(|kind| Route { kind, dst })
        }));
    }
    Ok(routes)
}

/// What `ip -j` lists: nothing at all, as some versions print for an empty table, is an empty list.
fn listed<T: serde::de::DeserializeOwned>(json: &str) -> serde_json::Result<Vec<T>> {
    match json.trim() {
        "" => Ok(Vec::new()),
        json => serde_json::from_str(json),
    }
}

fn kind(kind: Option<&str>, dev: Option<String>) -> Option<Kind> {
    match (kind, dev) {
        (Some("unreachable"), _) => Some(Kind::Unreachable),
        (Some("throw"), _) => Some(Kind::Throw),
        (None | Some("unicast"), Some(dev)) => Some(Kind::Tun(dev)),
        _ => None,
    }
}

/// A rule as `ip -j rule show` lists it, by its preference, in the form [`rules`] writes.
fn parse_rules(json: &str) -> anyhow::Result<BTreeSet<(u32, String)>> {
    #[derive(serde::Deserialize)]
    struct Listed {
        priority: u32,
        #[serde(default)]
        fwmark: Option<String>,
        #[serde(default)]
        fwmask: Option<String>,
        #[serde(default)]
        table: Option<String>,
        #[serde(default)]
        action: Option<String>,
    }
    let listed: Vec<Listed> = listed(json).context("reading ip's rules")?;
    Ok(listed
        .into_iter()
        .map(|rule| {
            let mut words = Vec::new();
            if let Some(mark) = rule.fwmark {
                let mask = rule.fwmask.unwrap_or_else(|| "0xffffffff".into());
                words.push(format!("fwmark {mark}/{mask}"));
            }
            match (rule.action.as_deref(), rule.table) {
                (Some("unreachable"), _) => words.push("unreachable".into()),
                (_, Some(table)) => words.push(format!("lookup {table}")),
                _ => {}
            }
            (rule.priority, words.join(" "))
        })
        .collect())
}

pub use linux::*;

/// What changes the host: Linux's `ip` and sysctls.
mod linux {
    use anyhow::Context;
    use ipnet::IpNet;

    use super::{Route, adding, parse_routes, parse_rules, rules, wanted};
    use crate::host::{ip, ip_output};

    /// Puts the rules and the table in place for the TUN `tun`, without a gap; `direct` and
    /// `lan` as [`wanted`] has them. Routes in the table that aren't wanted any more are taken
    /// away last.
    pub async fn apply(tun: &str, table: u32, direct: bool, lan: &[IpNet]) -> anyhow::Result<()> {
        let want = wanted(tun, direct, lan);
        for route in &want {
            let args = adding(route, table);
            ip(&args.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        }
        for family in ["-4", "-6"] {
            let have = rules_of(family).await?;
            for (pref, rule) in rules(table) {
                if !have.contains(&(pref, rule.clone())) {
                    let pref = pref.to_string();
                    let mut args = vec![family, "rule", "add", "pref", &pref];
                    args.extend(rule.split(' '));
                    ip(&args).await?;
                }
            }
        }
        for route in routes_of(table).await? {
            if !want.contains(&route) {
                delete(&route, table).await?;
            }
        }
        Ok(())
    }

    /// Takes the rules and the table away: the host's traffic goes by the main table again.
    pub async fn remove(table: u32) -> anyhow::Result<()> {
        for family in ["-4", "-6"] {
            let have = rules_of(family).await?;
            for (pref, rule) in rules(table) {
                if have.contains(&(pref, rule.clone())) {
                    let pref = pref.to_string();
                    let mut args = vec![family, "rule", "del", "pref", &pref];
                    args.extend(rule.split(' '));
                    ip(&args).await?;
                }
            }
        }
        for route in routes_of(table).await? {
            delete(&route, table).await?;
        }
        Ok(())
    }

    /// Whether the rules are in place, as after a stop with `when_gone: block`.
    pub async fn in_place(table: u32) -> anyhow::Result<bool> {
        let have = rules_of("-4").await?;
        Ok(rules(table).iter().any(|rule| have.contains(rule)))
    }

    async fn rules_of(family: &str) -> anyhow::Result<std::collections::BTreeSet<(u32, String)>> {
        let json = ip_output(&[family, "-j", "rule", "show"]).await?;
        parse_rules(&json)
    }

    async fn routes_of(table: u32) -> anyhow::Result<std::collections::BTreeSet<Route>> {
        let table = table.to_string();
        let mut routes = std::collections::BTreeSet::new();
        for (family, ipv6) in [("-4", false), ("-6", true)] {
            let json = match ip_output(&[family, "-j", "route", "show", "table", &table]).await {
                Ok(json) => json,
                // A table that was never made, as on most machines that the package's prerm runs
                // on: the kernel says so instead of listing nothing.
                Err(e) if format!("{e:#}").contains("FIB table does not exist") => String::new(),
                Err(e) => return Err(e),
            };
            routes.extend(parse_routes(&json, ipv6).context("the exit node's table")?);
        }
        Ok(routes)
    }

    async fn delete(route: &Route, table: u32) -> anyhow::Result<()> {
        // The metric tells the TUN's default from the unreachable one, which share the prefix.
        let mut args = adding(route, table);
        args[2] = "del".into();
        ip(&args.iter().map(String::as_str).collect::<Vec<_>>()).await
    }

    /// The sysctls that using an exit node needs: a loose reverse-path check on the TUN, whose
    /// replies come from addresses that the main table routes elsewhere, and the mark counted in
    /// that check (Go's `src_valid_mark`), for the replies to the node's own sockets.
    pub fn loosen(tun: &str) -> anyhow::Result<()> {
        for (path, value) in [
            (format!("/proc/sys/net/ipv4/conf/{tun}/rp_filter"), "2"),
            ("/proc/sys/net/ipv4/conf/all/src_valid_mark".to_owned(), "1"),
        ] {
            std::fs::write(&path, value).with_context(|| format!("writing {path}"))?;
            tracing::info!(path, value, "set for using an exit node");
        }
        Ok(())
    }
}

/// The mark of the daemon's own sockets, or 0 for none: [`MARK`] while it uses an exit node.
static OWN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Marks the daemon's own sockets from now on: those to resolvers and the uplink's probes, which
/// must go by the uplink, past the tunnel.
pub fn mark_own() {
    OWN.store(MARK, std::sync::atomic::Ordering::Relaxed);
}

/// Gives one of the daemon's own sockets the mark, if they get one, before it connects.
pub fn own(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    let mark = OWN.load(std::sync::atomic::Ordering::Relaxed);
    if mark == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let size = std::mem::size_of_val(&mark) as libc::socklen_t;
        // SAFETY: setsockopt reads `size` bytes from `mark`, which lives through the call; the fd
        // is the socket's, open while it is borrowed.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                std::ptr::from_ref(&mark).cast(),
                size,
            )
        };
        if set != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Whether `new` settings can replace `old` while the node runs, and whether they change anything:
/// which node is used, `allow_lan` and `when_gone` can; starting or stopping to use one, offering
/// one, and the table can't, as the node's sockets and the firewall are set up for them at start.
pub fn reloadable(
    old: &crate::config::ExitNode,
    new: &crate::config::ExitNode,
) -> Result<bool, &'static str> {
    if old.use_node.is_some() != new.use_node.is_some() {
        return Err("starting or stopping to use an exit node");
    }
    if old.offer != new.offer {
        return Err("offering an exit node or no longer");
    }
    if old.table != new.table || old.external_marks != new.external_marks {
        return Err("another table, or marks of the firewall's own");
    }
    Ok(old != new)
}

/// The nft table of the connection marks (ADR 0002, 4), apart from the firewall's: it stays while
/// the node is stopped under `block`, so that connections that came in on another interface, an
/// admin's SSH among them, are still answered past the tunnel.
pub const MARKS_TABLE: &str = "taillightd_marks";

/// The marks table for `nft -f`, replacing it: a new connection that comes in on another interface
/// to this host (port forwards to containers too: this is before DNAT) is marked, and its packets
/// get the mark back, those of the host's replies as they leave, where `type route` routes them
/// again by it. New connections of marked sockets keep the mark the same way.
pub fn marks_ruleset(tun: &str) -> String {
    let keep = !MASK;
    format!(
        "add table inet {MARKS_TABLE}\n\
         delete table inet {MARKS_TABLE}\n\
         table inet {MARKS_TABLE} {{\n\
         \tchain arriving {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tiifname != {{ \"lo\", \"{tun}\" }} ct state new fib daddr type local ct mark set ct mark and {keep:#x} or {MARK:#x}\n\
         \t\tct mark and {MASK:#x} == {MARK:#x} meta mark set meta mark and {keep:#x} or {MARK:#x}\n\
         \t}}\n\
         \tchain leaving {{\n\
         \t\ttype route hook output priority mangle; policy accept;\n\
         \t\tct state new meta mark and {MASK:#x} == {MARK:#x} ct mark set ct mark and {keep:#x} or {MARK:#x}\n\
         \t\tct mark and {MASK:#x} == {MARK:#x} meta mark set meta mark and {keep:#x} or {MARK:#x}\n\
         \t}}\n\
         }}\n"
    )
}

/// Installs the marks table, replacing it.
pub async fn mark_connections(tun: &str) -> anyhow::Result<()> {
    crate::firewall::nft(&marks_ruleset(tun))
        .await
        .context("installing the connection marks")
}

/// Takes the marks table away, if it is there.
pub async fn unmark_connections() -> anyhow::Result<()> {
    crate::firewall::nft(&format!(
        "add table inet {MARKS_TABLE}\ndelete table inet {MARKS_TABLE}\n"
    ))
    .await
    .context("taking the connection marks away")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    /// The table has the TUN's defaults with `unreachable` behind, and the throws; with `direct`
    /// only the throws, so that the host's traffic goes by the main table.
    #[test]
    fn the_table_is_go_s_with_more_kept_off() {
        let lan = [net("192.168.7.9/24")];
        let all = wanted("tl0", false, &lan);
        assert!(all.contains(&Route {
            kind: Kind::Tun("tl0".into()),
            dst: net("0.0.0.0/0")
        }));
        assert!(all.contains(&Route {
            kind: Kind::Unreachable,
            dst: net("::/0")
        }));
        for dst in NEVER_TUNNELED.iter().copied().chain(["192.168.7.0/24"]) {
            assert!(
                all.contains(&Route {
                    kind: Kind::Throw,
                    dst: net(dst)
                }),
                "{dst}"
            );
        }
        assert_eq!(all.len(), 4 + NEVER_TUNNELED.len() + 1);
        let direct = wanted("tl0", true, &[]);
        assert!(direct.iter().all(|r| r.kind == Kind::Throw));
        assert_eq!(
            adding(
                &Route {
                    kind: Kind::Unreachable,
                    dst: net("::/0")
                },
                52
            ),
            [
                "-6",
                "route",
                "replace",
                "unreachable",
                "::/0",
                "metric",
                "4000000000",
                "table",
                "52"
            ]
        );
    }

    #[test]
    fn only_some_settings_change_while_it_runs() {
        use crate::config::{ExitNode, WhenGone};
        let old = ExitNode {
            offer: false,
            use_node: Some("egress-2".into()),
            ..ExitNode::default()
        };
        assert_eq!(reloadable(&old, &old.clone()), Ok(false));
        for new in [
            ExitNode {
                use_node: Some("egress-3".into()),
                ..old.clone()
            },
            ExitNode {
                allow_lan: true,
                ..old.clone()
            },
            ExitNode {
                when_gone: WhenGone::Direct,
                ..old.clone()
            },
        ] {
            assert_eq!(reloadable(&old, &new), Ok(true), "{new:?}");
        }
        for new in [
            ExitNode {
                use_node: None,
                offer: true,
                ..old.clone()
            },
            ExitNode {
                table: 53,
                ..old.clone()
            },
            ExitNode {
                external_marks: true,
                ..old.clone()
            },
        ] {
            assert!(reloadable(&old, &new).is_err(), "{new:?}");
        }
    }

    /// In a namespace: unmarked traffic goes into the "TUN", marked traffic and what never enters
    /// the tunnel go by the main table, nothing leaves once the TUN is gone, `direct` sends it by
    /// the main table, and `remove` leaves nothing behind. Applying twice adds nothing.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn routes_follow_the_mark() {
        crate::testing::in_own_namespace("exit_use::tests::routes_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by routes_follow_the_mark, in a namespace of its own"]
    async fn routes_in_this_namespace() {
        use std::process::Command;
        if !crate::testing::own_process() {
            return;
        }
        let ip = |args: &str| {
            let ok = Command::new("ip")
                .args(args.split(' '))
                .status()
                .unwrap()
                .success();
            assert!(ok, "ip {args}");
        };
        // Where a packet to `to` would go, with `mark` or none: the device, or "unreachable".
        let via = |to: &str, mark: u32| {
            let family = if to.contains(':') { "-6" } else { "-4" };
            let out = Command::new("ip")
                .args([family, "route", "get", to, "mark", &mark.to_string()])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            match text.split_whitespace().skip_while(|w| *w != "dev").nth(1) {
                Some(dev) if !text.starts_with("unreachable") => dev.to_owned(),
                _ => "unreachable".to_owned(),
            }
        };
        // veth, as the other namespace tests: not every kernel has dummy links.
        ip("link add up0 type veth peer name up1");
        ip("link set up1 up");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("route add default via 198.18.5.1 dev up0");
        ip("-6 addr add 2001:db8:5::2/64 dev up0 nodad");
        ip("-6 route add default via 2001:db8:5::1 dev up0");
        ip("link add tl52 type veth peer name tl52p");
        ip("link set tl52p up");
        ip("link set tl52 up");
        ip("addr add 100.64.0.5/32 dev tl52");
        ip("-6 addr add fd7a:115c:a1e0::5/128 dev tl52 nodad");

        // Where nothing was ever set up, as the package's prerm finds most machines.
        remove(52).await.unwrap();
        assert!(!in_place(52).await.unwrap());

        apply("tl52", 52, false, &[]).await.unwrap();
        let rules_once = Command::new("ip")
            .args(["-j", "rule", "show"])
            .output()
            .unwrap()
            .stdout;
        apply("tl52", 52, false, &[]).await.unwrap();
        let rules_twice = Command::new("ip")
            .args(["-j", "rule", "show"])
            .output()
            .unwrap()
            .stdout;
        assert_eq!(rules_once, rules_twice, "applied twice");
        assert_eq!(via("192.0.2.9", 0), "tl52");
        assert_eq!(via("2001:db8:99::9", 0), "tl52");
        assert_eq!(via("192.0.2.9", MARK), "up0");
        assert_eq!(via("2001:db8:99::9", MARK | 0x1), "up0");
        assert_eq!(via("169.254.169.254", 0), "up0");
        assert_eq!(via("198.18.5.1", 0), "tl52", "the LAN without allow_lan");
        apply("tl52", 52, false, &["198.18.5.0/24".parse().unwrap()])
            .await
            .unwrap();
        assert_eq!(via("198.18.5.1", 0), "up0", "the LAN with allow_lan");
        assert!(in_place(52).await.unwrap());

        // The TUN gone, as at a stop: nothing leaves.
        ip("link del tl52");
        assert_eq!(via("192.0.2.9", 0), "unreachable");
        assert_eq!(via("2001:db8:99::9", 0), "unreachable");
        assert_eq!(via("192.0.2.9", MARK), "up0");
        // `direct` while the exit node is gone: by the main table.
        apply("tl52", 52, true, &[]).await.unwrap();
        assert_eq!(via("192.0.2.9", 0), "up0");

        remove(52).await.unwrap();
        assert!(!in_place(52).await.unwrap());
        let left = Command::new("ip")
            .args(["-4", "route", "show", "table", "52"])
            .output()
            .unwrap();
        assert!(
            left.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&left.stdout)
        );
        let left = Command::new("ip")
            .args(["-6", "route", "show", "table", "52"])
            .output()
            .unwrap();
        assert!(
            left.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&left.stdout)
        );
        assert_eq!(via("192.0.2.9", 0), "up0");
    }

    /// The marks in real traffic (ADR 0002), with a client namespace routed through this one and
    /// the exit node gone under `block` while the node runs: what it sends on, not to this machine, gets no mark and
    /// goes nowhere, never out of the uplink; a connection to this machine itself is marked, so
    /// that its answers go out by the main table. Bits of the mark that others use are kept, in
    /// the packet's mark and the connection's.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn only_connections_to_this_machine_are_marked() {
        crate::testing::in_own_namespace("exit_use::tests::marks_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by only_connections_to_this_machine_are_marked, in a namespace of its own"]
    async fn marks_in_this_namespace() {
        use std::process::Command;
        if !crate::testing::own_process() {
            return;
        }
        let run = |program: &str, args: &str| {
            let out = Command::new(program)
                .args(args.split(' '))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{program} {args}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let ip = |args: &str| {
            run("ip", args);
        };
        ip("link add up0 type veth peer name up1");
        ip("link set up1 up");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("route add default via 198.18.5.1 dev up0");
        // Named namespaces are the machine's: one left by a run that failed goes first.
        let _ = Command::new("ip").args(["netns", "del", "tlc"]).status();
        ip("netns add tlc");
        ip("link add c0 type veth peer name c1 netns tlc");
        ip("link set c0 up");
        ip("addr add 198.19.1.1/24 dev c0");
        ip("-n tlc link set c1 up");
        ip("-n tlc addr add 198.19.1.2/24 dev c1");
        ip("-n tlc route add default via 198.19.1.1");
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        ip("link add tl52 type veth peer name tl52p");
        ip("link set tl52p up");
        ip("link set tl52 up");
        // The exit node gone while the node runs: the TUN stays, and drops what it gets.
        apply("tl52", 52, false, &[]).await.unwrap();
        mark_connections("tl52").await.unwrap();

        // Others' bits, set before ours (a packet's 0x1, a connection's 0x2), and counters after.
        crate::firewall::nft(&format!(
            "table inet tltest {{\n\
             \tcounter leaked {{}}\n\
             \tcounter kept {{}}\n\
             \tchain before {{\n\
             \t\ttype filter hook prerouting priority mangle - 1; policy accept;\n\
             \t\tiifname \"c0\" meta mark set meta mark or 0x1 ct mark set ct mark or 0x2\n\
             \t}}\n\
             \tchain after {{\n\
             \t\ttype filter hook prerouting priority mangle + 1; policy accept;\n\
             \t\tiifname \"c0\" tcp flags syn meta mark {:#x} ct mark {:#x} counter name kept\n\
             \t}}\n\
             \tchain out {{\n\
             \t\ttype filter hook postrouting priority 0; policy accept;\n\
             \t\toifname \"up0\" ip daddr 192.0.2.9 counter name leaked\n\
             \t}}\n\
             }}\n",
            MARK | 0x1,
            MARK | 0x2,
        ))
        .await
        .unwrap();
        let count = |name: &str| -> u64 {
            let listed = run("nft", &format!("list counter inet tltest {name}"));
            let words: Vec<&str> = listed.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "packets").unwrap();
            words[at + 1].parse().unwrap()
        };
        let client = |script: &str| {
            Command::new("ip")
                .args(["netns", "exec", "tlc", "timeout", "5", "bash", "-c", script])
                .status()
                .unwrap()
                .success()
        };

        // Sent on through this machine: no mark, so by the exit node's table, which has nothing.
        for _ in 0..3 {
            let _ = client("echo x >/dev/udp/192.0.2.9/9");
        }
        assert_eq!(count("leaked"), 0, "forwarded traffic left by the uplink");

        // To this machine: without the mark its answers, to an address only the main table
        // knows, would go nowhere.
        let listener = std::net::TcpListener::bind("198.19.1.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepting = std::thread::spawn(move || listener.accept().map(|_| ()));
        assert!(
            client(&format!(
                "exec 3<>/dev/tcp/198.19.1.1/{port} && echo hi >&3"
            )),
            "a connection to this machine"
        );
        accepting.join().unwrap().unwrap();
        assert_eq!(count("kept"), 1, "the mark with others' bits kept");

        unmark_connections().await.unwrap();
        remove(52).await.unwrap();
        ip("netns del tlc");
    }

    /// What `ip -j` lists reads back as what was written, so that nothing is added twice and
    /// only what isn't wanted is taken away.
    #[test]
    fn ip_s_lists_read_back() {
        let rules = parse_rules(
            r#"[{"priority":0,"src":"all","table":"local"},
                {"priority":5210,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"main"},
                {"priority":5250,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","action":"unreachable"},
                {"priority":5270,"src":"all","table":"52"}]"#,
        )
        .unwrap();
        let ours = super::rules(52);
        assert!(rules.contains(&ours[0]) && rules.contains(&ours[2]) && rules.contains(&ours[3]));
        assert!(!rules.contains(&ours[1]));
        let json = r#"[{"type":"unreachable","dst":"default","metric":4000000000,"flags":[]},
            {"dst":"default","dev":"tl0","metric":0,"flags":[]},
            {"type":"throw","dst":"169.254.0.0/16","flags":[]},
            {"type":"throw","dst":"255.255.255.255","flags":[]}]"#;
        let routes = parse_routes(json, false).unwrap();
        let want = wanted("tl0", false, &[]);
        for route in &routes {
            assert!(want.contains(route), "{route:?}");
        }
        assert_eq!(routes.len(), 4);
        // An empty table, as old and new versions of `ip` list it.
        assert!(parse_routes("", true).unwrap().is_empty());
        assert!(parse_routes("[]\n", true).unwrap().is_empty());
        let v6 = parse_routes(r#"[{"dst":"default","dev":"tl0","metric":0}]"#, true).unwrap();
        assert_eq!(v6.first().unwrap().dst, "::/0".parse::<IpNet>().unwrap());
    }
}
