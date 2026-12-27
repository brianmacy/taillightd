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

/// The metric of the default into the drop link, behind the TUN's: when the TUN goes, at a stop
/// or a crash, its routes go with it and this one stays.
const DROP_METRIC: u32 = 4_000_000_000;
/// The metric of the `unreachable` default, behind the drop link's: for when that route is
/// skipped (a host with `ignore_routes_with_linkdown`, as the drop link has no carrier) or gone
/// with its link, so that the lookup never goes on to the main table.
const UNREACHABLE_METRIC: u32 = 4_200_000_000;

/// A TUN device of our own that no program reads, and so the kernel drops what it gets (ADR 0002,
/// 5): behind the TUN's default, what isn't routed again by its mark goes there and nowhere else.
/// Unlike `unreachable`, the first lookup of a reply to a connection from another interface finds
/// a route, so that the output chain sees it, gives it its connection's mark and routes it out
/// again, also while the TUN is gone.
pub const DROP_LINK: &str = "taillight-drop";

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
    /// Into the drop link: behind the TUN's default.
    Drop(String),
    /// Nowhere: behind both.
    Unreachable,
    /// Back to the rules after this table: to the main table.
    Throw,
}

/// The routes that the table is to have: the defaults into the TUN with the drop link (`drop`, if
/// there is one) and `unreachable` behind them, unless the host's traffic is to leave directly now (`when_gone:
/// direct` while the exit node is gone); and the throws, for what never enters the tunnel and for
/// the LANs in `lan`.
pub fn wanted(tun: &str, drop: Option<&str>, direct: bool, lan: &[IpNet]) -> BTreeSet<Route> {
    let mut routes = BTreeSet::new();
    if !direct {
        for dst in ["0.0.0.0/0", "::/0"] {
            let dst: IpNet = dst.parse().expect("a valid prefix");
            routes.insert(Route {
                kind: Kind::Tun(tun.to_owned()),
                dst,
            });
            if let Some(drop) = drop {
                routes.insert(Route {
                    kind: Kind::Drop(drop.to_owned()),
                    dst,
                });
            }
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
        Kind::Drop(link) => args.extend([
            dst,
            "dev".into(),
            link.clone(),
            "metric".into(),
            DROP_METRIC.to_string(),
        ]),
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
        #[serde(default)]
        metric: Option<u32>,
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
            kind(route.kind.as_deref(), route.dev, route.metric).map(|kind| Route { kind, dst })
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

fn kind(kind: Option<&str>, dev: Option<String>, metric: Option<u32>) -> Option<Kind> {
    match (kind, dev) {
        (Some("unreachable"), _) => Some(Kind::Unreachable),
        (Some("throw"), _) => Some(Kind::Throw),
        (None | Some("unicast"), Some(dev)) if metric == Some(DROP_METRIC) => Some(Kind::Drop(dev)),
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

    use super::{DROP_LINK, Route, adding, parse_routes, parse_rules, rules, wanted};
    use crate::host::{ip, ip_output};

    /// Puts the rules and the table in place for the TUN `tun`, without a gap; `direct` and
    /// `lan` as [`wanted`] has them. Routes in the table that aren't wanted any more are taken
    /// away last.
    pub async fn apply(tun: &str, table: u32, direct: bool, lan: &[IpNet]) -> anyhow::Result<()> {
        let drop = match direct {
            true => None,
            false => drop_link().await?,
        };
        let want = wanted(tun, drop, direct, lan);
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
        crate::tun::remove_persistent(DROP_LINK).context("taking the drop link away")?;
        Ok(())
    }

    /// The drop link, made and up if it isn't. `None` where it can't be made: `unreachable` alone
    /// stands behind the TUN then, and connections from elsewhere are not answered while
    /// taillightd is stopped, which is said once.
    async fn drop_link() -> anyhow::Result<Option<&'static str>> {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let fresh = !crate::tun::has_link(DROP_LINK);
        if let Err(e) = crate::tun::make_persistent(DROP_LINK) {
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "no drop link: connections from other interfaces are not answered while taillightd is stopped"
                );
            }
            return Ok(None);
        }
        // No IPv6 address of its own, a link-local either, so nothing is sent from it; and its
        // routes used though it has no carrier, wherever the kernel takes that per device (the
        // `unreachable` behind it holds where it doesn't).
        let mut settings = vec![("ipv4", "ignore_routes_with_linkdown", "0")];
        if std::path::Path::new("/proc/sys/net/ipv6/conf").exists() {
            settings.push(("ipv6", "ignore_routes_with_linkdown", "0"));
            if fresh {
                settings.push(("ipv6", "addr_gen_mode", "1"));
            }
        }
        for (family, name, value) in settings {
            let path = format!("/proc/sys/net/{family}/conf/{DROP_LINK}/{name}");
            std::fs::write(&path, value).with_context(|| format!("writing {path}"))?;
        }
        crate::tun::set_up(DROP_LINK)?;
        Ok(Some(DROP_LINK))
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
        // The metric tells the TUN's default from the one behind it, which share the prefix.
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

/// The interfaces with a route in the main table whose reverse-path check is strict: the larger
/// of `all`'s `rp_filter` and their own is 1. Their neighbours' ARP requests are checked without a
/// mark, find table 52's way into the tunnel and go unanswered (ADR 0002, 5), so machines on those
/// networks may not reach this one while it uses an exit node. `conf` is `/proc/sys/net/ipv4/conf`
/// and `routes` `/proc/net/route` as read; `ours` the interfaces of taillightd's own.
pub fn strict_rp_filter(conf: &std::path::Path, routes: &str, ours: &[&str]) -> Vec<String> {
    let value = |dev: &str| -> u8 {
        std::fs::read_to_string(conf.join(dev).join("rp_filter"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0)
    };
    let all = value("all");
    let devs: BTreeSet<&str> = routes
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .filter(|dev| *dev != "lo" && !ours.contains(dev))
        .collect();
    devs.into_iter()
        .filter(|dev| all.max(value(dev)) == 1)
        .map(str::to_owned)
        .collect()
}

/// What `status` and the log say of [`strict_rp_filter`]'s interfaces.
pub fn strict_rp_filter_text(devs: &[String]) -> String {
    let sysctls: Vec<String> = devs
        .iter()
        .map(|dev| format!("`sysctl -w net.ipv4.conf.{dev}.rp_filter=2`"))
        .collect();
    format!(
        "machines on the same network as {} may not reach this one while it uses the exit node, as the reverse-path check is strict there; {} lets them",
        devs.join(", "),
        sysctls.join(" and ")
    )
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
/// again by it. New connections of marked sockets keep the mark the same way. What is left to go
/// into the drop link is refused, so that the host's programs learn at once that it goes nowhere;
/// the link drops it all the same, without this table too. Refused by the mark, not only by the
/// link: a `type route` chain's new route doesn't change the output interface that the later chains
/// of the hook see, so a marked answer that `leaving` sent another way still shows the drop link.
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
         \tchain refusing {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\toifname \"{DROP_LINK}\" meta mark and {MASK:#x} != {MARK:#x} meta l4proto tcp reject with tcp reset\n\
         \t\toifname \"{DROP_LINK}\" meta mark and {MASK:#x} != {MARK:#x} reject with icmpx admin-prohibited\n\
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

    /// The table has the TUN's defaults with the drop link behind, or `unreachable` without one,
    /// and the throws; with `direct` only the throws, so that the host's traffic goes by the main
    /// table.
    #[test]
    fn the_table_is_go_s_with_more_kept_off() {
        let lan = [net("192.168.7.9/24")];
        let all = wanted("tl0", Some(DROP_LINK), false, &lan);
        assert!(all.contains(&Route {
            kind: Kind::Tun("tl0".into()),
            dst: net("0.0.0.0/0")
        }));
        assert!(all.contains(&Route {
            kind: Kind::Drop(DROP_LINK.into()),
            dst: net("::/0")
        }));
        assert!(all.contains(&Route {
            kind: Kind::Unreachable,
            dst: net("::/0")
        }));
        let without = wanted("tl0", None, false, &lan);
        assert!(without.contains(&Route {
            kind: Kind::Unreachable,
            dst: net("::/0")
        }));
        assert_eq!(without.len() + 2, all.len());
        for dst in NEVER_TUNNELED.iter().copied().chain(["192.168.7.0/24"]) {
            assert!(
                all.contains(&Route {
                    kind: Kind::Throw,
                    dst: net(dst)
                }),
                "{dst}"
            );
        }
        assert_eq!(all.len(), 6 + NEVER_TUNNELED.len() + 1);
        let direct = wanted("tl0", Some(DROP_LINK), true, &[]);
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
                "4200000000",
                "table",
                "52"
            ]
        );
        assert_eq!(
            adding(
                &Route {
                    kind: Kind::Drop(DROP_LINK.into()),
                    dst: net("0.0.0.0/0")
                },
                52
            ),
            [
                "-4",
                "route",
                "replace",
                "0.0.0.0/0",
                "dev",
                DROP_LINK,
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

        // The TUN gone, as at a stop: nothing leaves, into the drop link, or with that gone too,
        // nowhere.
        ip("link del tl52");
        let drop = crate::exit_use::DROP_LINK;
        assert_eq!(via("192.0.2.9", 0), drop);
        assert_eq!(via("2001:db8:99::9", 0), drop);
        assert_eq!(via("192.0.2.9", MARK), "up0");
        ip(&format!("link del {drop}"));
        assert_eq!(via("192.0.2.9", 0), "unreachable");
        assert_eq!(via("2001:db8:99::9", 0), "unreachable");
        assert_eq!(via("192.0.2.9", MARK), "up0");
        // `direct` while the exit node is gone: by the main table.
        apply("tl52", 52, true, &[]).await.unwrap();
        assert_eq!(via("192.0.2.9", 0), "up0");

        remove(52).await.unwrap();
        assert!(!in_place(52).await.unwrap());
        assert!(!crate::tun::has_link(drop), "the drop link taken away");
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

    /// The marks and the drop link in real traffic (ADR 0002, 4 and 5). A client namespace is
    /// routed through this one; the uplink leads into a namespace of its own, which counts what
    /// arrives there for the internet, out of reach of this one's `nft flush ruleset`. The TUN is
    /// a real one, held by a child that is killed with SIGKILL, as the daemon may be. Under
    /// `block`, with the daemon there and after it is killed:
    /// - forwarded traffic gets no mark and never leaves by the uplink, nor does the host's own,
    ///   also once nftables is flushed; a marked socket's does, so that the count is seen to work;
    /// - connections from another interface to this machine itself are marked, keep the others'
    ///   bits of the marks, and are answered with the right source address through a strict
    ///   reverse-path check: a TCP connection made before the kill goes on, new ones are
    ///   answered, and so are datagrams to a server bound to its address, IPv4 and IPv6;
    /// - what isn't routed again goes into the drop link, a TUN device without carrier, IPv6 too,
    ///   and is dropped there; with `ignore_routes_with_linkdown` on `all`, and with the drop
    ///   link deleted, `unreachable` behind it still lets nothing out, and a wildcard server's
    ///   answers never take the uplink;
    /// - `remove`, as `exit-node off` and the package's removal do, takes the drop link away.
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
        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, UdpSocket};
        use std::process::{Command, Stdio};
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
        let sysctl = |path: &str, value: &str| {
            std::fs::write(format!("/proc/sys/net/{path}"), value).unwrap();
        };
        // Named namespaces are the machine's: those left by a run that failed go first.
        for ns in ["tlc", "tlup"] {
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
            ip(&format!("netns add {ns}"));
        }
        // The uplink, and behind it the internet's router, which counts what comes for it.
        ip("link add up0 type veth peer name up1 netns tlup");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("-6 addr add 2001:db8:5::2/64 dev up0 nodad");
        ip("-n tlup link set up1 up");
        ip("-n tlup addr add 198.18.5.1/24 dev up1");
        ip("-n tlup -6 addr add 2001:db8:5::1/64 dev up1 nodad");
        ip("route add default via 198.18.5.1 dev up0");
        ip("-6 route add default via 2001:db8:5::1 dev up0");
        run("ip", "netns exec tlup nft add table inet count");
        run("ip", "netns exec tlup nft add counter inet count leaked");
        run(
            "ip",
            "netns exec tlup nft add chain inet count in { type filter hook prerouting priority -300 ; }",
        );
        run(
            "ip",
            "netns exec tlup nft add rule inet count in ip daddr 192.0.2.9 counter name leaked",
        );
        run(
            "ip",
            "netns exec tlup nft add rule inet count in ip6 daddr 2001:db8:99::9 counter name leaked",
        );
        // Answers to the client that would take the uplink: never.
        run("ip", "netns exec tlup nft add counter inet count astray");
        run(
            "ip",
            "netns exec tlup nft add rule inet count in ip daddr 198.19.1.0/24 counter name astray",
        );
        run(
            "ip",
            "netns exec tlup nft add rule inet count in ip6 daddr fd00:19::/64 counter name astray",
        );
        let counted = |name: &str| -> u64 {
            let listed = run(
                "ip",
                &format!("netns exec tlup nft list counter inet count {name}"),
            );
            let words: Vec<&str> = listed.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "packets").unwrap();
            words[at + 1].parse().unwrap()
        };
        // The client, on another interface.
        ip("link add c0 type veth peer name c1 netns tlc");
        ip("link set c0 up");
        ip("addr add 198.19.1.1/24 dev c0");
        ip("-6 addr add fd00:19::1/64 dev c0 nodad");
        ip("-n tlc link set c1 up");
        ip("-n tlc addr add 198.19.1.2/24 dev c1");
        ip("-n tlc -6 addr add fd00:19::2/64 dev c1 nodad");
        ip("-n tlc route add default via 198.19.1.1");
        ip("-n tlc -6 route add default via fd00:19::1");
        // Each side's neighbour entry for the other, fixed: under a strict reverse-path check the
        // host doesn't answer its neighbours' ARP requests while it uses an exit node (ADR 0002,
        // 5), which `status` says. What is tested here is the IP path.
        let host_mac = std::fs::read_to_string("/sys/class/net/c0/address").unwrap();
        let client_mac = run("ip", "netns exec tlc cat /sys/class/net/c1/address");
        let (host_mac, client_mac) = (host_mac.trim(), client_mac.trim());
        ip(&format!(
            "neigh replace 198.19.1.2 lladdr {client_mac} dev c0 nud permanent"
        ));
        ip(&format!(
            "-n tlc neigh replace 198.19.1.1 lladdr {host_mac} dev c1 nud permanent"
        ));
        sysctl("ipv4/ip_forward", "1");
        sysctl("ipv6/conf/all/forwarding", "1");
        // A strict reverse-path check where the client's packets come in.
        sysctl("ipv4/conf/all/rp_filter", "1");
        sysctl("ipv4/conf/c0/rp_filter", "1");
        // Found as `status` finds it, from this namespace's /proc: strict with 1, not with 2.
        let strict = || {
            let routes = std::fs::read_to_string("/proc/net/route").unwrap();
            let conf = std::path::Path::new("/proc/sys/net/ipv4/conf");
            strict_rp_filter(conf, &routes, &["tl52", DROP_LINK])
        };
        assert!(strict().contains(&"c0".to_owned()), "{:?}", strict());
        sysctl("ipv4/conf/all/rp_filter", "2");
        sysctl("ipv4/conf/c0/rp_filter", "2");
        assert!(!strict().contains(&"c0".to_owned()), "{:?}", strict());
        sysctl("ipv4/conf/all/rp_filter", "1");
        sysctl("ipv4/conf/c0/rp_filter", "1");

        // The TUN, held by a child as the daemon holds it, and nobody reading it.
        // Killed and waited for when the test ends, whether it passes or not.
        struct Holder(std::process::Child);
        impl Drop for Holder {
            fn drop(&mut self) {
                _ = self.0.kill();
                _ = self.0.wait();
            }
        }
        let mut holder = Holder(
            Command::new("python3")
                .args(["-c", "import fcntl, os, struct, sys, time\nf = os.open('/dev/net/tun', os.O_RDWR)\nfcntl.ioctl(f, 0x400454ca, struct.pack('16sH', b'tl52', 0x1001))\nprint('held', flush=True)\ntime.sleep(600)"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut said = String::new();
        BufReader::new(holder.0.stdout.take().unwrap())
            .read_line(&mut said)
            .unwrap();
        assert_eq!(said, "held\n");
        ip("link set tl52 up");
        ip("addr add 100.64.0.5/32 dev tl52");
        apply("tl52", 52, false, &[]).await.unwrap();
        loosen("tl52").unwrap();
        mark_connections("tl52").await.unwrap();
        // A TUN device of its own, and without a reader it has no carrier.
        let link = run("ip", &format!("-d link show dev {DROP_LINK}"));
        assert!(link.contains("tun type tun"), "{link}");
        assert!(link.contains("NO-CARRIER"), "{link}");
        // Where a packet to `to` would go without a mark: a device, or "unreachable".
        let via = |to: &str| {
            let family = if to.contains(':') { "-6" } else { "-4" };
            let out = Command::new("ip")
                .args([family, "route", "get", to])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            match text.split_whitespace().skip_while(|w| *w != "dev").nth(1) {
                Some(dev) if !text.starts_with("unreachable") => dev.to_owned(),
                _ => "unreachable".to_owned(),
            }
        };
        let dropped = || -> u64 {
            let path = format!("/sys/class/net/{DROP_LINK}/statistics/tx_dropped");
            std::fs::read_to_string(path)
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };

        // Others' bits, set before ours (a packet's 0x1, a connection's 0x2), and a count after.
        crate::firewall::nft(&format!(
            "table inet tltest {{\n\
             \tcounter kept {{}}\n\
             \tchain before {{\n\
             \t\ttype filter hook prerouting priority mangle - 1; policy accept;\n\
             \t\tiifname \"c0\" meta mark set meta mark or 0x1 ct mark set ct mark or 0x2\n\
             \t}}\n\
             \tchain after {{\n\
             \t\ttype filter hook prerouting priority mangle + 1; policy accept;\n\
             \t\tiifname \"c0\" tcp flags syn meta mark {:#x} ct mark {:#x} counter name kept\n\
             \t}}\n\
             }}\n",
            MARK | 0x1,
            MARK | 0x2,
        ))
        .await
        .unwrap();
        let kept = || -> u64 {
            let listed = run("nft", "list counter inet tltest kept");
            let words: Vec<&str> = listed.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "packets").unwrap();
            words[at + 1].parse().unwrap()
        };

        // This machine's servers: TCP and UDP on its addresses on the client's side, echoing; UDP
        // on the wildcard address too, which answers from whatever address the kernel picks.
        let echo_tcp = |at: &str| {
            let listener = TcpListener::bind(at).unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    std::thread::spawn(move || {
                        let mut out = stream.try_clone().unwrap();
                        for line in BufReader::new(stream).lines().map_while(Result::ok) {
                            if writeln!(out, "{line}").is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            port
        };
        let echo_udp = |at: &str| {
            let socket = UdpSocket::bind(at).unwrap();
            let port = socket.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = socket.recv_from(&mut buf) {
                    let _ = socket.send_to(&buf[..n], from);
                }
            });
            port
        };
        let tcp4 = echo_tcp("198.19.1.1:0");
        let tcp6 = echo_tcp("[fd00:19::1]:0");
        let udp4 = echo_udp("198.19.1.1:0");
        let udp6 = echo_udp("[fd00:19::1]:0");
        let wild4 = echo_udp("0.0.0.0:0");

        // The client's side: a connection that stays, and single tries.
        const CLIENT: &str = "import socket, sys\n\
            what, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])\n\
            fam = socket.AF_INET6 if ':' in host else socket.AF_INET\n\
            if what == 'udp':\n\
            \x20   s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(2)\n\
            \x20   s.sendto(b'u', (host, port))\n\
            \x20   try:\n\
            \x20       data, src = s.recvfrom(64); print('answered', src[0])\n\
            \x20   except socket.timeout:\n\
            \x20       print('no answer')\n\
            elif what == 'send':\n\
            \x20   s = socket.socket(fam, socket.SOCK_DGRAM)\n\
            \x20   for _ in range(3): s.sendto(b'x', (host, port))\n\
            \x20   print('sent')\n\
            else:\n\
            \x20   s = socket.create_connection((host, port), timeout=3)\n\
            \x20   f = s.makefile('rw')\n\
            \x20   f.write('a\\n'); f.flush(); assert f.readline() == 'a\\n'\n\
            \x20   if what == 'keep':\n\
            \x20       print('open', flush=True); sys.stdin.readline()\n\
            \x20       f.write('b\\n'); f.flush(); assert f.readline() == 'b\\n'\n\
            \x20   print('answered')\n";
        let client = |args: &[&str]| -> String {
            let out = Command::new("ip")
                .args([
                    "netns", "exec", "tlc", "timeout", "8", "python3", "-c", CLIENT,
                ])
                .args(args)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
                + &String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .replace('\n', " ")
        };
        let keep = |host: &str, port: u16| {
            let mut child = Command::new("ip")
                .args([
                    "netns", "exec", "tlc", "timeout", "20", "python3", "-c", CLIENT,
                ])
                .args(["keep", host, &port.to_string()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut said = String::new();
            BufReader::new(child.stdout.as_mut().unwrap())
                .read_line(&mut said)
                .unwrap();
            assert_eq!(said, "open\n", "a connection to {host}");
            child
        };
        // From this machine, unmarked and marked.
        let host_sends = |mark: u32| {
            for to in ["192.0.2.9:9", "[2001:db8:99::9]:9"] {
                let any = if to.starts_with('[') {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let socket = UdpSocket::bind(any).unwrap();
                if mark != 0 {
                    let size = std::mem::size_of_val(&mark) as libc::socklen_t;
                    // SAFETY: setsockopt reads `size` bytes from `mark`, which outlives the call.
                    let rc = unsafe {
                        libc::setsockopt(
                            std::os::fd::AsRawFd::as_raw_fd(&socket),
                            libc::SOL_SOCKET,
                            libc::SO_MARK,
                            std::ptr::from_ref(&mark).cast(),
                            size,
                        )
                    };
                    assert_eq!(rc, 0);
                }
                // Refused at once by the courtesy rule, or dropped: either way, not out.
                let _ = socket.send_to(b"x", to);
            }
        };
        let settle = || std::thread::sleep(std::time::Duration::from_millis(300));
        let nothing_leaves = |when: &str| {
            let before = counted("leaked");
            host_sends(0);
            for to in ["192.0.2.9", "2001:db8:99::9"] {
                client(&["send", to, "9"]);
            }
            settle();
            assert_eq!(counted("leaked"), before, "left by the uplink {when}");
        };

        // The daemon there, the exit node gone: what the TUN gets goes nowhere.
        nothing_leaves("with the TUN there");
        assert_eq!(
            client(&["tcp", "198.19.1.1", &tcp4.to_string()]),
            "answered"
        );
        assert_eq!(kept(), 1, "the marks with others' bits kept");
        let kept4 = keep("198.19.1.1", tcp4);
        let kept6 = keep("fd00:19::1", tcp6);

        // The daemon killed: its TUN goes with it, and the drop link stands behind.
        holder.0.kill().unwrap();
        holder.0.wait().unwrap();
        settle();
        assert!(
            Command::new("ip")
                .args(["link", "show", "dev", "tl52"])
                .output()
                .unwrap()
                .stdout
                .is_empty(),
            "the TUN goes with its holder"
        );
        for (mut child, which) in [(kept4, "IPv4"), (kept6, "IPv6")] {
            writeln!(child.stdin.as_mut().unwrap(), "go").unwrap();
            let out = child.wait_with_output().unwrap();
            let out = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                out.trim(),
                "answered",
                "the {which} connection made before goes on"
            );
        }
        for (host, port) in [("198.19.1.1", tcp4), ("fd00:19::1", tcp6)] {
            assert_eq!(
                client(&["tcp", host, &port.to_string()]),
                "answered",
                "a new connection to {host}"
            );
        }
        assert_eq!(
            client(&["udp", "198.19.1.1", &udp4.to_string()]),
            "answered 198.19.1.1"
        );
        assert_eq!(
            client(&["udp", "fd00:19::1", &udp6.to_string()]),
            "answered fd00:19::1"
        );
        // Not asserted: whether a server on the wildcard address is answered depends on the
        // source address the kernel picks for its reply (ADR 0002, 5); that the answer doesn't go
        // out by the uplink is, at the end.
        println!(
            "wildcard UDP server: {}",
            client(&["udp", "198.19.1.1", &wild4.to_string()])
        );
        nothing_leaves("with the TUN gone");
        // Into the drop link, IPv6 too though it has no carrier, and the kernel drops it there.
        for to in ["192.0.2.9", "2001:db8:99::9"] {
            assert_eq!(via(to), DROP_LINK, "{to} with the TUN gone");
            let before = dropped();
            client(&["send", to, "9"]);
            settle();
            // Whether the kernel counts them at the device or at its qdisc: informative only.
            // That nothing arrives anywhere is asserted by `nothing_leaves`.
            let qdisc = Command::new("tc")
                .args(["-s", "qdisc", "show", "dev", DROP_LINK])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).replace('\n', " "))
                .unwrap_or_default();
            println!(
                "forwarded to {to}: tx_dropped +{}; {qdisc}",
                dropped() - before
            );
        }
        // A host that skips routes without carrier: the drop link's are kept where the kernel
        // takes the setting per device, and `unreachable` holds where it doesn't.
        for family in ["ipv4", "ipv6"] {
            sysctl(
                &format!("{family}/conf/all/ignore_routes_with_linkdown"),
                "1",
            );
        }
        nothing_leaves("with ignore_routes_with_linkdown on all");
        println!(
            "with ignore_routes_with_linkdown=1 on all: {} and {}",
            via("192.0.2.9"),
            via("2001:db8:99::9")
        );
        for family in ["ipv4", "ipv6"] {
            sysctl(
                &format!("{family}/conf/all/ignore_routes_with_linkdown"),
                "0",
            );
        }
        // A marked socket's datagrams do leave, so that the count is seen to count.
        let before = counted("leaked");
        host_sends(MARK);
        settle();
        assert_eq!(
            counted("leaked"),
            before + 2,
            "marked datagrams by the uplink"
        );
        // Without any nftables: nothing is routed again, all goes into the drop link.
        run("nft", "flush ruleset");
        nothing_leaves("with nftables flushed");
        // The drop link deleted while stopped: its routes go with it, and `unreachable` stays.
        ip(&format!("link del {DROP_LINK}"));
        for to in ["192.0.2.9", "2001:db8:99::9"] {
            assert_eq!(via(to), "unreachable", "{to} with the drop link gone");
        }
        nothing_leaves("with the drop link deleted");
        assert_eq!(counted("astray"), 0, "answers to the client by the uplink");

        // `exit-node off`, and a start after it: the drop link goes, and comes back.
        remove(52).await.unwrap();
        assert!(
            !run("ip", "link show").contains(DROP_LINK),
            "the drop link after remove"
        );
        assert!(!in_place(52).await.unwrap());
        ip("link add tl52 type veth peer name tl52p");
        ip("link set tl52p up");
        ip("link set tl52 up");
        apply("tl52", 52, false, &[]).await.unwrap();
        assert!(
            run("ip", "link show").contains(DROP_LINK),
            "the drop link after a start"
        );
        remove(52).await.unwrap();
        assert!(!run("ip", "link show").contains(DROP_LINK));
        for ns in ["tlc", "tlup"] {
            ip(&format!("netns del {ns}"));
        }
    }

    /// What `ip -j` lists reads back as what was written, so that nothing is added twice and
    /// only what isn't wanted is taken away.
    /// rp_filter as the kernel takes it: the larger of `all`'s and the interface's, so strict (1)
    /// where either is 1 and neither 2; loose (2) and off (0) are left alone, and so are the
    /// interfaces without a route and taillightd's own.
    #[test]
    fn strict_reverse_path_checks_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let set = |dev: &str, value: &str| {
            std::fs::create_dir_all(dir.path().join(dev)).unwrap();
            std::fs::write(dir.path().join(dev).join("rp_filter"), format!("{value}\n")).unwrap();
        };
        let routes = "Iface\tDestination\tGateway\tFlags\n\
            eth0\t00000000\t0101A8C0\t0003\n\
            eth0\t0001A8C0\t00000000\t0001\n\
            eth1\t000A0A0A\t00000000\t0001\n\
            tl0\t00004064\t00000000\t0001\n\
            lo\t0000007F\t00000000\t0001\n";
        for dev in ["eth0", "eth1", "eth2", "tl0", "lo"] {
            set(dev, "1");
        }
        set("all", "0");
        let strict = |routes: &str| strict_rp_filter(dir.path(), routes, &["tl0"]);
        assert_eq!(strict(routes), ["eth0", "eth1"]);
        set("eth1", "2");
        assert_eq!(strict(routes), ["eth0"]);
        set("eth0", "0");
        set("all", "1");
        assert_eq!(strict(routes), ["eth0"], "all's 1 with the interface's 0");
        set("eth0", "2");
        assert!(strict(routes).is_empty(), "2 on each, with all's 1");
        assert!(strict("Iface\tDestination\n").is_empty());
        let text = strict_rp_filter_text(&["eth0".into(), "eth1".into()]);
        assert!(text.contains("same network as eth0, eth1"), "{text}");
        assert!(text.contains("`sysctl -w net.ipv4.conf.eth0.rp_filter=2` and `sysctl -w net.ipv4.conf.eth1.rp_filter=2`"), "{text}");
    }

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
        let json = r#"[{"type":"unreachable","dst":"default","metric":4200000000,"flags":[]},
            {"dst":"default","dev":"tl0","metric":0,"flags":[]},
            {"type":"throw","dst":"169.254.0.0/16","flags":[]},
            {"type":"throw","dst":"255.255.255.255","flags":[]}]"#;
        let routes = parse_routes(json, false).unwrap();
        let want = wanted("tl0", None, false, &[]);
        for route in &routes {
            assert!(want.contains(route), "{route:?}");
        }
        assert_eq!(routes.len(), 4);
        let json = r#"[{"dst":"default","dev":"taillight-drop","metric":4000000000,"flags":["linkdown"]},
            {"dst":"default","dev":"tl0","metric":0,"flags":[]}]"#;
        let routes = parse_routes(json, false).unwrap();
        let want = wanted("tl0", Some(DROP_LINK), false, &[]);
        assert_eq!(routes.len(), 2);
        assert!(
            routes.iter().all(|route| want.contains(route)),
            "{routes:?}"
        );
        // An empty table, as old and new versions of `ip` list it.
        assert!(parse_routes("", true).unwrap().is_empty());
        assert!(parse_routes("[]\n", true).unwrap().is_empty());
        let v6 = parse_routes(r#"[{"dst":"default","dev":"tl0","metric":0}]"#, true).unwrap();
        assert_eq!(v6.first().unwrap().dst, "::/0".parse::<IpNet>().unwrap());
    }
}
