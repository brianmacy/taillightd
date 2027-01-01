//! Using another node as this host's exit node (ADR 0002): the host's traffic goes into the TUN by
//! a table of its own, as Go's table 52, and the node's own sockets, which have [`MARK`], go past
//! it by the main table.
//!
//! Applied without a gap: rules and routes that are missing are added, and only those that are no
//! longer wanted are taken away, so the table never stands empty while the host's traffic is
//! looked up in it.

use std::collections::{BTreeMap, BTreeSet};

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

/// What `allow_lan` lets past the tunnel of the host's networks, at most: the private, link-local
/// and unique-local ranges (#41). The local network decides what its prefixes are, so a public one
/// that it hands out, or one that covers half the internet, isn't let past.
const LAN_RANGES: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// Whether `allow_lan` lets the host's network `net` past the tunnel: only if it lies wholly in one
/// of [`LAN_RANGES`]. A wider prefix gets nothing, not even the private range it covers: no real
/// LAN is that wide. A prefix of length 0 never lies in one.
pub fn let_past(net: &IpNet) -> bool {
    LAN_RANGES.iter().any(|range| {
        range
            .parse::<IpNet>()
            .expect("a valid prefix")
            .contains(net)
    })
}

/// The host's networks in `lan` that `allow_lan` doesn't let past the tunnel, for a warning: not a
/// single address, as a cloud VM's public one, which is the host's own and answered by the local
/// table before any of ours.
pub fn not_let_past(lan: &[IpNet]) -> Vec<IpNet> {
    lan.iter()
        .filter(|net| net.prefix_len() != net.max_prefix_len() && !let_past(net))
        .copied()
        .collect()
}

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
    /// A default gateway's own address by its uplink, under a strict reverse-path check (ADR 0002,
    /// 5): so that the check on its ARP requests, which carry no mark, finds the uplink.
    Gateway(String),
    /// Back to the rules after this table: to the main table.
    Throw,
}

/// The routes that the table is to have: the defaults into the TUN with the drop link (`drop`, if
/// there is one) and `unreachable` behind them, and the `gateways`' own addresses by their uplinks,
/// unless the host's traffic is to leave directly now (`when_gone: direct` while the exit node is
/// gone); and the throws, for what never enters the tunnel and for the networks in `lan` that [`let_past`] lets past.
pub fn wanted(
    tun: &str,
    drop: Option<&str>,
    direct: bool,
    lan: &[IpNet],
    gateways: &[Gateway],
) -> BTreeSet<Route> {
    let mut routes = BTreeSet::new();
    if !direct {
        for gateway in gateways {
            routes.insert(Route {
                kind: Kind::Gateway(gateway.dev.clone()),
                dst: IpNet::V4(gateway.addr.into()),
            });
        }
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
    for dst in never
        .into_iter()
        .chain(lan.iter().filter(|net| let_past(net)).map(IpNet::trunc))
    {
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
        Kind::Gateway(dev) => args.extend([
            dst,
            "dev".into(),
            dev.clone(),
            "scope".into(),
            "link".into(),
        ]),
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
        routes.extend(dst.ok().and_then(|dst: IpNet| {
            let kind = match kind(route.kind.as_deref(), route.dev, route.metric)? {
                // The TUN's routes are defaults; a device's route to one address is a gateway's.
                Kind::Tun(dev) if dst.prefix_len() != 0 => Kind::Gateway(dev),
                kind => kind,
            };
            Some(Route { kind, dst })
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

/// What of the rules of `table` and of `routes`, which [`apply`] put in place, isn't there now,
/// with `rules4`, `rules6` and `have` as `ip` lists them: each as `ip` writes it, for the log and
/// `status`.
fn lacking_of(
    table: u32,
    rules4: &BTreeSet<(u32, String)>,
    rules6: &BTreeSet<(u32, String)>,
    have: &BTreeSet<Route>,
    routes: &BTreeSet<Route>,
) -> Vec<String> {
    let mut gone = Vec::new();
    for (family, have_rules) in [("-4", rules4), ("-6", rules6)] {
        for (pref, rule) in rules(table) {
            if !have_rules.contains(&(pref, rule.clone())) {
                gone.push(format!("{family} rule pref {pref} {rule}"));
            }
        }
    }
    for route in routes.difference(have) {
        let mut args = adding(route, table);
        args.drain(1..3);
        gone.push(args.join(" "));
    }
    gone
}

pub use linux::*;

/// What changes the host: Linux's `ip` and sysctls.
mod linux {
    use anyhow::Context;
    use ipnet::IpNet;

    use std::collections::BTreeSet;

    use super::{
        DROP_LINK, Gateway, Kind, Route, adding, lacking_of, parse_routes, parse_rules, rules,
        wanted,
    };
    use crate::host::{ip, ip_output};

    /// Puts the rules and the table in place for the TUN `tun`, without a gap; `direct`, `lan`
    /// and `gateways` as [`wanted`] has them. Routes in the table that aren't wanted any more are
    /// taken away last. The routes put in place, for [`lacking`].
    pub async fn apply(
        tun: &str,
        table: u32,
        direct: bool,
        lan: &[IpNet],
        gateways: &[Gateway],
    ) -> anyhow::Result<BTreeSet<Route>> {
        let drop = match direct {
            true => None,
            false => drop_link().await?,
        };
        let want = wanted(tun, drop, direct, lan, gateways);
        for route in &want {
            let args = adding(route, table);
            ip(&args.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        }
        add_rules(table).await?;
        for route in routes_of(table).await? {
            if !want.contains(&route) {
                delete(&route, table).await?;
            }
        }
        Ok(want)
    }

    /// What of the rules of `table` and of `routes`, as [`apply`] put them in place, something
    /// else has taken away since (#40): an `ip rule flush`, another VPN's cleanup.
    pub async fn lacking(table: u32, routes: &BTreeSet<Route>) -> anyhow::Result<Vec<String>> {
        let (rules4, rules6) = (rules_of("-4").await?, rules_of("-6").await?);
        let have = routes_of(table).await?;
        Ok(lacking_of(table, &rules4, &rules6, &have, routes))
    }

    /// Before there is a TUN device (ADR 0002, 5): the table's defaults behind the TUN's, the drop
    /// link and `unreachable`, its throws for `lan` and what never enters the tunnel, and the
    /// rules, so that the host's traffic but the marked goes nowhere until [`apply`] puts the TUN's
    /// default in front. Nothing in the table is taken away.
    pub async fn block(table: u32, lan: &[IpNet], gateways: &[Gateway]) -> anyhow::Result<()> {
        let drop = drop_link().await?;
        for route in blocking(drop, lan, gateways) {
            let args = adding(&route, table);
            ip(&args.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        }
        add_rules(table).await
    }

    /// The routes of [`block`]: those of [`wanted`] but the TUN's.
    fn blocking(drop: Option<&str>, lan: &[IpNet], gateways: &[Gateway]) -> BTreeSet<Route> {
        wanted("", drop, false, lan, gateways)
            .into_iter()
            .filter(|route| !matches!(route.kind, Kind::Tun(_)))
            .collect()
    }

    /// What of [`block`]'s rules and routes, with these `lan` and `gateways`, `table` lacks now,
    /// as `ip` writes it: the drop link's routes only while it is there (#43).
    pub async fn block_lacking(
        table: u32,
        lan: &[IpNet],
        gateways: &[Gateway],
    ) -> anyhow::Result<Vec<String>> {
        let drop = crate::tun::has_link(DROP_LINK).then_some(DROP_LINK);
        lacking(table, &blocking(drop, lan, gateways)).await
    }

    /// The gateways that `table` routes by their uplinks now, as a start before or a stop under
    /// `block` left them, with their refusals.
    pub async fn routed_gateways(table: u32) -> anyhow::Result<Vec<Gateway>> {
        Ok(routes_of(table)
            .await?
            .into_iter()
            .filter_map(|route| match (route.kind, route.dst) {
                (Kind::Gateway(dev), IpNet::V4(dst)) => Some(Gateway {
                    dev,
                    addr: dst.addr(),
                }),
                _ => None,
            })
            .collect())
    }

    /// The rules of `table` that aren't there yet, added.
    async fn add_rules(table: u32) -> anyhow::Result<()> {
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
        Ok(())
    }

    /// Takes the rules and the table away: the host's traffic goes by the main table again.
    pub async fn remove(table: u32) -> anyhow::Result<()> {
        remove_rules(table).await?;
        for route in routes_of(table).await? {
            delete(&route, table).await?;
        }
        crate::tun::remove_persistent(DROP_LINK).context("taking the drop link away")?;
        Ok(())
    }

    /// Takes away only what is recognizably taillightd's, for settings that can't be read: its
    /// rules for `table`, exactly as it writes them, and the drop link with its routes. Other
    /// routes in `table` stay, unused once no rule looks it up. Whether there was anything.
    pub async fn remove_ours(table: u32) -> anyhow::Result<bool> {
        let rules = in_place(table).await?;
        remove_rules(table).await?;
        let link = crate::tun::has_link(DROP_LINK);
        crate::tun::remove_persistent(DROP_LINK).context("taking the drop link away")?;
        Ok(rules || link)
    }

    async fn remove_rules(table: u32) -> anyhow::Result<()> {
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
        // No IPv6 address of its own, a link-local either, so nothing is sent from it (set over
        // netlink, as /proc/sys may be read-only in a container); and its routes used though it
        // has no carrier, wherever the kernel takes that per device (the `unreachable` behind it
        // holds where it doesn't).
        let mut families = vec!["ipv4"];
        if std::path::Path::new("/proc/sys/net/ipv6/conf").exists() {
            families.push("ipv6");
            if fresh {
                ip(&["link", "set", "dev", DROP_LINK, "addrgenmode", "none"]).await?;
            }
        }
        for family in families {
            set(
                &format!("/proc/sys/net/{family}/conf/{DROP_LINK}/ignore_routes_with_linkdown"),
                "0",
            )?;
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

    const SRC_VALID_MARK: &str = "/proc/sys/net/ipv4/conf/all/src_valid_mark";

    /// The mark counted in the reverse-path check, before there is a TUN device: the replies to
    /// the node's own sockets would fail it by the table's defaults otherwise.
    pub fn count_the_mark() -> anyhow::Result<()> {
        set(SRC_VALID_MARK, "1").map(|_| ())
    }

    /// Sets the sysctl at `path` to `value`, unless it is that already: where /proc/sys is
    /// read-only, as in a container, its runtime may have set it (`--sysctl`). Whether it wrote.
    pub(crate) fn set(path: &str, value: &str) -> anyhow::Result<bool> {
        if std::fs::read_to_string(path).is_ok_and(|now| now.trim() == value) {
            return Ok(false);
        }
        std::fs::write(path, value).with_context(|| format!("writing {value} to {path}"))?;
        Ok(true)
    }

    /// The sysctls that using an exit node needs: a loose reverse-path check on the TUN, whose
    /// replies come from addresses that the main table routes elsewhere, and the mark counted in
    /// that check (Go's `src_valid_mark`), for the replies to the node's own sockets.
    pub fn loosen(tun: &str) -> anyhow::Result<()> {
        // The check is the larger of `all`'s and the device's: `all` at 2 is loose for every one.
        let all = std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter");
        let loose = all.is_ok_and(|all| all.trim() == "2");
        let tun_path = format!("/proc/sys/net/ipv4/conf/{tun}/rp_filter");
        let wanted = [(tun_path, "2"), (SRC_VALID_MARK.to_owned(), "1")];
        for (path, value) in wanted.into_iter().skip(usize::from(loose)) {
            if set(&path, value)? {
                tracing::info!(path, value, "set for using an exit node");
            }
        }
        Ok(())
    }
}

/// The interfaces with a route in the main table whose reverse-path check is strict: the larger
/// of `all`'s `rp_filter` and their own is 1, on a link that uses ARP. Their neighbours' ARP
/// requests are checked without a mark, find table 52's way into the tunnel and go unanswered
/// (ADR 0002, 5), so machines on those networks may not reach this one while it uses an exit node.
/// `conf` is `/proc/sys/net/ipv4/conf`, `links` `/sys/class/net` and `routes` `/proc/net/route`
/// as read; `ours` the interfaces of taillightd's own. A point-to-point link without ARP has no
/// neighbours to keep out.
pub fn strict_rp_filter(
    conf: &std::path::Path,
    links: &std::path::Path,
    routes: &str,
    ours: &[&str],
) -> Vec<String> {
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
        .filter(|dev| all.max(value(dev)) == 1 && uses_arp(links, dev))
        .map(str::to_owned)
        .collect()
}

/// Whether the link `dev` resolves its neighbours by ARP: not with `IFF_NOARP` in its flags, as
/// `/sys/class/net` has them.
fn uses_arp(links: &std::path::Path, dev: &str) -> bool {
    const IFF_NOARP: u32 = 0x80;
    std::fs::read_to_string(links.join(dev).join("flags"))
        .ok()
        .and_then(|text| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok())
        .is_none_or(|flags| flags & IFF_NOARP == 0)
}

/// A default gateway of the main table: its address by its uplink.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gateway {
    pub dev: String,
    pub addr: std::net::Ipv4Addr,
}

/// The default gateways of the `strict` uplinks, from `/proc/net/route` as read, that `allow_lan`
/// doesn't already let past the tunnel with their network in `lan` (only what [`let_past`]
/// accepts is, #46), each address once, by the uplink with the lowest metric. Their own addresses
/// go by their uplinks in the exit node's table, for their ARP requests (ADR 0002, 5).
pub fn gateways(routes: &str, strict: &[String], lan: &[IpNet]) -> Vec<Gateway> {
    const RTF_GATEWAY: u32 = 0x2;
    let mut found: std::collections::BTreeMap<std::net::Ipv4Addr, (u32, String)> =
        std::collections::BTreeMap::new();
    for line in routes.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [dev, dst, gateway, flags, _, _, metric, mask, ..] = fields[..] else {
            continue;
        };
        let hex = |text: &str| u32::from_str_radix(text, 16).ok();
        let (Some(dst), Some(gateway), Some(flags), Some(mask)) =
            (hex(dst), hex(gateway), hex(flags), hex(mask))
        else {
            continue;
        };
        if dst != 0 || mask != 0 || flags & RTF_GATEWAY == 0 || !strict.iter().any(|s| s == dev) {
            continue;
        }
        // The kernel writes the address as it lies in memory: in network order.
        let addr = std::net::Ipv4Addr::from(gateway.to_le_bytes());
        if lan
            .iter()
            .any(|net| let_past(net) && net.contains(&std::net::IpAddr::V4(addr)))
        {
            continue;
        }
        let metric = metric.parse().unwrap_or(u32::MAX);
        let better = found.get(&addr).is_none_or(|(had, _)| metric < *had);
        if better {
            found.insert(addr, (metric, dev.to_owned()));
        }
    }
    found
        .into_iter()
        .map(|(addr, (_, dev))| Gateway { dev, addr })
        .collect()
}

/// Of the `strict` uplinks, those that still need their gateway routed by them, with those
/// gateways: all but the ones whose default gateways `allow_lan` throws past the tunnel with
/// their network in `lan`, where the gateway's ARP requests are answered as they are (#46).
pub fn strict_and_gateways(
    routes: &str,
    strict: &[String],
    lan: &[IpNet],
) -> (Vec<String>, Vec<Gateway>) {
    let strict: Vec<String> = strict
        .iter()
        .filter(|dev| {
            let all = gateways(routes, std::slice::from_ref(dev), &[]);
            all.is_empty() || !gateways(routes, std::slice::from_ref(dev), lan).is_empty()
        })
        .cloned()
        .collect();
    let gateways = gateways(routes, &strict, lan);
    (strict, gateways)
}

/// What `status` and the log say of [`strict_rp_filter`]'s interfaces, `devs`; `stalling` those
/// of them whose gateway's ARP requests aren't let through (ADR 0002, 5): there is none, or its
/// address and rule couldn't be set.
pub fn strict_rp_filter_text(devs: &[String], stalling: &[String]) -> String {
    let sysctls = |devs: &[String]| -> String {
        devs.iter()
            .map(|dev| format!("`sysctl -w net.ipv4.conf.{dev}.rp_filter=2`"))
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let mut text = format!(
        "machines on the same network as {}, peers of this tailnet among them, may not reach this one while it uses the exit node, as the reverse-path check is strict there, and a peer or relay on the router itself, reached at another of its addresses, may stall until ARP recovers; {} avoids it (taillightd doesn't change it)",
        devs.join(", "),
        sysctls(devs)
    );
    if !stalling.is_empty() {
        text = format!(
            "the tunnel itself may stall for half a minute and more by {}, whose gateway's ARP requests go unanswered under the strict reverse-path check; {}",
            stalling.join(", "),
            text
        );
    }
    text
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
/// which node is used, starting or stopping to use one, `allow_lan`, `when_gone` and `resolvers` can; offering
/// one and the table can't, as the node's sockets and the firewall are set up for them at start.
pub fn reloadable(
    old: &crate::config::ExitNode,
    new: &crate::config::ExitNode,
) -> Result<bool, &'static str> {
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
pub fn marks_ruleset(tun: &str, gateways: &[Gateway]) -> String {
    let keep = !MASK;
    // Traffic to a gateway that [`Kind::Gateway`] routes by its uplink, refused there, as it would
    // go into the tunnel: the host's own, and what it forwards for containers and VMs, which table
    // 52 routes the same way; but not answers to connections that came in, which have the mark by
    // then (ADR 0002, 5).
    let gateways: String = gateways
        .iter()
        .map(|Gateway { dev, addr }| {
            let unmarked =
                format!("oifname \"{dev}\" ip daddr {addr} meta mark and {MASK:#x} != {MARK:#x}");
            format!(
                "\t\t{unmarked} meta l4proto tcp reject with tcp reset\n\
                 \t\t{unmarked} reject with icmpx admin-prohibited\n"
            )
        })
        .collect();
    // A new connection from another interface is marked only where something of this machine's
    // takes it: a socket, or the kernel's answer to a ping; one that a socket didn't take could
    // otherwise be made ahead of time, with a spoofed source, for a later connection of this
    // machine's own to pass for its answer and leave past the tunnel (#43). Those that the host
    // forwards to a container or VM by DNAT are marked after it, at `arriving_forwarded`.
    let local = format!("iifname != {{ \"lo\", \"{tun}\" }} ct state new fib daddr type local");
    let set_ct = format!("ct mark set ct mark and {keep:#x} or {MARK:#x}");
    let restore = format!(
        "ct mark and {MASK:#x} == {MARK:#x} meta mark set meta mark and {keep:#x} or {MARK:#x}"
    );
    format!(
        "add table inet {MARKS_TABLE}\n\
         delete table inet {MARKS_TABLE}\n\
         table inet {MARKS_TABLE} {{\n\
         \tchain arriving {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\t{local} meta l4proto {{ tcp, udp }} socket transparent {{ 0, 1 }} {set_ct}\n\
         \t\t{local} icmp type echo-request {set_ct}\n\
         \t\t{local} icmpv6 type echo-request {set_ct}\n\
         \t\t{restore}\n\
         \t}}\n\
         \tchain arriving_forwarded {{\n\
         \t\ttype filter hook prerouting priority dstnat + 10; policy accept;\n\
         \t\tiifname != {{ \"lo\", \"{tun}\" }} ct state new ct status dnat {set_ct}\n\
         \t\t{restore}\n\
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
         {gateways}\
         \t}}\n\
         \tchain refusing_forwarded {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         {gateways}\
         \t}}\n\
         }}\n"
    )
}

/// The marks table as nft listed it right after [`mark_connections`] put it in place, with the
/// ruleset it was made from: what [`marks_in_place`] compares with, rule by rule.
static INSTALLED: std::sync::Mutex<Option<(String, Vec<serde_json::Value>)>> =
    std::sync::Mutex::new(None);

/// Installs the marks table, replacing it, with the refusals of `gateways`.
/// What `taillightd check` says of the connection marks: whether the kernel takes their table,
/// which nft only checks (`-c`), changing nothing (#49). `Ok(None)`: it does. `Ok(Some(why))`:
/// not checked, as without root. An error: it doesn't, with the kernel's part that is likely
/// missing named.
pub async fn check_marks(tun: &str) -> anyhow::Result<Option<String>> {
    let out = crate::host::output(
        tokio::process::Command::new("nft").args(["-c", "-f", "-"]),
        Some(marks_ruleset(tun, &[]).as_bytes()),
    )
    .await
    .context("running nft")?;
    if out.status.success() {
        return Ok(None);
    }
    marks_refused(&String::from_utf8_lossy(&out.stderr))
}

/// [`check_marks`] of nft's answer when it refused the table.
fn marks_refused(error: &str) -> anyhow::Result<Option<String>> {
    let error = error.trim();
    if error.contains("Operation not permitted") {
        return Ok(Some("not checked: nft needs root for that".into()));
    }
    let missing = if error.contains("socket") {
        "nft_socket (CONFIG_NFT_SOCKET)"
    } else {
        "nftables' conntrack or socket matches (nft_ct, nft_socket)"
    };
    anyhow::bail!(
        "the kernel refuses the connection marks, so `when_gone: block` blocks nothing before the \
         exit node is up unless `block_without_marks` is on, and connections from this machine's \
         networks get no answers; it likely lacks {missing}: {error}"
    )
}

pub async fn mark_connections(tun: &str, gateways: &[Gateway]) -> anyhow::Result<()> {
    let ruleset = marks_ruleset(tun, gateways);
    crate::firewall::nft(&ruleset)
        .await
        .context("installing the connection marks")?;
    // Without a listing, only the chains and their numbers of rules are compared.
    let listed = list_marks()
        .await
        .ok()
        .flatten()
        .and_then(|json| rules_of(&json).ok());
    *INSTALLED.lock().unwrap_or_else(|e| e.into_inner()) = listed.map(|rules| (ruleset, rules));
    Ok(())
}

/// `nft -j list table` of the marks table; `None` if it isn't there.
async fn list_marks() -> anyhow::Result<Option<Vec<u8>>> {
    let out = crate::host::output(
        tokio::process::Command::new("nft").args(["-j", "list", "table", "inet", MARKS_TABLE]),
        None,
    )
    .await
    .context("running nft")?;
    if out.status.success() {
        return Ok(Some(out.stdout));
    }
    let error = String::from_utf8_lossy(&out.stderr);
    if error.contains("No such file or directory") {
        return Ok(None);
    }
    anyhow::bail!("nft list table: {}", error.trim());
}

/// Whether the marks table is there as [`mark_connections`] puts it with `tun` and `gateways`: its
/// chains, each with its number of rules, and the rules themselves as nft listed them once they
/// were put in place. Gone after `nft flush ruleset`, for one; a chain that was flushed or
/// deleted, a rule deleted, or one replaced by another, is noticed too.
pub async fn marks_in_place(tun: &str, gateways: &[Gateway]) -> anyhow::Result<bool> {
    let Some(json) = list_marks().await? else {
        return Ok(false);
    };
    let ruleset = marks_ruleset(tun, gateways);
    let listed = listed_chains(&json).context("nft's listing of the marks table")?;
    if listed != chains_of(&ruleset) {
        return Ok(false);
    }
    let installed = INSTALLED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match installed {
        Some((made_from, rules)) if made_from == ruleset => Ok(rules_of(&json)? == rules),
        _ => Ok(true),
    }
}

/// The chains and rules of `nft -j list table`, without their handles, which a table put in place
/// again changes.
fn rules_of(json: &[u8]) -> anyhow::Result<Vec<serde_json::Value>> {
    let listed: serde_json::Value = serde_json::from_slice(json)?;
    let objects = listed["nftables"]
        .as_array()
        .context("no `nftables` list")?;
    Ok(objects
        .iter()
        .filter(|object| object.get("chain").is_some() || object.get("rule").is_some())
        .map(|object| {
            let mut object = object.clone();
            for kind in ["chain", "rule"] {
                if let Some(inner) = object.get_mut(kind).and_then(|o| o.as_object_mut()) {
                    inner.remove("handle");
                }
            }
            object
        })
        .collect())
}

/// The chains of a ruleset as [`marks_ruleset`] writes it, each with its number of rules.
fn chains_of(ruleset: &str) -> BTreeMap<String, usize> {
    let mut chains = BTreeMap::new();
    let mut chain = None;
    for line in ruleset.lines() {
        if let Some(name) = line.strip_prefix("\tchain ") {
            let name = name.trim_end_matches(" {").to_owned();
            chains.insert(name.clone(), 0);
            chain = Some(name);
        } else if line == "\t}" {
            chain = None;
        } else if let Some(rule) = line.strip_prefix("\t\t")
            && !rule.starts_with("type ")
            && let Some(chain) = &chain
        {
            *chains.entry(chain.clone()).or_default() += 1;
        }
    }
    chains
}

/// The chains of `nft -j list table`, each with its number of rules.
fn listed_chains(json: &[u8]) -> anyhow::Result<BTreeMap<String, usize>> {
    let listed: serde_json::Value = serde_json::from_slice(json)?;
    let objects = listed["nftables"]
        .as_array()
        .context("no `nftables` list")?;
    let mut chains = BTreeMap::new();
    for object in objects {
        if let Some(name) = object["chain"]["name"].as_str() {
            chains.entry(name.to_owned()).or_insert(0);
        } else if let Some(chain) = object["rule"]["chain"].as_str() {
            *chains.entry(chain.to_owned()).or_insert(0) += 1;
        }
    }
    Ok(chains)
}

/// Takes the marks table away, if it is there, and the one that counts what comes from beyond the
/// exit node ([`crate::exit_auto::BEYOND_TABLE`]).
pub async fn unmark_connections() -> anyhow::Result<()> {
    let beyond = crate::exit_auto::BEYOND_TABLE;
    crate::firewall::nft(&format!(
        "add table inet {MARKS_TABLE}\ndelete table inet {MARKS_TABLE}\n\
         add table inet {beyond}\ndelete table inet {beyond}\n"
    ))
    .await
    .context("taking the connection marks away")
}

#[cfg(test)]
mod tests {
    /// `taillightd check` names what the kernel likely lacks when it refuses the marks (#49).
    #[test]
    fn refused_marks_name_the_missing_module() {
        let socket = super::marks_refused("Error: Could not process rule: No such file or directory\n  socket transparent { 0, 1 }").unwrap_err();
        assert!(format!("{socket:#}").contains("nft_socket"), "{socket:#}");
        let other = super::marks_refused("Error: syntax error").unwrap_err();
        assert!(format!("{other:#}").contains("nft_ct"), "{other:#}");
        assert!(
            super::marks_refused("Error: Operation not permitted")
                .unwrap()
                .is_some()
        );
    }

    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    /// Only the host's networks that lie wholly in the private, link-local and unique-local ranges
    /// are thrown past the tunnel: not a wider one, nor one of length 0, whatever the local network
    /// hands out (#41).
    #[test]
    fn only_private_networks_are_let_past() {
        let lan = [
            net("8.0.0.0/5"),
            net("0.0.0.0/0"),
            net("::/0"),
            net("128.0.0.0/1"),
            net("2001:db8:1::/64"),
            net("203.0.113.7/32"),
            net("192.168.1.0/24"),
            net("10.20.30.40/16"),
            net("fd7b:1::/64"),
        ];
        let throws: BTreeSet<IpNet> = wanted("tl52", None, false, &lan, &[])
            .into_iter()
            .filter(|route| route.kind == Kind::Throw)
            .map(|route| route.dst)
            .collect();
        let never: BTreeSet<IpNet> = NEVER_TUNNELED.iter().map(|p| net(p)).collect();
        let lan_throws: Vec<String> = throws.difference(&never).map(|n| n.to_string()).collect();
        assert_eq!(
            lan_throws,
            ["10.20.0.0/16", "192.168.1.0/24", "fd7b:1::/64"]
        );
        assert!(throws.iter().all(|dst| dst.prefix_len() != 0), "{throws:?}");
        // The rest are warned of, but the host's own single address.
        assert_eq!(not_let_past(&lan), &lan[..5], "the ones not let past whole");
        // The tunnel's default stays, though a prefix of length 0 was among them.
        let routes = wanted("tl52", None, false, &lan, &[]);
        assert!(routes.contains(&Route {
            kind: Kind::Tun("tl52".into()),
            dst: net("0.0.0.0/0"),
        }));
    }

    /// What `apply` put in place and is missing now, as `ip` writes it (#40).
    #[test]
    fn what_was_taken_away_is_named() {
        let routes = wanted("tl52", Some(DROP_LINK), false, &[], &[]);
        let all: BTreeSet<(u32, String)> = rules(52).into_iter().collect();
        assert!(lacking_of(52, &all, &all, &routes, &routes).is_empty());
        let mut rules4 = all.clone();
        rules4.retain(|(pref, _)| *pref != 5270);
        let mut have = routes.clone();
        have.retain(|route| route.dst != net("::/0"));
        assert_eq!(
            lacking_of(52, &rules4, &BTreeSet::new(), &have, &routes),
            [
                "-4 rule pref 5270 lookup 52",
                "-6 rule pref 5210 fwmark 0x80000/0xff0000 lookup main",
                "-6 rule pref 5230 fwmark 0x80000/0xff0000 lookup default",
                "-6 rule pref 5250 fwmark 0x80000/0xff0000 unreachable",
                "-6 rule pref 5270 lookup 52",
                "-6 ::/0 dev tl52 metric 0 table 52",
                "-6 ::/0 dev taillight-drop metric 4000000000 table 52",
                "-6 unreachable ::/0 metric 4200000000 table 52",
            ]
        );
        // Routes of the table that `apply` didn't put there aren't asked for.
        assert!(lacking_of(52, &all, &all, &routes, &BTreeSet::new()).is_empty());
    }

    /// The marks table's chains and their rules, as written and as nft lists them.
    #[test]
    fn the_marks_chains_are_counted() {
        let gateway = Gateway {
            dev: "up0".into(),
            addr: "198.18.5.1".parse().unwrap(),
        };
        let chains = chains_of(&marks_ruleset("tl0", &[gateway]));
        let want: BTreeMap<String, usize> = [
            ("arriving", 4),
            ("arriving_forwarded", 2),
            ("leaving", 2),
            ("refusing", 4),
            ("refusing_forwarded", 2),
        ]
        .map(|(name, n)| (name.to_owned(), n))
        .into();
        assert_eq!(chains, want);
        assert_eq!(
            chains_of(&marks_ruleset("tl0", &[]))["refusing_forwarded"],
            0
        );
        let json = br#"{"nftables": [{"metainfo": {"version": "1.0.6"}},
            {"table": {"family": "inet", "name": "taillightd_marks", "handle": 9}},
            {"chain": {"family": "inet", "table": "taillightd_marks", "name": "arriving", "handle": 1}},
            {"chain": {"family": "inet", "table": "taillightd_marks", "name": "refusing_forwarded", "handle": 4}},
            {"rule": {"family": "inet", "table": "taillightd_marks", "chain": "arriving", "handle": 5}},
            {"rule": {"family": "inet", "table": "taillightd_marks", "chain": "arriving", "handle": 6}}]}"#;
        let listed = listed_chains(json).unwrap();
        let want: BTreeMap<String, usize> = [("arriving", 2), ("refusing_forwarded", 0)]
            .map(|(name, n)| (name.to_owned(), n))
            .into();
        assert_eq!(listed, want);
        assert!(listed_chains(b"{}").is_err());
        // Handles go: a table put in place again lists the same.
        let again = String::from_utf8_lossy(json)
            .replace("\"handle\": 5", "\"handle\": 15")
            .replace("\"handle\": 1}", "\"handle\": 11}");
        assert_eq!(rules_of(json).unwrap(), rules_of(again.as_bytes()).unwrap());
        assert_eq!(rules_of(json).unwrap().len(), 4);
    }

    /// A sysctl that has the value already isn't written, so a read-only /proc/sys that a
    /// container's runtime set does: the kernel's own "1\n" stays as it was.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sysctl_already_set_is_not_written() {
        let dir = std::env::temp_dir().join(format!("taillightd-sysctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("src_valid_mark");
        let path = path.to_str().unwrap();
        std::fs::write(path, "1\n").unwrap();
        assert!(!linux::set(path, "1").unwrap());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "1\n");
        assert!(linux::set(path, "2").unwrap());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "2");
        assert!(linux::set(&format!("{path}/none"), "1").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The table has the TUN's defaults with the drop link behind, or `unreachable` without one,
    /// and the throws; with `direct` only the throws, so that the host's traffic goes by the main
    /// table.
    #[test]
    fn the_table_is_go_s_with_more_kept_off() {
        let lan = [net("192.168.7.9/24")];
        let all = wanted("tl0", Some(DROP_LINK), false, &lan, &[]);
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
        let without = wanted("tl0", None, false, &lan, &[]);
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
        let direct = wanted("tl0", Some(DROP_LINK), true, &[], &[]);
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

    /// Which node, and whether one is used at all, change while it runs; offering doesn't.
    #[test]
    fn only_some_settings_change_while_it_runs() {
        use crate::config::{ExitNode, WhenGone};
        let old = ExitNode {
            offer: false,
            use_nodes: vec!["egress-2".into()],
            ..ExitNode::default()
        };
        assert_eq!(reloadable(&old, &old.clone()), Ok(false));
        for new in [
            ExitNode {
                use_nodes: vec!["egress-3".into()],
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
            // `taillightd exit-node off`, and `use` again after it.
            ExitNode {
                use_nodes: Vec::new(),
                ..old.clone()
            },
        ] {
            assert_eq!(reloadable(&old, &new), Ok(true), "{new:?}");
            assert_eq!(reloadable(&new, &old), Ok(true), "{new:?}");
        }
        for new in [
            ExitNode {
                use_nodes: Vec::new(),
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

        apply("tl52", 52, false, &[], &[]).await.unwrap();
        let rules_once = Command::new("ip")
            .args(["-j", "rule", "show"])
            .output()
            .unwrap()
            .stdout;
        apply("tl52", 52, false, &[], &[]).await.unwrap();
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
        // With allow_lan, a private LAN goes past the tunnel, but a public prefix that the local
        // network handed out, or one of length 0, doesn't (#41).
        ip("addr add 192.168.77.2/24 dev up0");
        let lan = ["198.18.5.0/24", "192.168.77.0/24", "0.0.0.0/0"].map(|n| n.parse().unwrap());
        apply("tl52", 52, false, &lan, &[]).await.unwrap();
        assert_eq!(
            via("192.168.77.1", 0),
            "up0",
            "the private LAN with allow_lan"
        );
        assert_eq!(via("198.18.5.1", 0), "tl52", "a public LAN with allow_lan");
        assert_eq!(via("192.0.2.9", 0), "tl52", "the rest with allow_lan");
        assert!(in_place(52).await.unwrap());

        // The TUN gone, as at a stop: nothing leaves, into the drop link, or with that gone too,
        // nowhere.
        ip("link del tl52");
        let drop = crate::exit_use::DROP_LINK;
        let addresses = Command::new("ip")
            .args(["-6", "addr", "show", "dev", drop])
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&addresses.stdout).contains("inet6"),
            "the drop link has no IPv6 address: {}",
            String::from_utf8_lossy(&addresses.stdout)
        );
        assert_eq!(via("192.0.2.9", 0), drop);
        assert_eq!(via("2001:db8:99::9", 0), drop);
        assert_eq!(via("192.0.2.9", MARK), "up0");
        ip(&format!("link del {drop}"));
        assert_eq!(via("192.0.2.9", 0), "unreachable");
        assert_eq!(via("2001:db8:99::9", 0), "unreachable");
        assert_eq!(via("192.0.2.9", MARK), "up0");
        // `direct` while the exit node is gone: by the main table.
        apply("tl52", 52, true, &[], &[]).await.unwrap();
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
    /// - pings from there are answered, and a port forwarded by DNAT to a container is reached;
    ///   a spoofed packet to a closed port isn't marked, so a later connection of this machine's
    ///   own from that port doesn't leave by the uplink as its answer (#43);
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
            strict_rp_filter(
                conf,
                std::path::Path::new("/sys/class/net"),
                &routes,
                &["tl52", DROP_LINK],
            )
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
        apply("tl52", 52, false, &[], &[]).await.unwrap();
        loosen("tl52").unwrap();
        mark_connections("tl52", &[]).await.unwrap();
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

        // Pings from another interface are answered there, IPv4 and IPv6 (#43).
        for (family, to) in [("-4", "198.19.1.1"), ("-6", "fd00:19::1")] {
            let pinged = Command::new("ip")
                .args([
                    "netns", "exec", "tlc", "ping", family, "-c", "1", "-W", "2", to,
                ])
                .output()
                .unwrap();
            assert!(pinged.status.success(), "a ping of {to} answered");
        }

        // A connection that no socket takes isn't marked (#43): here one from the client with
        // the source of a server on the internet, to a closed port, under a loose reverse-path
        // check, as if made ahead of a connection of this machine's own from that port. Neither
        // the kernel's answer to it nor that later connection leave by the uplink.
        let closed = UdpSocket::bind("198.19.1.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        ip("-n tlc addr add 192.0.2.9/32 dev c1");
        sysctl("ipv4/conf/all/rp_filter", "2");
        sysctl("ipv4/conf/c0/rp_filter", "2");
        let before = counted("leaked");
        let spoofed = format!(
            "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
             s.bind(('192.0.2.9', 53))\ns.sendto(b'x', ('198.19.1.1', {port}))"
        );
        let sent = Command::new("ip")
            .args(["netns", "exec", "tlc", "python3", "-c", &spoofed])
            .status()
            .unwrap();
        assert!(sent.success());
        settle();
        let later = UdpSocket::bind(("198.19.1.1", port)).unwrap();
        let _ = later.send_to(b"y", "192.0.2.9:53");
        settle();
        assert_eq!(
            counted("leaked"),
            before,
            "a connection of this machine's own passed for an answer"
        );
        drop(later);
        sysctl("ipv4/conf/all/rp_filter", "1");
        sysctl("ipv4/conf/c0/rp_filter", "1");
        ip("-n tlc addr del 192.0.2.9/32 dev c1");

        // A container behind a bridge, with a port forwarded to it by DNAT, as Docker's: the
        // client reaches it, and its answers go back past the tunnel (#43).
        let _ = Command::new("ip").args(["netns", "del", "tlbox"]).status();
        ip("netns add tlbox");
        ip("link add b0 type veth peer name b1 netns tlbox");
        ip("link set b0 up");
        ip("addr add 172.30.0.1/24 dev b0");
        ip("-n tlbox link set lo up");
        ip("-n tlbox link set b1 up");
        ip("-n tlbox addr add 172.30.0.2/24 dev b1");
        ip("-n tlbox route add default via 172.30.0.1");
        let box_mac = run("ip", "netns exec tlbox cat /sys/class/net/b1/address");
        let bridge_mac = std::fs::read_to_string("/sys/class/net/b0/address").unwrap();
        ip(&format!(
            "neigh replace 172.30.0.2 lladdr {} dev b0 nud permanent",
            box_mac.trim()
        ));
        ip(&format!(
            "-n tlbox neigh replace 172.30.0.1 lladdr {} dev b1 nud permanent",
            bridge_mac.trim()
        ));
        let mut boxed = Holder(
            Command::new("ip")
                .args(["netns", "exec", "tlbox", "timeout", "60", "python3", "-c"])
                .arg(
                    "import socket\ns = socket.socket()\n\
                     s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
                     s.bind(('0.0.0.0', 80)); s.listen()\nprint('listening', flush=True)\n\
                     while True:\n    c, _ = s.accept(); f = c.makefile('rw')\n\
                     \x20   f.write(f.readline()); f.flush(); c.close()",
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut said = String::new();
        BufReader::new(boxed.0.stdout.take().unwrap())
            .read_line(&mut said)
            .unwrap();
        assert_eq!(said, "listening\n");
        crate::firewall::nft(
            "table ip tlnat {\n\
             \tchain forwarding {\n\
             \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
             \t\tiifname \"c0\" tcp dport 8080 dnat to 172.30.0.2:80\n\
             \t}\n\
             }\n",
        )
        .await
        .unwrap();
        assert_eq!(client(&["tcp", "198.19.1.1", "8080"]), "answered");
        crate::firewall::nft("delete table ip tlnat").await.unwrap();
        drop(boxed);
        ip("netns del tlbox");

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
        apply("tl52", 52, false, &[], &[]).await.unwrap();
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
        // Links as /sys/class/net has them: eth1 without ARP for a moment.
        let links = tempfile::tempdir().unwrap();
        let flags = |dev: &str, flags: &str| {
            std::fs::create_dir_all(links.path().join(dev)).unwrap();
            std::fs::write(links.path().join(dev).join("flags"), format!("{flags}\n")).unwrap();
        };
        let strict = |routes: &str| strict_rp_filter(dir.path(), links.path(), routes, &["tl0"]);
        assert_eq!(strict(routes), ["eth0", "eth1"], "flags unknown: ARP");
        flags("eth0", "0x1003");
        flags("eth1", "0x1091");
        assert_eq!(
            strict(routes),
            ["eth0"],
            "a point-to-point link without ARP"
        );
        flags("eth1", "0x1003");
        assert_eq!(strict(routes), ["eth0", "eth1"]);
        set("eth1", "2");
        assert_eq!(strict(routes), ["eth0"]);
        set("eth0", "0");
        set("all", "1");
        assert_eq!(strict(routes), ["eth0"], "all's 1 with the interface's 0");
        set("eth0", "2");
        assert!(strict(routes).is_empty(), "2 on each, with all's 1");
        assert!(strict("Iface\tDestination\n").is_empty());
        let text = strict_rp_filter_text(&["eth0".into(), "eth1".into()], &[]);
        assert!(text.contains("same network as eth0, eth1, peers"), "{text}");
        assert!(text.contains("on the router itself"), "{text}");
        assert!(text.contains("`sysctl -w net.ipv4.conf.eth0.rp_filter=2` and `sysctl -w net.ipv4.conf.eth1.rp_filter=2`"), "{text}");
        assert!(!text.contains("tunnel itself"), "{text}");
        let text = strict_rp_filter_text(&["eth0".into(), "eth1".into()], &["eth1".into()]);
        assert!(text.starts_with("the tunnel itself may stall"), "{text}");
        assert!(text.contains("by eth1, whose gateway"), "{text}");
    }

    #[test]
    #[ignore = "needs root"]
    fn a_strict_uplink_s_gateway_is_answered() {
        crate::testing::in_own_namespace("exit_use::tests::gateway_in_this_namespace");
    }

    /// Under a strict reverse-path check, with the exit node in use, the default gateway's own ARP
    /// requests are answered (ADR 0002, 5): the tunnel's packets to a peer behind it don't stall,
    /// also when it has forgotten this host, and nothing unmarked leaks to it by its route, while
    /// the gateway's route and refusal go on and off, nor once the TUN's holder is gone. A flushed
    /// ruleset lets out only what goes to the gateway itself, and the marks are back as soon as
    /// nf_tables tells of it.
    #[tokio::test]
    #[ignore = "run by a_strict_uplink_s_gateway_is_answered, in a namespace of its own"]
    async fn gateway_in_this_namespace() {
        use std::io::{BufRead, BufReader};
        use std::net::{TcpStream, UdpSocket};
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        if !crate::testing::own_process() {
            return;
        }
        let run = |program: &str, args: &[&str]| {
            let out = Command::new(program).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let ip = |args: &str| {
            run("ip", &args.split(' ').collect::<Vec<_>>());
        };
        let sysctl = |path: &str, value: &str| {
            std::fs::write(format!("/proc/sys/net/{path}"), value).unwrap();
        };
        // A child killed and waited for when the test ends, whether it passes or not.
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                _ = self.0.kill();
                _ = self.0.wait();
            }
        }
        let spawn = |args: &[&str]| {
            let mut child = Command::new(args[0])
                .args(&args[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut said = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut said)
                .unwrap();
            assert_eq!(said, "ready\n", "{args:?}");
            Child(child)
        };
        // Named namespaces are the machine's: those left by a run that failed go first. The
        // gateway, and behind it a peer of the tunnel, which echoes.
        for ns in ["tlgw", "tlpeer", "tlfwd"] {
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
            ip(&format!("netns add {ns}"));
        }
        ip("link add up0 type veth peer name up1 netns tlgw");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("-6 addr add 2001:db8:5::2/64 dev up0 nodad");
        ip("route add default via 198.18.5.1 dev up0");
        ip("-6 route add default via 2001:db8:5::1 dev up0");
        ip("-n tlgw link set up1 up");
        ip("-n tlgw addr add 198.18.5.1/24 dev up1");
        ip("-n tlgw -6 addr add 2001:db8:5::1/64 dev up1 nodad");
        // This host's entry for the gateway is kept: when it ages (after 15 to 45 s, by chance),
        // this host asks for the gateway, which learns this host from that request with no
        // answer of its own needed, and the stall without the route below ends early.
        let mac = run("ip", &["-n", "tlgw", "-br", "link", "show", "up1"]);
        let mac = mac.split_whitespace().nth(2).unwrap().to_owned();
        ip(&format!(
            "neigh replace 198.18.5.1 lladdr {mac} dev up0 nud permanent"
        ));
        ip("-n tlgw link add g0 type veth peer name p0 netns tlpeer");
        ip("-n tlgw link set g0 up");
        ip("-n tlgw addr add 203.0.113.1/24 dev g0");
        ip("-n tlpeer link set p0 up");
        ip("-n tlpeer addr add 203.0.113.77/24 dev p0");
        ip("-n tlpeer route add default via 203.0.113.1");
        run(
            "ip",
            &[
                "netns",
                "exec",
                "tlgw",
                "sysctl",
                "-qw",
                "net.ipv4.ip_forward=1",
            ],
        );
        // The gateway forgets this host often, and asks for it again.
        run(
            "ip",
            &[
                "netns",
                "exec",
                "tlgw",
                "sysctl",
                "-qw",
                "net.ipv4.neigh.up1.base_reachable_time_ms=1000",
            ],
        );
        let _echo = spawn(&[
            "ip",
            "netns",
            "exec",
            "tlpeer",
            "python3",
            "-c",
            "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.bind(('203.0.113.77', 7))\nprint('ready', flush=True)\nwhile True:\n    d, a = s.recvfrom(64)\n    s.sendto(d, a)",
        ]);
        // The gateway counts what this host sends it, and what goes past it.
        let counts = "table inet count {\n\
            \tcounter dns {}\n\tcounter peer {}\n\tcounter lan {}\n\tcounter forwarded {}\n\
            \tchain in {\n\
            \t\ttype filter hook prerouting priority -300; policy accept;\n\
            \t\tiifname \"up1\" ip saddr 198.19.2.2 ip daddr 198.18.5.1 counter name forwarded\n\
            \t\tiifname \"up1\" ip saddr 198.18.5.2 ip daddr 198.18.5.1 th dport 53 counter name dns\n\
            \t\tiifname \"up1\" ip saddr 198.18.5.2 ip daddr 203.0.113.77 th dport 9 counter name peer\n\
            \t\tiifname \"up1\" ip saddr 198.18.5.2 ip daddr 198.18.5.9 th dport 9 counter name lan\n\
            \t}\n}\n";
        let mut nft = Command::new("ip")
            .args(["netns", "exec", "tlgw", "nft", "-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut nft.stdin.take().unwrap(), counts.as_bytes()).unwrap();
        assert!(nft.wait().unwrap().success());
        let counted = || -> [u64; 3] {
            ["dns", "peer", "lan"].map(|name| {
                let listed = run(
                    "ip",
                    &[
                        "netns", "exec", "tlgw", "nft", "list", "counter", "inet", "count", name,
                    ],
                );
                let words: Vec<&str> = listed.split_whitespace().collect();
                let at = words.iter().position(|w| *w == "packets").unwrap();
                words[at + 1].parse().unwrap()
            })
        };

        let forwarded = || -> u64 {
            let listed = run(
                "ip",
                &[
                    "netns",
                    "exec",
                    "tlgw",
                    "nft",
                    "list",
                    "counter",
                    "inet",
                    "count",
                    "forwarded",
                ],
            );
            let words: Vec<&str> = listed.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "packets").unwrap();
            words[at + 1].parse().unwrap()
        };
        // A container or VM that this host forwards for, without NAT, so that the gateway tells
        // its packets from the host's own.
        ip("link add f0 type veth peer name f1 netns tlfwd");
        ip("link set f0 up");
        ip("addr add 198.19.2.1/24 dev f0");
        ip("-n tlfwd link set f1 up");
        ip("-n tlfwd addr add 198.19.2.2/24 dev f1");
        ip("-n tlfwd route add default via 198.19.2.1");
        sysctl("ipv4/ip_forward", "1");

        // The TUN, held as the daemon holds it, and nobody reading it.
        let holder = spawn(&[
            "python3",
            "-c",
            "import fcntl, os, struct, time\nf = os.open('/dev/net/tun', os.O_RDWR)\nfcntl.ioctl(f, 0x400454ca, struct.pack('16sH', b'tl52', 0x1001))\nprint('ready', flush=True)\ntime.sleep(600)",
        ]);
        ip("link set tl52 up");
        ip("addr add 100.64.0.5/32 dev tl52");
        // Strict on the uplink only (the kernel takes the stricter of `all` and the device's),
        // loose where the forwarded client comes in, so that its packets aren't dropped there.
        sysctl("ipv4/conf/all/rp_filter", "0");
        sysctl("ipv4/conf/up0/rp_filter", "1");
        sysctl("ipv4/conf/f0/rp_filter", "2");
        loosen("tl52").unwrap();
        // Found as the daemon finds them, from this namespace's /proc and /sys.
        let routes = std::fs::read_to_string("/proc/net/route").unwrap();
        let conf = std::path::Path::new("/proc/sys/net/ipv4/conf");
        let strict = strict_rp_filter(
            conf,
            std::path::Path::new("/sys/class/net"),
            &routes,
            &["tl52", DROP_LINK],
        );
        assert_eq!(strict, ["up0"]);
        let found = gateways(&routes, &strict, &[]);
        let gateway = Gateway {
            dev: "up0".into(),
            addr: "198.18.5.1".parse().unwrap(),
        };
        assert_eq!(found, std::slice::from_ref(&gateway));
        // In the daemon's order: the refusal, then the route; the route goes first.
        let on = || async {
            mark_connections("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap();
            apply("tl52", 52, false, &[], std::slice::from_ref(&gateway))
                .await
                .unwrap();
        };
        let off = || async {
            apply("tl52", 52, false, &[], &[]).await.unwrap();
            mark_connections("tl52", &[]).await.unwrap();
        };
        on().await;

        // The tunnel's packets to the peer, as the node's socket sends them: marked, every 10 ms
        // for `secs`, the gateway's entry for this host flushed at `flush`. The longest time
        // without an answer.
        mark_own();
        let tunnel = |secs: f64, flush: Option<f64>| {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            own(&socket).unwrap();
            socket.connect("203.0.113.77:7").unwrap();
            socket.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let (mut last, mut longest, mut answered) = (start, Duration::ZERO, 0);
            let mut flush = flush.map(Duration::from_secs_f64);
            let mut buf = [0u8; 64];
            while start.elapsed() < Duration::from_secs_f64(secs) {
                if flush.is_some_and(|at| start.elapsed() >= at) {
                    run("ip", &["-n", "tlgw", "neigh", "flush", "dev", "up1"]);
                    flush = None;
                }
                _ = socket.send(b"x");
                std::thread::sleep(Duration::from_millis(10));
                while socket.recv(&mut buf).is_ok() {
                    answered += 1;
                    longest = longest.max(last.elapsed());
                    last = Instant::now();
                }
            }
            (answered, longest.max(last.elapsed()))
        };
        let (answered, longest) = tunnel(20.0, Some(0.0));
        assert!(
            answered > 1000 && longest < Duration::from_millis(500),
            "untouched: {answered} answers, {longest:?} without one"
        );
        let (answered, longest) = tunnel(12.0, Some(2.0));
        assert!(
            answered > 600 && longest < Duration::from_millis(500),
            "flushed: {answered} answers, {longest:?} without one"
        );
        // With `allow_lan`, the uplink's network, 198.18.5.0/24, is public and not let past: its
        // gateway is still routed by the uplink, and the tunnel holds over the same flush (#46).
        let lan = crate::host::lan_subnets("tl52").await.unwrap();
        assert!(lan.contains(&"198.18.5.0/24".parse().unwrap()), "{lan:?}");
        let (still, routed) = strict_and_gateways(&routes, &strict, &lan);
        assert_eq!(still, strict);
        assert_eq!(routed, std::slice::from_ref(&gateway));
        mark_connections("tl52", &routed).await.unwrap();
        apply("tl52", 52, false, &lan, &routed).await.unwrap();
        let (answered, longest) = tunnel(12.0, Some(2.0));
        assert!(
            answered > 600 && longest < Duration::from_millis(500),
            "with allow_lan: {answered} answers, {longest:?} without one"
        );
        on().await;
        // Without the gateway's route, the same flush stalls the tunnel: what is tested above is
        // its ARP.
        off().await;
        let (_, longest) = tunnel(6.0, Some(1.0));
        assert!(
            longest > Duration::from_secs(3),
            "without the route: {longest:?} without an answer"
        );
        on().await;
        // IPv6 has no such check: the gateway finds this host again by neighbour discovery.
        run("ip", &["-n", "tlgw", "-6", "neigh", "flush", "dev", "up1"]);
        run(
            "ip",
            &[
                "netns",
                "exec",
                "tlgw",
                "ping",
                "-6",
                "-c1",
                "-W2",
                "2001:db8:5::2",
            ],
        );

        // The host's own programs, unmarked, every 20 ms for `secs`: UDP and TCP to the gateway's
        // port 53, and port 9 at the peer and at a neighbour.
        let probes = |secs: f64| {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs_f64(secs) {
                for to in ["198.18.5.1:53", "203.0.113.77:9", "198.18.5.9:9"] {
                    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
                    _ = udp.send_to(b"q", to);
                    _ = TcpStream::connect_timeout(&to.parse().unwrap(), Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let before = counted();
        probes(3.0);
        assert_eq!(counted(), before, "leaked with the gateway's route");
        // A query to a resolver on the router fails at once, by UDP and by TCP.
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.connect("198.18.5.1:53").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let asked = Instant::now();
        let failed = udp
            .send(b"q")
            .err()
            .or_else(|| udp.recv(&mut [0u8; 64]).err());
        assert!(
            failed.is_some() && asked.elapsed() < Duration::from_millis(200),
            "{failed:?} after {:?}",
            asked.elapsed()
        );
        let asked = Instant::now();
        let refused =
            TcpStream::connect_timeout(&"198.18.5.1:53".parse().unwrap(), Duration::from_secs(2));
        assert!(
            refused.is_err() && asked.elapsed() < Duration::from_millis(200),
            "{refused:?} after {:?}",
            asked.elapsed()
        );
        // Nor does the forwarded client's, to the router's resolver or anything else of it: the
        // gateway's route is for the host's ARP, and the refusal is in the forward hook too.
        let before = forwarded();
        let sent = Command::new("ip")
            .args(["netns", "exec", "tlfwd", "python3", "-c"])
            .arg(
                "import socket\n\
                 for port in (53, 9):\n\
                 \x20   u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
                 \x20   for _ in range(5): u.sendto(b'q', ('198.18.5.1', port))\n\
                 \x20   t = socket.socket(); t.settimeout(1)\n\
                 \x20   try: t.connect(('198.18.5.1', port))\n\
                 \x20   except OSError: pass\n\
                 print('sent')",
            )
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&sent.stdout), "sent\n", "{sent:?}");
        assert_eq!(
            forwarded(),
            before,
            "a forwarded client reached the gateway"
        );
        // On and off, in the daemon's order, while the probes go on.
        let before = counted();
        let probing = std::thread::spawn(move || probes(8.0));
        for _ in 0..20 {
            off().await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            on().await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        probing.join().unwrap();
        assert_eq!(
            counted(),
            before,
            "leaked while the gateway's route went on and off"
        );
        // The TUN's holder gone, as when the daemon is killed: route and refusal stay.
        drop(holder);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let before = counted();
        probes(3.0);
        assert_eq!(counted(), before, "leaked without the TUN");

        // A flushed ruleset: the gateway's route alone lets out only what goes to the gateway.
        run("nft", &["flush", "ruleset"]);
        let before = counted();
        probes(2.0);
        let after = counted();
        assert!(
            after[0] > before[0],
            "nothing to the gateway: {before:?} {after:?}"
        );
        assert_eq!(after[1..], before[1..], "leaked past the gateway");
        // Put back as the daemon does, once nf_tables tells of the flush: how long after it.
        mark_connections("tl52", std::slice::from_ref(&gateway))
            .await
            .unwrap();
        let mut changes = crate::firewall::Changes::watch().unwrap();
        let settle = crate::config::Changes::default().settle();
        let flushed = Instant::now();
        run("nft", &["flush", "ruleset"]);
        changes.next(settle).await.unwrap();
        assert!(
            !marks_in_place("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap()
        );
        mark_connections("tl52", std::slice::from_ref(&gateway))
            .await
            .unwrap();
        let window = flushed.elapsed();
        assert!(
            marks_in_place("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap()
        );
        eprintln!("the marks were back {window:?} after the flush (settling {settle:?})");
        assert!(window < Duration::from_secs(2), "{window:?}");
        let before = counted();
        probes(1.0);
        assert_eq!(counted(), before, "leaked once the marks were back");
        // An emptied chain, or one rule less, is told of too, and seen.
        for change in [
            "flush chain inet taillightd_marks refusing_forwarded",
            "delete chain inet taillightd_marks refusing_forwarded",
        ] {
            mark_connections("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap();
            changes.next(settle).await.unwrap();
            assert!(
                marks_in_place("tl52", std::slice::from_ref(&gateway))
                    .await
                    .unwrap()
            );
            run("nft", &change.split(' ').collect::<Vec<_>>());
            changes.next(settle).await.unwrap();
            assert!(
                !marks_in_place("tl52", std::slice::from_ref(&gateway))
                    .await
                    .unwrap(),
                "{change}"
            );
        }
        mark_connections("tl52", std::slice::from_ref(&gateway))
            .await
            .unwrap();
        let listed = run(
            "nft",
            &["-a", "list", "chain", "inet", MARKS_TABLE, "leaving"],
        );
        let handle = listed
            .lines()
            .filter_map(|line| line.rsplit_once("# handle ").map(|(_, h)| h.trim()))
            .next_back()
            .unwrap()
            .to_owned();
        changes.next(settle).await.unwrap();
        run(
            "nft",
            &[
                "delete",
                "rule",
                "inet",
                MARKS_TABLE,
                "leaving",
                "handle",
                &handle,
            ],
        );
        changes.next(settle).await.unwrap();
        assert!(
            !marks_in_place("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap()
        );
        // One rule replaced by another, in place: the same number of rules.
        mark_connections("tl52", std::slice::from_ref(&gateway))
            .await
            .unwrap();
        let listed = run(
            "nft",
            &["-a", "list", "chain", "inet", MARKS_TABLE, "leaving"],
        );
        let handle = listed
            .lines()
            .filter_map(|line| line.rsplit_once("# handle ").map(|(_, h)| h.trim()))
            .next_back()
            .unwrap()
            .to_owned();
        changes.next(settle).await.unwrap();
        assert!(
            marks_in_place("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap()
        );
        run(
            "nft",
            &[
                "replace",
                "rule",
                "inet",
                MARKS_TABLE,
                "leaving",
                "handle",
                &handle,
                "accept",
            ],
        );
        changes.next(settle).await.unwrap();
        assert!(
            !marks_in_place("tl52", std::slice::from_ref(&gateway))
                .await
                .unwrap()
        );
        for ns in ["tlgw", "tlpeer", "tlfwd"] {
            ip(&format!("netns del {ns}"));
        }
    }

    /// The default gateways of strict uplinks, from /proc/net/route: each address once, by the
    /// uplink with the lowest metric; none for a default without a gateway (point-to-point), for
    /// an uplink that isn't strict, or for a gateway in a LAN that `allow_lan` lets past.
    #[test]
    fn gateways_of_strict_uplinks_are_found() {
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n\
            eth1\t00000000\t0101A8C0\t0003\t0\t0\t50\t00000000\n\
            wlan0\t00000000\t010A0A0A\t0003\t0\t0\t600\t00000000\n\
            eth2\t00000000\t01020304\t0003\t0\t0\t10\t00000000\n\
            ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n\
            eth0\t0000000A\t0201A8C0\t0003\t0\t0\t0\t000000FF\n";
        let strict: Vec<String> = ["eth0", "eth1", "wlan0", "ppp0"].map(Into::into).into();
        let gateway = |dev: &str, addr: &str| Gateway {
            dev: dev.into(),
            addr: addr.parse().unwrap(),
        };
        assert_eq!(
            gateways(routes, &strict, &[]),
            [
                gateway("wlan0", "10.10.10.1"),
                gateway("eth1", "192.168.1.1")
            ]
        );
        assert_eq!(
            gateways(routes, &strict, &[net("192.168.1.0/24")]),
            [gateway("wlan0", "10.10.10.1")]
        );
        assert!(gateways("Iface\n", &strict, &[]).is_empty());
        // A public network on a strict uplink isn't let past by `allow_lan`: its gateway still
        // needs a route of its own, and its uplink stays strict (#46). eth2 isn't strict.
        let public = [
            net("192.168.1.0/24"),
            net("10.10.10.0/24"),
            net("4.3.2.0/24"),
        ];
        assert_eq!(
            gateways(routes, &strict, &[net("4.3.2.0/24")]),
            gateways(routes, &strict, &[])
        );
        let (still, routed) = strict_and_gateways(routes, &strict, &public);
        assert_eq!(still, ["ppp0"], "the private ones' gateways are thrown");
        assert!(routed.is_empty());
        let (still, routed) = strict_and_gateways(routes, &strict, &[net("198.18.0.0/24")]);
        assert_eq!(still, strict);
        assert_eq!(routed, gateways(routes, &strict, &[]));
        let both: Vec<String> = ["eth2", "eth1"].map(Into::into).into();
        let (still, routed) = strict_and_gateways(routes, &both, &public);
        assert_eq!(still, ["eth2"]);
        assert_eq!(routed, [gateway("eth2", "4.3.2.1")]);
        // Routed by its uplink, and read back as `ip -j` lists it.
        let want = wanted("tl0", None, false, &[], &[gateway("eth1", "192.168.1.1")]);
        let route = Route {
            kind: Kind::Gateway("eth1".into()),
            dst: net("192.168.1.1/32"),
        };
        assert!(want.contains(&route));
        assert_eq!(
            adding(&route, 52).join(" "),
            "-4 route replace 192.168.1.1/32 dev eth1 scope link table 52"
        );
        let json = r#"[{"dst":"192.168.1.1","dev":"eth1","scope":"link","flags":[]}]"#;
        assert!(parse_routes(json, false).unwrap().contains(&route));
        assert!(
            !wanted("tl0", None, true, &[], &[gateway("eth1", "192.168.1.1")]).contains(&route)
        );
        // Refused there unless marked: TCP reset, the rest at once by ICMP.
        let ruleset = marks_ruleset("tl0", &[gateway("eth1", "192.168.1.1")]);
        let unmarked = "oifname \"eth1\" ip daddr 192.168.1.1 meta mark and 0xff0000 != 0x80000";
        assert!(
            ruleset.contains(&format!(
                "{unmarked} meta l4proto tcp reject with tcp reset"
            )),
            "{ruleset}"
        );
        assert!(
            ruleset.contains(&format!("{unmarked} reject with icmpx admin-prohibited")),
            "{ruleset}"
        );
        assert!(!marks_ruleset("tl0", &[]).contains("ip daddr"));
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
        let want = wanted("tl0", None, false, &[], &[]);
        for route in &routes {
            assert!(want.contains(route), "{route:?}");
        }
        assert_eq!(routes.len(), 4);
        let json = r#"[{"dst":"default","dev":"taillight-drop","metric":4000000000,"flags":["linkdown"]},
            {"dst":"default","dev":"tl0","metric":0,"flags":[]}]"#;
        let routes = parse_routes(json, false).unwrap();
        let want = wanted("tl0", Some(DROP_LINK), false, &[], &[]);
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
