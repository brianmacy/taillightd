//! The kernel's part of forwarding: NAT out to the internet, the exit node's "guest Wi-Fi" rule,
//! and MSS clamping, as one nftables table that is replaced as a whole.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::{
    process::Command,
    time::{Duration, Instant},
};

use crate::host::{TAILNET_V4, TAILNET_V6};

/// Our own table. Nothing else of the ruleset is touched.
pub const TABLE: &str = "taillightd";

/// Never reached through the exit node's default route, even if they are the host's own: Go's
/// `removeFromDefaultRoute` (private and link-local ranges, multicast, the tailnet's own ranges).
pub const NEVER_V4: [&str; 6] = [
    "192.168.0.0/16",
    "172.16.0.0/12",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "100.64.0.0/10",
];
pub const NEVER_V6: [&str; 3] = ["fe80::/10", "ff00::/8", "fd7a:115c:a1e0::/48"];

/// Addresses that mean something only on a host or its own link (loopback, link-local with a cloud's
/// metadata service, multicast, broadcast). No client reaches them, not even through a route that
/// takes them in (as Go after TS-2026-011).
pub const HOST_SCOPED_V4: [&str; 4] = [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255",
];
pub const HOST_SCOPED_V6: [&str; 3] = ["::1", "fe80::/10", "ff00::/8"];

/// What the table is built from.
#[derive(Debug, Clone, PartialEq)]
pub struct Rules {
    pub tun: String,
    /// This node's tailnet addresses: the only local ones clients reach through the tunnel.
    pub self_v4: Ipv4Addr,
    pub self_v6: Ipv6Addr,
    /// Subnets of the host's interfaces, which a default route must not reach (Go's
    /// `shrinkDefaultRoute`).
    pub lan: Vec<IpNet>,
    /// Subnets this node offers: reachable even where they overlap the blocked ones.
    pub offered: Vec<IpNet>,
    pub clamp_mss: bool,
    /// Where the SSH service listens, if there is one: clients' port 22 is redirected there.
    pub ssh_port: Option<u16>,
    /// Whether this host uses another node as its exit node (ADR 0002): then it offers none, the
    /// tunnel reaches only its own address and the subnets it offers, what the host forwards
    /// (containers, VMs) goes out through the tunnel as the node's address, and connections that
    /// come in on another interface are answered past the tunnel.
    pub using: bool,
    /// Whether the node offers itself as an exit node now: the settings say so, and `taillightd
    /// down` doesn't hold it back. Otherwise the tunnel reaches only the node and the subnets it
    /// offers, as while using one (#49).
    pub exit: bool,
    /// While using an exit node, the links whose new connections the host may forward into the
    /// tunnel: containers' and VMs' bridges, not the uplinks, where a neighbour could send
    /// through this host as the node (#47). `exit_node.forward_from`, or [`local_links`].
    pub local_links: Vec<String>,
    /// `exit_node.forward_from`: `None` for [`local_links`].
    pub forward_from: Option<Vec<String>>,
    /// The default gateways of the host's uplinks that are in the tailnet's range, as on a
    /// carrier-grade NAT uplink: each is let past the spoofing drop by its own uplink, for its
    /// DHCP and ICMP (#43). Everything else from that range on another interface stays dropped.
    pub cgnat_gateways: Vec<crate::exit_use::Gateway>,
    /// The tailnet's IPv4 addresses, of the peers and of this node: a gateway with one of them
    /// isn't let past, as a host on that network could send as the peer (#43). Not in the table.
    pub tailnet_v4: std::collections::BTreeSet<Ipv4Addr>,
}

/// The default gateways in `/proc/net/route`'s `routes` of links other than `tun` that are in
/// the tailnet's IPv4 range, each once, by the uplink with the lowest metric, but for those with
/// an address of the tailnet's, `taken`.
pub fn cgnat_gateways_in(
    routes: &str,
    tun: &str,
    taken: &std::collections::BTreeSet<Ipv4Addr>,
) -> Vec<crate::exit_use::Gateway> {
    let tailnet: Ipv4Net = TAILNET_V4.parse().unwrap();
    let mut uplinks: Vec<String> = routes
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .filter(|dev| *dev != tun)
        .map(str::to_owned)
        .collect();
    uplinks.sort();
    uplinks.dedup();
    let (gateways, apart): (Vec<_>, Vec<_>) = crate::exit_use::gateways(routes, &uplinks, &[])
        .into_iter()
        .filter(|gateway| tailnet.contains(&gateway.addr))
        .partition(|gateway| !taken.contains(&gateway.addr));
    tell_apart(apart);
    gateways
}

/// Says once which gateways are left out for an address of the tailnet's, and again when that
/// changes.
fn tell_apart(apart: Vec<crate::exit_use::Gateway>) {
    static TOLD: std::sync::Mutex<Vec<crate::exit_use::Gateway>> =
        std::sync::Mutex::new(Vec::new());
    let mut told = TOLD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *told != apart {
        if !apart.is_empty() {
            tracing::warn!(
                gateways = ?apart,
                "an uplink's gateway has the address of a node of the tailnet: dropped as spoofed"
            );
        }
        *told = apart;
    }
}

/// [`cgnat_gateways_in`] of the kernel's main table now; none where it can't be read.
pub fn cgnat_gateways(
    tun: &str,
    taken: &std::collections::BTreeSet<Ipv4Addr>,
) -> Vec<crate::exit_use::Gateway> {
    std::fs::read_to_string("/proc/net/route")
        .map(|routes| cgnat_gateways_in(&routes, tun, taken))
        .unwrap_or_default()
}

/// The links whose new connections a host that uses an exit node forwards into the tunnel, when
/// the settings name none (#47): virtual Ethernet links that carry no default route, IPv4 or IPv6,
/// in the main table, as a container's or a VM's bridge doesn't. Not a network card or a link on
/// one (a VLAN, a bond, a bridge with a card as its port), where a LAN's neighbours could route
/// through this host even without a default route there, as on a second card, or one whose default
/// route is in another table or gone for a moment; not a VPN's link or another that isn't
/// Ethernet (tun, WireGuard, PPP, IP tunnels), which has other people's machines on its far side;
/// not a tap or a bridge with a tap as a port, as a layer 2 VPN's (OpenVPN's `tap`) can't be told
/// from a VM's: [`taps_left_out`]; not an uplink; not a bridge's port, whose traffic comes in on
/// the bridge; not `tun`, loopback or the exit node's drop link. A host that routes a LAN, a VPN
/// or its VMs' taps through the exit node names their link in `exit_node.forward_from`.
pub fn local_links(tun: &str) -> Vec<String> {
    let (links, v4, v6) = links_and_routes();
    local_links_in(&links, &v4, &v6, tun)
}

/// The links that [`local_links`] would take but leaves out as taps, or bridges with a tap as a
/// port: a VM's and a layer 2 VPN's look the same.
pub fn taps_left_out(tun: &str) -> Vec<String> {
    let (links, v4, v6) = links_and_routes();
    taps_left_out_in(&links, &v4, &v6, tun)
}

/// The links in `/sys/class/net`, and the main table's routes, IPv4 and IPv6.
fn links_and_routes() -> (Vec<Link>, String, String) {
    let net = std::path::Path::new("/sys/class/net");
    // The tun driver's links, tun and tap, have its flags.
    let tap = |name: &std::ffi::OsStr| net.join(name).join("tun_flags").exists();
    let links: Vec<Link> = std::fs::read_dir(net)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .map(|name| Link {
                    hardware: on_hardware(net, &name, 0),
                    bridge_port: net.join(&name).join("brport").exists(),
                    ethernet: std::fs::read_to_string(net.join(&name).join("type"))
                        .is_ok_and(|kind| kind.trim() == ETHERNET),
                    tap: tap(name.as_ref()),
                    tap_port: std::fs::read_dir(net.join(&name).join("brif")).is_ok_and(|ports| {
                        ports
                            .filter_map(Result::ok)
                            .any(|port| tap(&port.file_name()))
                    }),
                    name,
                })
                .collect()
        })
        .unwrap_or_default();
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    (links, read("/proc/net/route"), read("/proc/net/ipv6_route"))
}

/// `/sys/class/net/X/type` of an Ethernet link (`ARPHRD_ETHER`).
const ETHERNET: &str = "1";

/// A link as [`local_links`] sees it.
#[derive(Debug, Clone)]
pub struct Link {
    pub name: String,
    /// A network card, or a link on one: [`on_hardware`].
    pub hardware: bool,
    /// A bridge's port.
    pub bridge_port: bool,
    /// Of type Ethernet, as bridges, veth and taps are; a tun or WireGuard link, PPP or an IP
    /// tunnel is not.
    pub ethernet: bool,
    /// The tun driver's, in tap mode: a VM's or a layer 2 VPN's, as OpenVPN's `tap`.
    pub tap: bool,
    /// A bridge with a tap among its ports.
    pub tap_port: bool,
}

/// Whether the link `name` in `net` (`/sys/class/net`) is a device's, a card's, or stands on such
/// a link through its `lower_*` links, as a VLAN, a bond or a bridge does on its card.
fn on_hardware(net: &std::path::Path, name: &str, depth: usize) -> bool {
    let dir = net.join(name);
    if dir.join("device").exists() {
        return true;
    }
    // Stacks are shallow; a loop can't go on for ever.
    depth < 8
        && std::fs::read_dir(&dir).is_ok_and(|entries| {
            entries.filter_map(Result::ok).any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .and_then(|file| file.strip_prefix("lower_"))
                    .is_some_and(|lower| on_hardware(net, lower, depth + 1))
            })
        })
}

/// [`local_links`] of the `links`, and the main table's routes as `/proc/net/route` and
/// `/proc/net/ipv6_route` list them.
pub fn local_links_in(links: &[Link], routes_v4: &str, routes_v6: &str, tun: &str) -> Vec<String> {
    candidates(links, routes_v4, routes_v6, tun)
        .filter(|link| !link.tap && !link.tap_port)
        .map(|link| link.name.clone())
        .collect()
}

/// [`taps_left_out`] of the `links` and the routes, as [`local_links_in`] takes them.
pub fn taps_left_out_in(
    links: &[Link],
    routes_v4: &str,
    routes_v6: &str,
    tun: &str,
) -> Vec<String> {
    candidates(links, routes_v4, routes_v6, tun)
        .filter(|link| link.tap || link.tap_port)
        .map(|link| link.name.clone())
        .collect()
}

/// The virtual Ethernet links without a default route, taps among them, sorted by name.
fn candidates<'a>(
    links: &'a [Link],
    routes_v4: &str,
    routes_v6: &str,
    tun: &str,
) -> impl Iterator<Item = &'a Link> {
    let mut uplinks: Vec<&str> = routes_v4
        .lines()
        .skip(1)
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            // Iface, Destination, Gateway, Flags, RefCnt, Use, Metric, Mask: a default route has
            // a destination and a mask of 0.
            (words.len() > 7 && words[1] == "00000000" && words[7] == "00000000")
                .then_some(words[0])
        })
        .collect();
    uplinks.extend(routes_v6.lines().filter_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        // Destination, its prefix length, ..., the device last; `lo`'s unreachable defaults aside.
        (words.len() >= 10 && words[0].bytes().all(|b| b == b'0') && words[1] == "00")
            .then(|| words[9])
            .filter(|dev| *dev != "lo")
    }));
    let mut kept: Vec<&Link> = links
        .iter()
        .filter(|link| {
            let name = link.name.as_str();
            link.ethernet
                && !link.hardware
                && !link.bridge_port
                && name != tun
                && name != "lo"
                && name != crate::exit_use::DROP_LINK
                && !uplinks.contains(&name)
                && plain_link(name)
        })
        .collect();
    kept.sort_by(|a, b| a.name.cmp(&b.name));
    kept.into_iter()
}

/// Whether `name` can be a link's name in the table as it is: Linux allows nearly any bytes, the
/// table's quotes would not.
pub fn plain_link(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@:+".contains(&b))
}

/// Says which taps, and bridges with a tap as a port, the host doesn't forward from into the
/// tunnel, once for each change.
fn tell_taps(taps: Vec<String>) {
    static TOLD: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let mut told = TOLD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *told == taps {
        return;
    }
    if !taps.is_empty() {
        tracing::info!(
            links = ?taps,
            "using an exit node: nothing the host forwards from these goes into the tunnel, as \
             a tap, or a bridge with one as a port, may be a layer 2 VPN's as well as a VM's: a \
             VM host whose VMs use the exit node names their bridge in exit_node.forward_from"
        );
    }
    *told = taps;
}

/// Says which links the host forwards from into the tunnel, once for each change.
fn tell_links(using: bool, links: &[String]) {
    if !using {
        return;
    }
    if links.is_empty() {
        tracing::info!(
            "using an exit node: nothing the host forwards goes into the tunnel, as it has no \
             virtual Ethernet link without a default route; not from network cards, the links on \
             them or VPNs either: a LAN or VPN routed through the exit node needs its link in \
             exit_node.forward_from"
        );
    } else {
        tracing::info!(
            ?links,
            "using an exit node: what the host forwards from these links goes into the tunnel as \
             this node; not from network cards, the links on them, VPNs or the uplinks: a LAN or \
             VPN routed through the exit node needs its link in exit_node.forward_from"
        );
    }
}

impl Rules {
    /// The ruleset for `nft -f`: one transaction that replaces our table.
    pub fn ruleset(&self) -> String {
        let tun = &self.tun;
        let never_v4 = NEVER_V4.iter().map(|net| net.parse::<Ipv4Net>().unwrap());
        let never_v6 = NEVER_V6.iter().map(|net| net.parse::<Ipv6Net>().unwrap());
        let blocked_v4 = set(never_v4.chain(v4(&self.lan)));
        let blocked_v6 = set(never_v6.chain(v6(&self.lan)));
        let offered = format!(
            "{}{}",
            elements("offered_v4", "ipv4_addr", v4(&self.offered)),
            elements("offered_v6", "ipv6_addr", v6(&self.offered)),
        );
        let (self_v4, self_v6) = (self.self_v4, self.self_v6);
        // Each by its own uplink only: from another interface, its address is spoofed.
        let cgnat_gateways: String = self
            .cgnat_gateways
            .iter()
            .map(|crate::exit_use::Gateway { dev, addr }| {
                format!("\t\tiifname \"{dev}\" ip saddr {addr} return\n")
            })
            .collect();
        let clamp = if self.clamp_mss {
            format!(
                "\t\tiifname \"{tun}\" tcp flags syn tcp option maxseg size set rt mtu\n\
                 \t\toifname \"{tun}\" tcp flags syn tcp option maxseg size set rt mtu\n"
            )
        } else {
            String::new()
        };

        let (host_v4, host_v6) = (HOST_SCOPED_V4.join(", "), HOST_SCOPED_V6.join(", "));
        let host_scoped = format!(
            "\t\tiifname \"{tun}\" ip daddr {{ {host_v4} }} drop\n\
             \t\tiifname \"{tun}\" ip6 daddr {{ {host_v6} }} drop\n"
        );

        // A TCP packet from a client that neither starts a connection nor belongs to one this host knows:
        // one of a connection that went through another exit node, or through this one before conntrack
        // was emptied. It can't go on, as the server would see another address or none of the state.
        let stale = "tcp flags & (fin | syn | rst | ack) != syn ct state new";

        let ssh = match self.ssh_port {
            Some(port) => format!(
                "\tchain prerouting {{\n\
                 \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
                 \t\tiifname \"{tun}\" ip daddr {self_v4} tcp dport 22 redirect to :{port}\n\
                 \t\tiifname \"{tun}\" ip6 daddr {self_v6} tcp dport 22 redirect to :{port}\n\
                 \t}}\n"
            ),
            None => String::new(),
        };

        // Using an exit node: the tunnel leads nowhere but to the node and what it offers, the host's
        // forwarded traffic may go into it as the node's address (but not to the tailnet, which
        // it would reach as this node). The connection marks of ADR 0002, 4 are `exit_use`'s.
        // From the host's own links only, not from a neighbour on an uplink (#47).
        let from_links = if self.local_links.is_empty() {
            String::new()
        } else {
            let links = self
                .local_links
                .iter()
                .map(|link| format!("\"{link}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "\t\tiifname {{ {links} }} oifname \"{tun}\" ip daddr != {TAILNET_V4} ct state new accept\n\
                 \t\tiifname {{ {links} }} oifname \"{tun}\" ip6 daddr != {TAILNET_V6} ct state new accept\n"
            )
        };
        // Offering no exit node, the tunnel reaches only the node and the subnets it offers (#49).
        let only_offered = if !self.using && !self.exit {
            format!(
                "\t\tiifname \"{tun}\" ip daddr != @offered_v4 drop\n\
                 \t\tiifname \"{tun}\" ip6 daddr != @offered_v6 drop\n"
            )
        } else {
            String::new()
        };
        let (using_forward, using_masquerade) = if self.using {
            (
                // Replies to what the host forwarded come back to its own address, which conntrack
                // has changed back by now.
                format!(
                    "\t\tiifname \"{tun}\" ct state {{ established, related }} accept\n\
                     \t\tiifname \"{tun}\" ip daddr != @offered_v4 drop\n\
                     \t\tiifname \"{tun}\" ip6 daddr != @offered_v6 drop\n\
                     {from_links}"
                ),
                format!(
                    "\t\toifname \"{tun}\" ip saddr != {self_v4} masquerade\n\
                     \t\toifname \"{tun}\" ip6 saddr != {self_v6} masquerade\n"
                ),
            )
        } else {
            (String::new(), String::new())
        };

        // `add` then `delete` makes the delete safe when the table does not exist yet.
        format!(
            "add table inet {TABLE}\n\
             delete table inet {TABLE}\n\
             table inet {TABLE} {{\n\
             \tset blocked_v4 {{\n\t\ttype ipv4_addr; flags interval; auto-merge\n\t\telements = {{ {blocked_v4} }}\n\t}}\n\
             \tset blocked_v6 {{\n\t\ttype ipv6_addr; flags interval; auto-merge\n\t\telements = {{ {blocked_v6} }}\n\t}}\n\
             \tset resets_v4 {{\n\t\ttype ipv4_addr; size {RESET_CLIENTS}; flags dynamic, timeout; timeout 1m\n\t}}\n\
             \tset resets_v6 {{\n\t\ttype ipv6_addr; size {RESET_CLIENTS}; flags dynamic, timeout; timeout 1m\n\t}}\n\
             {offered}\
             {ssh}\
             \tchain spoofing {{\n\
             \t\ttype filter hook prerouting priority raw; policy accept;\n\
             \t\tiifname != {{ \"lo\", \"{tun}\" }} ip daddr {self_v4} drop\n\
             \t\tiifname != {{ \"lo\", \"{tun}\" }} ip6 daddr {self_v6} drop\n\
             {cgnat_gateways}\
             \t\tiifname != {{ \"lo\", \"{tun}\" }} ip saddr {TAILNET_V4} drop\n\
             \t\tiifname != {{ \"lo\", \"{tun}\" }} ip6 saddr {TAILNET_V6} drop\n\
             \t}}\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority filter; policy accept;\n\
             {host_scoped}\
             \t\tiifname \"{tun}\" ip daddr {self_v4} accept\n\
             \t\tiifname \"{tun}\" ip6 daddr {self_v6} accept\n\
             \t\tiifname \"{tun}\" ip daddr @offered_v4 accept\n\
             \t\tiifname \"{tun}\" ip6 daddr @offered_v6 accept\n\
             \t\tiifname \"{tun}\" ip daddr @blocked_v4 drop\n\
             \t\tiifname \"{tun}\" ip6 daddr @blocked_v6 drop\n\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority filter; policy accept;\n\
             {clamp}\
             {host_scoped}\
             \t\tiifname \"{tun}\" ct state invalid drop\n\
             {only_offered}\
             {using_forward}\
             \t\tiifname != \"{tun}\" oifname \"{tun}\" ct state != {{ established, related }} drop\n\
             \t\tiifname \"{tun}\" ip daddr @offered_v4 {stale} goto stale\n\
             \t\tiifname \"{tun}\" ip6 daddr @offered_v6 {stale} goto stale\n\
             \t\tiifname \"{tun}\" ip daddr @offered_v4 accept\n\
             \t\tiifname \"{tun}\" ip6 daddr @offered_v6 accept\n\
             \t\tiifname \"{tun}\" ip daddr @blocked_v4 drop\n\
             \t\tiifname \"{tun}\" ip6 daddr @blocked_v6 drop\n\
             \t\tiifname \"{tun}\" {stale} goto stale\n\
             \t}}\n\
             \tchain stale {{\n\
             \t\ttcp flags & (syn | rst) == 0 update @resets_v4 {{ ip saddr limit rate {RESETS}/second burst {RESET_BURST} packets }} reject with tcp reset\n\
             \t\ttcp flags & (syn | rst) == 0 update @resets_v6 {{ ip6 saddr limit rate {RESETS}/second burst {RESET_BURST} packets }} reject with tcp reset\n\
             \t\tdrop\n\
             \t}}\n\
             \tchain postrouting {{\n\
             \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
             \t\tiifname \"{tun}\" oifname != \"{tun}\" masquerade\n\
             {using_masquerade}\
             \t}}\n\
             }}\n"
        )
    }

    /// Installs the table. Returns how nft lists it then, to see later whether it is still so.
    pub async fn apply(&self) -> anyhow::Result<String> {
        nft(&self.ruleset())
            .await
            .context("installing the nftables table")?;
        listing()
            .await?
            .context("the nftables table is not there after installing it")
    }

    /// One round of keeping the table: follows the host's networks, `lan`, as `host::lan_subnets`
    /// found them. Returns whether the table had to be put back. A [`Lost`] error means that the
    /// table is not as it should be and can't be made so.
    pub async fn keep(
        &mut self,
        installed: &mut String,
        lan: anyhow::Result<Vec<IpNet>>,
    ) -> anyhow::Result<bool> {
        // The table as it is first, whatever else fails.
        let put_back = self.ensure(installed).await.map_err(Lost)?;
        let lan = lan.context("listing this machine's networks")?;
        let cgnat_gateways = cgnat_gateways(&self.tun, &self.tailnet_v4);
        let local_links = self.links_now();
        if lan == self.lan
            && cgnat_gateways == self.cgnat_gateways
            && local_links == self.local_links
        {
            return Ok(put_back);
        }
        tracing::info!(?lan, ?cgnat_gateways, "this machine's networks changed");
        if local_links != self.local_links {
            tell_links(self.using, &local_links);
        }
        let new = Self {
            lan,
            cgnat_gateways,
            local_links,
            ..self.clone()
        };
        match new.apply().await {
            Ok(listing) => {
                *installed = listing;
                *self = new;
                Ok(put_back)
            }
            // `nft -f` is one transaction, so the table should be as it was. Only then may the
            // node go on: with the old networks blocked, if not the new ones.
            Err(e) => match listing().await {
                Ok(Some(now)) if comparable(&now) == comparable(installed) => Err(e),
                _ => Err(Lost(e).into()),
            },
        }
    }

    /// The table for the exit node's settings, `exit_node`, installed if that changed, as a
    /// reload may change it (#43): whether one is used, whether this node offers itself as one,
    /// also as `taillightd down` holds that back (`held`, #49), and the links forwarded from
    /// (#47). `installed` is updated.
    pub async fn follow_exit(
        &mut self,
        exit_node: &crate::config::ExitNode,
        held: bool,
        installed: &mut String,
    ) -> anyhow::Result<()> {
        let new = self.following(exit_node, held);
        if new == *self {
            return Ok(());
        }
        *installed = new.apply().await?;
        tracing::info!(
            using = new.using,
            offering = new.exit,
            "the firewall rules follow the exit node's settings"
        );
        *self = new;
        Ok(())
    }

    /// These rules for `exit_node`'s settings, held back by `taillightd down` or not: what
    /// [`follow_exit`](Self::follow_exit) installs, and `firewall: external` keeps for the
    /// forwarding path.
    pub fn following(&self, exit_node: &crate::config::ExitNode, held: bool) -> Self {
        let mut new = Self {
            using: exit_node.uses(),
            exit: exit_node.offer && !held,
            forward_from: exit_node.forward_from.clone(),
            ..self.clone()
        };
        new.local_links = new.links_now();
        if new.local_links != self.local_links || new.using != self.using {
            tell_links(new.using, &new.local_links);
        }
        new
    }

    /// The links forwarded from into the tunnel now: as the settings say, or [`local_links`].
    pub fn links_now(&self) -> Vec<String> {
        match &self.forward_from {
            Some(links) => links.clone(),
            None => {
                if self.using {
                    tell_taps(taps_left_out(&self.tun));
                }
                local_links(&self.tun)
            }
        }
    }

    /// Puts the table back if something else took it away or changed it, as a reload of the
    /// nftables service does with `flush ruleset`. `installed` is what `apply` returned; it is
    /// updated. Returns whether the table had to be put back.
    pub async fn ensure(&self, installed: &mut String) -> anyhow::Result<bool> {
        let now = listing().await?;
        if now.as_deref().map(comparable) == Some(comparable(installed)) {
            return Ok(false);
        }
        *installed = self.apply().await?;
        Ok(true)
    }
}

/// The sets whose elements come and go with the traffic: a client's count of resets, which expires
/// after a minute (#34).
const COUNTING_SETS: [&str; 2] = ["resets_v4", "resets_v6"];

/// How `nft list table` prints our table, without the elements of [`COUNTING_SETS`], which `nft`
/// lists with their running expiry: what tells whether the table is still as it was installed.
/// The sets' definitions stay, and so does everything else.
fn comparable(listing: &str) -> String {
    let mut kept = String::with_capacity(listing.len());
    let mut in_counting_set = false;
    let mut skipping = false;
    for line in listing.lines() {
        let words = line.trim();
        if let Some(name) = words.strip_prefix("set ") {
            in_counting_set = COUNTING_SETS.contains(&name.trim_end_matches(" {"));
        } else if words == "}" && !skipping {
            in_counting_set = false;
        }
        if in_counting_set && words.starts_with("elements = {") {
            skipping = true;
        }
        if !skipping {
            // nftables 1.1 writes the number of elements after the size, as `size 4096\t# count 1`
            // (#44): the size is kept, the count left out.
            let line = match in_counting_set && words.starts_with("size ") {
                true => line
                    .split_once('#')
                    .map_or(line, |(size, _)| size.trim_end()),
                false => line,
            };
            kept.push_str(line);
            kept.push('\n');
        }
        // The elements end at the line that closes their braces.
        if skipping && words.ends_with('}') {
            skipping = false;
        }
    }
    kept
}

/// How many resets a second the table sends each client for packets of connections it doesn't know
/// (see `Rules::ruleset`), after a first burst of `RESET_BURST`: enough for all of a client's
/// connections to end at once when it moves here from another exit node, while a client that sends
/// more gets the rest dropped, as before resets were sent. A reset is never larger than the packet it
/// answers and goes only to the client that sent it, whose source address the tunnel has checked.
const RESETS: u32 = 50;
const RESET_BURST: u32 = 200;
/// How many clients the table counts resets for at once; one more gets its packets dropped until
/// another's count has been idle for a minute.
const RESET_CLIENTS: u32 = 4096;

/// What the table drops of the tunnel's traffic by its destination, for the forwarding path to drop
/// before the kernel sees it: then nothing reaches the host's networks where the table is missing,
/// or the host's own firewall leaves them open (`firewall: external`). Made from the same [`Rules`]
/// and lists as the table, and checked in the same order as its `input` chain: host-scoped
/// addresses are dropped, the node's own and offered routes let through, the blocked ones dropped,
/// and the rest let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destinations {
    self_v4: u32,
    self_v6: u128,
    host_scoped_v4: Vec<(u32, u32)>,
    host_scoped_v6: Vec<(u128, u128)>,
    offered_v4: Vec<(u32, u32)>,
    offered_v6: Vec<(u128, u128)>,
    blocked_v4: Vec<(u32, u32)>,
    blocked_v6: Vec<(u128, u128)>,
    /// Only the node and the offered subnets, while the host uses an exit node or offers none.
    only_offered: bool,
}

impl Destinations {
    pub fn of(rules: &Rules) -> Self {
        // Networks, or single addresses as nft writes them.
        let parsed = |nets: &[&str]| -> Vec<IpNet> {
            let parse = |net: &str| {
                net.parse()
                    .or_else(|_| net.parse::<IpAddr>().map(IpNet::from))
            };
            nets.iter().map(|net| parse(net).expect("valid")).collect()
        };
        let (never_v4, never_v6) = (parsed(&NEVER_V4), parsed(&NEVER_V6));
        Self {
            self_v4: rules.self_v4.into(),
            self_v6: rules.self_v6.into(),
            host_scoped_v4: masks_v4(v4(&parsed(&HOST_SCOPED_V4))),
            host_scoped_v6: masks_v6(v6(&parsed(&HOST_SCOPED_V6))),
            offered_v4: masks_v4(v4(&rules.offered)),
            offered_v6: masks_v6(v6(&rules.offered)),
            blocked_v4: masks_v4(v4(&never_v4).chain(v4(&rules.lan))),
            blocked_v6: masks_v6(v6(&never_v6).chain(v6(&rules.lan))),
            only_offered: rules.using || !rules.exit,
        }
    }

    /// Whether the table lets a packet from the tunnel through to where it goes. One whose
    /// destination can't be read goes nowhere either.
    #[inline]
    pub fn allows(&self, packet: &[u8]) -> bool {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 20 => {
                let to = u32::from_be_bytes(packet[16..20].try_into().expect("4 bytes"));
                let within = |nets: &[(u32, u32)]| nets.iter().any(|&(net, mask)| to & mask == net);
                !within(&self.host_scoped_v4)
                    && (to == self.self_v4
                        || within(&self.offered_v4)
                        || !self.only_offered && !within(&self.blocked_v4))
            }
            Some(6) if packet.len() >= 40 => {
                let to = u128::from_be_bytes(packet[24..40].try_into().expect("16 bytes"));
                let within =
                    |nets: &[(u128, u128)]| nets.iter().any(|&(net, mask)| to & mask == net);
                !within(&self.host_scoped_v6)
                    && (to == self.self_v6
                        || within(&self.offered_v6)
                        || !self.only_offered && !within(&self.blocked_v6))
            }
            _ => false,
        }
    }
}

fn masks_v4(nets: impl Iterator<Item = Ipv4Net>) -> Vec<(u32, u32)> {
    nets.map(|net| (net.network().into(), net.netmask().into()))
        .collect()
}

fn masks_v6(nets: impl Iterator<Item = Ipv6Net>) -> Vec<(u128, u128)> {
    nets.map(|net| (net.network().into(), net.netmask().into()))
        .collect()
}

/// Our table could not be checked or put back: the node must stop forwarding.
#[derive(Debug)]
pub struct Lost(pub anyhow::Error);

impl std::fmt::Display for Lost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Lost {}

/// How `nft list table` prints our table, or `None` when it is not there.
pub async fn listing() -> anyhow::Result<Option<String>> {
    let out = crate::host::output(
        Command::new("nft").args(["list", "table", "inet", TABLE]),
        None,
    )
    .await
    .context("running nft")?;
    if out.status.success() {
        return Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()));
    }
    let error = String::from_utf8_lossy(&out.stderr);
    if error.contains("No such file or directory") {
        return Ok(None);
    }
    bail!("nft list table: {}", error.trim());
}

/// Tells at once when anything changes the ruleset, so that a firewall that is loaded again does
/// not leave clients without our rules until the next round: nf_tables' own notifications, over
/// netlink, of each change to any table (ours and iptables-nft's alike). Each burst of them is one
/// change, and so is a notification lost for a full buffer, as it may have been any change.
pub struct Changes {
    #[cfg(target_os = "linux")]
    reports: netlink::Reports,
    #[cfg(target_os = "linux")]
    connection: tokio::task::JoinHandle<()>,
    /// Until when the burst in hand settles, and whether notifications of it were lost: kept when
    /// `next` is dropped meanwhile, so that the change it took is not lost.
    quiet: Option<Instant>,
    lost: bool,
}

impl Changes {
    #[cfg(target_os = "linux")]
    pub fn watch() -> anyhow::Result<Self> {
        Self::watch_with(None)
    }

    /// With a receive buffer of `buffer` bytes instead of the kernel's default.
    #[cfg(target_os = "linux")]
    pub(crate) fn watch_with(buffer: Option<usize>) -> anyhow::Result<Self> {
        let (mut connection, reports) = netlink::subscribe()?;
        if let Some(size) = buffer {
            use rtnetlink::sys::AsyncSocket as _;
            connection.socket_mut().socket_mut().set_rx_buf_sz(size)?;
        }
        Ok(Self {
            reports,
            connection: tokio::spawn(connection),
            quiet: None,
            lost: false,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn watch() -> anyhow::Result<Self> {
        bail!("nf_tables' notifications are on Linux only")
    }

    /// Waits for a change, then `settle` longer for the rest of its burst. `None` once the socket
    /// has ended. Cancel-safe: dropped, it keeps the change it took for the next call.
    #[cfg(target_os = "linux")]
    pub async fn next(&mut self, settle: Duration) -> Option<crate::host::Report> {
        use futures_util::StreamExt as _;
        use rtnetlink::packet_core::NetlinkPayload;
        let quiet = match self.quiet {
            Some(quiet) => quiet,
            None => {
                let (first, _) = self.reports.next().await?;
                self.lost = matches!(first.payload, NetlinkPayload::Overrun(_));
                *self.quiet.insert(Instant::now() + settle)
            }
        };
        while let Ok(Some((more, _))) = tokio::time::timeout_at(quiet, self.reports.next()).await {
            self.lost |= matches!(more.payload, NetlinkPayload::Overrun(_));
        }
        self.quiet = None;
        Some(if std::mem::take(&mut self.lost) {
            crate::host::Report::Lost
        } else {
            crate::host::Report::Changed
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn next(&mut self, _settle: Duration) -> Option<crate::host::Report> {
        self.quiet.take();
        self.lost = false;
        None
    }
}

#[cfg(target_os = "linux")]
impl Drop for Changes {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

#[cfg(target_os = "linux")]
mod netlink {
    use netlink_packet_netfilter::NetfilterMessage;
    use rtnetlink::{
        packet_core::NetlinkMessage,
        proto::Connection,
        sys::{SocketAddr, protocols::NETLINK_NETFILTER},
    };

    /// nf_tables' group of notifications (`NFNLGRP_NFTABLES`).
    const NFTABLES: u32 = 7;

    pub type Reports =
        futures_channel::mpsc::UnboundedReceiver<(NetlinkMessage<NetfilterMessage>, SocketAddr)>;

    /// A socket in nf_tables' group: every change of the ruleset comes as notifications, and
    /// one lost for a full buffer as an overrun.
    pub fn subscribe() -> anyhow::Result<(Connection<NetfilterMessage>, Reports)> {
        use anyhow::Context as _;
        use rtnetlink::sys::AsyncSocket as _;
        let (mut connection, _, reports) =
            rtnetlink::proto::new_connection::<NetfilterMessage>(NETLINK_NETFILTER)
                .context("opening a netfilter netlink socket")?;
        connection
            .socket_mut()
            .socket_mut()
            .bind(&SocketAddr::new(0, 1 << (NFTABLES - 1)))
            .context("subscribing to nf_tables' notifications")?;
        Ok((connection, reports))
    }
}

/// Take our table away. Connections already tracked keep their NAT state in conntrack, so a
/// restart that puts the table back soon does not cut them.
pub async fn remove() -> anyhow::Result<()> {
    nft(&format!(
        "add table inet {TABLE}\ndelete table inet {TABLE}\n"
    ))
    .await
}

fn v4(nets: &[IpNet]) -> impl Iterator<Item = Ipv4Net> + '_ {
    nets.iter().filter_map(|net| match net {
        IpNet::V4(net) => Some(*net),
        IpNet::V6(_) => None,
    })
}

fn v6(nets: &[IpNet]) -> impl Iterator<Item = Ipv6Net> + '_ {
    nets.iter().filter_map(|net| match net {
        IpNet::V6(net) => Some(*net),
        IpNet::V4(_) => None,
    })
}

/// A named set; nft refuses an empty `elements = { }`, so that line is left out then.
fn elements<N: std::fmt::Display>(name: &str, ty: &str, nets: impl Iterator<Item = N>) -> String {
    let nets = set(nets);
    let elements = if nets.is_empty() {
        String::new()
    } else {
        format!("\t\telements = {{ {nets} }}\n")
    };
    format!("\tset {name} {{\n\t\ttype {ty}; flags interval; auto-merge\n{elements}\t}}\n")
}

fn set<N: std::fmt::Display>(nets: impl Iterator<Item = N>) -> String {
    nets.map(|net| net.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) async fn nft(ruleset: &str) -> anyhow::Result<()> {
    let out = crate::host::output(
        Command::new("nft").args(["-f", "-"]),
        Some(ruleset.as_bytes()),
    )
    .await
    .context("running nft")?;
    if !out.status.success() {
        bail!("nft: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            tun: "taillight0".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan: vec![
                "198.51.100.7/32".parse().unwrap(),
                "203.0.113.0/24".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
                "2001:db8:2::7/128".parse().unwrap(),
            ],
            offered: vec!["192.168.7.0/24".parse().unwrap()],
            clamp_mss: true,
            ssh_port: Some(5253),
            using: false,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
        }
    }

    /// A packet from the tunnel to `to`.
    fn to(to: &str) -> Vec<u8> {
        match to.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(to) => {
                let mut packet = vec![0x45, 0, 0, 20, 0, 0, 0x40, 0, 64, 6, 0, 0, 100, 64, 0, 3];
                packet.extend_from_slice(&to.octets());
                packet
            }
            std::net::IpAddr::V6(to) => {
                let mut packet = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
                packet
                    .extend_from_slice(&"fd7a:115c:a1e0::3".parse::<Ipv6Addr>().unwrap().octets());
                packet.extend_from_slice(&to.octets());
                packet
            }
        }
    }

    /// The forwarding path drops what the table drops by destination, in the same order: the
    /// host-scoped first, even inside an offered route; then the node's own addresses and offered
    /// routes through; then the private ranges and the host's networks dropped.
    #[test]
    fn the_forwarding_path_drops_what_the_table_drops() {
        let mut rules = rules();
        rules.offered.push("169.254.0.0/16".parse().unwrap());
        let destinations = Destinations::of(&rules);
        for (address, allowed) in [
            ("1.1.1.1", true),
            ("203.0.112.255", true),
            ("100.64.0.9", true),
            ("192.168.7.40", true),
            ("169.254.169.254", false),
            ("127.0.0.1", false),
            ("224.0.0.251", false),
            ("255.255.255.255", false),
            ("10.1.2.3", false),
            ("172.31.0.1", false),
            ("192.168.8.1", false),
            ("100.64.0.10", false),
            ("198.51.100.7", false),
            ("198.51.100.8", true),
            ("203.0.113.80", false),
            ("2606:4700::1111", true),
            ("fd7a:115c:a1e0::9", true),
            ("fd7a:115c:a1e0::10", false),
            ("::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
            ("2001:db8::99", false),
            ("2001:db8:2::7", false),
            ("2001:db8:2::8", true),
        ] {
            assert_eq!(destinations.allows(&to(address)), allowed, "{address}");
        }
        // Too short to say where it goes.
        assert!(!destinations.allows(&to("1.1.1.1")[..19]));
        assert!(!destinations.allows(&[]));
        // The host's networks change with the rules, as the table does.
        rules.lan.push("1.1.1.0/24".parse().unwrap());
        assert!(!Destinations::of(&rules).allows(&to("1.1.1.1")));
    }

    #[test]
    fn the_ruleset_has_go_s_exit_node_rules() {
        let ruleset = rules().ruleset();
        for expected in [
            "elements = { 192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 100.64.0.0/10, 198.51.100.7/32, 203.0.113.0/24 }",
            "elements = { fe80::/10, ff00::/8, fd7a:115c:a1e0::/48, 2001:db8::/64, 2001:db8:2::7/128 }",
            "iifname \"taillight0\" ip daddr 100.64.0.9 accept",
            "set offered_v4 {\n\t\ttype ipv4_addr; flags interval; auto-merge\n\t\telements = { 192.168.7.0/24 }",
            "set offered_v6 {\n\t\ttype ipv6_addr; flags interval; auto-merge\n\t}",
            "iifname \"taillight0\" ip daddr @offered_v4 accept\n\t\tiifname \"taillight0\" ip6 daddr @offered_v6 accept\n\t\tiifname \"taillight0\" ip daddr @blocked_v4 drop",
            "iifname \"taillight0\" ip6 daddr fd7a:115c:a1e0::9 accept",
            "iifname \"taillight0\" oifname != \"taillight0\" masquerade",
            "iifname \"taillight0\" ip daddr 100.64.0.9 tcp dport 22 redirect to :5253",
            "oifname \"taillight0\" tcp flags syn tcp option maxseg size set rt mtu",
            // Only the tunnel brings the tailnet's addresses, and only the tunnel reaches ours.
            "type filter hook prerouting priority raw;",
            "iifname != { \"lo\", \"taillight0\" } ip saddr 100.64.0.0/10 drop",
            "iifname != { \"lo\", \"taillight0\" } ip6 saddr fd7a:115c:a1e0::/48 drop",
            "iifname != { \"lo\", \"taillight0\" } ip daddr 100.64.0.9 drop",
            "iifname != { \"lo\", \"taillight0\" } ip6 daddr fd7a:115c:a1e0::9 drop",
            // Clients forward only what conntrack knows or what starts a connection.
            "iifname \"taillight0\" ct state invalid drop",
            // Not even through an offered route.
            "policy accept;\n\t\tiifname \"taillight0\" ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } drop\n\t\tiifname \"taillight0\" ip6 daddr { ::1, fe80::/10, ff00::/8 } drop\n\t\tiifname \"taillight0\" ip daddr 100.64.0.9 accept",
            "rt mtu\n\t\tiifname \"taillight0\" ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } drop\n\t\tiifname \"taillight0\" ip6 daddr { ::1, fe80::/10, ff00::/8 } drop\n\t\tiifname \"taillight0\" ct state invalid drop",
            // Packets of connections this host doesn't know get a reset (#32): never for a host-scoped or
            // blocked address, so that nothing answers in the name of one, but for an offered route
            // before it is accepted.
            "iifname \"taillight0\" ip daddr @offered_v4 tcp flags & (fin | syn | rst | ack) != syn ct state new goto stale\n\t\tiifname \"taillight0\" ip6 daddr @offered_v6 tcp flags & (fin | syn | rst | ack) != syn ct state new goto stale\n\t\tiifname \"taillight0\" ip daddr @offered_v4 accept",
            "iifname \"taillight0\" ip6 daddr @blocked_v6 drop\n\t\tiifname \"taillight0\" tcp flags & (fin | syn | rst | ack) != syn ct state new goto stale\n\t}",
            "chain stale {\n\t\ttcp flags & (syn | rst) == 0 update @resets_v4 { ip saddr limit rate 50/second burst 200 packets } reject with tcp reset\n\t\ttcp flags & (syn | rst) == 0 update @resets_v6 { ip6 saddr limit rate 50/second burst 200 packets } reject with tcp reset\n\t\tdrop\n\t}",
            "set resets_v4 {\n\t\ttype ipv4_addr; size 4096; flags dynamic, timeout; timeout 1m\n\t}",
            "iifname != \"taillight0\" oifname \"taillight0\" ct state != { established, related } drop",
        ] {
            assert!(ruleset.contains(expected), "{expected}\n{ruleset}");
        }
    }

    #[test]
    fn clamping_and_ssh_can_be_left_out() {
        let ruleset = Rules {
            clamp_mss: false,
            ssh_port: None,
            using: false,
            ..rules()
        }
        .ruleset();
        assert!(!ruleset.contains("redirect"));
        assert!(!ruleset.contains("maxseg"));
    }

    /// A host that uses an exit node: the tunnel reaches the node and what it offers, and replies;
    /// what the host forwards from its own links goes into the tunnel as the node, but not to the
    /// tailnet, and nothing from another link, as a neighbour on an uplink (#47).
    #[test]
    fn using_an_exit_node_the_tunnel_reaches_only_the_node() {
        let rules = Rules {
            using: true,
            exit: false,
            local_links: vec!["docker0".into(), "virbr0".into()],
            ..rules()
        };
        let ruleset = rules.ruleset();
        for expected in [
            "iifname \"taillight0\" ct state { established, related } accept\n\t\tiifname \"taillight0\" ip daddr != @offered_v4 drop\n\t\tiifname \"taillight0\" ip6 daddr != @offered_v6 drop",
            "iifname { \"docker0\", \"virbr0\" } oifname \"taillight0\" ip daddr != 100.64.0.0/10 ct state new accept",
            "iifname { \"docker0\", \"virbr0\" } oifname \"taillight0\" ip6 daddr != fd7a:115c:a1e0::/48 ct state new accept",
            "iifname != \"taillight0\" oifname \"taillight0\" ct state != { established, related } drop",
            "oifname \"taillight0\" ip saddr != 100.64.0.9 masquerade",
            "oifname \"taillight0\" ip6 saddr != fd7a:115c:a1e0::9 masquerade",
        ] {
            assert!(ruleset.contains(expected), "{expected}\n{ruleset}");
        }
        assert!(!ruleset.contains("iifname != \"taillight0\" oifname \"taillight0\" ip daddr"));
        // No local link: nothing new goes into the tunnel.
        let none = Rules {
            local_links: Vec::new(),
            ..rules.clone()
        }
        .ruleset();
        assert!(
            !none.contains("oifname \"taillight0\" ip daddr != 100.64.0.0/10 ct state new accept")
        );
        assert!(
            !super::Rules {
                using: false,
                ..rules.clone()
            }
            .ruleset()
            .contains("saddr != 100.64.0.9 masquerade")
        );
        let destinations = Destinations::of(&rules);
        for (address, allowed) in [
            ("100.64.0.9", true),
            ("192.168.7.40", true),
            ("1.1.1.1", false),
            ("2606:4700::1111", false),
            ("fd7a:115c:a1e0::9", true),
            ("127.0.0.1", false),
        ] {
            assert_eq!(destinations.allows(&to(address)), allowed, "{address}");
        }
    }

    /// A node that offers no exit node, or is held down, forwards from the tunnel only to itself
    /// and the subnets it offers, in the table and in the forwarding path (#49).
    #[test]
    fn a_node_that_offers_no_exit_node_forwards_only_what_it_offers() {
        let offering = rules();
        let not = Rules {
            exit: false,
            ..rules()
        };
        let drop = "iifname \"taillight0\" ip daddr != @offered_v4 drop\n\t\tiifname \"taillight0\" ip6 daddr != @offered_v6 drop";
        assert!(not.ruleset().contains(drop), "{}", not.ruleset());
        assert!(!offering.ruleset().contains(drop));
        for (address, as_exit) in [
            ("100.64.0.9", true),
            ("192.168.7.40", true),
            ("1.1.1.1", true),
            ("2606:4700::1111", true),
            ("fd7a:115c:a1e0::9", true),
            ("203.0.113.5", false),
        ] {
            assert_eq!(
                Destinations::of(&offering).allows(&to(address)),
                as_exit,
                "{address}"
            );
            let only_own = address.starts_with("100.")
                || address.starts_with("192.168.7.")
                || address.starts_with("fd7a:");
            assert_eq!(
                Destinations::of(&not).allows(&to(address)),
                only_own,
                "{address}"
            );
        }
        // `taillightd down` holds the exit node back as `offer: false` does.
        let settings = crate::config::ExitNode::default();
        assert!(offering.following(&settings, false).exit);
        assert!(!offering.following(&settings, true).exit);
        let off = crate::config::ExitNode {
            offer: false,
            ..settings
        };
        assert!(!offering.following(&off, false).exit);
    }

    /// Links that carry a default route, IPv4 or IPv6, are uplinks; cards and links on them,
    /// bridges' ports and links that aren't Ethernet, as a VPN's, are not the host's own either;
    /// the other links are (#47).
    #[test]
    fn local_links_are_virtual_ones_without_a_default_route() {
        let link = |name: &str| Link {
            name: name.into(),
            hardware: false,
            bridge_port: false,
            ethernet: true,
            tap: false,
            tap_port: false,
        };
        let links = [
            link("lo"),
            Link {
                ethernet: false,
                ..link("wg0")
            },
            Link {
                ethernet: false,
                ..link("tun1")
            },
            Link {
                hardware: true,
                ..link("eth0")
            },
            Link {
                hardware: true,
                ..link("eth1")
            },
            Link {
                hardware: true,
                ..link("br-lan")
            },
            link("docker0"),
            Link {
                bridge_port: true,
                ..link("veth1a2b3c")
            },
            link("virbr0"),
            // A tap, as OpenVPN's and a VM's are alike, and a bridge with one as a port.
            Link {
                tap: true,
                ..link("tap0")
            },
            Link {
                tap_port: true,
                ..link("br-vpn")
            },
            Link {
                bridge_port: true,
                tap: true,
                ..link("vnet0")
            },
            link("taillight0"),
            link("taillight-drop"),
            link("bad\"name"),
        ];
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                  eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                  eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                  docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wg0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 virbr0\n";
        assert_eq!(
            local_links_in(&links, v4, v6, "taillight0"),
            ["docker0", "virbr0"]
        );
        // No default route at all, as when it is in another table or gone for a moment: still
        // not the cards or what stands on them.
        assert_eq!(
            local_links_in(&links, "", "", "taillight0"),
            ["docker0", "virbr0"]
        );
        // Taps and their bridges are left out, and said to be.
        assert_eq!(
            taps_left_out_in(&links, v4, v6, "taillight0"),
            ["br-vpn", "tap0"]
        );
    }

    /// A link is a card's if it has a device, or stands on one through its lower links.
    #[test]
    fn links_on_a_card_are_the_card_s() {
        let net = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let path = net.path().join(name);
            std::fs::create_dir(&path).unwrap();
            path
        };
        std::fs::create_dir(dir("eth0").join("device")).unwrap();
        std::os::unix::fs::symlink("../eth0", dir("bond0").join("lower_eth0")).unwrap();
        std::os::unix::fs::symlink("../bond0", dir("br-lan").join("lower_bond0")).unwrap();
        std::os::unix::fs::symlink("../vethab", dir("docker0").join("lower_vethab")).unwrap();
        dir("vethab");
        // A loop, as sysfs never has, still ends.
        std::os::unix::fs::symlink("../loop1", dir("loop0").join("lower_loop1")).unwrap();
        std::os::unix::fs::symlink("../loop0", dir("loop1").join("lower_loop0")).unwrap();
        let on = |name| on_hardware(net.path(), name, 0);
        assert!(on("eth0") && on("bond0") && on("br-lan"));
        assert!(!on("docker0") && !on("vethab") && !on("loop0"));
    }

    /// The real nft accepts the ruleset, also for a host that uses an exit node, and the table of
    /// connection marks. Needs root and nftables: run in the bench with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs root and nftables"]
    async fn nft_accepts_the_ruleset() {
        rules().apply().await.unwrap();
        rules().apply().await.unwrap();
        let using = Rules {
            using: true,
            ..rules()
        };
        using.apply().await.unwrap();
        crate::exit_use::mark_connections("taillight0", &[])
            .await
            .unwrap();
        crate::exit_use::mark_connections("taillight0", &[])
            .await
            .unwrap();
        crate::exit_use::unmark_connections().await.unwrap();
        crate::exit_use::unmark_connections().await.unwrap();
        remove().await.unwrap();
        remove().await.unwrap();
        assert_eq!(listing().await.unwrap(), None);
    }

    /// Each change of the ruleset is told, and so is one whose notifications didn't fit in the
    /// socket's buffer; the socket goes on after that.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn changes_to_the_ruleset_are_told() {
        crate::testing::in_own_namespace("firewall::tests::changes_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by changes_to_the_ruleset_are_told, in a namespace of its own"]
    async fn changes_in_this_namespace() {
        use crate::host::Report;
        use tokio::time::timeout;
        if !crate::testing::own_process() {
            return;
        }
        let settle = Duration::from_millis(50);
        let mut changes = Changes::watch_with(Some(4096)).unwrap();
        assert!(
            timeout(Duration::from_millis(300), changes.next(settle))
                .await
                .is_err()
        );

        nft("add table inet tl_one\n").await.unwrap();
        let told = timeout(Duration::from_secs(2), changes.next(settle)).await;
        assert_eq!(told.unwrap(), Some(Report::Changed));

        // Far more than 4 KiB of notifications in one go.
        let many: String = (0..300)
            .map(|i| format!("add table inet tl_many_{i}\n"))
            .collect();
        nft(&many).await.unwrap();
        let told = timeout(Duration::from_secs(2), changes.next(settle)).await;
        assert_eq!(told.unwrap(), Some(Report::Lost));

        nft("delete table inet tl_one\n").await.unwrap();
        let told = timeout(Duration::from_secs(2), changes.next(settle)).await;
        assert_eq!(told.unwrap(), Some(Report::Changed));
    }

    /// Another firewall that takes our table away, or changes it, is noticed and undone.
    #[tokio::test]
    #[ignore = "needs root and nftables, and changes the rules: only in a throwaway Linux"]
    async fn a_table_that_is_taken_away_is_put_back() {
        let rules = rules();
        let mut installed = rules.apply().await.unwrap();
        assert!(!rules.ensure(&mut installed).await.unwrap());

        let mut changes = Changes::watch().unwrap();
        nft(&format!("delete table inet {TABLE}\n")).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            changes.next(Duration::from_millis(200)),
        )
        .await
        .expect("told of the change")
        .expect("the notifications' socket still runs");
        assert_eq!(listing().await.unwrap(), None);
        assert!(rules.ensure(&mut installed).await.unwrap());
        assert_eq!(listing().await.unwrap().as_ref(), Some(&installed));

        nft(&format!("flush chain inet {TABLE} forward\n"))
            .await
            .unwrap();
        assert!(rules.ensure(&mut installed).await.unwrap());
        assert!(
            listing()
                .await
                .unwrap()
                .unwrap()
                .contains("@blocked_v4 drop")
        );
        assert!(!rules.ensure(&mut installed).await.unwrap());

        // A table that can't be put back is an error, which stops the node.
        nft(&format!("delete table inet {TABLE}\n")).await.unwrap();
        let broken = Rules {
            tun: "no\"such".into(),
            ..rules.clone()
        };
        assert!(broken.ensure(&mut installed).await.is_err());

        // Keeping it: the table comes first, also when the host's networks can't be listed.
        let mut kept = rules.clone();
        let mut installed = kept.apply().await.unwrap();
        nft(&format!("delete table inet {TABLE}\n")).await.unwrap();
        let unknown = kept.keep(&mut installed, Err(anyhow::anyhow!("no networks")));
        assert!(unknown.await.unwrap_err().downcast_ref::<Lost>().is_none());
        assert_eq!(listing().await.unwrap().as_ref(), Some(&installed));
        // A table that is gone while the networks change, and can't be installed, stops the node.
        nft(&format!("delete table inet {TABLE}\n")).await.unwrap();
        let mut broken = Rules {
            tun: "no\"such".into(),
            ..rules.clone()
        };
        let lan = vec!["192.0.2.0/24".parse().unwrap()];
        let error = broken
            .keep(&mut installed, Ok(lan.clone()))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<Lost>().is_some(), "{error:#}");
        // The networks change and can't be applied while a client's count of resets is in the
        // table: it is as it was, so the node goes on (#43).
        let mut installed = rules.apply().await.unwrap();
        nft(&format!(
            "add element inet {TABLE} resets_v4 {{ 192.0.2.5 }}\n"
        ))
        .await
        .unwrap();
        assert!(listing().await.unwrap().unwrap().contains("192.0.2.5"));
        let mut broken = Rules {
            tun: "no\"such".into(),
            ..rules
        };
        let error = broken.keep(&mut installed, Ok(lan)).await.unwrap_err();
        assert!(error.downcast_ref::<Lost>().is_none(), "{error:#}");
        remove().await.unwrap();
    }

    /// Runs `args` as a command, and says whether it worked.
    fn sh(args: &str) -> bool {
        let mut words = args.split_whitespace();
        let program = words.next().unwrap();
        std::process::Command::new(program)
            .args(words)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    fn must(args: &str) {
        assert!(sh(args), "{args}");
    }

    /// Whether one ping from namespace `ns`, from address `from`, is answered.
    fn answered(ns: &str, from: &str, to: &str) -> bool {
        sh(&format!("ip netns exec {ns} ping -c 1 -W 1 -I {from} {to}"))
    }

    /// Two network namespaces at this host: a client behind a stand-in for the tunnel (a veth named as
    /// the tunnel is), and a neighbour on the LAN. The host also has an address of its own as a
    /// cloud VM has, a `/32`. Taken away again when dropped.
    struct Bench;

    impl Bench {
        fn new() -> Self {
            Self::clean();
            let bench = Self;
            must("ip netns add tlclient");
            must("ip netns add tllan");
            must("ip link add tltun type veth peer name c0 netns tlclient");
            must("ip link add tllan0 type veth peer name l0 netns tllan");
            must("ip addr add 100.64.0.9/32 dev tltun");
            must("ip addr add 192.0.2.1/24 dev tllan0");
            must("ip addr add 198.51.100.7/32 dev tllan0");
            for dev in ["tltun", "tllan0"] {
                must(&format!("ip link set {dev} up"));
            }
            must("ip route add 100.64.0.2/32 dev tltun");
            for (ns, dev, addr) in [
                ("tlclient", "c0", "100.64.0.2/32"),
                ("tllan", "l0", "192.0.2.2/24"),
            ] {
                must(&format!("ip -n {ns} link set lo up"));
                must(&format!("ip -n {ns} link set {dev} up"));
                must(&format!("ip -n {ns} addr add {addr} dev {dev}"));
            }
            must("ip -n tlclient route add 100.64.0.9/32 dev c0");
            must("ip -n tlclient route add default via 100.64.0.9 dev c0 onlink");
            // A neighbour that claims a tailnet address, and routes the tailnet to this host.
            must("ip -n tllan addr add 100.64.0.5/32 dev l0");
            must("ip -n tllan route add 100.64.0.0/10 via 192.0.2.1");
            must("ip -n tllan route add 198.51.100.7/32 via 192.0.2.1");
            // A cloud's metadata service on the LAN, and a link-local address of the host's own.
            must("ip -n tllan addr add 169.254.169.254/32 dev l0");
            must("ip route add 169.254.169.254/32 dev tllan0 src 192.0.2.1");
            must("ip addr add 169.254.1.1/32 dev tllan0");
            bench
        }

        fn clean() {
            sh("ip netns del tlclient");
            sh("ip netns del tllan");
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            Self::clean();
        }
    }

    /// With real packets: what comes out of the tunnel from beyond the tailnet is counted, but not
    /// the tailnet's own packets nor those of a peer's subnet route. In a namespace of its own.
    #[test]
    #[ignore = "needs root, nftables, iproute2 and ping, and adds namespaces: only in a throwaway Linux"]
    fn packets_from_beyond_the_exit_node_are_counted() {
        crate::testing::in_own_namespace("firewall::tests::counted_in_this_namespace");
    }

    #[tokio::test]
    #[ignore = "run by packets_from_beyond_the_exit_node_are_counted, in a namespace of its own"]
    async fn counted_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let _bench = Bench::new();
        // Behind the stand-in for the tunnel: an address on the internet, and one of a subnet.
        must("ip -n tlclient addr add 203.0.113.80/32 dev c0");
        must("ip -n tlclient addr add 10.1.2.3/32 dev c0");
        must("ip route add 203.0.113.80/32 dev tltun");
        must("ip route add 10.1.2.3/32 dev tltun");
        let routes = ["10.1.0.0/16".parse().unwrap()];
        crate::exit_auto::count_from_beyond("tltun", &routes)
            .await
            .unwrap();
        let count = async || crate::exit_auto::from_beyond().await.unwrap();
        assert_eq!(count().await, 0);

        assert!(answered("tlclient", "100.64.0.2", "100.64.0.9"));
        assert!(answered("tlclient", "10.1.2.3", "100.64.0.9"));
        assert_eq!(
            count().await,
            0,
            "the tailnet's or a subnet's packets counted"
        );
        assert!(answered("tlclient", "203.0.113.80", "100.64.0.9"));
        assert_eq!(count().await, 1);

        // Put in place again: counted from nought; and taken away with the marks.
        crate::exit_auto::count_from_beyond("tltun", &routes)
            .await
            .unwrap();
        assert_eq!(count().await, 0);
        crate::exit_use::unmark_connections().await.unwrap();
        assert!(crate::exit_auto::from_beyond().await.is_err());
    }

    /// A carrier-grade NAT uplink's gateway is found by its uplink, and only it (#43).
    #[test]
    fn cgnat_gateways_are_found_by_their_uplinks() {
        // 100.64.0.1 by eth0, 100.100.0.1 by wwan0 at a higher metric than eth0's own, and a home
        // router, 192.168.1.1, by wlan0; the tunnel's own routes and a route that isn't a default.
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            eth0\t00000000\t01004064\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            wwan0\t00000000\t01006464\t0003\t0\t0\t700\t00000000\t0\t0\t0\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00004064\t00000000\t0001\t0\t0\t100\t00C0FFFF\t0\t0\t0\n\
            tl0\t00000000\t02004064\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        let found = cgnat_gateways_in(routes, "tl0", &Default::default());
        let gateway = |dev: &str, addr: &str| crate::exit_use::Gateway {
            dev: dev.into(),
            addr: addr.parse().unwrap(),
        };
        assert_eq!(
            found,
            [
                gateway("eth0", "100.64.0.1"),
                gateway("wwan0", "100.100.0.1")
            ]
        );
        let ruleset = Rules {
            cgnat_gateways: found.clone(),
            ..rules()
        }
        .ruleset();
        let gone = ruleset
            .find("iifname != { \"lo\", \"taillight0\" } ip saddr 100.64.0.0/10 drop")
            .unwrap();
        for let_past in [
            "iifname \"eth0\" ip saddr 100.64.0.1 return",
            "iifname \"wwan0\" ip saddr 100.100.0.1 return",
        ] {
            assert!(ruleset.find(let_past).unwrap() < gone, "{ruleset}");
        }
        // Spoofed packets to the node's own address are dropped before.
        assert!(
            ruleset
                .find("iifname != { \"lo\", \"taillight0\" } ip daddr 100.64.0.9 drop")
                .unwrap()
                < ruleset.find("iifname \"eth0\"").unwrap()
        );
        // A gateway with a peer's or this node's address isn't let past: a host on that network
        // could send as that node.
        let taken = ["100.100.0.1".parse().unwrap()].into();
        assert_eq!(
            cgnat_gateways_in(routes, "tl0", &taken),
            [gateway("eth0", "100.64.0.1")]
        );
        let taken = [
            "100.64.0.1".parse().unwrap(),
            "100.100.0.1".parse().unwrap(),
        ]
        .into();
        assert!(cgnat_gateways_in(routes, "tl0", &taken).is_empty());
    }

    /// With real packets: a carrier-grade NAT uplink's gateway is answered by its uplink, and
    /// another address of its range there isn't (#43).
    #[test]
    #[ignore = "needs root, nftables, iproute2 and ping, and adds namespaces: only in a throwaway Linux"]
    fn a_cgnat_gateway_gets_through_by_its_uplink() {
        crate::testing::in_own_namespace("firewall::tests::cgnat_in_this_namespace");
    }

    #[tokio::test]
    #[ignore = "run by a_cgnat_gateway_gets_through_by_its_uplink, in a namespace of its own"]
    async fn cgnat_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        // The uplink, in 100.72.0.0/16 with its gateway at .1 and another host of the carrier's at
        // .7.
        let bench = Bench::new();
        must("ip netns add tlcgnat");
        must("ip link add tlup0 type veth peer name u0 netns tlcgnat");
        must("ip addr add 100.72.0.5/16 dev tlup0");
        must("ip link set tlup0 up");
        must("ip -n tlcgnat link set lo up");
        must("ip -n tlcgnat link set u0 up");
        must("ip -n tlcgnat addr add 100.72.0.1/16 dev u0");
        must("ip -n tlcgnat addr add 100.72.0.7/16 dev u0");
        must("ip route add default via 100.72.0.1 dev tlup0");

        let rules = Rules {
            tun: "tltun".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan: crate::host::lan_subnets("tltun").await.unwrap(),
            offered: vec![],
            clamp_mss: true,
            ssh_port: None,
            using: true,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: cgnat_gateways("tltun", &Default::default()),
            tailnet_v4: Default::default(),
        };
        assert_eq!(
            rules.cgnat_gateways,
            [crate::exit_use::Gateway {
                dev: "tlup0".into(),
                addr: "100.72.0.1".parse().unwrap()
            }]
        );
        let before = Rules {
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
            ..rules.clone()
        };
        remove().await.unwrap();
        assert!(answered("tlcgnat", "100.72.0.1", "100.72.0.5"));
        assert!(answered("tlcgnat", "100.72.0.7", "100.72.0.5"));
        before.apply().await.unwrap();
        assert!(
            !answered("tlcgnat", "100.72.0.1", "100.72.0.5"),
            "dropped before"
        );
        rules.apply().await.unwrap();
        assert!(answered("tlcgnat", "100.72.0.1", "100.72.0.5"));
        assert!(!answered("tlcgnat", "100.72.0.7", "100.72.0.5"));
        // The gateway's address is a peer's: it stays dropped, also once its rules are kept.
        let tailnet_v4: std::collections::BTreeSet<Ipv4Addr> =
            ["100.72.0.1".parse().unwrap()].into();
        let mut taken = Rules {
            cgnat_gateways: cgnat_gateways("tltun", &tailnet_v4),
            tailnet_v4,
            ..rules.clone()
        };
        assert!(taken.cgnat_gateways.is_empty());
        let mut installed = taken.apply().await.unwrap();
        assert!(
            !answered("tlcgnat", "100.72.0.1", "100.72.0.5"),
            "a peer's address"
        );
        let lan = crate::host::lan_subnets("tltun").await;
        taken.keep(&mut installed, lan).await.unwrap();
        assert!(taken.cgnat_gateways.is_empty());
        assert!(
            !answered("tlcgnat", "100.72.0.1", "100.72.0.5"),
            "a peer's address"
        );

        remove().await.unwrap();
        sh("ip netns del tlcgnat");
        drop(bench);
    }

    /// With real packets: the client can't reach the host's own `/32` (#4); a neighbour can't reach the
    /// node's tailnet address, the clients, or anything with a tailnet source address (#3). In a network
    /// namespace of its own, where no other firewall of the machine is in the way.
    #[test]
    #[ignore = "needs root, nftables, iproute2 and ping, and adds namespaces: only in a throwaway Linux"]
    fn spoofed_and_stray_packets_are_dropped() {
        crate::testing::in_own_namespace("firewall::tests::packets_in_this_namespace");
    }

    #[tokio::test]
    #[ignore = "run by spoofed_and_stray_packets_are_dropped, in a namespace of its own"]
    async fn packets_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        crate::host::enable_forwarding().unwrap();
        let bench = Bench::new();
        let lan = crate::host::lan_subnets("tltun").await.unwrap();
        assert!(lan.contains(&"198.51.100.7/32".parse().unwrap()), "{lan:?}");

        // Without the table, everything gets through.
        remove().await.unwrap();
        assert!(answered("tlclient", "100.64.0.2", "100.64.0.9"));
        assert!(answered("tlclient", "100.64.0.2", "198.51.100.7"));
        assert!(answered("tllan", "192.0.2.2", "100.64.0.9"));
        assert!(answered("tllan", "192.0.2.2", "100.64.0.2"));
        assert!(answered("tlclient", "100.64.0.2", "169.254.169.254"));
        assert!(answered("tlclient", "100.64.0.2", "169.254.1.1"));

        let mut rules = Rules {
            tun: "tltun".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan,
            offered: vec![],
            clamp_mss: true,
            ssh_port: None,
            using: false,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
        };
        rules.apply().await.unwrap();
        // The client still reaches this node, and the neighbour the LAN's address.
        assert!(answered("tlclient", "100.64.0.2", "100.64.0.9"));
        assert!(answered("tllan", "192.0.2.2", "192.0.2.1"));
        // The host's own single address is blocked like its LAN.
        assert!(!answered("tlclient", "100.64.0.2", "198.51.100.7"));
        // The tailnet's addresses belong to the tunnel.
        assert!(!answered("tllan", "192.0.2.2", "100.64.0.9"));
        assert!(!answered("tllan", "192.0.2.2", "100.64.0.2"));
        assert!(!answered("tllan", "100.64.0.5", "192.0.2.1"));

        // A route that takes in link-local addresses opens neither the metadata service nor the
        // host's own (as Go's TS-2026-011 for 4via6).
        rules.offered = vec!["169.254.0.0/16".parse().unwrap()];
        rules.apply().await.unwrap();
        assert!(answered("tlclient", "100.64.0.2", "100.64.0.9"));
        assert!(!answered("tlclient", "100.64.0.2", "169.254.169.254"));
        assert!(!answered("tlclient", "100.64.0.2", "169.254.1.1"));
        remove().await.unwrap();
        drop(bench);
    }

    /// Runs `f` in a thread moved into network namespace `ns`: the sockets it makes stay there.
    #[cfg(target_os = "linux")]
    fn in_netns<T: Send + 'static>(ns: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
        let path = format!("/run/netns/{ns}");
        std::thread::spawn(move || {
            let ns = std::fs::File::open(path).unwrap();
            // SAFETY: the descriptor is of a network namespace and stays open; only this thread moves.
            let moved =
                unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(&ns), libc::CLONE_NEWNET) };
            assert_eq!(moved, 0, "{}", std::io::Error::last_os_error());
            f()
        })
        .join()
        .unwrap()
    }

    /// Empties this namespace's conntrack, as a reboot does: ctnetlink's delete without attributes.
    #[cfg(target_os = "linux")]
    fn forget_connections() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: a new socket, owned from here on.
        let socket = unsafe {
            OwnedFd::from_raw_fd(libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW,
                libc::NETLINK_NETFILTER,
            ))
        };
        for family in [libc::AF_INET, libc::AF_INET6] {
            let mut message = [0u8; 20];
            message[0..4].copy_from_slice(&20u32.to_ne_bytes());
            // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE.
            message[4..6].copy_from_slice(&((1u16 << 8) | 2).to_ne_bytes());
            let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
            message[6..8].copy_from_slice(&flags.to_ne_bytes());
            message[16] = family as u8;
            let mut answer = [0u8; 64];
            // SAFETY: both buffers are valid for the lengths given.
            let (sent, got) = unsafe {
                (
                    libc::send(socket.as_raw_fd(), message.as_ptr().cast(), 20, 0),
                    libc::recv(socket.as_raw_fd(), answer.as_mut_ptr().cast(), 64, 0),
                )
            };
            assert_eq!((sent, got >= 20), (20, true));
            let error = i32::from_ne_bytes(answer[16..20].try_into().unwrap());
            assert_eq!(error, 0, "flushing conntrack for family {family}");
        }
    }

    /// What became of one byte sent on a connection: echoed, reset, or nothing within 3 s.
    #[cfg(target_os = "linux")]
    #[derive(Debug, PartialEq)]
    enum Fate {
        Answered,
        Reset,
        Silence,
    }

    #[cfg(target_os = "linux")]
    fn fate(stream: &mut std::net::TcpStream) -> Fate {
        use std::io::{ErrorKind, Read, Write};
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        stream.write_all(b"q").unwrap();
        match stream.read(&mut [0]) {
            Ok(1) => Fate::Answered,
            Ok(_) => panic!("closed without a reset"),
            Err(e) if e.kind() == ErrorKind::ConnectionReset => Fate::Reset,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Fate::Silence
            }
            Err(e) => panic!("{e}"),
        }
    }

    /// The counting sets' elements, on one line or several, are left out of the comparison; their
    /// definitions and everything else stay (#34).
    #[test]
    fn counts_of_resets_are_no_change_of_the_table() {
        let installed = "table inet taillightd {\n\
            \tset resets_v4 {\n\t\ttype ipv4_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n\
            \tset resets_v6 {\n\t\ttype ipv6_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n\
            \tset blocked {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.0 }\n\t}\n\
            \tchain stale {\n\t\tdrop\n\t}\n}\n";
        let counting = installed
            .replacen(
                "\t\ttimeout 1m\n\t}",
                "\t\ttimeout 1m\n\t\telements = { 100.64.0.2 limit rate 50/second burst 200 packets timeout 1m expires 59s620ms }\n\t}",
                1,
            )
            .replacen(
                "\t\ttype ipv6_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}",
                "\t\ttype ipv6_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t\telements = { fd7a::2 limit rate 50/second burst 200 packets timeout 1m expires 12s,\n\t\t\t     fd7a::3 limit rate 50/second burst 200 packets timeout 1m expires 40s }\n\t}",
                1,
            );
        assert!(counting.contains("100.64.0.2") && counting.contains("fd7a::3"));
        assert_eq!(comparable(&counting), comparable(installed));
        assert_eq!(comparable(installed), installed, "nothing else is left out");
        // The elements of another set, and the counting sets' definitions, still count.
        let other = installed.replace("{ 192.0.2.0 }", "{ 192.0.2.0, 198.51.100.0 }");
        assert_ne!(comparable(&other), comparable(installed));
        let redefined = counting.replacen("size 4096", "size 64", 1);
        assert_ne!(comparable(&redefined), comparable(installed));
        // nftables 1.1.6 counts the elements on the size line, as in #44's listing.
        let counted = counting.replace("\t\tsize 4096\n", "\t\tsize 4096\t# count 1\n");
        assert_eq!(counted.matches("# count 1").count(), 2);
        assert_eq!(comparable(&counted), comparable(installed));
        let resized = counted.replacen("size 4096\t# count 1", "size 64\t# count 1", 1);
        assert_ne!(comparable(&resized), comparable(installed));
        // Only the counting sets' sizes: another set's comment still counts.
        let other_counted = installed.replace(
            "\t\ttype ipv4_addr\n\t\telements",
            "\t\ttype ipv4_addr\n\t\tsize 8\t# count 1\n\t\telements",
        );
        assert_ne!(
            comparable(&other_counted),
            comparable(&other_counted.replace("\t# count 1", ""))
        );
        let no_rule = counting.replace("\t\tdrop\n", "");
        assert_ne!(comparable(&no_rule), comparable(installed));
    }

    /// A reset leaves its client's count in a set, with a running expiry: no change for `ensure`,
    /// which leaves it there, nor for nf_tables' notifications, while resets go on; a real change
    /// with such a count there is still put back (#34).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, nftables and iproute2, and adds namespaces: only in a throwaway Linux"]
    fn counts_of_resets_leave_the_table_be() {
        crate::testing::in_own_namespace("firewall::tests::counts_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by counts_of_resets_leave_the_table_be, in a namespace of its own"]
    async fn counts_in_this_namespace() {
        use std::io::{Read, Write};
        use std::time::Duration;
        if !crate::testing::own_process() {
            return;
        }
        crate::host::enable_forwarding().unwrap();
        let bench = Bench::new();
        must("ip -n tllan addr add 203.0.113.9/32 dev lo");
        must("ip route add 203.0.113.9/32 via 192.0.2.2");
        let listener = in_netns("tllan", || {
            std::net::TcpListener::bind("0.0.0.0:7007").unwrap()
        });
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map(Result::unwrap) {
                std::thread::spawn(move || {
                    let mut buffer = [0; 64];
                    while let Ok(n @ 1..) = stream.read(&mut buffer) {
                        if stream.write_all(&buffer[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let rules = Rules {
            tun: "tltun".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan: crate::host::lan_subnets("tltun").await.unwrap(),
            offered: vec![],
            clamp_mss: true,
            ssh_port: None,
            using: false,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
        };
        // Connections opened without the table, which then doesn't know them.
        let stale = async |n: usize| {
            remove().await.unwrap();
            let streams: Vec<_> = (0..n)
                .map(|_| {
                    let to = "203.0.113.9:7007".parse().unwrap();
                    in_netns("tlclient", move || {
                        std::net::TcpStream::connect_timeout(&to, Duration::from_secs(2)).unwrap()
                    })
                })
                .collect();
            let installed = rules.apply().await.unwrap();
            forget_connections();
            (streams, installed)
        };
        let counted = async || {
            let now = listing().await.unwrap().unwrap();
            now.contains("elements = {") && now.contains("expires")
        };

        let (mut streams, mut installed) = stale(1).await;
        assert_eq!(fate(&mut streams[0]), Fate::Reset);
        assert!(counted().await, "a count after the reset");
        assert!(
            !rules.ensure(&mut installed).await.unwrap(),
            "put back for a count"
        );
        assert!(counted().await, "the count stays");
        // A real change, with a count there, is put back.
        must("nft flush chain inet taillightd stale");
        assert!(
            rules.ensure(&mut installed).await.unwrap(),
            "a chain emptied"
        );
        assert!(
            listing()
                .await
                .unwrap()
                .unwrap()
                .contains("reject with tcp reset")
        );
        let (mut streams, mut installed) = stale(1).await;
        assert_eq!(fate(&mut streams[0]), Fate::Reset);
        assert!(counted().await);
        remove().await.unwrap();
        assert!(
            rules.ensure(&mut installed).await.unwrap(),
            "the table deleted"
        );

        // Resets going on, about 13 a second for 3 s, with nf_tables' notifications watched as
        // the daemon watches them: none comes, so no check, and the table stays as installed.
        let (mut streams, mut installed) = stale(40).await;
        let mut changes = Changes::watch().unwrap();
        let settle = crate::config::Changes::default().settle();
        let sending = std::thread::spawn(move || {
            for stream in &mut streams {
                assert_eq!(fate(stream), Fate::Reset);
                std::thread::sleep(Duration::from_millis(75));
            }
        });
        let (mut told, mut put_back) = (0, 0);
        let until = tokio::time::Instant::now() + Duration::from_secs(4);
        while let Ok(Some(_)) = tokio::time::timeout_at(until, changes.next(settle)).await {
            told += 1;
            if rules.ensure(&mut installed).await.unwrap() {
                put_back += 1;
            }
        }
        sending.join().unwrap();
        assert!(counted().await);
        assert_eq!((told, put_back), (0, 0), "told of the counts, and put back");
        assert!(!rules.ensure(&mut installed).await.unwrap());
        remove().await.unwrap();
        drop(bench);
    }

    /// A client that moves here from another exit node, or whose connections outlive conntrack's
    /// memory of them (a reboot), gets a reset for each at once instead of silence until it gives up
    /// (#32); but nothing answers in the name of a host-scoped or blocked address, and an offered
    /// route gets the reset before it is accepted. With conntrack's loose pickup on (the kernel's
    /// default) and off.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, nftables and iproute2, and adds namespaces: only in a throwaway Linux"]
    fn connections_this_host_does_not_know_are_reset() {
        crate::testing::in_own_namespace("firewall::tests::resets_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by connections_this_host_does_not_know_are_reset, in a namespace of its own"]
    async fn resets_in_this_namespace() {
        use std::io::{Read, Write};
        if !crate::testing::own_process() {
            return;
        }
        crate::host::enable_forwarding().unwrap();
        let bench = Bench::new();
        // A server on the internet, behind the neighbour, besides the neighbour and the metadata service.
        must("ip -n tllan addr add 203.0.113.9/32 dev lo");
        must("ip route add 203.0.113.9/32 via 192.0.2.2");
        let listener = in_netns("tllan", || {
            std::net::TcpListener::bind("0.0.0.0:7007").unwrap()
        });
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map(Result::unwrap) {
                std::thread::spawn(move || {
                    let mut buffer = [0; 64];
                    while let Ok(n @ 1..) = stream.read(&mut buffer) {
                        if stream.write_all(&buffer[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let lan = crate::host::lan_subnets("tltun").await.unwrap();
        let mut rules = Rules {
            tun: "tltun".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan,
            offered: vec![],
            clamp_mss: true,
            ssh_port: None,
            using: false,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
        };
        // Connections opened without the table, which the table then meets in the middle.
        let fates = async |rules: &Rules, to: &[&'static str]| {
            remove().await.unwrap();
            let mut streams: Vec<_> = to
                .iter()
                .map(|to| {
                    let to = format!("{to}:7007").parse().unwrap();
                    let timeout = std::time::Duration::from_secs(2);
                    in_netns("tlclient", move || {
                        std::net::TcpStream::connect_timeout(&to, timeout).unwrap()
                    })
                })
                .collect();
            for stream in &mut streams {
                assert_eq!(fate(stream), Fate::Answered);
            }
            rules.apply().await.unwrap();
            forget_connections();
            streams.iter_mut().map(fate).collect::<Vec<_>>()
        };
        let to = ["203.0.113.9", "192.0.2.2", "169.254.169.254"];
        assert_eq!(
            fates(&rules, &to).await,
            [Fate::Reset, Fate::Silence, Fate::Silence]
        );
        rules.offered = vec![
            "192.0.2.0/24".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
        ];
        assert_eq!(
            fates(&rules, &to).await,
            [Fate::Reset, Fate::Reset, Fate::Silence]
        );
        // Without loose pickup, conntrack takes such packets as invalid, as it does out-of-window
        // segments of connections it knows, which a reset would end: they stay dropped, and the
        // daemon says so at start-up.
        rules.offered = vec![];
        assert!(crate::host::loose_pickup());
        std::fs::write("/proc/sys/net/netfilter/nf_conntrack_tcp_loose", "0").unwrap();
        assert!(!crate::host::loose_pickup());
        assert_eq!(
            fates(&rules, &to).await,
            [Fate::Silence, Fate::Silence, Fate::Silence],
            "without loose pickup"
        );
        remove().await.unwrap();
        drop(bench);
    }

    /// With real packets (#47, #49): a host that uses an exit node forwards into the tunnel what
    /// comes from a local link, as a container's bridge, but nothing from a neighbour on the
    /// uplink, whether the host's `rp_filter` is loose or off, and whether replies could come back
    /// to it (as `allow_lan` lets them: here they could). And a node that offers no exit node,
    /// or is held down, forwards from the tunnel only to what it offers. In a namespace of its own.
    #[test]
    #[ignore = "needs root, nftables, iproute2 and ping, and adds namespaces: only in a throwaway Linux"]
    fn forwarding_follows_what_the_node_offers_and_uses() {
        crate::testing::in_own_namespace("firewall::tests::forwarding_in_this_namespace");
    }

    /// Pings that reached namespace `ns`, as its table `tlcount`, which `count_pings` adds, counts them.
    fn pings_in(ns: &str) -> u64 {
        let out = std::process::Command::new("ip")
            .args([
                "netns", "exec", ns, "nft", "list", "counter", "ip", "tlcount", "seen",
            ])
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&out.stdout).into_owned();
        let words: Vec<&str> = listing.split_whitespace().collect();
        let at = words
            .iter()
            .position(|w| *w == "packets")
            .expect("a counter");
        words[at + 1].parse().unwrap()
    }

    fn count_pings(ns: &str) {
        must(&format!(
            "ip netns exec {ns} nft add table ip tlcount ; add counter ip tlcount seen ; \
             add chain ip tlcount pre {{ type filter hook prerouting priority -300 ; }} ; \
             add rule ip tlcount pre icmp type echo-request counter name seen"
        ));
    }

    #[tokio::test]
    #[ignore = "run by forwarding_follows_what_the_node_offers_and_uses, in a namespace of its own"]
    async fn forwarding_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        // The LAN link is the uplink, with the default route; the internet is beyond its
        // gateway, 192.0.2.2. A container behind a link of the host's own, with no default route.
        let bench = Bench::new();
        must("ip route add default via 192.0.2.2 dev tllan0");
        must("ip -n tllan addr add 198.18.5.5/32 dev l0");
        sh("ip netns del tlbox");
        must("ip netns add tlbox");
        must("ip link add tlbr0 type veth peer name b0 netns tlbox");
        must("ip addr add 10.88.0.1/24 dev tlbr0");
        must("ip link set tlbr0 up");
        must("ip -n tlbox link set lo up");
        must("ip -n tlbox link set b0 up");
        must("ip -n tlbox addr add 10.88.0.2/24 dev b0");
        must("ip -n tlbox route add default via 10.88.0.1");
        // Through the exit node, as table 52 would send it: 198.51.100.0/24 into the tunnel, where
        // the client stands in for the exit node and answers.
        must("ip route add 198.51.100.0/24 dev tltun");
        must("ip -n tlclient addr add 198.51.100.1/32 dev c0");
        count_pings("tlclient");
        must("ip -n tllan route add 198.51.100.0/24 via 192.0.2.1");
        crate::host::enable_forwarding().unwrap();
        assert_eq!(local_links("tltun"), ["tlbr0"]);
        // A bridge's ports are not links of their own: a container's start and stop, which adds
        // and takes away its veth, leaves the list as it was (#47).
        must("ip link add tlbr1 type bridge");
        assert_eq!(local_links("tltun"), ["tlbr0", "tlbr1"]);
        must("ip link add tlport0 type veth peer name p0 netns tlbox");
        must("ip link set tlport0 master tlbr1");
        assert_eq!(local_links("tltun"), ["tlbr0", "tlbr1"]);
        must("ip link del tlport0");
        assert_eq!(local_links("tltun"), ["tlbr0", "tlbr1"]);
        must("ip link del tlbr1");
        // A VPN's link, as WireGuard's or another tun, has other people's machines on its far
        // side: never the host's own, with no device and no default route as it may be.
        must("ip tuntap add dev tlvpn0 mode tun");
        must("ip link set tlvpn0 up");
        for kind in ["wireguard", "ipip"] {
            if !sh(&format!("ip link add tl{kind}0 type {kind}")) {
                println!("no {kind} links in this kernel: not tried");
            }
        }
        assert_eq!(local_links("tltun"), ["tlbr0"]);
        for link in ["tlvpn0", "tlwireguard0", "tlipip0"] {
            sh(&format!("ip link del {link}"));
        }
        // A layer 2 VPN's tap, as OpenVPN's, can't be told from a VM's: neither counts, alone or
        // as the only port of a bridge, and both are named as left out.
        must("ip tuntap add dev tltap0 mode tap");
        must("ip link set tltap0 up");
        assert_eq!(local_links("tltun"), ["tlbr0"]);
        assert_eq!(taps_left_out("tltun"), ["tltap0"]);
        must("ip link add tlbr2 type bridge");
        must("ip link set tlbr2 up");
        assert_eq!(local_links("tltun"), ["tlbr0", "tlbr2"]);
        must("ip link set tltap0 master tlbr2");
        assert_eq!(local_links("tltun"), ["tlbr0"]);
        assert_eq!(taps_left_out("tltun"), ["tlbr2"]);
        // Named in forward_from, it is forwarded from as any link.
        let named = Rules {
            tun: "tltun".into(),
            forward_from: Some(vec!["tlbr2".into()]),
            ..rules()
        };
        assert_eq!(named.links_now(), ["tlbr2"]);
        must("ip link del tlbr2");
        must("ip link del tltap0");
        assert_eq!(taps_left_out("tltun"), Vec::<String>::new());

        let using = Rules {
            tun: "tltun".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan: crate::host::lan_subnets("tltun").await.unwrap(),
            offered: vec![],
            clamp_mss: true,
            ssh_port: None,
            using: false,
            exit: true,
            local_links: Vec::new(),
            forward_from: None,
            cgnat_gateways: Vec::new(),
            tailnet_v4: Default::default(),
        }
        .following(
            &crate::config::ExitNode {
                offer: false,
                use_nodes: vec!["exit".into()],
                ..Default::default()
            },
            false,
        );
        assert!(using.using && !using.exit);
        assert_eq!(using.local_links, ["tlbr0"]);
        // As the rule was before: from any link.
        let before = Rules {
            local_links: vec!["tlbr0".into(), "tllan0".into()],
            ..using.clone()
        };
        before.apply().await.unwrap();
        assert!(
            answered("tllan", "192.0.2.2", "198.51.100.1"),
            "the neighbour, before"
        );
        using.apply().await.unwrap();
        assert!(
            answered("tlbox", "10.88.0.2", "198.51.100.1"),
            "the container"
        );
        for rp_filter in ["0", "2"] {
            must(&format!(
                "sysctl -qw net.ipv4.conf.tllan0.rp_filter={rp_filter}"
            ));
            must(&format!(
                "sysctl -qw net.ipv4.conf.all.rp_filter={rp_filter}"
            ));
            let got = pings_in("tlclient");
            assert!(
                !answered("tllan", "192.0.2.2", "198.51.100.1"),
                "the neighbour, rp_filter {rp_filter}"
            );
            assert_eq!(
                pings_in("tlclient"),
                got,
                "into the tunnel, rp_filter {rp_filter}"
            );
        }
        // Named in the settings, a link is forwarded from whatever its routes.
        let named = using.following(
            &crate::config::ExitNode {
                offer: false,
                use_nodes: vec!["exit".into()],
                forward_from: Some(vec!["tllan0".into()]),
                ..Default::default()
            },
            false,
        );
        assert_eq!(named.local_links, ["tllan0"]);
        named.apply().await.unwrap();
        assert!(
            answered("tllan", "192.0.2.2", "198.51.100.1"),
            "the named link"
        );
        assert!(!answered("tlbox", "10.88.0.2", "198.51.100.1"), "not named");

        // Offering: a client reaches the internet through the host. Offering nothing, or held
        // down, it reaches only what the node offers.
        sh("ip route del 198.51.100.0/24 dev tltun");
        let offering = Rules {
            offered: vec!["10.88.0.0/24".parse().unwrap()],
            ..using.following(&crate::config::ExitNode::default(), false)
        };
        assert!(offering.exit && !offering.using);
        offering.apply().await.unwrap();
        assert!(answered("tlclient", "100.64.0.2", "198.18.5.5"), "offering");
        assert!(
            answered("tlclient", "100.64.0.2", "10.88.0.2"),
            "a subnet, offering"
        );
        for (why, not) in [
            (
                "held down",
                offering.following(&crate::config::ExitNode::default(), true),
            ),
            (
                "offer: false",
                offering.following(
                    &crate::config::ExitNode {
                        offer: false,
                        ..Default::default()
                    },
                    false,
                ),
            ),
        ] {
            assert!(!not.exit, "{why}");
            not.apply().await.unwrap();
            assert!(!answered("tlclient", "100.64.0.2", "198.18.5.5"), "{why}");
            assert!(
                answered("tlclient", "100.64.0.2", "10.88.0.2"),
                "a subnet, {why}"
            );
            assert!(!Destinations::of(&not).allows(&to("198.18.5.5")), "{why}");
        }

        remove().await.unwrap();
        sh("ip netns del tlbox");
        drop(bench);
    }
}
