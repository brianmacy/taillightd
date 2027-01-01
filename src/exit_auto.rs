//! Choosing the exit node from `exit_node.use`'s list, with `auto` for any other, as Taillight does
//! (its ADR 0007, through the shared `taillight-exitnodes` crate): a round of DNS probes through
//! the node in use tells whether it works, and pings of every exit node give their scores. The
//! choice itself is the crate's; this module measures and hands the results in.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use taillight_exitnodes::{Failover, Peer, Tunnel};
use tokio::{net::UdpSocket, time::Instant};

/// How often the node in use is probed while the host sends through it.
pub const PROBE_BUSY: Duration = Duration::from_secs(2);
/// How often it is probed while the host is quiet.
pub const PROBE_IDLE: Duration = Duration::from_secs(10);
/// How soon it is probed again after a round went unanswered.
pub const PROBE_RETRY: Duration = Duration::from_secs(1);
/// How long a round of probes waits for an answer.
pub const PROBE_WAIT: Duration = Duration::from_millis(1500);
/// How long the first round through a node just taken waits: its path may be new.
pub const PROBE_FIRST_WAIT: Duration = Duration::from_millis(2500);
/// How often every exit node is pinged for its score. Each ping opens a WireGuard session that
/// tells the node's owner where this machine is, so only while the settings use an exit node.
pub const PING_EVERY: Duration = Duration::from_secs(60);
/// How long a ping waits for its answer.
pub const PING_WAIT: Duration = Duration::from_secs(2);
/// The time between the pings of a node that has no score yet.
pub const PING_GAP: Duration = Duration::from_millis(300);
/// Packets a second into the tailnet above which the host is busy: `auto` doesn't move flows then.
pub const BUSY_RATE: u64 = 20;
/// How long the host must have sent less than [`BUSY_RATE`] to be quiet.
pub const QUIET_AFTER: Duration = Duration::from_secs(30);

/// The peers as the choice sees them. `paths` says which are reached directly. A peer whose key
/// expired is neither online nor offered. `choice`: whether the list gives a choice
/// ([`measures`]).
pub fn peers(
    nodes: &[tailscale::NodeInfo],
    paths: &[(tailscale::keys::NodePublicKey, tailscale::PeerPath)],
    choice: bool,
) -> Vec<Peer> {
    let direct: HashMap<_, _> = paths
        .iter()
        .map(|(key, path)| (key, matches!(path, tailscale::PeerPath::Direct(_))))
        .collect();
    nodes
        .iter()
        .map(|node| {
            let address = &node.tailnet_address;
            let v4 = address.ipv4.map(|net| IpAddr::from(net.addr()));
            let v6 = address.ipv6.map(|net| IpAddr::from(net.addr()));
            let online = !node.expired && !matches!(node.status, tailscale::NodeStatus::Offline(_));
            Peer {
                id: node.stable_id.0.clone(),
                name: node.hostname.clone(),
                dns_name: match &node.tailnet {
                    Some(tailnet) => format!("{}.{tailnet}", node.hostname),
                    None => node.hostname.clone(),
                },
                addresses: v4.into_iter().chain(v6).collect(),
                // Tailnet Lock lets an unsigned peer reach only the PeerAPI: never all our traffic.
                // Without a choice there are no probes to say that a node in use has gone, so
                // control's word that it is offline gives it up, as before lists; with one, the
                // probes decide, as the netmap may be stale while the node still forwards.
                offers_exit_node: node.offers_exit_node()
                    && !node.expired
                    && !node.unsigned_peer_api_only
                    && (choice || online),
                online,
                direct: direct.get(&node.node_key).copied().unwrap_or(false),
                home_region: node.derp_region.map(|region| region.0.get()),
            }
        })
        .collect()
}

/// The node capability with which control marks a suggested exit node, Go's
/// `nodecap.SuggestExitNode`.
const SUGGEST_EXIT_NODE: &str = "suggest-exit-node";

/// Keeps `auto` off peers shared in from another tailnet, those whose tailnet isn't `ours` (all,
/// without `ours`), unless control marked them as suggested exit nodes: all traffic would go
/// through a device of somebody else's that the user never chose. One that `list` names is still
/// taken, as Taillight does. `peers` are those of `nodes`, in order.
pub fn keep_auto_off_shared(
    peers: &mut [Peer],
    nodes: &[tailscale::NodeInfo],
    ours: Option<&str>,
    list: &[String],
) {
    if !list.iter().any(|name| name == taillight_exitnodes::AUTO) {
        return;
    }
    let named: Vec<String> = list
        .iter()
        .filter(|name| *name != taillight_exitnodes::AUTO)
        .filter_map(|name| taillight_exitnodes::find(peers, name).ok())
        .map(|peer| peer.id.clone())
        .collect();
    for (peer, node) in peers.iter_mut().zip(nodes) {
        let shared_in = ours.is_none() || node.tailnet.as_deref() != ours;
        let suggested = node.node_capabilities.contains_key(SUGGEST_EXIT_NODE);
        if shared_in && !suggested && !named.contains(&peer.id) {
            peer.offers_exit_node = false;
        }
    }
}

/// Whether the exit nodes of `list` are probed and pinged: when there is a choice, more than one
/// name or `auto`. One name alone stays in use while it is online, as before lists, however slow
/// it is or whatever DNS its owner lets through.
pub fn measures(list: &[String]) -> bool {
    list.len() > 1 || list.iter().any(|name| name == taillight_exitnodes::AUTO)
}

/// The nft table of taillightd's own that counts what comes from beyond the exit node: packets
/// out of the tunnel whose source is neither in the tailnet nor in a subnet route of a peer. Only
/// the exit node in use delivers those, so the count growing while a probe waits says that the
/// node passes traffic, if the probe's answer is only late under load. Only with `firewall: own`.
pub const BEYOND_TABLE: &str = "taillightd_beyond";

/// The ruleset for `nft -f` that puts [`BEYOND_TABLE`] in place, replacing it: what comes out of
/// `tun` from outside the tailnet and `routes` is counted.
pub fn beyond_ruleset(tun: &str, routes: &[ipnet::IpNet]) -> String {
    let elements = |tailnet: &str, v4: bool| {
        let mut nets = vec![tailnet.to_owned()];
        nets.extend(
            routes
                .iter()
                .filter(|net| matches!(net, ipnet::IpNet::V4(_)) == v4)
                .map(ToString::to_string),
        );
        nets.join(", ")
    };
    format!(
        "add table inet {BEYOND_TABLE}\n\
         delete table inet {BEYOND_TABLE}\n\
         table inet {BEYOND_TABLE} {{\n\
         \tcounter from_beyond {{\n\
         \t}}\n\
         \tset near4 {{\n\
         \t\ttype ipv4_addr; flags interval; auto-merge\n\
         \t\telements = {{ {v4} }}\n\
         \t}}\n\
         \tset near6 {{\n\
         \t\ttype ipv6_addr; flags interval; auto-merge\n\
         \t\telements = {{ {v6} }}\n\
         \t}}\n\
         \tchain arriving {{\n\
         \t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\tiifname \"{tun}\" ip saddr != @near4 counter name \"from_beyond\"\n\
         \t\tiifname \"{tun}\" ip6 saddr != @near6 counter name \"from_beyond\"\n\
         \t}}\n\
         }}\n",
        v4 = elements("100.64.0.0/10", true),
        // The link's own, too: neighbour discovery and its kin never come from beyond.
        v6 = elements("::/128, fe80::/10, fd7a:115c:a1e0::/48", false),
    )
}

/// Puts [`BEYOND_TABLE`] in place for `tun` and the peers' subnet `routes`.
pub async fn count_from_beyond(tun: &str, routes: &[ipnet::IpNet]) -> anyhow::Result<()> {
    crate::firewall::nft(&beyond_ruleset(tun, routes)).await
}

/// Takes [`BEYOND_TABLE`] away, if it is there.
pub async fn stop_counting_from_beyond() -> anyhow::Result<()> {
    crate::firewall::nft(&format!(
        "add table inet {BEYOND_TABLE}\ndelete table inet {BEYOND_TABLE}\n"
    ))
    .await
}

/// How long after the last count a new one still tells of the round between: a round that went
/// unanswered, and the retry [`PROBE_RETRY`] later.
pub const BEYOND_FRESH: Duration = Duration::from_secs(5);

/// Whether the count from beyond grew in the round that began at `began`: `before` is the count
/// read last, and when; a count that went down was put in place again.
pub fn grew_from_beyond(before: Option<(u64, Instant)>, now: u64, began: Instant) -> bool {
    before.is_some_and(|(count, at)| {
        now > count && began.saturating_duration_since(at) <= BEYOND_FRESH
    })
}

/// The packets counted from beyond the exit node so far.
pub async fn from_beyond() -> anyhow::Result<u64> {
    let out = crate::host::output(
        tokio::process::Command::new("nft").args([
            "-j",
            "list",
            "counter",
            "inet",
            BEYOND_TABLE,
            "from_beyond",
        ]),
        None,
    )
    .await?;
    anyhow::ensure!(
        out.status.success(),
        "nft list counter: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    counted(&out.stdout)
}

/// The packets in `nft -j list counter`'s listing.
fn counted(json: &[u8]) -> anyhow::Result<u64> {
    let listed: serde_json::Value = serde_json::from_slice(json)?;
    listed["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|object| object["counter"]["packets"].as_u64())
        .ok_or_else(|| anyhow::anyhow!("no counter in nft's listing"))
}

/// The subnet routes of `nodes`, whose traffic comes from their peers and not from beyond the exit
/// node.
pub fn subnet_routes(nodes: &[tailscale::NodeInfo]) -> Vec<ipnet::IpNet> {
    let mut routes: Vec<ipnet::IpNet> = nodes
        .iter()
        .flat_map(|node| node.subnet_routes().copied())
        .collect();
    routes.sort();
    routes.dedup();
    routes
}

/// What the tunnel says of a peer, for [`Failover::probed_with`].
pub fn tunnel(health: &tailscale::PeerHealth) -> Tunnel {
    Tunnel {
        last_received: health.last_received,
        unanswered_since: health.unanswered_since,
        handshake_pending_since: health
            .handshake_pending
            .as_ref()
            .map(|pending| pending.since),
        handshake_failed: health.handshake_failed,
    }
}

/// Whether the host is busy: it sent more than [`BUSY_RATE`] packets a second into the tailnet
/// since the last look. Holds what it needs between looks.
#[derive(Debug)]
pub struct Traffic {
    seen: (u64, Instant),
    busy_at: Instant,
    /// What the last look found: until a second has passed, it stands.
    sending: bool,
}

impl Traffic {
    pub fn new(sent: u64, now: Instant) -> Self {
        Self {
            seen: (sent, now),
            // Not quiet at the start: nothing is known yet.
            busy_at: now,
            sending: false,
        }
    }

    /// Notes the packets sent so far; returns whether the host sends, more than a packet a second
    /// since the last look: its own probes and pings, a few every 10 s, don't count. Judged over a
    /// second at least: a look sooner gives what the last one found.
    pub fn note(&mut self, sent: u64, now: Instant) -> bool {
        let (before, at) = self.seen;
        let seconds = now.duration_since(at).as_secs();
        if seconds == 0 {
            return self.sending;
        }
        let packets = sent.saturating_sub(before);
        if packets / seconds > BUSY_RATE {
            self.busy_at = now;
        }
        self.seen = (sent, now);
        self.sending = packets > seconds;
        self.sending
    }

    /// Whether the host has been quiet for [`QUIET_AFTER`], so flows may move to another node.
    pub fn quiet(&self, now: Instant) -> bool {
        now.duration_since(self.busy_at) >= QUIET_AFTER
    }
}

/// How long to wait for the next round of probes.
pub fn probe_pause(missed: bool, busy: bool) -> Duration {
    match (missed, busy) {
        (true, _) => PROBE_RETRY,
        (false, true) => PROBE_BUSY,
        (false, false) => PROBE_IDLE,
    }
}

/// A round of probes through the exit node in use: a DNS query for the root's name servers to
/// each of `resolvers`, all at once, from a socket without the node's mark, which the exit
/// node's table sends into the tunnel. Whether any answered within `wait`.
pub async fn probe_round(resolvers: &[IpAddr], wait: Duration) -> bool {
    let mut probes = tokio::task::JoinSet::new();
    for &resolver in resolvers {
        let at = SocketAddr::new(resolver, 53);
        probes.spawn(tokio::time::timeout(wait, probe(at)));
    }
    while let Some(result) = probes.join_next().await {
        if matches!(result, Ok(Ok(Ok(true)))) {
            return true;
        }
    }
    false
}

/// One probe: whether the resolver `at` answers a query for the root's name servers.
async fn probe(at: SocketAddr) -> std::io::Result<bool> {
    let any: IpAddr = match at.ip() {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    let id: u16 = rand::random();
    let query = root_query(id);
    socket.send_to(&query, at).await?;
    let mut reply = [0; 1500];
    loop {
        let (len, from) = socket.recv_from(&mut reply).await?;
        if from == at && answers(&reply[..len], id) {
            return Ok(true);
        }
    }
}

/// A DNS query for the root's name servers (`. NS`), with `id`, asking for recursion.
fn root_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(17);
    query.extend(id.to_be_bytes());
    query.extend([0x01, 0x00]); // a standard query, recursion desired
    query.extend([0, 1, 0, 0, 0, 0, 0, 0]); // one question
    query.push(0); // the root
    query.extend([0, 2, 0, 1]); // NS, IN
    query
}

/// Whether `reply` answers the query with `id`: a response, without an error, with records.
fn answers(reply: &[u8], id: u16) -> bool {
    reply.len() >= 12
        && reply[..2] == id.to_be_bytes()
        && reply[2] & 0x80 != 0
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) > 0
}

/// Pings `to`, a peer's tailnet address, with an ICMP echo from a raw socket (the daemon runs as
/// root): its round trip, or `None` if no answer came within `wait`.
pub async fn ping(to: Ipv4Addr, wait: Duration) -> Option<Duration> {
    match tokio::time::timeout(wait, ping_once(to)).await {
        Ok(Ok(round_trip)) => Some(round_trip),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "pinging an exit node");
            None
        }
        Err(_) => None,
    }
}

async fn ping_once(to: Ipv4Addr) -> std::io::Result<Duration> {
    use rustix::net::{AddressFamily, SocketType, ipproto};
    let socket = rustix::net::socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::ICMP))?;
    let socket = std::net::UdpSocket::from(socket);
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    let (id, seq): (u16, u16) = (rand::random(), rand::random());
    let echo = echo_request(id, seq);
    let sent = Instant::now();
    socket.send_to(&echo, SocketAddr::new(to.into(), 0)).await?;
    let mut reply = [0; 1500];
    loop {
        let (len, from) = socket.recv_from(&mut reply).await?;
        // A raw IPv4 socket gets the IP header too.
        if from.ip() == IpAddr::from(to) && is_echo_reply(&reply[..len], id, seq) {
            return Ok(sent.elapsed());
        }
    }
}

/// An ICMP echo request with `id` and `seq` and a few bytes of data.
fn echo_request(id: u16, seq: u16) -> Vec<u8> {
    let mut echo = vec![8, 0, 0, 0];
    echo.extend(id.to_be_bytes());
    echo.extend(seq.to_be_bytes());
    echo.extend(b"taillightd");
    let sum = checksum(&echo);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    echo
}

/// Whether `packet`, an IPv4 packet, is the echo reply to `id` and `seq`.
fn is_echo_reply(packet: &[u8], id: u16, seq: u16) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let Some(icmp) = packet.get(usize::from(first & 0x0f) * 4..) else {
        return false;
    };
    icmp.len() >= 8
        && icmp[0] == 0
        && icmp[4..6] == id.to_be_bytes()
        && icmp[6..8] == seq.to_be_bytes()
}

/// The internet checksum of `data`.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The exit nodes to ping: with `auto` in `list`, each that is online, and without it only those
/// that `list` names, as each ping tells the node's owner where this machine is. Each with an
/// IPv4 address, with its id, name and address, once, or [`taillight_exitnodes::MIN_ANSWERS`] + 1
/// times for one without a score yet, so that it has one soon.
pub fn to_ping(
    failover: &Failover,
    peers: &[Peer],
    list: &[String],
) -> Vec<(String, String, Ipv4Addr, usize)> {
    let now = std::time::Instant::now();
    let any = list.iter().any(|name| name == taillight_exitnodes::AUTO);
    let named: Vec<&str> = list
        .iter()
        .filter_map(|name| taillight_exitnodes::find(peers, name).ok())
        .map(|peer| peer.id.as_str())
        .collect();
    peers
        .iter()
        .filter(|peer| peer.offers_exit_node && peer.online)
        .filter(|peer| any || named.contains(&peer.id.as_str()))
        .filter_map(|peer| {
            let to = peer.addresses.iter().find_map(|address| match address {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })?;
            let count = match failover.score(&peer.id, now) {
                Some(_) => 1,
                None => taillight_exitnodes::MIN_ANSWERS + 1,
            };
            Some((peer.id.clone(), peer.name.clone(), to, count))
        })
        .collect()
}

/// Pings the nodes [`to_ping`] gives, all at once. Returns each node's id with its round trips.
pub async fn ping_all(
    nodes: Vec<(String, String, Ipv4Addr, usize)>,
) -> Vec<(String, Vec<Option<Duration>>)> {
    let mut pings = tokio::task::JoinSet::new();
    for (id, name, to, count) in nodes {
        pings.spawn(async move {
            let mut round_trips = Vec::with_capacity(count);
            for i in 0..count {
                if i > 0 {
                    tokio::time::sleep(PING_GAP).await;
                }
                round_trips.push(ping(to, PING_WAIT).await);
            }
            // Not its address.
            tracing::debug!(node = %name, ?round_trips, "pinged an exit node");
            (id, round_trips)
        });
    }
    pings.join_all().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer as control describes it: `json` adds to or replaces an online exit node's fields.
    fn node(json: serde_json::Value) -> tailscale::NodeInfo {
        let mut node = serde_json::json!({
            "ID": 1,
            "StableID": "n1",
            "Name": "egress-1.example.ts.net.",
            "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000001",
            "Addresses": ["100.64.0.1/32"],
            "AllowedIPs": ["100.64.0.1/32", "0.0.0.0/0", "::/0"],
            "Online": true,
        });
        node.as_object_mut()
            .unwrap()
            .extend(json.as_object().unwrap().clone());
        let text = node.to_string();
        let wire: ts_control_serde::Node = serde_json::from_str(&text).unwrap();
        tailscale::NodeInfo::from(&wire)
    }

    /// `auto` takes a node shared in from another tailnet only where control suggests it, or the
    /// list names it; a list without `auto` is left as it is.
    #[test]
    fn auto_takes_a_shared_in_node_only_where_control_suggests_it() {
        let nodes = [
            node(serde_json::json!({})),
            node(
                serde_json::json!({"ID": 2, "StableID": "n2", "Name": "far.other.ts.net.",
                "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000002"}),
            ),
            node(
                serde_json::json!({"ID": 3, "StableID": "n3", "Name": "kind.other.ts.net.",
                "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000003",
                "CapMap": {"suggest-exit-node": null}}),
            ),
        ];
        let offered = |list: &[&str], ours: Option<&str>| {
            let list: Vec<String> = list.iter().map(|name| name.to_string()).collect();
            let mut peers = peers(&nodes, &[], true);
            keep_auto_off_shared(&mut peers, &nodes, ours, &list);
            peers
                .iter()
                .filter(|peer| peer.offers_exit_node)
                .map(|peer| peer.id.clone())
                .collect::<Vec<_>>()
        };
        let ours = Some("example.ts.net");
        assert_eq!(offered(&["auto"], ours), ["n1", "n3"]);
        assert_eq!(offered(&["far", "auto"], ours), ["n1", "n2", "n3"]);
        assert_eq!(offered(&["egress-1", "far"], ours), ["n1", "n2", "n3"]);
        // Without our own tailnet's name, every node counts as shared in.
        assert_eq!(offered(&["auto"], None), ["n3"]);
    }

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_is_offered_as_no_exit_node() {
        let offered = |json| peers(&[node(json)], &[], true)[0].offers_exit_node;
        assert!(offered(serde_json::json!({})));
        assert!(!offered(serde_json::json!({"UnsignedPeerAPIOnly": true})));
        assert!(!offered(serde_json::json!({"Expired": true})));
        assert!(!offered(
            serde_json::json!({"AllowedIPs": ["100.64.0.1/32"]})
        ));
    }

    /// One name, without probes: given up when control says it is offline, under either
    /// `when_gone`, and taken again once it is online. With a list, the probes decide: a node in use
    /// that control says is offline stays.
    #[test]
    fn one_name_alone_is_given_up_while_offline() {
        use taillight_exitnodes::{AutoSwitch, Wanted, WhenNone};
        let second = serde_json::json!({
            "ID": 2, "StableID": "n2", "Name": "egress-2.example.ts.net.",
            "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000002",
            "Addresses": ["100.64.0.2/32"],
            "AllowedIPs": ["100.64.0.2/32", "0.0.0.0/0", "::/0"],
        });
        let offline = serde_json::json!({"Online": false});
        let at = std::time::Instant::now();
        for (when_none, default_routes) in [(WhenNone::Block, true), (WhenNone::Direct, false)] {
            let list = vec!["egress-1".to_owned()];
            let wanted = Wanted {
                list: &list,
                when_none,
                auto_switch: AutoSwitch::WhenIdle,
            };
            let choice = measures(&list);
            let mut failover = Failover::default();
            let chosen = |failover: &mut Failover, json, s| {
                let peers = peers(&[node(json)], &[], choice);
                let got = failover.choose(&wanted, &peers, true, at + Duration::from_secs(s));
                (got.node, got.default_routes)
            };
            let one = Some("n1".to_owned());
            assert_eq!(
                chosen(&mut failover, serde_json::json!({}), 0),
                (one.clone(), true)
            );
            assert_eq!(
                chosen(&mut failover, offline.clone(), 10),
                (None, default_routes),
                "{when_none:?}"
            );
            assert_eq!(
                chosen(&mut failover, serde_json::json!({}), 20),
                (one, true),
                "{when_none:?}"
            );
        }

        let list = vec!["egress-1".to_owned(), "egress-2".to_owned()];
        let wanted = Wanted {
            list: &list,
            when_none: WhenNone::Block,
            auto_switch: AutoSwitch::WhenIdle,
        };
        let mut failover = Failover::default();
        let both = |first| peers(&[node(first), node(second.clone())], &[], measures(&list));
        let got = failover.choose(&wanted, &both(serde_json::json!({})), true, at);
        assert_eq!(got.node.as_deref(), Some("n1"));
        let got = failover.choose(&wanted, &both(offline), true, at + Duration::from_secs(10));
        assert_eq!(
            got.node.as_deref(),
            Some("n1"),
            "a node that still answers stays"
        );
    }

    #[test]
    fn one_name_alone_is_neither_probed_nor_pinged() {
        let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert!(!measures(&list(&["egress-2"])));
        assert!(!measures(&list(&["100.64.0.9"])));
        assert!(measures(&list(&["egress-2", "egress-3"])));
        assert!(measures(&list(&["auto"])));
        assert!(measures(&list(&["egress-2", "auto"])));
        assert!(!measures(&[]));
    }

    #[test]
    fn without_auto_only_the_nodes_named_are_pinged() {
        let peers = peers(
            &[
                node(serde_json::json!({})),
                node(serde_json::json!({
                    "ID": 2, "StableID": "n2", "Name": "egress-2.example.ts.net.",
                    "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000002",
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": ["100.64.0.2/32", "0.0.0.0/0", "::/0"],
                })),
            ],
            &[],
            true,
        );
        let failover = Failover::default();
        let pinged = |names: &[&str]| -> Vec<String> {
            let list: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            to_ping(&failover, &peers, &list)
                .into_iter()
                .map(|(id, ..)| id)
                .collect()
        };
        assert_eq!(pinged(&["egress-2", "egress-3"]), ["n2"]);
        assert_eq!(pinged(&["100.64.0.1", "egress-2"]), ["n1", "n2"]);
        assert_eq!(pinged(&["egress-2", "auto"]), ["n1", "n2"]);
    }

    #[test]
    fn a_count_from_beyond_tells_of_the_round_since_the_last() {
        let at = Instant::now();
        let began = at + Duration::from_secs(1);
        assert!(grew_from_beyond(Some((10, at)), 11, began));
        assert!(!grew_from_beyond(Some((10, at)), 10, began), "nothing came");
        assert!(
            !grew_from_beyond(Some((10, at)), 3, began),
            "put in place again"
        );
        assert!(
            !grew_from_beyond(None, 11, began),
            "nothing to compare with"
        );
        let late = at + BEYOND_FRESH + Duration::from_secs(1);
        assert!(
            !grew_from_beyond(Some((10, at)), 11, late),
            "from long before the round"
        );
    }

    #[test]
    fn what_comes_from_beyond_is_counted_but_not_the_tailnet_or_subnets() {
        let routes = [
            "10.1.0.0/16".parse().unwrap(),
            "2001:db8:5::/48".parse().unwrap(),
        ];
        let ruleset = beyond_ruleset("tl0", &routes);
        assert!(
            ruleset.contains("elements = { 100.64.0.0/10, 10.1.0.0/16 }"),
            "{ruleset}"
        );
        assert!(
            ruleset
                .contains("elements = { ::/128, fe80::/10, fd7a:115c:a1e0::/48, 2001:db8:5::/48 }")
        );
        assert!(
            ruleset.contains("iifname \"tl0\" ip saddr != @near4 counter name \"from_beyond\"")
        );
        let listing = br#"{"nftables": [{"metainfo": {"version": "1.1.1"}}, {"counter": {"family": "inet", "name": "from_beyond", "table": "taillightd_beyond", "handle": 1, "packets": 42, "bytes": 3400}}]}"#;
        assert_eq!(counted(listing).unwrap(), 42);
        assert!(counted(br#"{"nftables": []}"#).is_err());
    }

    #[test]
    fn a_reply_whose_header_is_longer_than_the_packet_is_none() {
        // The header length says 60 bytes; there are 9.
        let packet = [0x4f, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(!is_echo_reply(&packet, 1, 1));
        assert!(!is_echo_reply(&[0x45], 1, 1));
    }

    #[test]
    fn the_root_query_and_its_answer() {
        let query = root_query(0x1234);
        assert_eq!(query.len(), 17);
        assert_eq!(&query[..4], [0x12, 0x34, 0x01, 0x00]);
        // A response with one answer.
        let mut reply = query.clone();
        reply[2] |= 0x80;
        reply[7] = 1;
        assert!(answers(&reply, 0x1234));
        assert!(!answers(&reply, 0x4321), "another query's");
        assert!(!answers(&query, 0x1234), "not a response");
        let mut failed = reply.clone();
        failed[3] = 2; // SERVFAIL
        assert!(!answers(&failed, 0x1234));
        let mut empty = reply.clone();
        empty[7] = 0;
        assert!(!answers(&empty, 0x1234), "no records");
    }

    #[test]
    fn an_echo_request_and_its_reply() {
        let echo = echo_request(7, 9);
        assert_eq!(checksum(&echo), 0, "a packet with its checksum sums to 0");
        // Behind a 20-byte IPv4 header, the reply: type 0.
        let mut reply = vec![0x45; 1];
        reply.extend([0; 19]);
        reply.extend(&echo);
        reply[20] = 0;
        assert!(is_echo_reply(&reply, 7, 9));
        assert!(!is_echo_reply(&reply, 7, 10));
        reply[20] = 8;
        assert!(!is_echo_reply(&reply, 7, 9), "our own request");
        assert!(!is_echo_reply(&[], 7, 9));
    }

    #[test]
    fn busy_and_quiet() {
        let start = Instant::now();
        let mut traffic = Traffic::new(0, start);
        assert!(!traffic.quiet(start));
        // 100 packets in 2 s: busy.
        assert!(traffic.note(100, start + Duration::from_secs(2)));
        assert!(!traffic.quiet(start + Duration::from_secs(31)));
        // Then 20 in 10 s: sending, not busy, and quiet once 30 s have passed since it was.
        assert!(traffic.note(120, start + Duration::from_secs(12)));
        // The host's own probes, 4 in 8 s, aren't sending.
        assert!(!traffic.note(124, start + Duration::from_secs(20)));
        assert!(!traffic.quiet(start + Duration::from_secs(20)));
        assert!(traffic.quiet(start + Duration::from_secs(32)));
        // Two looks a few ms apart: the second gives what the first found, not a rate over 3 ms.
        let mut traffic = Traffic::new(0, start);
        assert!(traffic.note(100, start + Duration::from_secs(2)));
        let soon = start + Duration::from_secs(2) + Duration::from_millis(3);
        assert!(traffic.note(100, soon), "judged over 3 ms");
        assert_eq!(probe_pause(true, false), PROBE_RETRY);
        assert_eq!(probe_pause(false, true), PROBE_BUSY);
        assert_eq!(probe_pause(false, false), PROBE_IDLE);
    }

    /// A probe of a resolver that answers on the loopback, and of one that doesn't.
    #[tokio::test]
    async fn a_probe_needs_an_answer() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = resolver.local_addr().unwrap();
        let mut query = [0; 512];
        let answering = async {
            // A wrong answer first, which doesn't count, then the right one.
            let (len, from) = resolver.recv_from(&mut query).await.unwrap();
            let mut reply = query[..len].to_vec();
            reply[2] |= 0x80;
            resolver.send_to(&reply, from).await.unwrap();
            reply[7] = 13;
            resolver.send_to(&reply, from).await.unwrap();
        };
        let (asked, ()) = tokio::join!(probe(at), answering);
        assert!(asked.unwrap());
        let silent = tokio::time::timeout(Duration::from_millis(200), probe(at)).await;
        assert!(silent.is_err(), "no answer, no success");
    }
}
