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
/// expired is neither online nor offered.
pub fn peers(
    nodes: &[tailscale::NodeInfo],
    paths: &[(tailscale::keys::NodePublicKey, tailscale::PeerPath)],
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
            Peer {
                id: node.stable_id.0.clone(),
                name: node.hostname.clone(),
                dns_name: match &node.tailnet {
                    Some(tailnet) => format!("{}.{tailnet}", node.hostname),
                    None => node.hostname.clone(),
                },
                addresses: v4.into_iter().chain(v6).collect(),
                // Tailnet Lock lets an unsigned peer reach only the PeerAPI: never all our traffic.
                offers_exit_node: node.offers_exit_node()
                    && !node.expired
                    && !node.unsigned_peer_api_only,
                online: !node.expired && !matches!(node.status, tailscale::NodeStatus::Offline(_)),
                direct: direct.get(&node.node_key).copied().unwrap_or(false),
                home_region: node.derp_region.map(|region| region.0.get()),
            }
        })
        .collect()
}

/// Whether the exit nodes of `list` are probed and pinged: when there is a choice, more than one
/// name or `auto`. One name alone stays in use while it is online, as before lists, however slow
/// it is or whatever DNS its owner lets through.
pub fn measures(list: &[String]) -> bool {
    list.len() > 1 || list.iter().any(|name| name == taillight_exitnodes::AUTO)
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

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_is_offered_as_no_exit_node() {
        let offered = |json| peers(&[node(json)], &[])[0].offers_exit_node;
        assert!(offered(serde_json::json!({})));
        assert!(!offered(serde_json::json!({"UnsignedPeerAPIOnly": true})));
        assert!(!offered(serde_json::json!({"Expired": true})));
        assert!(!offered(
            serde_json::json!({"AllowedIPs": ["100.64.0.1/32"]})
        ));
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
