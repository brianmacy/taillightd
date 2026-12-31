# ADR 0001: taillightd, an exit node on tailscale-rs

Status: proposed, first pass built and measured (2026-12-18, ET).

## Context

Conference calls through an exit node sometimes pause for long. On the
client side Taillight already fails over between exit nodes and carries the fork's fixes. This
daemon replaces upstream Go `tailscaled` on the egress machine, so that the exit node's side is
our code too, and so that we can find out which pauses the exit node causes.

It should also help with post-quantum security: with our code on both ends,
Taillight and taillightd, the whole hop from client to egress uses only hybrid post-quantum
WireGuard handshakes.

Rules it follows: Rust only, no embedded Go; ported from Tailscale's BSD Go code where Go has the
behaviour; config in YAML; `unsafe` only where unavoidable, with `// SAFETY:` comments.

## Decision

### Requirement: post-quantum only

taillightd is built without the fork's `classical-fallback` feature, so its node uses only the
hybrid post-quantum handshake, the fork's default since `.14`. This is enforced, not just a
default: `main.rs` asserts `ts_tunnel::POST_QUANTUM_ONLY` at compile time, and the build fails if
any crate turns `classical-fallback` on (Cargo would turn it on for the whole program). Once
ts-app's `pq-flag` is in the fork's `main`, `tailscale::POST_QUANTUM_ONLY` replaces the direct
`ts_tunnel` dependency.

Clients that cannot use the node, and get no connection at all (the fork logs a warning for
each):

- upstream Tailscale clients older than 1.106, which have no hybrid handshake;
- upstream clients of any version for which the tailnet's policy turns hybrid handshakes off;
- anything else that only speaks classical WireGuard (for example plain WireGuard peers).

Taillight on the fork, and current upstream clients with the policy's default, connect. The
bench's client, Go `tailscaled` from main, connected to the post-quantum-only node, so every
number below was measured with hybrid handshakes.

### Platforms

| Platform | Forwarding | Status |
|---|---|---|
| **Linux** (first) | kernel: TUN device + nftables NAT, as Go's `tailscaled` on Linux | built, measured |
| macOS | kernel: utun + `pf` NAT and `net.inet.ip.forwarding` (Internet Sharing's way) | later, if an egress Mac is wanted; same design, other `host`/`firewall` modules |
| any, without root | userspace NAT (terminating flows, as Go's `--tun=userspace-networking`) | rejected |

Kernel forwarding, because it is what Go does on Linux, and the kernel already gets the hard
parts right: connection tracking for NAT (TCP, UDP, ICMP and ICMP errors of tracked flows),
ICMP "fragmentation needed" / "packet too big" from the 1280-byte TUN MTU, IPv6 NAT, and flows
that survive a restart of the daemon (conntrack keeps them). A userspace NAT would have to
rebuild all of this on smoltcp, which reassembles only up to 1500 bytes and cannot fragment
IPv6 (see the fork's `.18` notes); it would be slower and a new source of pauses.

### Architecture

```
client ──WireGuard──▶ fork node (taillightd) ──raw IP──▶ TUN taillight0 ──▶ kernel: forward,
                      filter (ACLs), src check            100.64.0.0/10,     nftables: guest-Wi-Fi
                                                           fd7a:…/48 routes   rule, MSS clamp,
       ◀──────────────────────────────────────────────────────────────────── masquerade ─▶ internet
```

- The fork's node signs in, offers `0.0.0.0/0` and `::/0` (`HostInfo.RoutableIPs`), and, once
  approved, gets them in its own `AllowedIPs`. Its inbound router then hands every packet that
  passed WireGuard, the source check and the tailnet's packet filter to the **packet tunnel**
  (ts-app's `packet-overlay`), and taillightd writes them to the TUN device.
- Replies come back through the TUN device (routes for the tailnet's ranges point at it) and go
  into the tailnet with `PacketSender::send`, which routes them to the client by its address.
- One nftables table, `inet taillightd`, replaced as a whole in one transaction:
  - **guest Wi-Fi** (Go's `shrinkDefaultRoute` and `removeFromDefaultRoute`): through the
    default route, clients cannot reach the host's LAN subnets and its own single addresses (a
    cloud VM's `/32`, a `/128` from DHCPv6), private and link-local ranges, multicast or the
    tailnet's own ranges, except subnets the node offers explicitly. Same set as Go; tested in the
    bench (the directly attached "internet" subnet was unreachable until moved one hop away);
  - **host-scoped addresses**: loopback, link-local (`169.254.169.254`, a cloud's metadata service,
    with the VM's credentials), multicast and broadcast are dropped from the tunnel before any offered
    route is accepted, so that `advertise_routes` such as `169.254.0.0/16` or `128.0.0.0/1` can't
    open them. Go's TS-2026-011 was this for 4via6, which taillightd doesn't offer;
  - **anti-spoofing**, as Go's `ts-input` and `ts-forward`: the tailnet's source addresses
    (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and the node's own tailnet addresses come only through
    the tunnel (or `lo`); nothing else starts a connection into the tunnel. Like Go, this drops
    traffic from a CGNAT `100.64.0.0/10` network on the host's other interfaces, with one
    exception (#43): the default gateway of an uplink that is itself in that range, as a laptop
    behind a carrier-grade NAT has, is let past by that uplink, so that its DHCP and ICMP (such
    as "fragmentation needed") reach the host. Only the gateway's own address, and only on its
    uplink: every other address of the range on that segment, the gateway's address on any other
    interface, and anything sent to the node's tailnet addresses stay dropped. A gateway with the
    address of a node of the tailnet, a peer's or this node's own, is not let past, as any host on
    that segment could then send as that node to the host's other addresses: it stays dropped as
    spoofed, and the log says so once. The gateways are read from the main table whenever the
    host's networks change, and looked at again whenever the netmap does;
  - **connection tracking** for what clients forward: invalid packets, and new TCP connections
    that don't start with a SYN, are dropped, so that the fork's packet filter is not the only
    check on packets that pass it as replies by their shape;
  - **MSS clamping** of forwarded SYNs to the route's MTU, both ways (Go's `ClampMSSToPMTU`,
    which Go uses in its Kubernetes egress; cheap insurance against PMTU black holes);
  - **masquerade** of everything that leaves through another interface.
- The table is checked whenever the ruleset changes (nf_tables' notifications over netlink, group
  `NFNLGRP_NFTABLES`, read with netlink-packet-netfilter) or the host's addresses or links
  do (the kernel's reports over rtnetlink, `changes.settle_ms` after the first of a burst), and put
  back when something took it away or changed it, as a reload of `nftables.service` does
  with `flush ruleset`. If it can't be put back, the node stops (and systemd starts it again, offering
  nothing until it can forward): without the table, clients would reach the host's networks. The
  table comes first in each round, also when the host's networks can't be listed; when they change
  and the new table can't be installed, the node goes on only if the old one is still there as it was.
- **No polling.** While nothing changes, keeping the rules starts no program: each round ran `nft`,
  `iptables` and `ip6tables`, and before that `ip`, about 70,000 programs a day at a 5 s interval.
  The host's addresses come from the kernel over netlink, subscribed first and listed after, so that
  no change falls in between; all of them, of links that are down too, without the TUN device's and
  the tailnet's. A slow round every `changes.check_secs` (300) only where nothing would report: with
  iptables-legacy, whose rules nf_tables' notifications don't tell of. While either subscription is
  gone, a round comes every `changes.unwatched_secs` (5). Lost reports (`ENOBUFS`), a subscription
  that ended lead to a full round at once; each is started again after
  a growing wait (1 s, doubling, up to `changes.check_secs`), with a warning, and a round follows.
  A round that fails (a list or a new table, while the old table is still in place) is tried again
  after 1 s, doubling up to `changes.check_secs`, until one goes through, so that a new network is
  not left reachable until the next change. A report taken while another one wins is kept for the
  next round, not lost. A list over netlink that doesn't come within the programs' limit (10 s) fails
  the round, and its subscription is taken up anew. Reading and subscribing needs no capability.
  `ip` still runs once at the start, to give the TUN device its addresses and routes, and in no
  round. Writing our table still runs `nft -f`, and comparing it `nft list table`, only after a change.
- Forwarding sysctls are turned on if they are off (Go only warns; this machine has no other job).
- **Offer only what works** (fail-over): Taillight drops a candidate exit node that does not
  offer both default routes, and Go clients can't choose one. So:
  - a new node offers nothing until the TUN, routes and nftables table are up; a node that
    cannot set them up (no TUN, no netfilter to NAT with, as on some appliances) stays in the tailnet,
    offers nothing, and tries again every `uplink.interval_secs`;
  - a node restarting with its key file keeps offering through the restart, so that clients
    don't leave it for those few seconds;
  - the **uplink** is checked every 5 s with TCP connections to configured addresses (any one
    answering is enough). After 2 failed rounds the exit routes are withdrawn, and offered again
    after 3 good ones; subnet routes stay. The change reaches control in a map request at once
    (fork change set `runtime-routes`, `Device::set_advertised_routes`). Withdrawing doesn't
    replace the clients' own health checks (Taillight's notice a dead node within 5–7 s); it
    keeps them from choosing or failing back to a node that cannot reach the internet.
- **Peer API with DNS** (Go's `peerapi`): a Go client whose exit node offers
  `peerapi-dns-proxy` sends it *all* its DNS queries as DoH (`/dns-query`), so names resolve as
  they do where the traffic leaves, which matters for services that pick a server by the
  resolver's location. taillightd serves it on both tailnet addresses (`peer_api.port`) with
  the machine's resolvers (`resolv.conf`, followed when it changes; UDP, TCP when cut short,
  2 s for each and 5 s in all; the status says when none answers; see *Which resolver's answer*
  below), and answers peers that the tailnet's rules let reach the internet (Go's check,
  `CheckTCP(peer, 0.0.0.0 or 2000::, 53)`, through `Device::allows_tcp`). The fork reports the
  services and lets new connections to the port past the rules, as Go's `tstun`
  (change set `peerapi-dns`, built on ts-app's `peerapi-taildrop`, whose
  `Device::set_peerapi_port` taillightd calls only once it listens). A node that cannot listen or read its resolvers offers nothing,
  as a Go client told of a broken peer API loses DNS.
- Both directions were pumped on one task: spreading them over two tasks was slower in the bench
  (see below), while each packet still cost copies and allocations. With those gone, each
  direction has its own task, and the TUN device has several queues (`tun.queues`). The kernel
  reads a flow's packets from the queue that last wrote one of that flow, so the tailscale-rs
  device hands each flow from the tailnet to one of as many receivers as there are queues
  (`Device::packet_tunnel_queues`, by a keyed hash of its addresses and ports), and each queue's
  task writes what its receiver brings; the replies then come back on that queue, read on its own
  task. A receiver that is behind makes the device wait rather than drop, as Go's TUN writes do,
  and the UDP socket's buffer holds what arrives meanwhile. taillightd's own spreading over the
  queues dropped at a full queue instead: 40,000-70,000 packets a run with four clients
  uploading, each a TCP resend, where Go lost none (`bench/compare.sh`).

### Configuration

YAML, `config/taillightd.example.yaml`: key file, optional auth-key file (first sign-in only),
control URL, hostname, tags, `exit_node`, extra `advertise_routes`, `tun.name`, `tun.mtu`
(1280 by default, as Tailscale), `udp_port` (41641 by default, as Go), `clamp_mss`, `uplink` (targets, interval, timeout, rounds
to go down and up) and `peer_api` (port, `resolv_conf`). `taillightd check <file>` validates it.

### Supervision

- Linux: systemd, `dist/taillightd.service`: `Restart=always`, `RestartSec=1`, no
  limit on starts, state in
  `/var/lib/taillightd`, capabilities limited to `CAP_NET_ADMIN`/`CAP_NET_RAW`. The daemon turns the
  forwarding sysctls on itself, after its rules (no sysctl.d file: one turned forwarding on at boot,
  before the rules, and kept #21's `accept_ra` fix from applying). Logs go to the journal (no ANSI
  colours).
- macOS, if ever: a launchd daemon, as Porthole's `rdd`.
- SIGTERM: remove the nftables table, stop the node (3 s limit), then the runtime (1 s limit:
  some of the node's blocking tasks never end, and without the limit the process hung after
  `ending`, found in the bench).

### Enrollment, status and SSH (2026-12-20)

- **OAuth.** A secret is exchanged for a single-use auth key only if the node isn't in the tailnet: if it has keys, it
  first starts with those. The settings replace the `?ephemeral=...` that Go reads from the secret.
- **Status.** The daemon answers on a Unix socket that only root may open, one JSON value a line. Fields that are
  missing are empty, so that one version's program can ask the other's daemon.
- **SSH is a second process.** The daemon holds few capabilities and sees little of the file system, and a login
  shell would inherit that. `taillightd ssh` runs the sessions without that sandbox; for every login it asks the
  daemon, which has the tailnet's policy and evaluates it as Go does, and which then watches that the login stays
  allowed. Without the daemon, nobody new gets in, and sessions end after a minute.
- **Port 22 is redirected** by the daemon's own nftables table, for the tunnel only. Listening on it would fail
  where OpenSSH already holds port 22 on all addresses.
- **`su --login` starts the sessions**, not code of ours: PAM, groups, limits and login shells are the machine's.
  Users are looked up with `getent`, as a static program can't load the system's modules for that.
- **Not built:** forwarding, the client's environment, session recording (such rules are refused).

### Which resolver's answer

Go's exit node asks only the first `nameserver` of `resolv.conf` (`stubResolverForOS`, with a
TODO for more), looks at the file on every query by its time and size, and holds a `SERVFAIL` or
`REFUSED` while another resolver might still answer. A dead first resolver leaves its clients
without DNS.

taillightd asks up to three, as glibc does (`MAXNS`), and keeps glibc's meaning of their order: a
later resolver stands in for an earlier one that fails, and doesn't overrule it. A host may name an
internal resolver first and a public one second; the public one says `NXDOMAIN` for every internal
name. So:

- The first is asked, the next one as well after 200 ms, or at once when one fails.
- Records are taken from whichever resolver gives them first: a slow first resolver costs 200 ms,
  not its 2 s.
- That a name has nothing (`NXDOMAIN`, or no records of the type) is taken only once every resolver
  before it has failed or given up.
- `SERVFAIL`, `NOTIMP` and `REFUSED` are given only if no other answer comes.
- A resolver that hasn't answered when the query is answered goes on to its own 2 s. Any answer,
  however late and even a failure, leaves it where it is; an error or a timeout puts it last for
  30 s. A dead first resolver then costs 200 ms for the queries of its first 2 s, not for every
  query, and a slow one keeps its place.
- What the resolvers are asked at once is bounded (768: 256 connections, three resolvers), so
  queries to a silent one don't pile up tasks.

### The TUN's queue (2026-12-27)

Downloading UDP faster than the tailnet takes it, ping under load waited 100-200 ms (p99) at the
exit node after UDP offload came to the TUN device. Timed with tcpdump at three places: the internet
to the TUN under 0.13 ms, the TUN to the client 72-196 ms. The wait is the TUN device's own queue to
its reader, which the kernel bounds by `txqueuelen`, a count of packets (500): with offload each one
may be a joined packet of 64 KiB, so that the queue holds many times the time it held for single
packets. The fork's queues are bounded in bytes and are not the cause. With `txqueuelen` 20 the wait
was 10-11 ms, and throughput no lower.

So a standing queue is bounded by time, not by a count picked for one machine. A first version set
`txqueuelen` every 250 ms from the packets handed over in that time. But on a quiet or bursty link
that is the arrival rate, not what the reader can take, so an idle node sat at 16 packets and the next
burst found room for 16 where it had 500 (measured below). Now, as CoDel looks at the least delay
over an interval, only a queue that stands is shortened:

- The readers count their reads, and those after which they found the queue empty. Windows of
  250 ms run while packets come; the first packet after a quiet window wakes them, and nothing runs
  on an idle node.
- A busy queue that fewer than one in four of its reads emptied stands: the others found more than
  a batch (64) waiting. "Never emptied" was not enough: under overload with four queues, each reader
  still emptied its own now and then, and the length swung between 85 and 340 every second
  (measured). The rate it handed over is then what the reader takes, and the length becomes what
  it takes in `tun.queue_ms` (5 ms), from 16 up to the device's own. It is shortened only after two
  such windows and eight without drops (2 s), by a quarter a window at most, and never below the
  floor that drops set. Shortening a full ring drops what is beyond the new length, which then
  waited longer than allowed anyway.
- Any window in which the device dropped packets (`tx_dropped`), standing or not: too short, so it
  doubles at once, and twice the length that overflowed becomes its floor for 40 windows without
  drops (10 s). The bursts that come need that much, counted as the kernel counts them, in joined
  packets. Before (#38), a standing queue that dropped stayed short: with eight clients downloading
  it sat at 45-60 packets and dropped 760-1830 a run, each a joined packet of about 45 TCP segments,
  which the senders all sent again; with the bound off, nothing was dropped.
- Emptied without drops, or idle: the device's own length again.
- If the length can't be read or set, or the drops can't be read, the log says so once and the
  length is left as it is. 0 leaves the kernel's length.

Measured as in the eighth pass: after-0.1.0 without the bound (h17), with the first version (q18)
and with this one (q20).

Bursts after 2 s idle, 6 of each size over 3 rounds: datagrams of 1200 bytes back to back from the
internet to one client, and TCP downloads over 20 ms more delay (`bench/burst.sh`):

| | h17 | q18 | q20 |
|---|---|---|---|
| queue length when the burst came | 500 | 16 | 500 |
| 50 / 200 / 500 datagrams: arrived | all | 16-38 / 36-168 / 197-411 | all |
| dropped by the TUN device | 0 | 12-34 / 32-164 / 89-303 | 0 |
| 64 KiB / 256 KiB / 1 MiB, s (medians) | 0.35 / 1.27 / 4.92 | 0.35 / 1.27 / 4.89 | 0.34 / 1.27 / 4.94 |
| TCP resends | 0 | 0 | 0 |

TCP never filled the queue from idle, so the first version cost only datagram bursts.

The length over one run (sampled every 20 ms, `qtrace`): idle 500; under four clients' UDP overload
67-107, with one fall to 20; one client's 164-174; 500 again within 0.5 s of the end of each load,
and unchanged by TCP downloads.

The download table, 3 rounds in turned orders and 7 for the two cases where 3 didn't settle it;
medians, then the range:

| Download | v010 Gbit/s | p99 ms | h17 Gbit/s | p99 ms | q20 Gbit/s | p99 ms |
|---|---|---|---|---|---|---|
| TCP, 1 client | 9.89 (9.76-9.99) | 2.3 (1.8-2.4) | 9.92 (9.74-10.05) | 2.1 (2.0-2.2) | 10.01 (10.01-10.09) | 2.3 (2.0-2.5) |
| TCP, 4 clients | 11.92 (11.80-12.03) | 12.6 (11.8-13.6) | 11.78 (11.69-12.28) | 12.0 (10.8-13.8) | 12.02 (12.00-12.05) | 14.3 (13.6-14.8) |
| UDP one a send, 1 client | 3.65 (3.62-3.67) | 12.4 (11.1-12.9) | 3.63 (3.63-3.65) | 12.7 (11.7-12.7) | 3.67 (3.65-3.67) | 12.5 (10.8-13.1) |
| UDP with GSO, 4 clients | 6.48 (6.12-6.67) | 29.0 (11.2-55.1) | 7.02 (6.38-7.19) | 62.4 (21.2-77.1) | 7.40 (7.13-7.44) | 19.4 (18.7-22.5) |
| UDP with GSO, 1 client, 7 | 8.32 (8.03-10.11) | 19.5 (16.7-22.8) | 8.16 (7.43-9.53) | 29.9 (21.7-76.0) | 7.99 (7.92-8.06) | 22.3 (19.7-27.9) |
| UDP one a send, 4 clients, 7 | 7.18 (6.55-7.60) | 27.1 (20.2-49.2) | 7.25 (6.35-7.51) | 30.4 (21.9-41.2) | 7.39 (5.00-7.66) | 32.8 (19.1-340) |

- Against 0.1.0 the pass mark (p99 no more than 10 % worse in at most one case, throughput within
  3 %) is not met: p99 is 13.5 % worse with four TCP clients, 14 % with one UDP client with GSO and
  21 % with four sending one datagram a time, and one client with GSO is 4 % slower. Against h17 q20
  is better or the same everywhere but in the four TCP clients' p99.
- One client with GSO: 0.1.0 ran at 10.1 Gbit/s in 3 of 7 rounds and at about 8.2 in the others; q20
  ran at 7.9-8.1 in all 7. The median there is the slower mode for both.
- Four clients sending one datagram a time: one round of q20 ran at 5.00 Gbit/s with a p99 of
  340 ms; its other six were 7.33-7.66 and 19.1-38.0 ms. Seen once: in 20 more rounds of that
  case, with the queue's length, the drops and both nodes' CPU kept for each, the p99 was 19.4-67.6
  ms and the slowest round 4.11 Gbit/s.
- Where h17 differs from 0.1.0, step by step, 7 alternating rounds: 6ed7eb0 (nf_tables over
  netlink) is 0.1.0 within its ranges in all three cases. 575d2d5 (UDP offload on the TUN) is the
  step for one client's GSO download: 8.38 to 8.14 Gbit/s, p99 19.7 to 30.0 ms, and the exit
  node's CPU 232 to 280 %, as it cuts the kernel's joined datagrams itself. Four clients one
  datagram a send, and TCP with four clients, stay within each other's ranges at every step.
- So USO is asked of the TUN device for writes only (2026-12-28): the kernel takes a flow's
  datagrams joined, which is the upload's gain, and hands what comes from the internet over one
  datagram at a time, as 0.1.0 had it. Writes need no feature on the device; asking for USO only
  tells the kernel that it may join what it hands over. q20 against that change (x1), 7
  alternating rounds, Gbit/s, p99 ms, exit node CPU:

  | Case | q20 | USO for writes only |
  |---|---|---|
  | UDP GSO, 1 client, down | 7.73 (6.61-8.83), 24.8 (21.6-52.7), 275 % | 8.22 (7.25-9.80), 22.1 (18.5-42.7), 230 % |
  | UDP one a send, 4 clients, down | 6.80 (4.68-7.39), 33.6 (18.1-86.0) | 7.16 (6.25-7.55), 22.0 (18.7-43.3) |
  | UDP GSO, 4 clients, up | 3.62 (2.68-3.82), 66.9 (55.7-161) | 3.71 (3.53-3.85), 68.1 (65.0-246) |
  | UDP one a send, 4 clients, up | 2.87 (2.18-3.17), 40.9 (25.6-63.1) | 3.03 (2.82-3.15), 38.4 (31.2-46.9) |

  The upload keeps what the offload won over 0.1.0 (1.54 Gbit/s with GSO and four clients), and
  the download is back to 0.1.0's CPU. The kernel would still hand joined datagrams over only to a
  device that asked for USO; the code that cuts them stays, for TCP's and for a kernel that does.
- TCP with four clients, down, on q20 with `queue_ms` 0 and 5, 7 rounds each: 11.53 and 11.78
  Gbit/s, p99 14.8 (12.3-21.2) and 14.2 (10.7-17.7) ms. The bound doesn't make its p99.
- The UDP cases are overload (50-94 % lost), and their p99 spreads over a factor of two between
  rounds in all three builds.
- Not measured: a slower machine, where the same time is fewer packets, and upload, whose queue is
  the fork's.

## Measurements

Bench: one Linux VM (Apple `container`, Kata 6.18 kernel, 4 vCPUs) on a MacBook,
three network namespaces (client, exit, "internet"), a private headscale 0.29.8 and Go's
`derper` with a self-signed certificate. Nothing touched a real tailnet. The client is
always Go's `tailscaled` (main, 2026-12-18); only the exit node changes. All CPU is shared, so
the numbers compare the two exit nodes; they are not what a real machine gets. Scripts:
`bench/`.

| | taillightd (fork `.18` + 2 change sets) | Go `tailscaled` exit node |
|---|---|---|
| TCP upload, 1 / 4 streams | 2.29 / 2.39 Gbit/s (2nd run 2.30 / 2.33) | 6.31 / 5.52 Gbit/s |
| TCP download, 1 / 4 streams | 1.58 / 1.76 Gbit/s (2nd run 1.54 / 1.73) | 6.05 / 6.03 Gbit/s |
| TCP download over IPv6 | 1.66 Gbit/s | 5.71 Gbit/s |
| ping, idle, avg / max | 1.4–1.8 / 18–28 ms | 1.6 / 10 ms |
| ping during a download, avg / max | 3.8–4.1 / 8–9 ms | 2.4 / 6 ms |
| call-like UDP (50 × 160 B/s, 15 s), loss / p99 RTT | 0 / 13–15 ms | 0 / 18 ms |
| **gap in a call-like flow when the exit node restarts** | **7.6, 7.7, 8.1, 7.4 s** | **5.9, 1.4, 6.2, 1.8 s** |
| control server down (20 s) | no packet lost | not measured |
| control and DERP down (20 s) | no packet lost | not measured |

Baseline without the tailnet in the same VM: 83 Gbit/s, 0.1 ms.

What this says about pauses:

- **Restart is the one measured pause the exit node causes**, for both implementations. Ours:
  about 2 s until the new process is in the tailnet and forwarding, then about 5.3 s in which
  it drops the client's packets ("session not found": they still use the old WireGuard session)
  until the client's WireGuard retries its handshake. Go's restarted node waits for the same
  retry; it is only faster to start. Flows themselves survive: conntrack keeps the NAT state.
- Outages of control or DERP did not interrupt a flow on a direct path.
- Throughput is a third of Go's, latency under load slightly higher. Both far exceed a call's
  needs. Go's lead comes from TUN and UDP offloads (GSO/GRO), batching, and crypto on several
  cores; ours copies each packet twice and moves it with one syscall.
- Spawning the two directions as separate tasks: 1.0–1.9 Gbit/s and pings up to 75 ms under load,
  so it was reverted.

### Second pass (2026-12-18): fail-over and the peer API

Same bench, fork `exit-next` with `runtime-routes` and `peerapi-dns`, the Go client from main.

| | taillightd |
|---|---|
| new node, uplink targets not answering | offers nothing; offered 25 s after they answer (3 good rounds) |
| restart with its key file | offers again at once, before the first uplink round |
| uplink cut: exit routes gone from the client's netmap | 6.4, 8.0 s (2 rounds of 5 s) |
| uplink back: exit routes in the client's netmap again | 15.3, 14.5 s (3 rounds) |
| DoH `GET /dns-query` from the client | 200, `application/dns-message`, right answer |
| Go client's own resolver (`tailscale dns query`, `dig @100.100.100.100`) | chose `http://<exit>:5252/dns-query` by itself; 6 of 6 answered |
| TCP upload / download, 1 stream | 2.31 / 1.45 Gbit/s; 4 streams 2.04 / 1.57; IPv6 download 1.50 |
| call-like UDP, 15 s | 0 lost, p99 10 ms |
| restart gap in a call-like flow | 2.4, 7.5, 7.4 s (unchanged) |

### Third pass (2026-12-19): the restart gap

A call-like flow while taillightd restarts, the Go client on a direct path. "Before" is the fork
without `unknown-session-handshake`, "after" with it; runs interleaved, same taillightd.

| `udp_port` | before | after |
|---|---|---|
| 41641 (the default now) | 3.0, 2.4, 6.7, 2.3, 6.9 s (mean 4.3) | 2.4, 2.2, 2.2, 2.8, 2.4 s (mean 2.4) |
| 0, a new port at each start | 6.7, 2.4, 7.0, 7.3, 6.8, 7.5 s (mean 6.3) | 2.3, 8.0, 6.3, 7.6, 2.4, 5.9 s (mean 5.4) |

- The long gaps have two causes. With a random port, which taillightd used until now, the client
  sends to the old port until it finds the new one; nothing arrives, so the node can't react. And
  the client's own handshake often arrives before the netmap does, is dropped as from an unknown
  key, and is repeated only 5 s later.
- So it takes both: the fixed port, as Go's `tailscaled`, and the fork change. The fixed port alone
  still left gaps of almost 7 s in 2 of 5 runs.
- What remains, about 2 s, is the start of the node until it has its netmap.
- Few runs, one client, one LAN. Not measured: a client behind NAT, or one that only uses DERP.

### Fourth pass (2026-12-19): the restart gap on fork `.20`

As the third pass; "before" is the prepared `.20` (dcacbab), "after" the same with
`unknown-session-handshake` merged (56bd918; the release commit 301ee22 has the same code).

| `udp_port` | before | after |
|---|---|---|
| 41641 | 2.3, 2.1, 2.0, 2.7, 2.5, 6.6, 6.6, 7.0 s (mean 4.0) | 7.3, 2.9, 2.4, 2.3, 2.3, 2.3, 2.1, 2.6 s (mean 3.0) |
| 0 | 6.9, 6.4, 7.1, 5.8 s (mean 6.6) | 7.3, 7.2, 2.8, 5.6 s (mean 5.7) |

- When the client's handshake came before the netmap, it took 6.6-7.0 s before (3 of 3) and
  2.3-2.4 s after (3 of 3).
- The 7.3 s with the fixed port is a case the change misses: the client sent from its IPv6
  link-local address, which the netmap doesn't have, and no handshake of its own had shown whose
  it is. This takes a client on the same LAN. Learning addresses from disco pings, as Go does,
  would close it.

### Fifth pass (2026-12-19): the published `.20`, and peers known by their disco messages

"tag" is taillightd on the published `.20`; "fix" adds the fork's `disco-introductions` (fed9f2d, for `.21`).
Seconds, every run.

| | tag | fix |
|---|---|---|
| port unchanged (41641) | 2.3, 3.0, 2.7, 2.2, 2.2, 2.2, 2.5, 2.0, 2.0, 2.6 | 2.0, 2.2, 2.6, 2.8, 2.2 |
| 41641, after a random port | 7.2, 7.5, 2.4, 2.3, 6.0, 7.9, 2.4, 6.5 | 3.1, 5.7, 2.7, 2.2, 5.7 |
| random port | 2.2, 6.1, 5.9, 2.3, 5.5, 5.8, 7.3, 2.5, 2.0 | 2.9, 2.4, 5.8, 3.2, 6.4 |

- The gaps over 7 s: the client's handshake is lost, and its data comes from its link-local address, which
  the netmap doesn't have. With the fix the node learns the address from the client's disco pings and starts
  a handshake 0.26 s after the data arrives, instead of waiting 5 s.
- Gaps of 5.5-6.5 s are left when the node's port changes: the client goes on sending to the old one.

### Sixth pass (2026-12-23): segmentation offload on the TUN device, and the fork's batched UDP

Same bench, the Go client from main. "base" is taillightd at `bf0686c` on `.32`; "offload" adds segmentation
offload on the TUN device (#17); "batched UDP" is base's TUN code on the fork's `main` at `feeb319` (batched
`recvmmsg`/`sendmmsg` and UDP GSO/GRO, not yet released), that is offload with `tun.offload: false`; "both" is
offload on `feeb319`. One run each, two for Go and "both" (second run in brackets); runs differed by up to 8%.

| | base | offload | batched UDP | both | Go `tailscaled` |
|---|---|---|---|---|---|
| TCP upload, 1 / 4 streams, Gbit/s | 2.93 / 2.97 | 4.11 / 4.21 | 2.48 / 3.18 | 4.35 / 4.51 (4.73 / 4.77) | 5.98 / 6.36 (6.22 / 6.63) |
| TCP download, 1 / 4 streams, Gbit/s | 1.57 / 1.38 | 1.83 / 1.72 | 3.25 / 3.54 | 3.76 / 4.03 (3.85 / 4.15) | 5.93 / 6.35 (6.08 / 6.68) |
| TCP download over IPv6, Gbit/s | 1.48 | 1.73 | 2.24 | 3.70 (3.78) | 5.73 (6.28) |
| ping during a download, avg / max, ms | 4.6 / 9.7 | 3.9 / 9.9 | 4.1 / 9.1 | 3.5 / 8.7 (3.3 / 6.6) | 2.1 / 5.0 (1.8 / 3.2) |
| ping idle, avg / max, ms | 1.0 / 3.2 | 1.2 / 4.7 | 1.2 / 7.6 | 1.2 / 8.8 | 1.5 / 14.5 |
| call-like UDP, 15 s: loss / p99 RTT | 0 / 5.8 ms | 0 / 4.8 ms | 0 / 8.2 ms | 0 / 9.0 ms | 0 / 9.4 ms |

Recovery, "both" against Go, call-like flow (50 packets/s):

| | both | Go `tailscaled` |
|---|---|---|
| exit node restarts | 2.4 s gap | 1.5 s gap |
| direct path cut for 3 s, five times (`path-flap.sh`, IPv4 and IPv6), two runs | every 3 s cut lost whole, flowing again within 70 ms after | the same |
| uplink gone for 10 s (`uplink-gap.sh`) | 10 s, then another 15.2 s | 10 s |

- Offload on the TUN device carries upload (client to internet) from 2.9 to 4.1 Gbit/s: the client's segments
  are joined, and the kernel forwards them as one. Download gains little from it alone (1.6 to 1.8): sending
  each packet with its own UDP syscall is what holds it back, and the fork's batched UDP doubles it (3.3).
  Together: about 70% of Go's upload and 62% of its download, and less latency under load than before,
  though still more than Go's.
- Go still wins on throughput, latency under load and the restart gap.
- Neither moves to DERP within a 3 s cut of the direct path; both lose the cut whole and are back at once.
- After a 10 s loss of the uplink, taillightd withdraws its routes just as the uplink comes back (two failed
  checks, 5 s apart), and offers them again only after three good ones, so a client with no other exit node
  loses 15 s more than with Go, which never withdraws. With other exit nodes, the withdrawal moves clients to
  them; with none, it only costs time. The bench's settings (`interval_secs: 5`, `down_after: 2`,
  `up_after: 3`) are the defaults.

### Seventh pass (2026-12-23): where the time goes, and the one-core stage

Profiled with `perf` (cpu-clock sampling), `/proc` and a short `strace -c` window in the bench VM (4 vCPUs,
arm64), against Go's exit node in the same turns. Go with its offloads off (`TS_DEBUG_DISABLE_UDP_GSO/GRO`,
`TS_TUN_DISABLE_TCP_GRO/UDP_GRO`) is 3.3 Gbit/s up and 1.8 down, taillightd's speed on `.32`: Go's lead was
offloads. With ours on, and on the fork's `main` (`3bd39aa`), taillightd's CPU per packet is Go's or less, yet
it uses 1.2-1.5 cores while the VM is 55-60% idle (Go: 27%). One stage runs on one core:
`DataPlane::step()` in the fork (`ts_dataplane/src/async_tokio.rs`), a single task that takes one batch at a
time from either direction and encrypts or decrypts it inline. The tokio workers add up to about one core in
every run. Go spreads the same work over about seven threads.

Release builds as shipped (static musl, mimalloc), on the fork's `main`, medians of four interleaved rounds;
the Mac's load was 14 when the turn began, so the numbers are indicative:

| | Go `tailscaled` | offload (`2dee145`) | no spans, reused read buffer (`2c530ac`) |
|---|---|---|---|
| TCP upload, Gbit/s | 5.98 | 4.73 | 5.40 |
| TCP download, Gbit/s | 5.95 | 4.05 | 4.12 |
| ping idle, p50 / p99, ms | 1.4 / 3.3 | 1.7 / 12 | 1.6 / 5.3 |
| ping during upload, p50 / p99, ms | 2.3 / 6.1 | 3.0 / 11.5 | 2.8 / 7.6 |
| ping during download, p50 / p99, ms | 2.2 / 4.8 | 3.6 / 10 | 3.3 / 8.4 |
| CPU per 1280-byte packet, up / down, µs | 3.1 / 3.0 | 3.2 / 3.0 | 2.5 / 2.9 |

- The fork's spans: `step()` and the actors open a tracing span per batch, and the log's formatter writes
  out its fields whether or not a line is logged. That was 9% of the data plane's time in upload; without them
  upload is 14% faster with musl (30% with glibc). taillightd now opens spans only at debug.
- The 64 KiB offload buffer was allocated and zeroed for every batch; reusing it saves 0.1-0.2 µs a packet.
- Tried and dropped: LTO (no change), batches of 256 instead of 64 (no change), the fork's queues at 1 MiB
  instead of 4 (better ping, but 30,000-100,000 retransmits: UDP receive drops when its queue is full).
- Go still wins download (by 45%) and ping under load (by 1 ms). Both need the fork: crypto across cores
  with the order kept per peer, and shorter queues that push back on the UDP socket instead of dropping.

Download, per packet (read from code; "/b" is per batch of about 40):

| Stage | Task | Copies | Allocations | Kernel calls | Other | Queue |
|---|---|---|---|---|---|---|
| TUN read, `tun.rs` `read_batch` | taillightd | 0 | 0 | 1/b | | |
| `offload::split` | taillightd | 1 | 1 | | checksum | |
| `PacketSender::batch` (fork `packet_tunnel.rs`) | taillightd | 1 | 1 | | | "from overlay", 4 MiB |
| `DataPlane::step`, `process_outbound` | data plane, one | ? | ? | | lock 2/b, SipHash, encrypt | "to underlay", 4 MiB |
| UDP send with GSO | sender task | | | 1/b | | socket |

Upload: `recvmmsg` (1/b) into the "from underlay" queue (4 MiB, dropping when full), `DataPlane::step`
(decrypt), "to overlay" (4 MiB), `PacketReceiver::recv` (a copy and an allocation per packet), joining
(a copy per packet), `writev` (1/b). In all, at least two copies and two allocations per packet each way, three
task hand-offs, 8 MiB of queues in series per direction, and one task that both directions pass through.
Go copies none and keeps short queues. Removing the two copies at the fork's API needs both repositories:
packets passed by ownership, with room for headers in front.

### Eighth pass (2026-12-25): receivers by flow, and parity with Go

Fork `.34` (`c6de400`, measured as `18564e8`, the same code before its version was raised): the device
hands each flow from the tailnet to one of as many receivers as the TUN device has queues, and waits for a
receiver that is behind instead of dropping (see Architecture). taillightd joins
segments in time that does not grow with the number of flows. Measured with `bench/compare.sh` in one Apple
`container` VM (Kata 6.18, arm64): the exit node pinned to 4 cores, four Go clients (`tailscaled` 1.107.0)
and `iperf3` on 4 others, the LAN on IPv4 only, so that both exit nodes' clients reach them the same way, all
paths direct. Five rounds, taking turns with Go's exit node; medians, and in brackets each side of the spread:

| | Go `tailscaled` | taillightd `.33` (`c0e7613`) | taillightd, fork `.34` |
|---|---|---|---|
| idle ping p50 / p99, ms | 1.26 / 4.79 | 1.71 / 6.57 | 1.35 / 8.55 (6.42-9.30) |
| 1 client up, Gbit/s | 8.69 | 4.04 | 9.10 |
| 1 client down | 9.09 | 4.96 | 9.93 |
| 1 client both | 9.73 | 5.32 | 11.14 |
| 4 clients up | 11.47 | 4.38 | 12.49 |
| 4 clients down | 11.44 | 5.00 | 12.02 |
| 4 clients both | 11.64 | 6.24 | 12.56 |
| ping p50 / p99 under load, ms: 1 client up, down, both | 0.91 / 2.26, 1.07 / 2.45, 1.70 / 3.82 | 1.46 / 2.52, 1.94 / 3.96, 2.47 / 4.30 | 0.70 / 1.74, 1.14 / 2.36, 2.00 / 4.16 |
| the same, 4 clients | 3.30 / 9.35, 4.50 / 10.2, 6.17 / 16.7 | 3.00 / 4.31, 10.0 / 17.9, 5.10 / 7.71 | 4.03 / 10.9, 4.32 / 12.9, 6.94 / 21.2 |
| CPU per GB, s | 2.77-3.04 | 2.99-4.53 | 2.22-2.39 |
| packets dropped (exit node, fork, kernel) | 0 | up to 24,000 a run with 4 clients | 0 |
| TCP resends a run | 0-636 | up to 18,000 | 0-106 |

- Faster than Go in every case, at about four fifths of its CPU per GB, and nothing dropped: not by the
  exit node's interfaces, not by the fork's counters, not by the kernel's UDP receive buffers. `.33` lost its
  packets where taillightd spread flows over the TUN queues itself and dropped at a full queue.
- At equal load Go is behind: with each of four clients capped at 2.5 Gbit/s (10 Gbit/s in all), ping p50 / p99
  is 1.04 / 4.36 ms uploading and 1.27 / 5.50 downloading, against Go's 1.29 / 4.94 and 1.61 / 6.66.
- **Open: the tail at full load.** With four clients at full speed our ping's p99 is 1-5 ms longer than Go's,
  while we carry about 1 Gbit/s more. Its spread overlaps Go's in this run; in an earlier run of five rounds,
  4 clients uploading, it was worse than Go's worst in every round. Shorter queues in the fork (each peer's lane
  256 KiB instead of 512, the receivers' 512 KiB instead of 1 MiB) bring upload's p99 to Go's but cost speed
  (11.0 against 11.4 Gbit/s), and do nothing for download; lanes of 128 KiB cost a quarter of the speed. Sampled
  every 10 ms under load, the bytes wait here: downloading, in the fork's queue "from overlay" (median 146 KiB,
  90th percentile 1 MiB, at times its whole 4 MiB) and its queue "to underlay" (up to 2.3 MiB); uploading, in
  the lanes (median 512 KiB, up to 1.8 MiB) and in the UDP socket's receive buffer (median 490 KiB, up to
  4.4 MiB). A limit of 2 MiB or 1 MiB for "from overlay"
  alone left speed and drops as they were but did not shorten download's tail (p99 13.2 and 14.7 ms against
  12.6 with 4 MiB and Go's 10.4), so the limit stays.
- **Ping without load: the first seconds, and after a rest.** Two measurements, of two things:
  - In the first seconds after a start: `compare.sh`'s 200 pings, taken about 2 s after the node is ready.
    Over all bench runs since `.33` (71 of ours, builds and rounds mixed, against 44 of Go's), the second-highest
    of them has a median of 6.90 ms (quartiles 5.45-8.71) against Go's 4.94 (4.46-6.35); the median ping is
    1.32 ms against 1.25. So our tail may be longer than Go's in the first seconds.
  - After a minute of rest (`bench/idle.sh`, three rounds each of 3,000 pings, `.34` against Go): level with
    Go. p99 6.85 ms against 7.28, p50 1.25 against 1.25. Inside the exit node, from the encrypted packet on its
    LAN to the plain one on its TUN device and back (tcpdump), p99 is 3.13 ms against Go's 3.66; about two
    thirds of the tail is outside it, in the clients and the VM, for both.
  - Not the cause: the uplink check, whose rounds come next to 10% of the slow pings against 7% by chance, and
    the timer as such: with `uplink.interval_secs: 600` p99 is 6.42 ms. Not timed: the programs that each
    round of the rules starts, as this kernel has no process connector for `bench/forks.py`.
- Reordering, without loss: one client downloading, the sender counts 113-147 reordering events a run, against
  Go's 52-70; with one TUN queue instead of two, 94-165. Its resends are Go's.
- Not measured: amd64, macOS and other clients, a real network, many peers.

## Gaps in the fork, and the plan

| # | Gap | Needed for | Plan |
|---|---|---|---|
| 1 | Raw packets in and out of a node | everything | ts-app's `packet-overlay` (5c97bbf), merged here; needs to go into the fork's `main` |
| 2 | Offering routes (`HostInfo.RoutableIPs`) | being an exit node | **built**: branch `advertise-routes` (7a0e197, off `.18`), port of Go's `Prefs.AdvertiseRoutes`; tests in `ts_control` and `ts_runtime` |
| 2b | Changing the offered routes while running | withdrawing the exit routes when the uplink fails | **built**: branch `runtime-routes` (5af80ca, on `advertise-routes`), `Device::set_advertised_routes`; the routes are shared with the control actor, so a withdrawal outlives reconnects; test in `ts_runtime` |
| 3 | Peer API with DoH at `/dns-query`, `Hostinfo.Services` (`peerapi4`, `peerapi6`, `peerapi-dns-proxy`), the filter letting peer-API traffic through, and a filter query for Go's access check (`CheckTCP(peer, 0.0.0.0, 53)`) | **Go clients' DNS.** From reading Go: a client whose exit node reports capability ≥ 26 sends all DNS to that node's DoH URL (`exitNodeCanProxyDNS`). Without a peer API that URL is broken. Taillight sends plain DNS through the exit node, which works now | **built**: fork branch `peerapi-dns-19` (on `.19`, `runtime-routes-19` and ts-app's `peerapi-taildrop`, whose `Device::set_peerapi_port` sets the port): the `peerapi-dns-proxy` service, the exemption (new TCP connections to the node's own addresses at that port only) and `Device::allows_tcp`; tests in `ts_control`, `ts_dataplane` and an end-to-end `ts_runtime` test (a peer whose rules open only port 53 reaches the peer API and nothing else). The DoH server is in taillightd (`src/doh.rs`). Measured with Go's client (second pass) |
| 4 | Recovery after the exit node restarts | the restart pause | **built**: fork branch `unknown-session-handshake` (11a85de, off `.19`), not in Go: when a known peer keeps sending for a session the node lost, the node starts a handshake with it after 250 ms, at most once per peer every 5 s. taillightd also keeps a fixed `udp_port`. Gap with both: 2.1–2.9 s in 12 of 13 runs, 7.3 s in one (third and fourth pass). For clients on the same LAN, the fork's `disco-introductions` (for `.21`) learns their addresses from disco pings (fifth pass). Left: the 2 s start, for which the TUN and table could come up before control answers |
| 5 | Throughput (a third of Go's) | busy exit nodes | **built**: segmentation offload on the TUN device in taillightd (sixth pass, #17), batched UDP with GSO/GRO, crypto on several cores and receivers by flow in the fork (`.34`): faster than Go in every case, with less CPU and no drops (eighth pass). UDP offload on the TUN device too, for writes, from Linux 6.2 (after 0.1.0): 2.4 times 0.1.0's upload with GSO. Left: at full load with four clients the ping's tail is 1-5 ms longer than Go's |
| 6 | The node's runtime does not end on its own after `Device::shutdown` | clean restarts | worked around with `shutdown_timeout`; upstream PR 470 ("don't panic on runtime shutdown") is related; look at it in the fork |
| 7 | The host's LANs were read once at start | guest Wi-Fi on hosts whose addresses change | **built**: followed as the kernel reports each change of addresses and links, and the table is replaced when they changed |
| 9 | The peer API's DNS answered every name; Go refuses names in the netmap's `DNS.ExitNodeFilteredSet` | Go parity | **built**: fork branch `exit-dns-filter` (aa1508e, on `peerapi-dns`): `StateUpdate::exit_node_filtered_set` and `Device::exit_node_dns_allows` (Go's matching: exact names, dot-prefixed suffixes, everything refused before the first netmap); taillightd answers a filtered name with `REFUSED` and the question, as Go. Tests in `ts_control`, `ts_runtime` (end to end through a node) and `src/doh.rs`. Not done: Go also lets the node's own untagged user in without the rule check; an exit node is normally tagged |
| 8 | Docker, ufw or another iptables firewall with a `drop` policy | hosts that run more than this | **built** (`src/pass.rs`): where such a firewall filters, rules at the top of its `FORWARD` and `INPUT` let through what comes from the tunnel, the replies to it, WireGuard's port and the peer API's port; nothing else, where Go accepts all from the tunnel. Checked again whenever the ruleset changes (and every `changes.check_secs` with iptables-legacy), since a firewall that is loaded again throws them out. Not handled: firewalld, whose own table drops on its own; put the tunnel into its `trusted` zone |

Not gaps: the packet filter already applies the tailnet's rules to forwarded packets;
`.16` already lets ICMPv6 "packet too big" and fragments in; IPv6 forwarding and NAT work
(measured above).

## Consequences

- Linux egress needs root (TUN, nftables, sysctls), as Go's does.
- The tailnet's policy must allow clients `autogroup:internet` and approve the node's routes
  (or an `autoApprovers` rule for its tag).
- Go clients' DNS goes through the peer API (measured in the bench with Go's client).
- The tailnet's rules decide who may use the DNS proxy, as in Go: a client allowed
  `autogroup:internet` is allowed it, except for the names control filters.
- Post-quantum only: clients older than upstream 1.106, or with hybrid handshakes turned off by
  the tailnet's policy, cannot use this exit node; they need another exit node or an update.
