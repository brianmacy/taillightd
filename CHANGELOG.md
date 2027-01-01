# Changelog

## 0.3.5 (2027-01-01)

### Changed

- A machine that uses an exit node and routes a LAN or a VPN through it must now name that link in
  `exit_node.forward_from`: without that setting, nothing from a network card, a VLAN, bond or bridge on one,
  or a link that isn't Ethernet (WireGuard, tun, PPP, IP tunnels) goes into the tunnel, with or without a
  default route there. Containers' bridges need no setting. Neither does a tap or a bridge with a tap as a
  port count, as a VM's tap looks the same as a layer 2 VPN's (OpenVPN's `tap`): a VM host whose VMs use the
  exit node names their bridge (`virbr0`, `vmbr0`) in `exit_node.forward_from`; the log names the links left
  out. (#47)

### Fixed

- When something keeps taking the exit node's rules or the block before it away, taillightd puts them back
  at once up to five times in a row, then once a second, instead of after pauses that grew up to a minute,
  while traffic went out directly. (#43)
- SSH kept up to 1000 of a client's environment variables per session, of any size, before the login was
  decided: a device that an SSH rule accepts, or whose check was pending, could make the service run out of
  memory. Now only names that some rule could let through are kept, each value up to 8 KiB, and no more than
  1000 variables and 256 KiB per connection over the sessions open at once, as a session gives its share
  back when it ends; the rest are refused. (#48)
- Using an exit node: what the host forwards goes into the tunnel as the node only from its own links, such
  as containers' bridges; from a network card, nothing. A neighbour on the same
  Wi-Fi or LAN could send through the host into the tailnet and the internet as the node, all the way with
  `allow_lan`. `exit_node.forward_from` names the links instead, and the log says which it forwards from.
  taillightd now turns forwarding on only where the node offers an exit node or subnets; a machine that only
  uses one keeps it as its owner or Docker set it. (#47)
- A node that offers no exit node (`offer: false`), or that `taillightd down` holds back, forwarded what the
  tailnet's rules let a client send it to the internet too. Now, in its table and in the forwarding path, only
  the node itself and the subnets it offers are reached. (#49)
- Before the sign-in under `when_gone: block`, the watch over the block could keep one core busy once the
  settings stopped blocking while a repair waited for its pause; it now wakes once when the pause is over. (#49)
- DNS for exit node clients: each query to a resolver over UDP gets an ID of its own, and an answer counts only
  with that ID and the same question, or as an error that leaves the question out (`FORMERR`, `SERVFAIL`,
  `NOTIMP`, `REFUSED`), which sends the query on to the next resolver. Clients of DNS over HTTPS send ID 0, so
  one who could send as the resolver had only its port to guess. (#49)
- `taillightd down`'s hold over a crash is now aged by the machine's uptime and boot, not by the file's time,
  and lasts 5 minutes instead of one before a start counts as one with no daemon running: a step of the clock
  or a slow core dump no longer ends it. (#49)
- The instance lock and a folder made for it are now root's alone (0600 and 0700), also a lock made before:
  after a first `taillightd run` by hand, another local user could hold it, and no daemon would start. (#49)
- `taillightd check`, as root on a machine that uses an exit node, says whether the kernel takes the connection
  marks, and names what it likely lacks (`nft_socket`) when it doesn't. (#49)
- SSH also refuses the client's `TZ` with a path, `TZDIR`, `LOCALDOMAIN`, `RESOLV_HOST_CONF`, `TMPDIR`,
  `DBUS_SYSTEM_BUS_ADDRESS`, `SYSTEMD_*`, `DISPLAY` and `XAUTHORITY`, whatever the rule's `acceptEnv`. (#49)
- SSH: sources in IPv4's loopback range that the daemon can't place share one device's 8 places, so that a
  local user connecting from many of its addresses can't take all 64. (#49)
- SSH: a rule's time limit now counts from the login, not from each session, so one checked connection can no
  longer go on for ever by opening new sessions. (#49)
- `auto` no longer takes an exit node shared in from another tailnet unless control marks it as a suggested
  exit node, as Taillight does; one named in `use` is still taken.
- The tailscale-rs fork is now `0.8.0+brianmacy.42`. ICMP errors about the node's own connections are taken only
  from the node they are about, and the table of pings no longer grows without bound (brianmacy/tailscale-rs#82).
  A daemon whose data plane fails now always ends, so that the service starts it again; now and then it went on
  without traffic (brianmacy/tailscale-rs#87).

## 0.3.4 (2026-12-31)

### Fixed

- With many clients downloading, the TUN's queue bound (`tun.queue_ms`) kept a queue that stood short even
  while it dropped packets, and each drop cost a burst of TCP sent again. Now a window with drops grows it at
  once, standing or not, and sets a floor for a while; it is shortened only after 2 s without drops, a quarter at
  a time. `status --json` has a new `tun_queue` with its length, floor and how far its readers fell behind. (#38)
- Using an exit node: connection marks that can't be installed no longer end the daemon, which started again and
  failed the same way while the machine went out directly. They are tried again after pauses that grow, and
  `status` says they are missing (`Marks`). (#43)
- Under `block`, while taillightd is stopped: a reload or restart of nftables, which took the gateways' refusals
  with it, now runs `taillightd-block.service` again, which puts them back. While taillightd runs with an exit
  node under `block`, it asks it to put them back instead (a new request on the local socket, `put_back`), which
  does so as the settings it follows say, without reading them again, while it waits for a sign-in. An older
  taillightd doesn't know the request: the service says so and doesn't fail. (#43)
- The spoofing drop of `100.64.0.0/10` from other interfaces no longer drops the default gateway of an uplink
  that is itself in that range, as behind a carrier-grade NAT: its own address is let past by that uplink, for its
  DHCP and ICMP. The rest of the range stays dropped, and so does a gateway with the address of a node of the
  tailnet, which a host on that network could send as. (#43)
- Using an exit node: a new connection from another interface is marked to be answered past the tunnel only if
  a socket of the host's takes it, the kernel answers its ping, or the host's NAT forwards it to a container or
  VM. A packet with a spoofed source to a port where nothing listened could otherwise let a later connection of
  the host's own from that port leave past the tunnel. Protocols without sockets ended on the host from its
  networks, as IPsec's ESP and GRE, are no longer answered while an exit node is used. (#43)
- Using an exit node with `allow_lan` on an uplink with a strict reverse-path check whose network is public:
  its gateway gets a route of its own again, and `status` warns of the check, as without `allow_lan`. Since
  0.3.3 such a network goes through the tunnel, and the gateway's unanswered ARP requests stalled it. Only the
  uplinks whose networks `allow_lan` lets past need neither. (#46)
- When something keeps taking the exit node's rules away, taillightd puts them back at once the first time, then
  after pauses that grow up to a minute, rather than as fast as both can. (#43)
- While taillightd waits for its sign-in, the block before the exit node is watched: taken away, as by a restart
  of systemd-networkd at boot, or by a flushed ruleset, it is put back. (#43)
- `taillightd down`'s hold no longer outlasts a start of the service more than a minute after the last daemon
  ended, as a restart while none runs; a restart after a crash still keeps it. (#43)
- A device's third SSH login while two of its logins wait for their check is now told why it is refused, rather
  than closed without a word. (#43)
- The tailscale-rs fork is now `0.8.0+brianmacy.41`. One packet that the system refuses to send no longer moves a
  peer off its direct path (brianmacy/tailscale-rs#78), and control hears of the node's addresses with each new
  connection, no longer only with the next change (brianmacy/tailscale-rs#79).

### Added

- `exit_node.block_without_marks` (off): under `when_gone: block`, block the machine's traffic also when the
  connection marks can't be installed, at the cost of no answers to connections from its networks. (#43)

## 0.3.3 (2026-12-31)

### Fixed

- With nftables 1.1, which writes a set's number of elements after its size (`size 4096	# count 1`), the
  firewall table is no longer put back, with a warning, when it is checked while a client's resets are counted.
  (#44)
- `taillightd down` outlasts a crash of the daemon: the hold is kept in `/run/taillightd/held-down` and read before
  anything is offered, so a daemon that the service starts again offers nothing until `taillightd up`. An orderly
  stop or restart, and a reboot, still end it. `status` says whether it is kept (`hold_kept`), and why not
  (`hold_problem`, `Hold`). (#45)
- The tailscale-rs fork is now `0.8.0+brianmacy.40`. A device of the tailnet can no longer have this machine send
  large packets to addresses of its choice (brianmacy/tailscale-rs#73). When the system refuses to send on a
  direct path, as without a route or behind a firewall, the traffic takes another way at once, no longer only
  after 6.5 s (brianmacy/tailscale-rs#68). `.40` also fixes a crash of the fork's own TCP stack
  (brianmacy/tailscale-rs#72), which taillightd doesn't use: its connections are Linux's.
- Using an exit node: rules or routes of its table that something else takes away, such as `ip rule flush` or
  another VPN's cleanup, are put back within a second instead of never, and `status` says so (`Routing`).
  Until then, the host's traffic went out directly though `status` said the exit node was in use. (#40)
- Using a list of exit nodes or `auto` with none of them there no longer keeps one core busy. (#42)
- `exit-node use` and `off`, or a reload, while taillightd waits for sign-in are followed at once: with
  `when_gone: block` nothing goes out from then on, and `off` lets the machine out again, where before the
  first went out directly and the second stayed blocked until a restart. The command says which. (#42)
- With `allow_lan`, only the machine's networks that lie wholly in the private, link-local or unique-local
  ranges go past the exit node: a network that hands out a public prefix, a wider one or one of length 0 no
  longer gets that traffic in the clear. Those go through the exit node, with a warning. (#41)
- A change of the machine's networks that can't be applied while a client's resets are being counted no longer
  ends the daemon as if its nftables table were lost. (#43)
- The firewall's rules for using an exit node follow a reload that starts or stops using one. Before, a node
  that started without one dropped its containers' connections into the tunnel after `exit-node use`. (#43)
- SSH: logins that wait for their `check` hold at most 16 of the 64 places, 2 per device, so that devices whose
  logins wait can't keep allowed ones out for the check's 10 minutes. One more is let go at once. (#43)
- SSH: `XDG_SEAT`, `XDG_VTNR`, `XDG_SESSION_*`, `XDG_RUNTIME_DIR` and `KRB5*` are refused whatever a rule's
  `acceptEnv` says, as `su`'s PAM session may take them for the login's own. (#43)

## 0.3.2 (2026-12-30)

Known limits of this release:

- After taillightd restarts, its clients' traffic stops for 1.7-2.1 s over a direct path and 2.2-3.5 s through
  DERP only (10 restarts each of 0.2.0, which starts the same way, with headscale on one machine; not measured
  with Tailscale's servers). (#33)
- With two cores and four clients downloading, Go's tailscaled carries more; with eight clients downloading,
  taillightd drops packets that Go's doesn't. Both are being looked into. (#37, #38)
- All speeds were measured on one arm64 machine only. (#24)

- The tailscale-rs fork is now `0.8.0+brianmacy.39`: a direct path that loses full packets without a word, as
  where ICMP is dropped or behind PPPoE, is seen within seconds and carries small packets or goes by DERP; a peer
  without a working direct path among very many that became active at once gets one; the netstack sends again only
  what was lost after many losses, and its UDP sockets hold 256 KiB or 512 datagrams each way; and a network map
  can be kept in a file (`kept_netmap_file`, off by default and not used by taillightd).
- `taillightd status` shows a peer whose direct path takes small packets only, as behind PPPoE or another VPN, as
  `direct (small packets)` and its address; the JSON status has a new `small_packets` field for it, absent from an
  older daemon, and an older client ignores it.
- A stopped node's state no longer stays in memory until the process ends.
- Stopping no longer logs an error that an actor panicked.

## 0.3.1 (2026-12-30)

The first release of what 0.3.0 brings, which was tagged but never released: its package test failed.
The program is the same; only that test changed.

## 0.3.0 (2026-12-30)

Known limits of this release:

- After taillightd restarts, its clients' traffic stops for a few seconds, as with 0.2.0 (about
  2.7 s there, or 7.5 s when a client's first handshake is lost); not measured again yet. (#33)
- Choosing among exit nodes with `auto` and failing over was measured only with headscale on one
  machine, not with Tailscale's servers.
- All speeds were measured on one arm64 machine only. (#24)

- The tailscale-rs fork is now `0.8.0+brianmacy.38`: a
  handshake that comes before control names the peer is kept and answered, and data waits for a
  way instead of being dropped, so the first contact no longer takes 5.5 s; netmaps come
  compressed with zstd (a tenth of the size with 1,000 peers); a busy node no longer loses a UDP
  flood in its socket (11.1 instead of 9.1 Gbit/s on Linux arm64 in the fork's test); and a
  warning says when the system grants too small a UDP buffer.
- `exit_node.use` takes a list, tried in order, with `auto` for any other node that offers
  itself, as Taillight chooses (its ADR 0007, through the `taillight-exitnodes` crate of Taillight 0.1.9): DNS
  probes through the node in use fail it over to the next that works, and pings once a minute
  rank the nodes: every exit node with `auto`, otherwise only those named. One name alone is
  neither probed nor pinged, and given up while control says it is offline, as before; with a
  list, the probes decide. With `firewall: own`, a round whose answer is late
  under load counts when traffic from beyond the node came meanwhile (table `inet
  taillightd_beyond`). A peer that Tailnet Lock lets reach only the PeerAPI is
  never taken. `auto_switch: when_idle` (the default) or `never` says
  whether `auto` moves to a clearly better node while the machine is quiet. `exit-node use`
  takes several names, and `status` shows which node is in use and why, and each one's score.
- `status` shows what the tailscale-rs device dropped, by where (`Dropped`, and `dropped` in
  `--json`), and the minute's log line and the bench's drop report have `in_socket`: what the
  kernel dropped in a direct UDP socket's full receive buffer before the device read it. The
  kernel counts a GRO bundle of datagrams there as one. The bench shows it in `tl_where` but
  leaves it out of `drops_tl`, since `drops_kernel` already counts the same drops.
- `taillightd exit-node use <node>` and `exit-node off` change the settings, keeping their
  comments, and a running taillightd follows at once, also when it starts or stops using an exit
  node, which no longer takes a restart (nor does it for `systemctl reload`). `off` with
  taillightd stopped takes the rules away as before; `--rules-only`, which the package's removal
  uses, leaves the settings as they are, and with settings it can't read takes away only what is
  recognizably its own. `off` writes `offer: false` where `offer` isn't written, and says so.
  `exit_node: { offer: false }` alone is accepted now: a machine only in the tailnet.
- With systemd-resolved, a machine that uses an exit node looks its names up through it: the
  TUN's link gets `exit_node.resolvers` (Quad9 unless given) and `~.`, so only the domains that
  another link names itself (a LAN's own) go to that link's resolvers. `resolvers: []`, or no
  systemd-resolved, leaves DNS as it was, with the warnings as before.

## 0.2.0 (2026-12-28)

Known limits of this release:

- After taillightd restarts, its clients' traffic stops for about 2.7 s, or about 7.5 s when a
  client's first handshake with the restarted node is lost and the client waits for its own retry
  5 s later. (#33)
- All speeds were measured on one arm64 machine only. (#24)

Corrected 2026-12-29: this entry first also listed a slower ping with one client sending UDP one
datagram at a time. Measured again beside 0.1.0 in the same rounds, that ping varies as much
between rounds in both releases, and 0.2.0's is no worse. (#36)

- Using an exit node: `exit_node: { use: <node> }` sends the machine's traffic through another
  node, by Go's table 52 and rules, with the node's own sockets past it by the mark `0x80000`.
  `allow_lan`, and `when_gone: block` (the default: nothing leaves but through the exit node,
  also while taillightd is stopped, until `taillightd exit-node off`) or `direct`. Connections
  that come in on other interfaces are answered past the tunnel. `systemctl reload` follows a
  change of node; `status` says which it uses, and names the interfaces whose strict
  reverse-path check keeps machines on their network from reaching this one meanwhile. Under such a
  check the default gateway's own address goes by its uplink, with the machine's unmarked traffic to it
  refused, so that the gateway's ARP requests are answered and the tunnel doesn't stall. (#31)
- With `when_gone: block`, nothing but the node's own traffic leaves from the start: the rules go in
  before the node signs in, and `taillightd-block.service` (OpenRC: `taillightd-block`) puts them in
  place at boot before the network. `taillightd exit-node block` does it by hand. If they can't be,
  the log and `status` say so. (#31)
- **Changed:** `exit_node` is a table now, `exit_node: { offer: true }`; `exit_node: true` and
  `false` still work until 1.0, with a warning. (#31)

- DNS for exit node clients follows `resolv.conf` when it changes, and doesn't wait out a dead
  first resolver for every query. `taillightd status` says when no resolver answers. (#23)
- `taillightd down` and `up` answer once control has been told of the routes, and don't wait for an
  uplink check to end; `status` asks the node's sources at once, so a slow node holds it up 2 s,
  not up to 12 s. A DNS query reads UDP answers into 4 KiB, as Go does, and asks over TCP for a
  longer one. (#25)
- UDP offload on the TUN device (Linux 6.2 and later), for writes: a flow's datagrams of one
  size are joined for the kernel, for 2.4 times 0.1.0's upload with GSO and four clients. What
  comes from the internet is handed over one datagram at a time, as before: with USO that way too,
  a download cost a fifth more CPU and half again the ping (ADR 0001). The `forwarding` log line
  says whether the kernel takes joined UDP. Up to 128 datagrams of one
  send are taken, as many as Linux allows since it raised `UDP_MAX_SEGMENTS` from 64. (#17)
- **Fixed:** a TCP packet with IPv6 extension headers no longer lets its flow's later segments,
  joined into one write, overtake it. (#17)
- **Fixed:** under `when_gone: block` with a strict reverse-path check on the uplink, traffic that
  the machine forwards (containers, VMs) could reach the default gateway's own address past the
  exit node, as a container's DNS query to the router: only the machine's own was refused. The
  forward hook refuses it now too.
- **Fixed:** the check that puts the connection marks back after a change of the ruleset noticed
  only a missing table; an emptied or deleted chain, or a rule deleted or replaced, is noticed
  now too.
- **Fixed:** settings that taillightd can't read kept the package from being removed: `prerm`
  stopped when `taillightd exit-node off` failed. Removal now goes on, with a warning.
- **Fixed:** SSH showed a check's message only to a session that opened while the login still
  waited for it. One that opened later, after the check was done or when the client sent its
  `-R` requests first, never saw it. The first session of the connection now shows it, once, as
  Go's Tailscale SSH shows it in a banner.
- SSH: port forwarding where the policy allows it (`ssh -L`, `-W` and `-R`), with sockets opened
  as the local user in a process of its own that has become the user; `-R` on loopback only. The
  client's environment variables that the rule's `acceptEnv` names are passed on, never the
  dangerous ones. Recording is still refused. (#26)
  Forwarding ends when the policy's session time is up, from when the login was allowed. While
  a `check` waits, `-R` is refused at once instead of holding up the session that shows its link.
- Changes to the ruleset come from nf_tables' own notifications over netlink, read with
  netlink-packet-netfilter; no `nft monitor` runs beside the daemon any more. (#27)
- A standing TUN queue to taillightd is shortened to what it reads in `tun.queue_ms` (5 ms), as the
  kernel counts it in packets that with offload may each be 64 KiB: ping under a UDP download
  faster than the tailnet takes waited 100-200 ms there. Bursts and light loads keep the kernel's
  length, and nothing is watched while no packets come. (ADR 0001, the TUN's queue)
- **Fixed:** a reset sent for a connection the table doesn't know no longer makes the table look
  changed, which put it back with a warning and started every client's reset count again; only the
  counts' elements are left out of the comparison. (#34)
- **Fixed:** a TCP flow that the kernel joined from segments under 48 bytes, which a sender other
  than Linux may send, is cut into 48-byte segments; it was dropped. (#35)
- **Changed:** SSH: a `check` may take 10 minutes from the connection's start, for a sign-in with a
  second factor; logging in and starting a session still has to be done within a minute. (#35)
- **Changed:** only the first three `nameserver` lines of `resolv.conf` are asked, as glibc does;
  a fourth or later one used to be asked too.
- Built on tailscale-rs `0.8.0+brianmacy.37`. Control sees the node's version as
  `taillightd-0.2.0`, no longer as a bare number that it compared with Tailscale's releases and
  marked as without their security updates (brianmacy/tailscale-rs#58). `status` lists only the
  tailnet addresses that control has given, as a node may come without one of a family or without
  any (brianmacy/tailscale-rs#59), and shows a peer reached through a peer relay as `peer relay`
  and the relay server.
- What control says is wrong with the node, such as why it sent it without addresses, is in
  `status` (a `Control` line, and `control_messages`) and in the log (`control says`). Control's
  text is cleaned first: control characters become spaces, each field has a limit, and a link is
  kept whole and only if it is https. (brianmacy/tailscale-rs#59)
