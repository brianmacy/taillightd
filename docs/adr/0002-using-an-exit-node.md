# ADR 0002: Using an exit node

**Status:** accepted, for #31.

## Context

taillightd offers itself as an exit node. #31 asks for the other half: send this host's own
internet traffic out through another node, as `tailscale set --exit-node=<node>` does.

Hosts that need this include servers whose traffic must leave from a fixed, allow-listed address,
and workstations under an "exit node required" policy. Today they have to keep Go's
`tailscaled`.

What exists:

- **The fork** routes a chosen peer's default routes: `Device::set_route_prefs(RoutePrefs {
  exit_node: Some(id), .. })` sends packets for any address to that peer, and accepts packets from
  any address from it. This is the dataplane half.
- **The fork marks its own sockets** with `tailscale::set_socket_mark` (Linux's `SO_MARK`): the
  tunnel's UDP sockets, STUN, control, DERP, netcheck's HTTPS and port mapping, and the socket that
  finds the route its connections take. It is the process's, as Go's `netns` is. Names are still
  looked up by the system's resolver, without the mark.
- **The fork does not report `Hostinfo.ExitNodeID`** (capability 2025-07-21). Without it, the
  admin console doesn't show which exit node the node uses. The node works without it.
- **taillightd** puts the tailnet's routes in the main table, and its firewall accepts what
  arrives on the TUN for its own tailnet address (`chain input`), which covers the replies to the
  host's own flows. It does not edit `/etc/resolv.conf`; with systemd-resolved, it sets the TUN's
  link's resolvers (8).

## How Go does it (BSD, read for behaviour)

Go's Linux router (`wgengine/router/osrouter/router_linux.go`) and `ipn/ipnlocal`:

- It puts every tailnet route, the default routes included, in **table 52**.
- It marks its own sockets with fwmark `0x80000` (mask `0xff0000`), and has these rules:

  | pref | rule |
  |---|---|
  | 5210 | `fwmark 0x80000/0xff0000 lookup main` |
  | 5230 | `fwmark 0x80000/0xff0000 lookup default` |
  | 5250 | `fwmark 0x80000/0xff0000 unreachable` |
  | 5270 | `lookup 52` |

  So its own traffic never enters the tunnel, and everything else meets table 52 before the
  main table (32766).
- **Off the tunnel:** prefixes of loopback interfaces always, as `throw` routes in table 52. The
  LAN's prefixes only with `--exit-node-allow-lan-access`; without it they are routed into the
  tunnel as well, "so that we do not leak". Nothing else: link-local, multicast and broadcast
  follow the default route, unless a socket is bound to an interface (DHCP and neighbour
  discovery are).
- **Connection marks:** with netfilter on, it saves the mark of new connections in `mangle
  OUTPUT` and restores it in `mangle PREROUTING`, and sets `net.ipv4.conf.all.src_valid_mark=1`,
  so that rp_filter's reverse-path check uses the mark and passes the replies to its own
  sockets. It does **not** mark connections that come in on the uplink: replies to an SSH session
  to the host's public address go into the tunnel once an exit node is in use.
- When the exit node goes away, the default route in table 52 still points at the tunnel, and
  traffic is dropped: Go **blocks**. `auto:any` chooses another exit node.
- Offering and using an exit node at once is refused.
- **Its own lookups:** the system's resolver first, then the last good answers, then the DERP
  servers' `/bootstrap-dns` over HTTPS, at DERP addresses from a DERP map built in or cached
  (`net/dnsfallback`). The bootstrap is being replaced by answers cached on disk
  (`feature/dnsresolvecache`).
- DNS for the host: it points the host at `100.100.100.100`, which forwards to the exit node's DNS
  over the peer API (DoH at `/dns-query`) when the tailnet names no resolvers for the purpose.

## Decision

### 1. Marking: the fork's, with Go's value

taillightd calls `tailscale::set_socket_mark(0x80000)` before the device is made, with Go's mask
`0xff0000` in its rules. Hosts that already have rules for Go's mark treat both alike. Setting it
needs `CAP_NET_ADMIN`, which the unit grants.

Rejected alternatives:

- **A rule by uid** (`uidrange 0-0 lookup main`): the daemon runs as root, and so do most of the
  services whose traffic has to go through the exit node.
- **Marking by cgroup in nftables**: depends on systemd's cgroup path (not OpenRC's), and routes
  each packet twice.
- **Exceptions by destination** (DERP servers, control, the exit node's endpoint): they change as
  the netmap does, and a missed one sends the tunnel into itself.

### 2. Its own lookups: never through the tunnel

The daemon's lookups (control's name, DERP names where the map has no address) go through the
system's resolver, whose sockets have no mark. With `block` and the exit node gone, or at a start
after a crash, they would go into the tunnel, and the node could never reach control again. So:

1. **A resolver hook in the fork** (a fork change before #31's routing): `tailscale::set_resolver`
   with a function that looks a name up. taillightd's looks names up itself, from marked sockets,
   at the uplink's resolvers: those of `resolv.conf`, or, when that names only systemd-resolved's
   stub (`127.0.0.53`), those of `/run/systemd/resolve/resolv.conf`, which are its upstreams. A
   resolver on the LAN is reached past the tunnel, as the mark sends it by the main table,
   whatever `allow_lan` says.
2. **The last good answers** for control's name, kept in the state directory and used when a
   lookup fails, as Go's `dnsresolvecache`.
3. **DERP by address:** the DERP map's addresses, kept from the last netmap, are used before a
   lookup, as the fork already does for addresses that the map fixes.

Go's DERP `/bootstrap-dns` is not ported: Go is moving off it, and 1 and 2 cover a start without a
working resolver. Test: start with `block`, the chosen node absent, a resolver reachable only past
the tunnel; the node reaches control and DERP.

### 3. Routing: table 52, rules as Go's

When an exit node is in use:

- `0.0.0.0/0` and `::/0` go into table 52 (`exit_node.table`, default 52), through the TUN, with
  the rules above at the same preferences. Behind them, at a higher metric, a **default into the
  drop link** `taillight-drop`, and behind that, at a higher one still, **`unreachable`**, for both
  versions (5): when the TUN goes, as at a stop or a crash, its routes go with it and these
  remain.
- Subnet routes and peers' addresses stay in the main table, as now.
- **Always off the tunnel**, whatever `allow_lan` says, as `throw` routes in table 52:
  link-local (`169.254.0.0/16`, `fe80::/10`, which covers a cloud's metadata address
  `169.254.169.254`), multicast (`224.0.0.0/4`, `ff00::/8`), the limited broadcast
  `255.255.255.255/32`, and the loopback interface's prefixes as Go has them. This is more than
  Go: there, a VM's metadata service is cut off once an exit node is in use.
- **LAN access** (`exit_node.allow_lan`, default false): `throw` routes for the host's local
  subnets, the list that the firewall already keeps from the kernel's reports. Without it, the
  LAN is reached through the exit node, or not at all, as in Go. Only those that lie wholly in the
  private (10/8, 172.16/12, 192.168/16), link-local or unique-local (fc00::/7) ranges are thrown
  (#41): the local network decides what its prefixes are, and a hostile one (a hotel's, a cafe's)
  could otherwise hand out a public one, or one of half the internet, and have that traffic leave
  on it in the clear (TunnelCrack's "LocalNet"). A wider prefix gets no throw at all, not even for
  the private range it covers, as no real LAN is that wide, and a prefix of length 0, which would
  take the tunnel's default's place, never lies in one. Those go through the exit node, with a
  warning.

### 4. Not locking anyone out

Replies to connections that came in on the uplink, as an SSH session to a server's public
address, have to leave the way they came, or choosing an exit node cuts its admin off.
A table of its own, `inet taillightd_marks`, apart from the firewall's, as it outlives a stop (5),
gets these chains:

- `arriving` (filter, prerouting, priority mangle, so before DNAT): a new connection that arrives
  on any interface but the TUN and loopback, for one of the host's addresses, gets
  `ct mark 0x80000/0xff0000` if something of the host's takes it: a TCP or UDP socket (nft's
  `socket` match, which finds listeners and bound sockets) or, for a ping, the kernel's echo
  reply (#43). Marking every new connection, as before, let one from the LAN with a spoofed
  source, to a port where nothing listens, be made ahead of a connection of the host's own from
  that port: that later connection then matched the entry as its reply, took the mark, and left
  past the tunnel. Not marked now, and so answered into table 52, which under `block` drops it:
  what comes in for no socket and is no ping, such as a closed port's reset, IPsec's ESP or
  GRE ended on the host, and other protocols without sockets.
- `arriving_forwarded` (filter, prerouting, after DNAT): a new connection from those interfaces
  that the host's NAT sent on, as Docker's port forwards to a container, gets the same mark, and
  so does its first packet, before it is routed. Its answers come from the container, not from a
  program of the host's, so no connection of the host's own can pass for them. Replies to the node's marked sockets come back
  on the uplink too: their connection's mark is restored (`meta mark set ct mark and 0xff0000`)
  for rp_filter, with `src_valid_mark=1`, as Go does.
- `leaving` (`type route`, output): a connection's saved mark is put on its packets (`meta mark set ct mark
  and 0xff0000`), so the kernel routes them again by rule 5210, through the main table; the mark
  of a new connection from a marked socket is saved to it.

So a reply goes out where its connection came in, through the main table, never into the tunnel.

With `firewall: external`, taillightd installs neither table and sets neither sysctl (9): the start
refuses an exit node unless `exit_node.external_marks: true` says the host's own firewall does the
same; docs/firewall.md says what that is.

Go lacks this (above).

### 5. A stop and a restart

With `block`, nothing may leak between a stop and the next start (a restart, an upgrade, a
crash). So at a stop with `block`:

- The rules (5210 to 5270), table 52's defaults behind the TUN's and `throw` routes, the drop link and the
  marks' chains **stay**. The TUN's routes go with the TUN. Between stop and start the host has no
  internet but its LAN (with `allow_lan`); connections in from the uplink still get their replies.

**Why a drop link, not `unreachable`.** With only `unreachable` behind the TUN, a reply to a
connection from another interface finds no route at its first lookup, which is by the socket's
mark, 0: a TCP SYN-ACK, an established connection's next segment, a UDP answer. The kernel gives
up before the output chain could put the connection's mark on it and route it again, so while
taillightd is stopped the owner's SSH to a server is cut off. The drop link gives that first
lookup a route: a TUN device of our own that no program reads, made to stay (`TUNSETPERSIST`), up,
with no address. The kernel drops what it sends there. A TUN, and not a `dummy`, because taillightd
needs the TUN driver anyway and some kernels (Kata's among them) have no `dummy`: one path, the one
that the tests run. The output
chain then marks the reply and the kernel routes it again by the main table, as while the TUN is
there. What nothing routes again goes into the drop link and nowhere else, also once nftables is
flushed: the block doesn't depend on nftables. It depends on the rules and table 52 instead, which
the daemon watches while it runs: the kernel's reports of rules and routes (IPv4 and IPv6) wake its
round, which compares them with what it put in place and puts back what something else took away
(`ip rule flush`, another VPN's cleanup), within a second, as `status` then says (`Routing`). Before
the device is up, and while taillightd is stopped, nothing watches them. systemd-networkd 252
(Debian 12), started with its defaults and a link of its own to manage, with and without a
`[RoutingPolicyRule]` of its own, left the rules and table 52 as they were, so no drop-in for it
is shipped; newer versions weren't tried. A rule in the marks table refuses what goes into
the drop link without the mark (a TCP reset, an ICMP error to the host itself), so that the host's
own programs fail at once instead of waiting; that is a courtesy, not the block. By the mark, not
the link alone: the output chain's new route doesn't change the output interface that the later
chains of the hook see, so a marked reply routed again by the main table still shows the drop
link there.

The two others were worse. Leaving `unreachable` and saying so locks the owner out of SSH on a
server whose daemon stops or is being upgraded. `net.ipv4.tcp_fwmark_accept=1` changes how every
program's accepted sockets in the namespace are routed, whoever set the mark, and leaves UDP out.

With nobody attached, the drop link has no carrier, and its routes are marked `linkdown`. A host
with `ignore_routes_with_linkdown=1` skips them, so taillightd sets it to 0 for the drop link
itself. Where the kernel goes by `all` anyway, or somebody deletes the link, `unreachable` stands
behind it: the lookup never goes on to the main table, and only the answers to connections from
elsewhere are lost while taillightd is stopped. Where the link can't be made, `unreachable` stands
alone, and the log says once that connections from other interfaces aren't answered while
taillightd is stopped.

A UDP server bound to the wildcard address, without `IP_PKTINFO`, answers from whatever source the
first lookup picks for the TUN or the drop link. Unless that is the address it was asked at, the
answer is no reply of its connection to conntrack, so it is never routed again and goes nowhere,
while taillightd runs and while it is stopped; it never takes the uplink with a wrong source. Servers
bound to their address, and TCP, are not affected. Go has the same limit, and none of these replies at
all.

**Strict reverse-path checks and ARP.** Where an uplink's effective `rp_filter` (the larger of
`all`'s and its own) is 1, on a link that uses ARP, the host doesn't answer its neighbours' ARP
requests while it uses an exit node: ARP has no connection mark, so the check looks the neighbour up
by rule 5270 in table 52, finds the tunnel, and fails. The default gateway is a neighbour too: when it
asks for the host again, its packets for the host, the tunnel's among them, wait until the host asks
for it in turn. Measured in namespaces, a gateway that forgets the host every 5 s stalled the tunnel
for 18 to 30 s at a time. Go's rules have the same limit without `--exit-node-allow-lan-access`.
taillightd changes no host setting for it, and throwing the LAN out of table 52 would let the host's
traffic to the LAN past the tunnel. So, for the gateway alone:

- Table 52 routes each strict uplink's default gateway's own address by that uplink
  (`<gateway>/32 dev <uplink> scope link`): the check on its ARP requests finds the uplink, and the
  host answers. The marks table's `refusing` chain refuses what the host's programs send there
  without the mark, by that uplink: a TCP reset, the rest an ICMP error at once, so that a query to a
  resolver on the router fails at once instead of waiting; answers to connections that came in have
  the mark and pass. ARP doesn't pass that hook. Table 52 routes forwarded traffic too, a
  container's or a VM's, so the `refusing_forwarded` chain refuses the same in the forward hook.
- In order: the refusal before the route when one is set, the route before the refusal when one is
  taken away; for another gateway or uplink, the new refusal, its route, then the old ones away. If
  the refusal can't be set, no gateway is routed, and the warning says that the tunnel may stall.
  The kernel's route reports tell of another gateway, nf_tables' notifications of a flushed ruleset.
- With `allow_lan`, the uplinks' networks that it lets past (private, link-local, unique-local) are
  thrown past table 52, the gateway and the neighbours among them: for those uplinks nothing is
  needed, and nothing is warned of. As Go's ExitNodeAllowLANAccess, which leaves the host's networks
  out of the exit node's routes, where without it they go into the tunnel. An uplink whose gateway's
  network is public goes into the tunnel all the same, and is treated as without `allow_lan`, at the
  start and in the round (#46; tested with real packets in `a_strict_uplink_s_gateway_is_answered`,
  where without the route the tunnel stalled for 10 s).
- Several default routes: each strict uplink's gateway, each address once, by the uplink of the
  lowest metric. A default without a gateway (point-to-point) on a link without ARP needs nothing,
  and is not warned of; on a link with ARP, every address is a neighbour, and the warning says the
  tunnel may stall. IPv6 has no such check in the kernel: neighbour discovery is answered (tested).
- Tested in a namespace (`a_strict_uplink_s_gateway_is_answered`): strict, a gateway that forgets the
  host each second, flushed too, gives no gap above 0.5 s, and without the route the same flush
  stalls; unmarked UDP and TCP to the gateway's port 53, a peer and a neighbour don't leave, with the
  route on, while route and refusal go on and off twenty times, and once the TUN's holder is gone.

Limits, which `status` and the log state with the sysctl that lifts them,
`net.ipv4.conf.<uplink>.rp_filter=2` (taillightd doesn't change it):

- The other machines on that network, peers of the tailnet among them, may not reach the host: their
  ARP requests stay unanswered. One that has the host's address in its neighbour table reaches it,
  by the marks, until its entry is gone. The namespace test of the marks fixes both neighbour
  entries, so that it tests the IP path under a strict check.
- A peer or relay that runs on the router itself and is reached at another of its addresses can
  stall until ARP recovers: Linux's default `arp_announce` puts that address in the router's ARP
  request, and the check looks it up in table 52 too (seen: "who-has <host> tell <the other
  address>", none answered, a 47 s gap). A router forwarding others' packets asks with its own LAN
  address.
- After `nft flush ruleset`, until the marks table is back, the gateway's route lets the host's
  unmarked traffic to the router's own LAN address out by the uplink, and nothing else (tested: the
  gateway's port 53 counted, the peer and the neighbour not). The table is back 256 ms after the
  flush in the namespace test, 200 ms of it the default `changes.settle_ms`.
- The log says so at `systemctl stop`: "exit node: blocking; this host has no internet until
  taillightd runs again or `taillightd exit-node off`".
- **`taillightd exit-node off`** changes the settings to use none (`use` taken out, `offer: false`
  written) and, with taillightd stopped, removes the rules, table 52, the drop link and the marks'
  chains; a running taillightd does that itself. The next start with `exit_node.use` set puts them
  back. Removing the package runs `exit-node off --rules-only` (`prerm`), which leaves the
  settings, a conffile, as they are, so a reinstall uses the same node. Where it can't read them,
  it takes away only what is recognizably taillightd's (its rules at their priorities for table
  52, the drop link, its marks' nftables table), not routes someone else may have put in table
  52, which no rule looks up once those are gone; its exit code says whether that worked.
- With `direct`, a stop removes everything at once, as the firewall's table is removed now.

**From the start, before the device.** After a reboot nothing of the last run is left, and the
device takes until sign-in, and until control and DERP are reached, which may be long. So with
`block` the daemon puts the marks table, `src_valid_mark`, the drop link, `unreachable`, the
table's throws and the rules in place at the start of `run`, before the device; the TUN's default
comes in front of them once the TUN is there. The node's own sockets have the mark by then, so it
signs in all the same, and connections from elsewhere are answered (tested in a namespace: no TUN,
no control, an ordinary socket refused at once, a marked one answered, a connection from the
uplink's network answered).

Between the network coming up at boot and the service's start, `taillightd-block.service` does the
same first: a oneshot ordered before `network-pre.target` and after the firewall's own rules
(`nftables.service`), pulled in by `taillightd.service`; `taillightd-block` in OpenRC's `boot`
runlevel, `before net`. It does nothing unless the settings use an exit node with `block`. Where it
isn't installed or enabled, the machine goes out directly from the network's start to the service's.

A stop under `block` leaves each strict uplink's gateway routed by its uplink in the table, as the
gateway's ARP needs (above), and its refusal in the marks table. Reloading or restarting nftables
flushes the ruleset, the refusal with it, and the host's own traffic to the gateway's address
would then leave directly. So `taillightd-block.service` stays active once it has run, and runs
again at a reload or restart of `nftables.service` (`ReloadPropagatedFrom=`, `PartOf=`), putting
the marks back; while taillightd runs with an exit node under `block`, it changes nothing itself
and asks the daemon to put its block back (`put_back` on the local socket), as the settings it
follows say, without reading them again, so that an edit not yet applied stays so. That matters
while it waits for its device; once its round runs, it watches the ruleset itself (#43). A
taillightd older than 0.3.4 closes the connection on the request: the service says so and doesn't
fail. `PartOf=` covers a restart of nftables; a separate stop and start of it doesn't run the
service again. Not covered: a ruleset flushed by hand (`nft flush ruleset`) while taillightd is stopped,
other firewall services, and OpenRC, which has no such reload; nothing of taillightd's runs then
to see it. Starting taillightd, or `taillightd exit-node block`, puts it back.

If the early step fails (no TUN driver for the drop link, nftables refusing the table), the daemon
goes on, as the node is what would let it put things right, and says so: an error in the log, and
`status` says the machine goes out directly though it shouldn't (`using.not_blocked`), until the
exit node's own round puts the rules in place. Stopping instead would leave the machine going out
directly all the same, and without the node; the boot unit fails visibly too.

Without the connection marks, the block would drop the replies to connections from the machine's
own networks, an admin's SSH among them, so nftables refusing the marks table leaves the machine
going out directly, as above. An owner who would rather lose that SSH than let anything out sets
`block_without_marks: true`: then the rules and the table go in all the same, without the gateways'
routes, whose refusals are in the marks, and `status` says the marks are missing
(`using.marks_missing`). In the round, marks that can't be installed no longer end the daemon,
which would start again and fail the same way: they are tried again after pauses that grow, from
a second to a minute, and said in the log and in `status` meanwhile (#43).

The README says this under the exit node, with how to undo it.

### 6. Choice and settings

In YAML (config, not state, as everything else here):

```yaml
exit_node:
  offer: true        # was `exit_node: true`
  use: ""            # a node's name, a tailnet address, "auto", or empty for none
  allow_lan: false
  when_gone: block   # or "direct"
```

- **The rename now, before 1.0:** `exit_node: true` and `false` still mean `offer`, with a warning
  at each start, until 1.0.
- **Refused at start:** `offer` and `use` at once, as Go refuses.
- **When the exit node goes away** (offline, removed, or no longer offering):
  - `block` (default): the default routes stay, and traffic is dropped.
  - `direct`: the routes are taken away until it is back. An explicit choice to leak.
  - `taillightd status` says which applies, and since when.
- **`auto`**: among peers that offer an exit node and are online, the one with the lowest
  measured latency. Chosen again only when it goes away, not on every change in latency, so
  that flows aren't moved. In the same release as the named choice, in a commit of its own after
  it.
  - *Later, with lists (Taillight's ADR 0007, through `taillight-exitnodes`):* `use` is an ordered
    list, `auto` among it. Probes through the node in use and pings for the order run only when the
    list gives a choice: more than one name, or `auto`. Pings go to every online exit node only with
    `auto`, and otherwise only to the nodes named, as each tells its owner where this machine is. One
    name alone keeps the behaviour above: no probes, no pings, used while online and given up
    while control says it is offline; with a choice, the probes decide, not the netmap. A peer that
    Tailnet Lock lets reach only the PeerAPI (`UnsignedPeerAPIOnly`) is never an exit node.
- **Changing the choice while running:** `systemctl reload` (SIGHUP), or `taillightd exit-node
  use` and `off` over the control socket, read `exit_node.use`, `allow_lan` and `when_gone` again
  and apply them without a restart: table 52's routes stay on the TUN, and only the peer that the
  fork routes to changes, so there is no gap but the new path's setup. Starting to use one puts
  the rules and table in place as a start does; stopping takes them away and sends the machine
  out directly. Before the device is up, while it waits for sign-in or control, a reload follows
  the settings at once all the same: under `when_gone: block` it puts the early block in place,
  and otherwise it takes away what such a block put there, and the command says which (#42). A
  node that doesn't offer itself has its sockets marked from the start for that,
  as Go's always are. Offering instead, or another table, still needs a restart; a reload says so
  in the log, and the command fails with it. The commands change only `exit_node.use` (and
  `offer`) in the YAML, line by line, keeping comments and order, and write it beside the old
  file and rename it, with its owner and mode. `off` writes `offer: false` only where `offer`
  isn't written; `use` turns `offer: true` into `false`; both say so. A `{ ... }` flow form is
  left as it is, with what to write by hand.
  `taillightd status` shows the choice, its state, `allow_lan` and `when_gone`.

### 7. Containers and VMs that this host forwards for

Their packets meet table 52 too, as forwarded packets follow the same rules. Their sources aren't
the node's address, and the exit node drops them. Decision: they follow the host's policy.

- taillightd's table masquerades what leaves through the TUN from any source but the node's
  addresses to the node's address on the TUN (`oifname <tun> masquerade`).
- Under `block` they never leave directly: the drop link default holds for forwarded packets as
  for the host's own. They get no mark: only connections to the host itself do (4).
- Test: a network namespace that the host forwards for reaches the internet with the exit node's
  address, and nothing at all with the exit node gone and `block`.

### 8. DNS for the host: through the exit node, by systemd-resolved

The host's names go through the exit node by default, also with `allow_lan`, where a LAN
resolver would otherwise answer them past it.

- **With systemd-resolved:** the TUN's link gets `exit_node.resolvers` (Quad9 unless given) and
  the routing domain `~.`, with `resolvectl dns`, `domain` and `default-route`. A query goes to the
  link whose routing or search domain matches it most closely, and `~.` matches every name, so
  only names in a domain that another link names itself (a LAN's `lan` or `home.arpa`, from its
  DHCP) go to that link's resolvers; the rest go to the resolvers on the TUN, through the exit
  node. That exception is the point of it with `allow_lan`, and the reason it isn't a leak of
  public names. If another link has `~.` too, resolved asks both, and the log warns, naming the
  link. The settings are taken away (`resolvectl revert`) when the host stops using an exit node,
  and resolved forgets them anyway when the TUN goes at a stop. A reload follows a change of
  `resolvers`.
- **Without systemd-resolved,** or with `resolvers: []`: the host's resolvers as they are.
  Queries to a public resolver go through the exit node like any traffic. Queries to a LAN
  resolver need `allow_lan`, and then go past the exit node; if a nameserver in `resolv.conf` (or
  systemd-resolved's upstreams behind its stub) is in a local subnet and `allow_lan` is off,
  taillightd warns at the start, in its log, and with `allow_lan` it warns that names may be
  looked up past the exit node. taillightd doesn't edit `resolv.conf`. (The daemon's own lookups
  don't depend on this: 2.)
- **The exit node's own DNS** (a stub forwarding to its peer API DoH, as Go's 100.100.100.100)
  waits for the fork's peer API client side.

### 9. Kernel settings

- **rp_filter:** a strict `rp_filter` (1) on the TUN drops the exit node's replies, whose sources
  are internet addresses that the main table routes elsewhere. taillightd sets
  `net.ipv4.conf.<tun>.rp_filter=2` (loose) for the TUN only while using an exit node, and logs it.
- **`src_valid_mark=1`** for 4, as Go sets it.
- **Forward and masquerade** for clients are for offering only, which is off while using.
- With `firewall: external` neither sysctl is set: the host's (4).

### 10. Failure checks (tests)

- The chosen node: `curl` from the host leaves with the exit node's address; the tailnet still
  answers; the LAN answers only with `allow_lan`; `169.254.169.254` and multicast never enter the
  tunnel.
- The exit node stopped, with `block`: no cleartext egress on the WAN (`tcpdump`); the node's own
  UDP, DERP, control and lookups still leave, marked.
- With `direct`: traffic leaves directly within a few seconds, and returns to the exit node when
  it is back.
- Start with `block` and the chosen node absent (2).
- An SSH session in from the uplink survives choosing an exit node, a stop and a restart (4, 5).
  In a namespace, with a real TUN whose holder is killed with SIGKILL and a strict reverse-path
  check: a TCP connection from another interface made before goes on, new ones and UDP to a server
  bound to its address are answered with the right source, IPv4 and IPv6; nothing new from the
  host or a forwarded namespace leaves by the uplink, also after `nft flush ruleset`; `exit-node
  off` takes the drop link away.
- A stop with `block` leaves the host with no internet, `exit-node off` gives it back, and a
  restart leaks nothing in between (5).
- Before the device, with `block`: nothing but the node's marked sockets gets out, and connections
  in are answered (5, `nothing_but_the_node_goes_out_before_the_device`).
- A reload switches nodes without a restart (6).
- A forwarded namespace (7).
- Offering and using at once is refused at start, with a clear error.

## Consequences

- Fork changes before the routing: the socket mark (done) and the resolver hook (2).
- taillightd gains a second routing mode, with rules, a table and chains that outlive a stop
  under `block`, and a command to remove them.
- DNS through the exit node's own resolvers waits for the fork's peer API client. Until then,
  public resolvers on the TUN's link, by systemd-resolved, take the host's names through it (8).
- `Hostinfo.ExitNodeID` is reported once the fork sends it: a separate fork issue.
