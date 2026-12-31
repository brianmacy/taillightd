# The host's firewall, with `firewall: external`

With `firewall: own`, the default, taillightd installs one nftables table, `inet taillightd`, lets its
own traffic through an iptables firewall (Docker's, ufw's), and turns on forwarding. With
`firewall: external` it does none of that: it changes no nftables table, no iptables rule and no sysctl.
At start-up, it logs the table that it would have installed, with this machine's addresses and
networks filled in (`journalctl -u taillightd | grep ruleset`). That table is the reference for what
follows.

In both modes, taillightd itself drops clients' packets to the destinations that the table drops
(points 4 to 6 below), before it hands them to the kernel: the host-scoped addresses, then, unless
an offered route or the node's own address takes them in, the private ranges and the host's
networks. It follows the host's networks as the kernel reports them, as the table does, and keeps
the last ones it knew while it can't list them; it doesn't forward before it has listed them once.
So these hold while the table is missing, and on a host whose own rules leave them open. The
packets it drops are counted (`unreachable=` in its log's `packets` line).

What it checks at start-up with `firewall: external` is only that forwarding is on; it offers
nothing until it is. It doesn't check the host's rules: what a ruleset lets through depends on all
of its tables, chains and their priorities, and on what iptables-legacy or another tool adds beside
nftables, so a look at a few rules would claim more than it knows. The rest of the list is the
host's to get right.

Below, *the tunnel* is `tun.name` (`taillight0` by default), *the node's addresses* are its two
tailnet addresses (`taillightd status`), and *offered routes* are `advertise_routes`.

## What the host must do

Each of these is a rule of taillightd's own table. Leaving one out has the effect given.

1. **Forwarding on**: `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`. Without them,
   taillightd offers nothing. The package no longer turns them on at boot (earlier packages brought
   `/usr/lib/sysctl.d/99-taillightd.conf`), so put them in a file of your own, for example
   `/etc/sysctl.d/99-forwarding.conf`:

   ```
   net.ipv4.ip_forward = 1
   net.ipv6.conf.all.forwarding = 1
   ```

   With IPv6 forwarding on, Linux ignores router advertisements on interfaces with `accept_ra = 1`;
   if the host gets its IPv6 default route that way, add `net.ipv6.conf.<interface>.accept_ra = 2`.
2. **Masquerade** what comes from the tunnel and leaves through another interface. Without it,
   replies to clients never come back.
3. **Forward from the tunnel** to the internet, and the replies back into it. Nothing else may
   start a connection into the tunnel: drop forwarded packets to the tunnel that conntrack doesn't
   know as `established` or `related`. Otherwise anyone on the host's networks reaches the clients.
4. **Host-scoped addresses**, from the tunnel, dropped in both `input` and `forward`, before any
   other accept, even inside an offered route: `127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4,
   255.255.255.255` and `::1, fe80::/10, ff00::/8`. Otherwise a client can reach a cloud's metadata
   service (`169.254.169.254`), and the machine's credentials with it. taillightd drops these
   itself, so the host's rule is a second layer.
5. **The host's networks**, from the tunnel, dropped in `input` and `forward`, except where an
   offered route covers them: every network the machine is on, its own single addresses (a cloud
   VM's `/32`, a `/128` from DHCPv6), and `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
   100.64.0.0/10`, `fd7a:115c:a1e0::/48`. Otherwise an exit-node client reaches the host's LAN, as
   on a guest Wi-Fi that isn't one. Follow the machine's networks as they change (DHCP, a new Docker
   network); taillightd's table follows them at once, as the kernel reports each change to its
   addresses and links. taillightd drops these itself, so the host's rule is a second layer.
6. **Into the machine from the tunnel**, accept only what is sent to the node's addresses (and to
   offered routes that are the host's own). The machine's other addresses are in its networks, which
   taillightd drops itself.
7. **Anti-spoofing**, before routing (nftables `prerouting` at `raw` priority): drop packets that
   come from any interface but the tunnel and `lo` with a tailnet source (`100.64.0.0/10`,
   `fd7a:115c:a1e0::/48`) or sent to the node's addresses. Otherwise the host's neighbours can pass
   for tailnet devices. This is what keeps a CGNAT network on another interface from working, so a
   host that needs one may narrow these to the node's own addresses, knowing the risk. taillightd's
   own table lets one thing past: an uplink's default gateway in `100.64.0.0/10`, by that uplink
   only (`iifname "<uplink>" ip saddr <gateway> return`, after the drops of what is sent to the
   node's addresses), so that a host behind a carrier-grade NAT gets its DHCP and ICMP. A gateway
   with the address of a node of the tailnet stays dropped, and the log says so once.
8. **Connection tracking** for what clients forward: drop `ct state invalid` from the tunnel. A TCP
   packet from the tunnel that conntrack takes as `new` but that isn't a SYN belongs to a connection
   this host doesn't know: one the client opened through another exit node before it switched to
   this one, or one that went through this host before a reboot emptied conntrack. Such a connection
   can't go on, as the server would see another address. Answer it with a reset
   (`tcp flags & (fin | syn | rst | ack) != syn ct state new reject with tcp reset`), and drop those
   that carry SYN or RST. Without the reset, the client's connections stall until it gives up on them:
   about 20 s for DNS over HTTPS on macOS, so that no new name resolves meanwhile. Put the reset
   after the drops of points 4 and 5, so that nothing answers in the name of an address clients
   must not reach, but ahead of the accept for offered routes. taillightd's table sends at most 50
   resets a second to each client, after a first 200, and drops the rest, so that no client makes
   the host send many.

   This needs conntrack's loose pickup (`net.netfilter.nf_conntrack_tcp_loose = 1`, the kernel's
   default). With it off, conntrack takes these packets as `invalid`, as it does out-of-window
   segments of the connections it knows, which a reset would end: so they stay dropped, the client's
   connections hang as before, and taillightd warns at start-up. Clients that switch to Go's
   `tailscaled` as their exit node then hang the same way (in the bench, 3 of 3 times).
9. **MSS clamping** of forwarded TCP SYNs to the route's MTU, both ways, if `clamp_mss: true`. Without
   it, some sites stall for clients behind a smaller MTU.
10. **SSH**, if `ssh` is set: redirect TCP port 22 sent to the node's addresses from the tunnel to
    `ssh.port` (nftables `prerouting` at `dstnat`). Without it, `ssh` to the node reaches the
    machine's own SSH server, or nothing.
11. **Let in** WireGuard on `udp_port` from anywhere, and, from the tunnel, TCP to `peer_api.port` and
    `ssh.port`. Without the first, peers reach the node only through DERP relays; without the
    others, Go clients lose DNS through the exit node, and SSH doesn't work.

## Using an exit node

With `exit_node: { use: ... }` ([ADR 0002](adr/0002-using-an-exit-node.md)), taillightd still puts its own
routing rules, table 52 and its drop link `taillight-drop` in place (`ip rule`, `ip route`, a TUN device), as
those are what using an exit node is;
everything else in this list stays the host's, and so does this, which `firewall: own` does itself with a
table `inet taillightd_marks` and two sysctls:

1. **Mark arriving connections.** A new connection that comes in on any interface but `lo` and the
   tunnel to one of this host's addresses gets the conntrack mark `0x80000` within `0xff0000`, and each
   of its packets gets that meta mark back, in prerouting (before DNAT) and in an output chain of
   `type route`, which routes the host's replies again by it. Without it, the host answers them into
   the tunnel: an admin's SSH from the LAN hangs, and with `when_gone: block` nothing answers at all.
   Refusing what goes into `taillight-drop` in output, as `firewall: own` does, lets the host's programs
   fail at once; it is not needed for the block. Under a strict reverse-path check on an uplink,
   `firewall: own` also refuses there what the host sends unmarked to that uplink's default gateway,
   whose own address table 52 then routes by the uplink (ADR 0002, 5); with `external_marks`, no
   gateway is routed so, and the tunnel may stall where the check is strict. `exit_use::marks_ruleset`
   in the source is the reference.
2. **Masquerade into the tunnel** what the host forwards there (containers, VMs) to the node's
   addresses, and let it through: the exit node takes only the node's own.
3. **`net.ipv4.conf.<tunnel>.rp_filter = 2`** and **`net.ipv4.conf.all.src_valid_mark = 1`**: the
   replies from the internet come in on the tunnel from addresses the main table routes elsewhere,
   and those to the node's own sockets have the mark.
4. **Only with a list to choose from** (more than one name, or `auto`): a table `inet
   taillightd_beyond` that counts, in prerouting, what comes out of the tunnel from outside the tailnet,
   the peers' subnet routes and IPv6 link-local addresses. Only the exit node in use delivers that, so a probe whose answer is
   late under load still counts as answered when the count grew meanwhile. It changes no packet. With
   `firewall: external` there is none, and the tunnel's own word stands in for it.

Say that the host does so with `exit_node.external_marks: true`; without it, taillightd doesn't start.

## Checking it

`taillightd status` shows whether the node offers its routes. From a client using the node as its
exit node, the internet should work, and none of the host's networks, its own addresses or
`169.254.169.254` should answer.
