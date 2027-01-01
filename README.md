# taillightd

A Tailscale exit node built on [tailscale-rs](https://github.com/tailscale/tailscale-rs)
(the brianmacy fork), so that exit-node traffic does not go through Go's `tailscaled`.
Linux only for now. Design and measurements: [ADR 0001](docs/adr/0001-exit-node.md).

It signs a node into the tailnet that offers `0.0.0.0/0` and `::/0`, takes the clients' packets
out of the tailnet into a TUN device, and lets the kernel forward and NAT them, as Go's
`tailscaled` does on Linux.

## Status

Works in a private test network, measured against Go's exit node. Not yet in daily use on a real
tailnet. What it does:

- Forwards IPv4 and IPv6 for its clients.
- Offers the exit routes only while it can forward and reach the internet, and withdraws them when
  its uplink fails, so that clients choose another exit node.
- Keeps clients out of the machine's own networks and addresses, unless you offer them. Its nftables table
  is put back at once when another firewall throws it out, as `systemctl reload nftables` does, and follows
  the machine's addresses at once as the kernel reports them; while nothing changes it runs no program.
  Loopback, link-local (a cloud's metadata service), multicast and broadcast addresses stay out of
  reach even when an offered route takes them in. It drops clients' packets to all of these itself too,
  before the kernel sees them, so they stay out of reach while the table is missing and with
  `firewall: external`.
- Drops packets from other interfaces that claim a tailnet address or are sent to the node's own, as Go
  does. So a host whose own network is in `100.64.0.0/10` (some carriers' CGNAT) can't run it.
- Ends a client's open TCP connections at once with a reset when it switches here from another exit
  node, or after the host restarts, instead of leaving them hanging until the client gives up (DNS over
  HTTPS for about 20 s). Never in the name of an address that clients can't reach, and at most 50 resets
  a second to each client. Not on a host that has turned off conntrack's loose pickup
  (`net.netfilter.nf_conntrack_tcp_loose = 0`), where it warns at start-up.
- Answers Go clients' DNS through the peer API, as Go's exit nodes do, with the host's resolvers as
  `resolv.conf` names them now; a dead first resolver costs 200 ms for a while, not 2 s per query,
  and a later resolver's `NXDOMAIN` doesn't overrule an earlier one that is only slow.
- Gets along with Docker, ufw and other firewalls made with iptables. With firewalld, put its tunnel
  into the trusted zone: `firewall-cmd --permanent --zone=trusted --add-interface=taillight0`
  (not tested).
- Or leaves the firewall to the host: with `firewall: external` it installs no rules and changes no
  sysctl, and [docs/firewall.md](docs/firewall.md) says what the host's firewall must then do (NAT,
  anti-spoofing and the rest; the addresses above it still drops itself).
- Joins with a sign-in link, an auth key, or an OAuth client's secret.
- Says how it is: `sudo taillightd status`, or `--json` for programs ([docs/status.md](docs/status.md)).
  `taillightd ip [-4|-6]` prints its tailnet addresses, and `taillightd ping <peer>` pings a peer by name or
  address through the tailnet. `taillightd down` offers no routes, so that clients move to another exit node
  at once, as before shutting the machine down; `taillightd up` offers them again. Both answer once control
  has been told, within 6 s, and the status they print says what it was told. `down` outlasts a crash of the
  daemon, which the service starts again: it is kept in `/run/taillightd/held-down`, read before anything is
  offered. A restart or stop that you ask for, and a reboot, end it, so the routes are offered again; so does a
  start more than 5 minutes after the last daemon ended, as a restart while none runs, counted in the
  machine's uptime since the hold was last written (a step of the clock or a slow core dump doesn't end it). If that
  file can't be written, `down` warns that the hold lasts only while the daemon runs, and `status` says so
  (`Hold`); a file there that can't be read holds the routes back too. All of these need root, as `status` does.
- A second `taillightd run` refuses to start
  beside a running one, whatever its state folder: they would share the firewall rules. Its lock and a folder
  it makes for it are root's alone, so that no other user can hold it.
- `taillightd check` checks the settings, and on a machine that uses an exit node, as root, whether the kernel
  takes the connection marks, naming what it likely lacks (`nft_socket`) when it doesn't.
- Lets the tailnet log in with SSH, as its policy allows, if you turn that on.
- Or uses another node as this machine's exit node, instead of being one (see below).
- Uses post-quantum handshakes only, checked at compile time. Tailscale clients older than 1.106, or
  with hybrid handshakes turned off by the tailnet's policy, can't connect.
- Checks Tailnet Lock's signatures and leaves out peers without a good one. It keeps the lock's chain in
  `tailnet-lock/` beside its key file. `status` says when the lock is on, which peers it leaves out, and when
  this node itself isn't signed yet, so that no client can use it: sign it with `tailscale lock sign` on a signing
  device.

With the fork's `.34`: as fast as Go's `tailscaled` in the bench, or faster, with less CPU: 9.1 Gbit/s upload and
9.9 download with one client, 12.5 and 12.0 with four, against Go's 8.7, 9.1, 11.5 and 11.4, at about four fifths of
Go's CPU per GB, with no packet dropped (ADR 0001, eighth pass). At equal load (10 Gbit/s in all) its ping is lower
than Go's; at full load with four clients its ping is longer than Go's: by 1-5 ms at the 99th percentile, and the
median by up to 0.8 ms with four clients uploading or both ways. Without load its ping is Go's after a rest (99th
percentile 6.9 ms against 7.3), while in the first seconds after a start its tail may be longer than Go's. Measured
on arm64 Linux with Linux clients only: not yet on amd64, with macOS clients or on a real network.

## Install

The program is static: it needs no C library, only `nft` and `ip`. On Debian and Ubuntu, with the
package for your processor:

```bash
sudo apt install ./taillightd_*.deb
```

Each package and archive of a release carries GitHub's build provenance. Before installing, check that this
repository's release workflow built it:

```bash
gh attestation verify taillightd_*.deb -R brianmacy/taillightd
```

```bash
sudo systemctl enable --now taillightd
```

```bash
sudo taillightd status
```

Open the link it shows and sign in. Then, in Tailscale's admin console, open the machine's *Edit route
settings* and allow *Use as exit node*; an `autoApprovers` rule does that by itself. Turn off its key
expiry there too, or give it a tag, so that it does not stop after some months.

The admin console shows it as `taillightd` with its version. Control is also told, for device posture
rules, that it doesn't update itself and that its keys are kept in a plain file (`key_file`), not
encrypted; how it was installed is left unsaid.

Settings are in `/etc/taillightd/taillightd.yaml`.

systemd starts it again when it ends, and also when it hangs: it has to say it makes progress every 30 s
(`WatchdogSec`), which it does only while it keeps checking its uplink. The programs it runs (`ip`, `nft`,
`iptables`) get 10 s each. When it turns IPv6 forwarding on, interfaces that take router advertisements are set to
`accept_ra = 2`, so that one that gets its IPv6 route that way keeps it. A host that already forwards
IPv6 keeps its `accept_ra` as it is. Forwarding is turned on only where the node offers an exit node or
subnets, never turned off, and left as it is on a machine that only uses an exit node or only takes SSH: there
whoever runs containers or VMs on it turns it on, as Docker and libvirt do. A node that offers no exit node, or
that `taillightd down` holds back, forwards from the tailnet only to the subnets it offers, whatever the
tailnet's rules let a client send it. Forwarding is turned on after its firewall rules are in, and the
package no longer turns it on at boot: upgrading removes `/usr/lib/sysctl.d/99-taillightd.conf`, which
changes nothing for taillightd itself, but with `firewall: external` the host now has to turn it on
([docs/firewall.md](docs/firewall.md)).

Other Linux systems with systemd: unpack the tar archive over `/`, install nftables and iproute2, and run
`systemd-tmpfiles --create taillightd.conf` once.

On Alpine, or another system with OpenRC, unpack the tar archive over `/`, and use the services in
`/usr/share/taillightd/openrc`:

```bash
sudo apk add nftables iproute2 iptables ip6tables
sudo tar -xzf taillightd-*-linux-*.tar.gz -C /
sudo install -m 755 /usr/share/taillightd/openrc/* /etc/init.d/
sudo rc-update add taillightd default && sudo rc-service taillightd start
```

`supervise-daemon` starts it again when it ends, but has no watchdog for one that hangs, and its output goes to the system log (`/var/log/messages`).
`RUST_LOG` sets how much it logs (default `info`); at `debug` or finer, lines also name the task they come from,
which slows forwarding.
For SSH, also `apk add util-linux-login musl-utils openssh-sftp-server` and add `taillightd-ssh` in the same way;
it doesn't start while there is no `ssh` in the settings. The systemd services are locked down further than
these. `package/test-openrc.sh` is how CI tests this.

### Joining without a browser

Before the first start, put one of these into the file that `auth_key_file` names. It has to be root's, readable
only by root (`chmod 600`); taillightd refuses to start otherwise:

- An **auth key**. It is used once, and expires after at most 90 days.
- The secret of an **OAuth client** (`tskey-client-...`) with the scope `auth_keys`. It does not expire, so it
  suits machines that are set up again and again. The node gets the `tags` in the settings, which the client
  must be allowed to give. taillightd exchanges the secret for an auth key that works once and for ten minutes,
  and only when the node isn't in the tailnet yet. `oauth` in the settings says whether the node is ephemeral
  and approved beforehand.

### In a container or VM

taillightd needs a kernel with TUN and nftables, `/dev/net/tun`, the capability `NET_ADMIN`, and forwarding
turned on. A container's `/proc/sys` is read-only, so its runtime has to turn forwarding on; `status` says so
otherwise. With Docker:

```bash
docker run -d --name taillightd --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v /usr/bin/taillightd:/usr/bin/taillightd:ro -v /etc/taillightd:/etc/taillightd:ro \
  -v taillightd-state:/var/lib/taillightd \
  debian:bookworm-slim sh -c 'apt-get update && apt-get install -y nftables iproute2 && exec taillightd run'
```

To use an exit node (`exit_node.use`) in a container, its runtime has to set those too:
`--sysctl net.ipv4.conf.all.src_valid_mark=1`, and the TUN's loose reverse-path check, which
`--sysctl net.ipv4.conf.all.rp_filter=2` covers. taillightd writes them only where they differ.

Not tested with Docker yet. No port has to be published:
it only connects out, to the control server, DERP and its peers. Keep `/var/lib/taillightd` across restarts: it
holds the node's keys and the chain of Tailnet Lock.

On a Mac, Apple's `container` runs each container in a small Linux VM, but its own kernel has no TUN: give it
the kernel of Kata Containers with `-k` (as `bench/container.sh` does), and `--cap-add NET_ADMIN`. Nothing is
published to the Mac, so its firewall can keep blocking all incoming connections. Tested so far only in the bench
below, not on a real tailnet.

### Using an exit node

Instead of offering itself, taillightd can send the whole machine's traffic through another node,
as `tailscale set --exit-node` does ([ADR 0002](docs/adr/0002-using-an-exit-node.md)):

```yaml
exit_node:
  use: egress-2         # its name, its full name or its tailnet address
  allow_lan: false      # true: the machine's own private networks stay reachable directly
  when_gone: block      # or direct: out directly while that node is gone
```

`use` may also be a list, tried in order, with `auto` for any other node that offers itself:
`use: [egress-2, egress-3, auto]`. `auto` leaves out nodes shared in from another tailnet unless control marks them
as suggested exit nodes (`suggest-exit-node`); named in the list, they are used. The choice is Taillight's (its ADR 0007, through the
`taillight-exitnodes` crate). A round of DNS probes through the node in use (a query for the root's
name servers to `exit_node.resolvers`, every 2 s while the machine sends, every 10 s while it is quiet)
fails it after two rounds without an answer, or at once when the tunnel says the node is gone; a round
whose answer is only late under load still counts when traffic from beyond the node came meanwhile (with
`firewall: own`, a counter in nftables: see [the firewall](docs/firewall.md)); the next
one on the list that works takes over. A failed node is left alone for 30 s, doubling up to 5 min, and
one earlier in the list is used again once it has been online for 60 s and answered a ping. The nodes
are pinged once a minute for their order, the best round trip first, with penalties for a relay, loss
and a recent failure: with `auto` in the list every online exit node, and without it only those the
list names. One name alone, as before lists, is neither probed nor pinged: it is used while it is
online and offers itself, however slow it is or whatever DNS its owner lets through, and given up
as soon as control says it is offline (then `when_gone` applies), until it is back. With a list,
the probes decide instead, as the netmap can be stale while a node still forwards. A peer that
Tailnet Lock lets reach only the PeerAPI is never taken. With `auto_switch:
when_idle` (the default), `auto` moves to a clearly better node (30 % and 20 ms better for 3 min, after
10 min on the one in use) only while the machine is quiet; with `never`, only when the one in use fails.
Each ping opens a WireGuard session with that node, which tells its owner where this machine is.
`status` lists each exit node with its score.

The machine's traffic goes into the tunnel by routing table 52 (`table`), with Go's rules; the node's
own traffic (control, DERP, its peers, its uplink checks and its own DNS) goes past it by the main table,
by the mark `0x80000`. Connections that come in on another interface, an admin's SSH among them, are
answered past the tunnel too, where a program of the machine's takes them (a TCP or UDP socket), for pings,
and for ports that the machine forwards to a container or VM; others, such as IPsec's ESP or GRE ended on the
machine, aren't answered while it uses an exit node. What the machine forwards from its own links (containers'
bridges) goes through the tunnel as the node; from a network card or a link on one, nothing, so that a
neighbour on the same Wi-Fi or LAN can't send through this machine as the node. Its own links are the virtual
Ethernet ones (bridges, veth) without a default route, IPv4 or IPv6, and not a bridge's ports; a
card, or a VLAN, bond or bridge on a card, never is, with or without a default route, nor a VPN's link or
another that isn't Ethernet (WireGuard, tun, PPP, IP tunnels), whose far side has other people's machines.
Nor is a tap, or a bridge with a tap as a port: a VM's tap (libvirt's `vnet0`, Proxmox's `tap100i0`) looks
the same as a layer 2 VPN's (OpenVPN's `tap`), and the log names the ones left out. A machine that routes a
LAN or a VPN through the exit node names that link in `exit_node.forward_from`, which lists the links
instead; so does a VM host whose VMs use the exit node, with their bridge (`virbr0`, `vmbr0`), and one with
VMs on a bridge that holds the uplink, whose neighbours then get through too. The log says which links it forwards from. Link-local addresses (a cloud's metadata service),
multicast and broadcast never go into it.

With `when_gone: block`, nothing leaves the machine but through the exit node: while that node is gone,
and also while taillightd is stopped, when what isn't routed past the tunnel goes into a TUN device of
its own, `taillight-drop`, that nobody reads, or nowhere. Connections from other interfaces are still
answered then; a UDP server bound to the wildcard address without `IP_PKTINFO` may not be, at any time,
as its answers can leave from another address. Where that device can't be made, a log line says that
nothing coming in is answered while taillightd is stopped. On an interface whose reverse-path check is
strict (`rp_filter` 1), the machine doesn't answer its neighbours' ARP requests while it uses an exit
node. For the default gateway, whose requests would stall the tunnel, the exit node's table routes the
gateway's own address by the uplink, and what the machine's programs send there without the mark is
refused at once, so a resolver on the router fails fast rather than hanging (`allow_lan: true` lets it
through, where the uplink's network is private, link-local or unique-local; a public one keeps the route). Other machines on that network may still not reach this one, and a peer or relay on the router
itself, reached at another of its addresses, may stall: `status` and the log say so and name the sysctl
that avoids it, `net.ipv4.conf.<interface>.rp_filter=2`, which taillightd doesn't change.
This holds from the start: before the node has signed in or reached control, only its own traffic
leaves. At boot `taillightd-block.service` (pulled in by `taillightd.service`; on OpenRC
`rc-update add taillightd-block boot`) holds the rest back from before the network comes up; without
it, the machine goes out directly until taillightd starts. On systemd it also runs again when nftables is
reloaded or restarted, as that takes taillightd's rules with it (while taillightd runs, it asks it to put them
back); a ruleset flushed by hand while it is stopped is put back only when taillightd starts. While taillightd
waits for its sign-in, it watches the block itself and puts it back when it is taken away, as by a restart of
systemd-networkd; as with the exit node's rules later, after pauses that grow while that keeps happening. If that can't be done, the log and `status`
say the machine goes out directly though it shouldn't.
`sudo taillightd exit-node use egress-2` (or several: `exit-node use egress-2 auto`) and
`sudo taillightd exit-node off` change `use` in the settings,
keeping their comments, order, owner and mode, and a running taillightd follows at once; if it can't, the
command fails and says why. `use` turns a written `offer: true` into `false`; `off` writes `offer: false`
where `offer` isn't written, so that the machine doesn't start offering itself, and leaves a written one;
both say so. Settings they can't change safely (`exit_node: { ... }`) stay as they are, and the command
says what to write by hand. With taillightd stopped, `off` also lets the machine out directly again and
takes that link away; `exit-node off --rules-only` does only that, leaving the settings as they are, as
removing the package does (only `purge` takes the settings away). Where it can't read them, it takes away
only what is recognizably its own: its rules for table 52, the drop link and its nftables table. With `direct`, the machine goes out
directly while the node is gone, and when taillightd stops. If nftables can't install the connection marks, the machine
goes out directly rather than lock out SSH from its own networks, unless `block_without_marks: true` says to
block all the same; `status` then says the marks are missing, and they are tried again. `status` says which node it uses and whether
it is there. `systemctl reload taillightd` reads `use`, `auto_switch`, `allow_lan` and `when_gone` again, also starting or
stopping to use one, at once also while it waits for sign-in; to offer itself instead, or another `table`, taillightd starts again. The node's own names are looked up with the uplink's resolvers
(systemd-resolved's own ones, past its stub), and the last addresses found are kept for when none answers.
With systemd-resolved, the rest of the machine's names are looked up through the exit node, with
`exit_node.resolvers` (Quad9 unless given) and the routing domain `~.` on the TUN's link. The one
exception: names in a domain that another link names itself, such as a LAN's `lan` or `home.arpa` from
its DHCP, go to that link's resolvers, which with `allow_lan` are reached directly. If another link has
`~.` too, the log warns, as names then go both ways. Without systemd-resolved, or with `resolvers: []`, DNS
is left as it is: resolvers on the machine's own networks (a home router) need `allow_lan`, or they go into
the tunnel, where the exit node doesn't let them through, and with `allow_lan` they answer past the exit
node; the log warns of either.

With `firewall: external`, the host's firewall has to keep those connections' marks itself
([docs/firewall.md](docs/firewall.md)): say so with `external_marks: true`. Not tested on a real tailnet yet.

## SSH

Like Tailscale SSH: no passwords or keys, as the tailnet knows who connects, and the `ssh` section of its policy
says who may log in as whom. To turn it on, add `ssh: {}` to the settings, then:

```bash
sudo systemctl restart taillightd && sudo systemctl enable --now taillightd-ssh
```

- Only port 22 on the node's tailnet addresses goes there. The machine's own SSH server keeps port 22 for its
  other networks, but the tailnet no longer reaches it.
- Rules with `"action": "check"` work: the user gets a link to sign in again.
- Sessions end within a few seconds when the policy no longer allows them, and within a minute when taillightd
  can't check them any more, as when it keeps restarting without the tailnet's rules. A rule's time limit counts
  from the login, so a session opened later in the same connection ends with the others.
- One device may hold 8 of the 64 connections at once, over both of its addresses; so may all of IPv4's loopback
  addresses together, where the daemon can't place the source. A connection is closed when it
  hasn't logged in and started a session within a minute, or been allowed within 10 minutes (a check done, which
  may need a second factor), or when its login is refused later, so nobody can keep the others out. Logins that
  wait for their check hold at most 16 of the 64 places, 2 per device; one more is let go at once.
- An allowed connection keeps its place while it is idle, as OpenSSH's does by default: it is somebody the policy
  let in, and its 8 places are its device's own, so it keeps out only that device's further connections. A
  client that has gone stops answering the keepalives sent every 30 seconds, and its connection is closed within
  two minutes.
- It offers shells, commands, `scp` and `sftp` (which needs `openssh-sftp-server`; it finds the server where Debian,
  Alpine, Fedora, Arch and Gentoo keep it, or where `sftp_server` says).
- Port forwarding works where the rule's action allows it, as in Go: `ssh -L` and `-W` with
  `allowLocalPortForwarding`, `ssh -R` with `allowRemotePortForwarding`. The sockets are opened as the local
  user, in a process that has become that user, so the kernel checks the user's rights (a port below the
  unprivileged start, 1024 by default, can't be listened on). `-R` listens on loopback only, and on 127.0.0.1
  when no address is given. Up to 64 forwarded connections and 16 listening ports at once per connection;
  they end when the login is refused, and when the policy's session time is up, counted from when the login
  was allowed. Unix-socket, agent and X11 forwarding are refused.
- While a `check` waits for its sign-in, `ssh -R` is refused at once (OpenSSH warns, or ends with
  `ExitOnForwardFailure=yes`), so that the session can show its link; connect again once signed in. `-L`
  and `-W` wait for the check. `ssh -N` opens no session, so it shows no link either: it waits silently,
  and its connection is closed if the check isn't done within 10 minutes.
- The client's environment variables (`SendEnv`, `SetEnv`) go through only where the rule's `acceptEnv` names
  them (`*` and `?` match), and never those that steer the dynamic linker, glibc or the resolver (`LD_*`,
  `GLIBC_TUNABLES`, `GCONV_PATH`, `RES_OPTIONS` and the like), as in Go, nor those that `su`'s PAM session
  may take for the login's own (`XDG_SEAT`, `XDG_VTNR`, `XDG_SESSION_*`, `XDG_RUNTIME_DIR`, `KRB5*`), nor those
  that name files, folders or sockets to trust (`TMPDIR`, `TZDIR`, `XAUTHORITY`, `DISPLAY`, `LOCALDOMAIN`,
  `RESOLV_HOST_CONF`, `DBUS_SYSTEM_BUS_ADDRESS`, `SYSTEMD_*`, and a `TZ` with a path). `su` sets `HOME`, `SHELL`, `USER`,
  `LOGNAME` and `PATH` itself. Before the login is decided, only variables that some rule could let through
  are kept, each value up to 8 KiB, and no more than 1000 variables and 256 KiB per connection, over the
  sessions open at once; the others are refused as they come.
- It refuses rules that want sessions recorded, as it can't do that.
- It needs util-linux's `su`, which starts the sessions through PAM, `getent` and `id`. Alpine's BusyBox `su` will
  not do: there, install `util-linux-login` and `musl-utils`.
- It runs in a service of its own, without taillightd's sandbox, as people do everything in a shell.

## Build

```bash
cargo build --release
```

`package/build.sh` makes the static program, the package and the archive, on Linux with `musl-tools`.
taillightd depends on the tailscale-rs fork by its release tag, `0.8.0+brianmacy.42`: `.34`, measured above, a fix so that a client whose access is taken away no longer keeps its connections through the exit node (brianmacy/tailscale-rs#28), since `.37` nodes that control sends without addresses (brianmacy/tailscale-rs#59) and paths through peer relays, and since `.38` the first contact with a new peer without the 5 s waits, netmaps compressed with zstd, and no UDP flood lost in a busy node's socket. `.39` brings direct paths that lose full packets without a word seen within seconds and kept for small packets (shown by `status`), fewer segments sent again after many losses in the netstack, larger UDP socket queues, and a network map that can be kept in a file (off by default; taillightd doesn't use it yet). `.40` no longer lets a device of the tailnet have this machine send large packets to addresses of its choice (brianmacy/tailscale-rs#73), and leaves a direct path at once on which the system refuses to send (brianmacy/tailscale-rs#68). `.41` no longer leaves it for one refused packet (brianmacy/tailscale-rs#78), and tells control of the node's addresses with each new connection (brianmacy/tailscale-rs#79). `.42` always ends when its data plane fails (brianmacy/tailscale-rs#87), and bounds its table of pings (brianmacy/tailscale-rs#82). The feature `insecure-bench-control` is only for the bench's
plain-HTTP headscale.

## Bench

`bench/` sets up a Linux VM with three network namespaces, a private headscale and DERP
server, Go's `tailscaled` as the client, and either taillightd or Go's `tailscaled` as the
exit node: `topo.sh`, `client-up.sh`, `go-exit-up.sh`, `measure.sh`, `restart-gap.sh`,
`uplink-failover.sh` (withdrawal and re-offer times), `uplink-gap.sh` and `path-flap.sh` (a call-like
flow while the uplink goes away, or the direct path to the exit node comes and goes) and `dns-check.sh`
(Go clients' DNS through the peer API, with `dnsserver.py` as the "internet's" name server). The bench's
taillightd has to be in a file called `taillightd`, for `stop.sh`.

On a Mac, `bench/container.sh` runs all of it in one Apple `container` VM with Kata's kernel, and publishes no
ports. Build taillightd for Linux with `--features insecure-bench-control` and Go's tools for Linux, then:

```bash
KERNEL=path/to/vmlinux-6.18.35-197 BIN=path/to/go-tools TL=path/to/taillightd bench/container.sh
```

```bash
container exec tl-bench sh /bench/scripts/rs-up.sh
```

`control-up.sh` sets up the VM's packages, networks, headscale and DERP server, and turns forwarding on for the
exit node's namespace as a container runtime does. Then `client-up.sh`, approve the routes with
`headscale nodes approve-routes`, and `tailscale set --exit-node=100.64.0.1` in the client namespace.

`bench/compare.sh` compares exit nodes: Go's and taillightd builds in turn, round after round, each pinned to the
same cores, with one client and with four, uploading, downloading and both. For each case `verdict.py` says
whether a build is behind Go, or behind the accepted numbers in `bench/baseline.yaml`, by more than the rounds'
spread: in speed, ping (median, p99, lost), CPU per GB, packets dropped and TCP's resends. Every change to the
packet path has to pass it. In a VM from `container.sh` with `CPUS=8 MEMORY=8g CLIENTS=4 CLIENT_CPUS=4-7`:

```bash
NODES="go new=/bench/tl/taillightd" bench/compare.sh 3
python3 bench/verdict.py /tmp/compare.txt bench/baseline.yaml --accept new   # once it has passed
```

`bench/idle.sh` looks at ping without load, in the same turns: the first 200 pings after a start, 3,000 after a
minute of rest, the time each spends inside the exit node (tcpdump on its LAN and TUN interfaces, both ways),
its wake-ups per second, and whether the slow pings come with a period or beside the node's own checks:

```bash
NODES="go new=/bench/tl/taillightd" FAMILY=4 bench/idle.sh 3   # idle.py sums it up
```

taillightd logs what it forwarded and dropped every minute, and at once on `SIGUSR1`: its own counters and those
of its tailscale-rs device, by where the packets were lost. The bench reads them around each load. `status`
shows the device's (`Dropped`, and `dropped` in `--json`), among them `in_socket`: what the kernel dropped in a
direct UDP socket's full receive buffer, where it counts a GRO bundle of datagrams as one.

## Checks

```bash
cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test
```

`package/check-fork-tag.sh` fails while `Cargo.toml` pins an older tag of the tailscale-rs fork than its newest; GitHub runs
it for every change, so a new fork tag has to be taken up before anything else lands.

The dependencies go through `cargo deny check`, `cargo audit` and `cargo vet --locked`. `cargo vet` takes the
audits of Mozilla, Google, the Bytecode Alliance, Zcash, ISRG and Embark (`supply-chain/`); the crates none of them
audited are listed as exemptions. After a dependency update, `cargo vet` tells which crates are new; audit them with
`cargo vet certify`, or list them with `cargo vet regenerate exemptions`. zizmor checks the workflows. To report a
vulnerability, see [SECURITY.md](SECURITY.md).

As root on a throwaway Linux, `cargo test -- --ignored` also tries the rules with the real nftables and
iptables, with real packets between network namespaces, and real SSH sessions with OpenSSH's client. In a
container, `/proc/sys` has to be writable for the namespaces' forwarding.

GitHub runs `.github/workflows/check.yml` for every change, on amd64 and on arm64:

- `package/check-fork-tag.sh`: every tailscale-rs dependency on the fork's newest tag;
- `cargo fmt --check`, `shellcheck` on the packaging scripts, and the check that releases use a stable Rust;
- `cargo deny check`, `cargo audit` and `cargo vet --locked`;
- `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test`;
- the ignored tests above as root, on a host with Docker's iptables rules: nftables and both kinds of
  iptables, packets between network namespaces, SSH with OpenSSH's client;
- the packages built (`package/build.sh`), the `.deb` installed, started and removed
  (`package/test-install.sh`), and the tar archive installed and started with OpenRC on Alpine
  (`package/test-openrc.sh`);
- zizmor on the workflows.

`bench/compare.sh` needs a VM with four clients and is not part of it: run it for every change to the packet path.

To release: raise `version` in `Cargo.toml`, and push a tag such as `v0.1.0`. GitHub builds the packages
into a draft release; publish it by hand. Releases are built with a stable Rust: `package/build.sh` refuses a
nightly one, with which a dependency would pick faulty AVX-512 code (RUSTSEC-2026-0620, waived in `deny.toml` and `.cargo/audit.toml`).

## Licence

BSD-3-Clause, as Tailscale's code that parts of it are ported from.
