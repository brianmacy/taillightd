# Changelog

## Unreleased (after 0.1.0)

- DNS for exit node clients follows `resolv.conf` when it changes, and doesn't wait out a dead
  first resolver for every query. `taillightd status` says when no resolver answers. (#23)
- `taillightd down` and `up` answer once control has been told of the routes, and don't wait for an
  uplink check to end; `status` asks the node's sources at once, so a slow node holds it up 2 s,
  not up to 12 s. A DNS query reads UDP answers into 4 KiB, as Go does, and asks over TCP for a
  longer one. (#25)
- UDP offload on the TUN device (Linux 6.2 and later): UDP that the kernel hands over joined,
  as QUIC sends it, is cut here, and a flow's datagrams of one size are joined for the kernel.
  The `forwarding` log line says whether the kernel offloads UDP. Up to 128 datagrams of one
  send are taken, as many as Linux allows since it raised `UDP_MAX_SEGMENTS` from 64. (#17)
- **Fixed:** a TCP packet with IPv6 extension headers no longer lets its flow's later segments,
  joined into one write, overtake it. (#17)
- SSH: port forwarding where the policy allows it (`ssh -L`, `-W` and `-R`), with sockets opened
  as the local user in a process of its own that has become the user; `-R` on loopback only. The
  client's environment variables that the rule's `acceptEnv` names are passed on, never the
  dangerous ones. Recording is still refused. (#26)
  Forwarding ends when the policy's session time is up, from when the login was allowed. While
  a `check` waits, `-R` is refused at once instead of holding up the session that shows its link.
- Changes to the ruleset come from nf_tables' own notifications over netlink, read with
  netlink-packet-netfilter; no `nft monitor` runs beside the daemon any more. (#27)
- **Changed:** only the first three `nameserver` lines of `resolv.conf` are asked, as glibc does;
  a fourth or later one used to be asked too.
