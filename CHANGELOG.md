# Changelog

## Unreleased (after 0.1.0)

- DNS for exit node clients follows `resolv.conf` when it changes, and doesn't wait out a dead
  first resolver for every query. `taillightd status` says when no resolver answers. (#23)
- `taillightd down` and `up` answer once control has been told of the routes, and don't wait for an
  uplink check to end; `status` asks the node's sources at once, so a slow node holds it up 2 s,
  not up to 12 s. A DNS query reads UDP answers into 4 KiB, as Go does, and asks over TCP for a
  longer one. (#25)
- Changes to the ruleset come from nf_tables' own notifications over netlink, read with
  netlink-packet-netfilter; no `nft monitor` runs beside the daemon any more. (#27)
- **Changed:** only the first three `nameserver` lines of `resolv.conf` are asked, as glibc does;
  a fourth or later one used to be asked too.
