# Changelog

## Unreleased (after 0.1.0)

- DNS for exit node clients follows `resolv.conf` when it changes, and doesn't wait out a dead
  first resolver for every query. `taillightd status` says when no resolver answers. (#23)
- **Changed:** only the first three `nameserver` lines of `resolv.conf` are asked, as glibc does;
  a fourth or later one used to be asked too.
