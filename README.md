# taillightd

A Tailscale exit node built on [tailscale-rs](https://github.com/tailscale/tailscale-rs)
(the brianmacy fork), so that exit-node traffic does not go through Go's `tailscaled`.
Linux only for now. Design and measurements: [ADR 0001](docs/adr/0001-exit-node.md).

It signs a node into the tailnet that offers `0.0.0.0/0` and `::/0`, takes the clients' packets
out of the tailnet into a TUN device, and lets the kernel forward and NAT them, as Go's
`tailscaled` does on Linux.

## Status

Forwards IPv4 and IPv6 for clients, measured against Go's exit node in a private bench. It
offers the exit routes only while it can forward and reach the internet, and withdraws them
when its uplink fails, so that clients choose another exit node. It answers Go clients' DNS
through the peer API, as Go's exit nodes do. Post-quantum only: built without
`classical-fallback`, checked at compile time, so upstream clients older than 1.106, or with
hybrid handshakes turned off by policy, can't connect. Before real use, see the gaps in the
ADR.

## Build

```bash
cargo build --release
```

The prototype builds against `../tsr-exit-fork` (branch `exit-next-19`: fork `.19` with the
change sets `advertise-routes`, `runtime-routes`, ts-app's `peerapi-taildrop`, `peerapi-dns`,
`exit-dns-filter`, ts-app's `packet-overlay` and `unknown-session-handshake`). The feature
`insecure-bench-control` is only for the bench's plain-HTTP headscale.

## Install (Linux, systemd)

```bash
sudo install -m 755 target/release/taillightd /usr/local/bin/
sudo install -D -m 644 config/taillightd.example.yaml /etc/taillightd/taillightd.yaml
sudo install -m 644 dist/99-taillightd.conf /etc/sysctl.d/
sudo install -m 644 dist/taillightd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now taillightd
```

Edit `/etc/taillightd/taillightd.yaml` first, and put an auth key in the file it names, or
open the sign-in link from `journalctl -u taillightd`. Then approve the exit node in the
admin console (or with an `autoApprovers` rule).

## Bench

`bench/` sets up a Linux VM with three network namespaces, a private headscale and DERP
server, Go's `tailscaled` as the client, and either taillightd or Go's `tailscaled` as the
exit node: `topo.sh`, `client-up.sh`, `go-exit-up.sh`, `measure.sh`, `restart-gap.sh`,
`uplink-failover.sh` (withdrawal and re-offer times) and `dns-check.sh` (Go clients' DNS
through the peer API, with `dnsserver.py` as the "internet's" name server).

## Checks

```bash
cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test
```

As root on Linux, `cargo test -- --ignored` also loads the nftables ruleset into the kernel.
