#!/bin/sh
# taillightd as the exit node, in the exit namespace, with bench/taillightd.yaml. TL_BIN: which taillightd.
# TL_FORK: the tailscale-rs fork version it must be built with (such as 0.8.0+brianmacy.33); a binary
# built with another one is refused, so that no result is put down to the wrong fork. EXIT_CPUS: the
# cores it may use (taskset), as for Go's in go-exit-up.sh.
set -e
BIN=${TL_BIN:-/bench/tl/taillightd}
FORK=$(LC_ALL=C grep -a -o -m1 '0\.8\.0+brianmacy\.[0-9]*' "$BIN" | head -1)
if [ -n "${TL_FORK:-}" ] && [ "$FORK" != "$TL_FORK" ]; then
  echo "$BIN is built with tailscale-rs ${FORK:-unknown}, not $TL_FORK" >&2
  exit 1
fi
mkdir -p /var/lib/taillightd
ip netns exec exitns ${EXIT_CPUS:+taskset -c $EXIT_CPUS} env RUST_LOG=${TL_LOG:-info} "$BIN" run ${TL_CFG:-/bench/cfg/taillightd.yaml} \
  >> /var/log/taillightd.log 2>&1 &
echo "taillightd started with tailscale-rs ${FORK:-unknown}; log in /var/log/taillightd.log"
