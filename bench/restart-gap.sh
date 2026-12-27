#!/bin/sh
# A call-like flow for 40 s; the exit node restarts at 5 s. $1: go or rs; TL_BIN: which taillightd;
# TL_CFG: its configuration.
C="ip netns exec client"
$C python3 /bench/scripts/udpgap.py send 203.0.113.80 5005 40 > /tmp/gap.txt &
sleep 5
if [ "$1" = go ]; then
  /bench/scripts/stop.sh go-exit; sleep 0.5
  ip netns exec exitns ${BENCH_BIN:-/bench/bin}/tailscaled --state=/var/lib/ts-exit/state \
    --socket=/run/ts-exit.sock --tun=tailscale0 --port=41642 --statedir=/var/lib/ts-exit >> /var/log/ts-exit.log 2>&1 &
else
  /bench/scripts/stop.sh rs; sleep 0.5
  ip netns exec exitns env RUST_LOG=${TL_LOG:-info} ${TL_BIN:-/root/target/release/taillightd} run ${TL_CFG:-/bench/cfg/taillightd.yaml} >> /var/log/taillightd.log 2>&1 &
fi
wait %1 2>/dev/null; sleep 36; cat /tmp/gap.txt
