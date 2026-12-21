#!/bin/sh
# taillightd as the exit node, in the exit namespace, with bench/taillightd.yaml. TL_BIN: which taillightd.
mkdir -p /var/lib/taillightd
ip netns exec exitns env RUST_LOG=${TL_LOG:-info} ${TL_BIN:-/bench/tl/taillightd} run ${TL_CFG:-/bench/cfg/taillightd.yaml} \
  >> /var/log/taillightd.log 2>&1 &
echo "taillightd started; log in /var/log/taillightd.log"
