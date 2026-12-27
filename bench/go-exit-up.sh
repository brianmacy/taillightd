#!/bin/sh
# Go's tailscaled as the exit node, in the exit namespace, for comparison. EXIT_CPUS: the cores it may
# use (taskset).
mkdir -p /var/lib/ts-exit
ip netns exec exitns ${EXIT_CPUS:+taskset -c $EXIT_CPUS} ${BENCH_BIN:-/bench/bin}/tailscaled --state=/var/lib/ts-exit/state \
  --socket=/run/ts-exit.sock --tun=tailscale0 --port=41642 --statedir=/var/lib/ts-exit > /var/log/ts-exit.log 2>&1 &
sleep 2
ip netns exec exitns ${BENCH_BIN:-/bench/bin}/tailscale --socket=/run/ts-exit.sock up --login-server=http://10.99.0.1:8080 \
  --authkey="$(cat /root/authkey)" --hostname=exit-go --accept-dns=false --advertise-exit-node
