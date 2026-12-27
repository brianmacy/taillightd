#!/bin/sh
# Go's tailscaled as a client, in the client namespace; with N, the Nth client (namespace clientN).
N=${1:-1}
if [ "$N" = 1 ]; then NS=client; else NS=client$N; fi
mkdir -p /var/lib/ts-$NS
ip netns exec $NS ${CLIENT_CPUS:+taskset -c $CLIENT_CPUS} ${BENCH_BIN:-/bench/bin}/tailscaled --state=/var/lib/ts-$NS/state \
  --socket=/run/ts-$NS.sock --tun=tailscale0 --port=41641 --statedir=/var/lib/ts-$NS > /var/log/ts-$NS.log 2>&1 &
sleep 2
ip netns exec $NS ${BENCH_BIN:-/bench/bin}/tailscale --socket=/run/ts-$NS.sock up --login-server=http://10.99.0.1:8080 \
  --authkey="$(cat /root/authkey)" --hostname=$NS --accept-dns=false --accept-routes=false
