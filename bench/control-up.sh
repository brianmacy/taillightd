#!/bin/sh
# Inside the bench's Linux: packages, the networks (topo.sh), the "internet" at 203.0.113.80, a private
# headscale on 10.99.0.1:8080, Go's derper on 10.99.0.1:8443 with a self-signed certificate, and an
# auth key in /root/authkey.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 nftables iptables iperf3 iputils-ping python3 curl openssl procps kmod \
  ethtool strace util-linux bc linux-perf tcpdump > /dev/null
sh /bench/scripts/topo.sh
# The exit node's namespace forwards, as a container runtime's --sysctl sets it. /proc/sys stays
# read-only otherwise, as in a container, so taillightd does not turn it on itself.
mount -o remount,rw /proc/sys
ip netns exec exitns sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
mount -o remount,ro /proc/sys
ip -n inet addr add 203.0.113.80/32 dev lo
ip -n inet addr add 2001:db8:80::80/128 dev lo nodad
ip -n inet route add 2001:db8:18::/64 dev eth0 2>/dev/null || true
# One iperf3 server per client: 5201, 5202, ...
for n in $(seq 1 "${CLIENTS:-1}"); do ip netns exec inet ${CLIENT_CPUS:+taskset -c $CLIENT_CPUS} iperf3 -s -D -p $((5200 + n)); done
# What the exit node's uplink check opens.
ip netns exec inet python3 -m http.server 80 --bind :: > /dev/null 2>&1 &

mkdir -p /var/lib/derper /var/lib/headscale /var/run/headscale
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=10.99.0.1 \
  -addext subjectAltName=IP:10.99.0.1 \
  -keyout /var/lib/derper/10.99.0.1.key -out /var/lib/derper/10.99.0.1.crt 2> /dev/null
${BENCH_BIN:-/bench/bin}/derper --hostname=10.99.0.1 --certmode=manual --certdir=/var/lib/derper --a=10.99.0.1:8443 \
  --stun-port=3479 --http-port=-1 > /var/log/derper.log 2>&1 &
${BENCH_BIN:-/bench/bin}/headscale serve -c /bench/hs/config.yaml > /var/log/headscale.log 2>&1 &
HS="${BENCH_BIN:-/bench/bin}/headscale -c /bench/hs/config.yaml"
until $HS users list > /dev/null 2>&1; do sleep 0.5; done
$HS users create bench > /dev/null
ID=$($HS users list -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
$HS preauthkeys create --user "$ID" --reusable --expiration 24h > /root/authkey
chmod 600 /root/authkey
echo "control ready"
