#!/bin/bash
# Inside the bench VM (container.sh): what a client reaches through taillightd as its exit node,
# besides the internet (#28). With `firewall: own`, and with `firewall: external` on a host whose
# own rules only masquerade, as many hand-written NAT gateways do: the cloud metadata service's
# address (on the exit node's loopback), the exit node's own address on its uplink, and a neighbour
# on that network. The internet must answer, the others must not.
#
#   reach-check.sh TAILLIGHTD [SETTINGS]
#   BENCH_BIN  where headscale and Go's tailscale CLI are (default /bench/bin). Without headscale's,
#              the exit node's routes must have been approved before.
#
# Prints a line per mode and target, and ends with "reach-check ok" or exits 1.
set -u
BIN=$1
CFG=${2:-/bench/cfg/taillightd.yaml}
B=${BENCH_BIN:-/bench/bin}
HS="$B/headscale -c /bench/hs/config.yaml"
X="ip netns exec exitns"
cl() { ip netns exec client "$B/tailscale" --socket=/run/ts-client.sock "$@"; }
approve() {
  [ -x "$B/headscale" ] || return 0
  n=0
  until id=$($HS nodes list -o json | python3 -c "
import json, sys
for n in json.load(sys.stdin):
    if n['given_name'] == 'exit-rs' and '0.0.0.0/0' in (n.get('available_routes') or []):
        print(n['id'])") && [ -n "$id" ]; do
    n=$((n + 1)); [ $n -gt 60 ] && return 1; sleep 0.5
  done
  $HS nodes approve-routes -i "$id" -r 0.0.0.0/0,::/0 > /dev/null
}
# Zombies of earlier runs share the name: only a live one counts.
alive() { for p in $(pgrep -x taillightd); do grep -q "^State:.*Z" /proc/"$p"/status 2> /dev/null || echo "$p"; done | head -1; }
stop() {
  pkill -TERM -x taillightd
  n=0; while [ -n "$(alive)" ] && [ $n -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
}

# What a client could reach that it must not: each a web server.
mount -o remount,rw /proc/sys
$X ip addr add 169.254.169.254/32 dev lo 2> /dev/null
$X python3 -m http.server --bind 169.254.169.254 80 > /dev/null 2>&1 &
servers=$!
$X python3 -m http.server --bind 198.18.0.2 8081 > /dev/null 2>&1 &
servers="$servers $!"
ip netns exec inet python3 -m http.server --bind 198.18.0.1 8081 > /dev/null 2>&1 &
servers="$servers $!"
TARGETS="internet=http://203.0.113.80:80/ metadata=http://169.254.169.254/ own-uplink=http://198.18.0.2:8081/ uplink-neighbour=http://198.18.0.1:8081/"

failed=0
for mode in own external; do
  if [ $mode = external ]; then
    sed 's/^firewall: .*//' "$CFG" > /tmp/reach-external.yaml
    echo "firewall: external" >> /tmp/reach-external.yaml
    cfg=/tmp/reach-external.yaml
    # The host's own rules: forwarding and NAT, nothing else.
    $X sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    $X nft -f - <<'EOF'
table inet reach_nat {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan" masquerade
	}
}
EOF
  else
    cfg=$CFG
  fi
  mkdir -p /var/lib/taillightd
  $X env RUST_LOG=info "$BIN" run "$cfg" >> /var/log/taillightd.log 2>&1 &
  approve || { echo "$mode: the exit node offered no routes"; failed=1; stop; continue; }
  n=0; until ip=$($X "$BIN" ip -4 "$cfg" 2> /dev/null); do
    n=$((n + 1)); [ $n -gt 60 ] && break; sleep 0.5
  done
  until cl set --exit-node="$ip" 2> /dev/null; do sleep 0.5; done
  n=0; until ip netns exec client curl -s -o /dev/null -m 2 http://203.0.113.80:80/; do
    n=$((n + 1)); [ $n -gt 60 ] && break; sleep 0.5
  done
  for target in $TARGETS; do
    name=${target%%=*}; url=${target#*=}
    if ip netns exec client curl -s -o /dev/null -m 3 "$url"; then got=reached; else got=dropped; fi
    echo "$mode $name $got"
    want=dropped; [ "$name" = internet ] && want=reached
    [ "$got" = "$want" ] || failed=1
  done
  cl set --exit-node= > /dev/null
  stop
  [ $mode = external ] && $X nft delete table inet reach_nat
done

# shellcheck disable=SC2086 # one word per process
kill $servers 2> /dev/null
$X ip addr del 169.254.169.254/32 dev lo 2> /dev/null
mount -o remount,ro /proc/sys
if [ $failed = 0 ]; then echo "reach-check ok"; else exit 1; fi
