#!/bin/bash
# Ping without load, to find where the idle tail comes from. For each node of NODES (as compare.sh's), in
# turns, ROUNDS times ($1, 3 by default):
#   - the first 200 pings (20 ms apart) from the first client to the target, as soon as the node is ready;
#   - 10 s of rest with no traffic at all, counting the exit node's context switches (wake-ups per second);
#   - after 60 s of rest in all, 3,000 pings to the target, and then 1,000 to the exit node's own tailnet
#     address, with tcpdump in the exit namespace on eth-lan and on the TUN device, so that each ping's time
#     inside the exit node (from the encrypted packet in to the plain one out, both ways) is known.
# Meanwhile it notes when the exit node starts a program (forks.py) and opens a TCP connection to the
# uplink's targets (tcpdump on wan), to set them beside the slow pings. To see whether they cause them, give a
# node the same build again with a long uplink.interval_secs: name=path@settings.yaml, as in compare.sh.
# Every ping's time goes to $OUT_DIR (/tmp/idle by default), and idle.py sums them up.
set -u
HERE=$(dirname "$0")
# compare.sh's settings and helpers, without its rounds.
# shellcheck source=compare.sh
source <(sed -n '/^set -u/,/^for r in/p' "$HERE/compare.sh" | sed '$d')
ROUNDS=${1:-3}
# The first round's number, so that rounds can be run a few at a time into the same OUT_DIR.
FIRST=${FIRST:-1}
D=${OUT_DIR:-/tmp/idle}
mkdir -p "$D"
CLIENT_IP=10.99.0.3
first=$(echo "$CLIENTS" | head -1)

switches() { # pid: voluntary and involuntary context switches of all its threads
  cat /proc/"$1"/task/*/status 2> /dev/null | awk '/ctxt_switches/ {s += $2} END {print s}'
}

for r in $(seq "$FIRST" $((FIRST + ROUNDS - 1))); do
  for node in $NODES; do
    # Not n: compare.sh's helpers use it.
    who=$(name "$node"); f="$D/$who-$r"
    start "$node"
    approve "$(host "$node")"
    ip=$(ipof "$(host "$node")")
    for ns in $CLIENTS; do until cl "$ns" set --exit-node="$ip" 2> /dev/null; do sleep 0.5; done; done
    for ns in $CLIENTS; do cl "$ns" ping --until-direct -c 60 "$ip" > /dev/null 2>&1; done
    k=0; while paths "$node" | grep -q relayed && [ $k -lt 60 ]; do sleep 0.5; k=$((k + 1)); done
    if ! ready; then echo "$r $who no way out"; stop "$node"; continue; fi
    p=$(pid "$node")
    python3 "$HERE/forks.py" "$p" > "$f-forks.txt" &
    w1=$!
    ip netns exec exitns tcpdump -i wan -tt -n -l "tcp dst port 80" \
      > "$f-uplink.txt" 2> /dev/null &
    w2=$!
    sleep 0.5
    t0=$(date +%s.%N)
    ip netns exec "$first" ping -D -c 200 -i 0.02 $T > "$f-start.txt" 2>&1
    sleep 10
    s0=$(switches "$p"); sleep 10; s1=$(switches "$p")
    echo "$(( (s1 - s0) / 10 ))" > "$f-wakeups.txt"
    # The rest of the 60 s since the start pings ended.
    sleep "$(echo "60 - ($(date +%s.%N) - $t0) + 4" | bc)"
    tun=$(tun "$node")
    ip netns exec exitns tcpdump -i eth-lan -tt -n -l "udp and host $CLIENT_IP" > "$f-lan.txt" 2> /dev/null &
    d1=$!
    ip netns exec exitns tcpdump -i "$tun" -tt -n -l icmp > "$f-tun.txt" 2> /dev/null &
    d2=$!
    sleep 1
    ip netns exec "$first" ping -D -c 3000 -i 0.02 $T > "$f-rest.txt" 2>&1
    ip netns exec "$first" ping -D -c 1000 -i 0.02 "$ip" > "$f-self.txt" 2>&1
    sleep 1
    kill "$d1" "$d2" "$w1" "$w2"; wait "$d1" "$d2" "$w1" "$w2" 2> /dev/null
    echo "$r $who done: wake-ups per second idle $(cat "$f-wakeups.txt")"
    stop "$node"
  done
done
for ns in $CLIENTS; do cl "$ns" set --exit-node= > /dev/null; done
if [ "${FAMILY:-}" = 4 ]; then
  mount -o remount,rw /proc/sys
  for ns in exitns $CLIENTS; do ip netns exec "$ns" sysctl -qw net.ipv6.conf.eth-lan.disable_ipv6=0; done
  mount -o remount,ro /proc/sys
fi
python3 "$HERE/idle.py" "$D"
