#!/bin/bash
# Inside the bench VM (container.sh with CPUS=8 CLIENTS=4 CLIENT_CPUS=4-7): Go's tailscaled and
# taillightd builds as the exit node, in turn, round after round, each pinned to the same cores.
# Then verdict.py says for each case whether a build is behind Go or behind its accepted numbers.
#
#   compare.sh ROUNDS [OUT]
#   NODES      "go name=/path/to/taillightd[@settings.yaml] ..." (go is Go's tailscaled; default: go only)
#   CASES      which loads: 1c-up 1c-down 1c-both 4c-up 4c-down 4c-both (default: all)
#   EXIT_CPUS  the exit node's cores (default 0-3); clients and iperf3 run on CLIENT_CPUS
#   BASELINE   the accepted numbers (default bench/baseline.yaml); CHECK: the build to judge
#   RATE       a cap on each client's iperf3 stream, such as 2.5G (default none)
#   FAMILY     4: the LAN carries IPv4 only, so that every build's clients reach it the same way
#   IDLE_REST  seconds of rest before the idle pings, so that they don't measure the start (default 60)
#   IDLE_PINGS how many idle pings, 20 ms apart (default 1000)
#
# Each run prints one line per case: throughput, retransmits, ping under the load, the exit
# node's CPU seconds per GB, and packets dropped on the exit node and the clients. drops_exit counts
# the exit namespace's UDP errors (a full receive buffer once, also apart as drops_kernel) and
# interface drops and, for a taillightd that reports on SIGUSR1,
# what it and its tailscale-rs device dropped (drops_tl, also apart). tl_where says where, and
# in_socket: what the device saw dropped in its direct sockets' buffers, which drops_kernel already
# counts and drops_tl leaves out. Both count a GRO bundle that the kernel dropped as one, not as the
# datagrams in it. The TCP counters of all the
# senders and receivers tell lost packets from reordered ones: reorder (SACK, timestamp and Reno
# reordering seen), dsack (retransmits the receiver already had: spurious), ofo (segments that
# arrived out of order).
set -u
ROUNDS=${1:-3}
OUT=${2:-/tmp/compare.txt}
NODES=${NODES:-go}
CASES=${CASES:-1c-up 1c-down 1c-both 4c-up 4c-down 4c-both}
export EXIT_CPUS=${EXIT_CPUS:-0-3}
HERE=$(cd "$(dirname "$0")" && pwd)
HS="${BENCH_BIN:-/bench/bin}/headscale -c /bench/hs/config.yaml"
X="ip netns exec exitns"
T=203.0.113.80
CLIENTS=$(ip netns list | awk '/^client/ {print $1}' | sort)
cl() { ip netns exec "$1" ${BENCH_BIN:-/bench/bin}/tailscale --socket=/run/ts-$1.sock "${@:2}"; }

ipof() {
  $HS nodes list -o json | python3 -c "import json,sys; print(*[n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']==sys.argv[1]])" "$1"
}
binary() { b=${1#*=}; echo "${b%@*}"; }
# A node's settings, after an @ (name=path@settings.yaml), or the bench's.
settings() { case $1 in *@*) echo "${1#*@}" ;; *) echo /bench/cfg/taillightd.yaml ;; esac; }
# This headscale's policy approves nothing by itself: approve the exit node's routes once it offers them.
approve() { # hostname
  n=0
  until id=$($HS nodes list -o json | python3 -c "
import json, sys
for n in json.load(sys.stdin):
    if n['given_name'] == sys.argv[1] and '0.0.0.0/0' in (n.get('available_routes') or []):
        print(n['id'])" "$1") && [ -n "$id" ]; do
    n=$((n + 1)); [ $n -gt 60 ] && return 1; sleep 0.5
  done
  $HS nodes approve-routes -i "$id" -r 0.0.0.0/0,::/0 > /dev/null
}
# A node whose program doesn't start ends the run: its rounds would measure nothing.
start() { # node
  case $1 in
    go) sh "$HERE/go-exit-up.sh" > /dev/null 2>&1 ;;
    *) TL_BIN=$(binary "$1") TL_CFG=$(settings "$1") sh "$HERE/rs-up.sh" > /dev/null ;;
  esac || { echo "$(name "$1") did not start" >&2; exit 1; }
  # Until its exec has finished, pgrep doesn't find it by name.
  for _ in $(seq 50); do [ -n "$(pid "$1")" ] && break; sleep 0.1; done
  [ -n "$(pid "$1")" ] || { echo "$(name "$1") is not running after its start" >&2; exit 1; }
}
name() { echo "${1%%=*}"; }
host() { case $1 in go) echo exit-go ;; *) echo exit-rs ;; esac; }
tun() { case $1 in go) echo tailscale0 ;; *) echo taillight0 ;; esac; }
# Zombies of earlier runs share the name: only a live one counts.
pid() {
  case $1 in
    go) for p in $(pgrep -x tailscaled); do grep -q ts-exit.sock /proc/$p/cmdline && echo $p; done | head -1 ;;
    *) for p in $(pgrep -x taillightd); do grep -q "^State:.*Z" /proc/$p/status || echo $p; done | head -1 ;;
  esac
}
stop() {
  case $1 in go) sh "$HERE/stop.sh" go-exit ;; *) sh "$HERE/stop.sh" rs ;; esac
  n=0; while [ -n "$(pid "$1")" ] && [ $n -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
}
ticks() { awk '{print $14 + $15}' /proc/$1/stat; }
# UDP errors in a namespace, and the drops of its interfaces.
# UDP over IPv4 and IPv6: InErrors (which counts RcvbufErrors too) and SndbufErrors.
drops() {
  ip netns exec "$1" sh -c 'cat /proc/net/snmp /proc/net/snmp6' | awk '
    /^Udp: [0-9]/ {s += $4 + $7}
    $1 == "Udp6InErrors" || $1 == "Udp6SndbufErrors" {s += $2}
    END {print s}' |
    awk -v d="$(ip netns exec "$1" sh -c 'cat /sys/class/net/*/statistics/rx_dropped /sys/class/net/*/statistics/tx_dropped' | paste -sd+ | bc)" '{print $1 + d}'
}
# What the kernel dropped because a UDP socket's receive buffer was full, IPv4 and IPv6: where
# packets wait when the exit node can't keep up.
rcvbuf() {
  ip netns exec "$1" sh -c 'cat /proc/net/snmp /proc/net/snmp6' | awk '
    /^Udp: [0-9]/ {s += $6}
    $1 == "Udp6RcvbufErrors" {s += $2}
    END {print s}'
}
alldrops() { s=0; for ns in $CLIENTS; do s=$((s + $(drops "$ns"))); done; echo $s; }
# The TCP counters of every namespace with an end of the loads in it.
tcpstats() {
  for ns in $CLIENTS inet; do ip netns exec "$ns" cat /proc/net/netstat; done | python3 -c "
import sys
lines, sums = sys.stdin.read().split(chr(10)), {}
for names, values in zip(lines[0::2], lines[1::2]):
    if names.startswith('TcpExt:'):
        for k, v in zip(names.split()[1:], values.split()[1:]):
            sums[k] = sums.get(k, 0) + int(v)
print(sums['TCPSACKReorder'] + sums['TCPTSReorder'] + sums['TCPRenoReorder'], sums['TCPDSACKRecv'], sums['TCPOFOQueue'])
"
}
# What taillightd and its device dropped, from the report it logs on SIGUSR1; nothing for a build
# without it, which SIGUSR1 would end.
tlstats() { # node
  case $1 in go) echo 0 0 0 0 0 0 0 0; return ;; esac
  LC_ALL=C grep -q 'listening for SIGUSR1' "$(binary "$1")" || { echo 0 0 0 0 0 0 0 0; return; }
  kill -USR1 "$(pid "$1")"; sleep 0.5
  grep 'taillightd: packets ' /var/log/taillightd.log | tail -1 | sed 's/\x1b\[[0-9;]*m//g' | python3 -c "
import re, sys
line = sys.stdin.read()
print(*(sum(int(n) for n in re.findall(r'\b' + k + r'=(\d+)', line))
        for k in ('to_underlay', 'to_overlay', 'from_underlay', 'without_session', 'refused', 'dropped', 'queue_full',
                  'in_socket')))
"
}
ping_stats() { # file [count sent, 200 by default]
  python3 - "$1" "${2:-200}" <<'PY'
import re, sys
r = sorted(float(x) for x in re.findall(r'time=([\d.]+)', open(sys.argv[1]).read()))
sent = int(sys.argv[2])
print(f"{r[len(r)//2]:.2f} {r[min(len(r)-1, int(len(r)*0.99))]:.2f} {sent-len(r)}" if r else f"- - {sent}")
PY
}
ready() {
  for ns in $CLIENTS; do
    n=0; until ip netns exec "$ns" ping -c1 -W1 $T > /dev/null 2>&1; do
      n=$((n + 1)); [ $n -gt 80 ] && return 1; sleep 0.5
    done
  done
}

# Which way each client reaches the exit node: an address (direct) or DERP.
paths() { # node
  for ns in $CLIENTS; do
    cl "$ns" status --json | python3 -c "
import json, sys
s = json.load(sys.stdin)
p = [p for p in s.get('Peer', {}).values() if p.get('HostName') == sys.argv[1]]
print(sys.argv[2], 'direct ' + p[0]['CurAddr'] if p and p[0].get('CurAddr') else 'relayed (' + (p[0].get('Relay', '?') if p else 'no peer') + ')')
" "$(host "$1")" "$ns"
  done | paste -sd' '
}
# What the exit node's TUN device offloads, and whether its UDP socket batches (GSO, GRO), seen in
# a second of its system calls under load.
offloads() { # node
  p=$(pid "$1")
  feats=$($X ethtool -k "$(tun "$1")" 2>/dev/null | awk -F': ' '{sub(/^[ \t]+/, "")} /^(tx-tcp-segmentation|tx-tcp6-segmentation|tx-udp-segmentation|generic-receive-offload|rx-udp-gro-forwarding):/ {printf "%s=%s ", $1, $2}')
  ip netns exec client iperf3 -c $T -p 5201 -t 3 --bidir > /dev/null 2>&1 &
  sleep 1
  timeout -s INT 1 strace -f -qq -e trace=sendmsg,sendmmsg,recvmsg,recvmmsg,setsockopt -p "$p" -o /tmp/sys.txt > /dev/null 2>&1
  wait
  # strace names these cmsg types only by number: 0x67 is UDP_SEGMENT, 0x68 UDP_GRO.
  gso=$(grep -cE 'UDP_SEGMENT|SOL_UDP, cmsg_type=0x67' /tmp/sys.txt); gro=$(grep -cE 'UDP_GRO|SOL_UDP, cmsg_type=0x68' /tmp/sys.txt)
  echo "${feats}udp-gso-calls=$gso udp-gro-calls=$gro"
}

run_case() { # round node case
  local r=$1 node=$2 c=$3 n flag p t0 t1 e0 e1 d0 d1 l0 l1 tcp0 tcp1 k0 k1
  n=${c%%c-*}; case ${c#*-} in up) flag= ;; down) flag=-R ;; both) flag=--bidir ;; esac
  p=$(pid "$node")
  l0=$(tlstats "$node"); tcp0=$(tcpstats)
  t0=$(ticks "$p"); e0=$(drops exitns); d0=$(alldrops); k0=$(rcvbuf exitns)
  i=0
  for ns in $(echo "$CLIENTS" | head -"$n"); do
    i=$((i + 1))
    ip netns exec "$ns" iperf3 -c $T -p $((5200 + i)) -t 6 -O 1 $flag ${RATE:+-b $RATE} -J > /tmp/ip-$i.json 2> /dev/null &
  done
  sleep 1.5
  ip netns exec client ping -c 200 -i 0.02 $T > /tmp/ping 2>&1
  wait
  t1=$(ticks "$p"); e1=$(drops exitns); d1=$(alldrops); k1=$(rcvbuf exitns)
  l1=$(tlstats "$node"); tcp1=$(tcpstats)
  python3 - "$r" "$(name "$node")" "$c" "$((t1 - t0))" "$((e1 - e0))" "$((d1 - d0))" "$(ping_stats /tmp/ping)" "$n" "$l0" "$l1" "$tcp0" "$tcp1" "$((k1 - k0))" <<'PY'
import json, sys
r, node, case, ticks, edrop, cdrop, ping, n, l0, l1, tcp0, tcp1, kdrop = sys.argv[1:]
kinds = ('to_underlay', 'to_overlay', 'from_underlay', 'without_session', 'refused', 'offload', 'queue_full', 'in_socket')
tl = [int(b) - int(a) for a, b in zip(l0.split(), l1.split())]
# in_socket is the device's count of the receive buffer's drops, which drops_kernel has already: shown, not added.
tdrop = sum(tl[:-1])
where = ','.join(f'{k}:{v}' for k, v in zip(kinds, tl) if v) or '-'

reorder, dsack, ofo = (int(b) - int(a) for a, b in zip(tcp0.split(), tcp1.split()))
gbps = byts = retr = 0
for i in range(1, int(n) + 1):
    end = json.load(open(f'/tmp/ip-{i}.json')).get('end', {})
    for k in ('sum_received', 'sum_received_bidir_reverse'):
        if k in end:
            gbps += end[k]['bits_per_second'] / 1e9
            byts += end[k]['bytes']
    for k in ('sum_sent', 'sum_sent_bidir_reverse'):
        retr += end.get(k, {}).get('retransmits', 0)
p50, p99, lost = ping.split()
cpu = int(ticks) / 100 / (byts / 1e9) if byts else 0
print(f"{r} {node} {case} gbps={gbps:.2f} retr={retr} ping_p50={p50} ping_p99={p99} ping_lost={lost} "
      f"cpu_s_per_gb={cpu:.3f} drops_exit={int(edrop) + int(tdrop)} drops_tl={tdrop} drops_kernel={kdrop} drops_clients={cdrop} "
      f"reorder={reorder} dsack={dsack} ofo={ofo} tl_where={where}")
PY
}

if [ "${FAMILY:-}" = 4 ]; then
  mount -o remount,rw /proc/sys
  for ns in exitns $CLIENTS; do ip netns exec "$ns" sysctl -qw net.ipv6.conf.eth-lan.disable_ipv6=1; done
  mount -o remount,ro /proc/sys
fi
: > "$OUT"
for r in $(seq 1 "$ROUNDS"); do
  for node in $NODES; do
    start "$node"
    approve "$(host "$node")"
    ip=$(ipof "$(host "$node")")
    for ns in $CLIENTS; do until cl "$ns" set --exit-node="$ip" 2> /dev/null; do sleep 0.5; done; done
    # Measure only once every client reaches the exit node directly, not through DERP.
    for ns in $CLIENTS; do cl "$ns" ping --until-direct -c 60 "$ip" > /dev/null 2>&1; done
    n=0; while paths "$node" | grep -q relayed && [ $n -lt 60 ]; do
      # Traffic from each client, as a path may still be on its way up.
      for ns in $CLIENTS; do ip netns exec "$ns" ping -c 5 -i 0.05 -W1 $T > /dev/null 2>&1; done; sleep 0.5; n=$((n + 1)); done
    if ! ready; then echo "$r $(name "$node") no way out" | tee -a "$OUT"; stop "$node"; continue; fi
    # Idle: after a rest, as the first seconds after a start are another thing (ADR 0001, eighth pass).
    sleep "${IDLE_REST:-60}"
    ip netns exec client ping -c "${IDLE_PINGS:-1000}" -i 0.02 $T > /tmp/ping 2>&1
    read -r p50 p99 lost <<< "$(ping_stats /tmp/ping "${IDLE_PINGS:-1000}")"
    echo "$r $(name "$node") idle ping_p50=$p50 ping_p99=$p99 ping_lost=$lost" | tee -a "$OUT"
    [ "$r" = 1 ] && echo "# $(name "$node") offloads: $(offloads "$node")" | tee -a "$OUT"
    for c in $CASES; do
      run_case "$r" "$node" "$c" | tee -a "$OUT"
      # Go's clients go direct only once traffic flows: their paths after the first load.
      if [ "$r" = 1 ] && [ "$c" = "${CASES%% *}" ]; then
        echo "# $(name "$node") paths: $(paths "$node")" | tee -a "$OUT"
      fi
    done
    stop "$node"
  done
done
for ns in $CLIENTS; do cl "$ns" set --exit-node= > /dev/null; done
if [ "${FAMILY:-}" = 4 ]; then
  mount -o remount,rw /proc/sys
  for ns in exitns $CLIENTS; do ip netns exec "$ns" sysctl -qw net.ipv6.conf.eth-lan.disable_ipv6=0; done
  mount -o remount,ro /proc/sys
fi
python3 "$HERE/verdict.py" "$OUT" "${BASELINE:-$HERE/baseline.yaml}" ${CHECK:+--check "$CHECK"}
