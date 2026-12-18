#!/bin/sh
# Throughput and latency from the client, through whichever exit node it uses, to the "internet".
C="ip netns exec client"
T=203.0.113.80
echo "== ping idle (200 x 20 ms)"; $C ping -q -c 200 -i 0.02 $T | tail -2
for P in 1 4; do
  echo "== tcp upload, $P stream(s)"; $C iperf3 -c $T -t 10 -P $P -f m | grep -E "SUM.*receiver|^\[  5\].*receiver" | tail -1
  echo "== tcp download, $P stream(s)"; $C iperf3 -c $T -t 10 -P $P -R -f m | grep -E "SUM.*receiver|^\[  5\].*receiver" | tail -1
done
echo "== ping during a download (latency under load)"
$C iperf3 -c $T -t 12 -R -f m > /dev/null & sleep 1
$C ping -q -c 200 -i 0.05 $T | tail -2; wait
echo "== call-like udp flow, 15 s"; $C python3 /bench/scripts/udpgap.py send $T 5005 15
echo "== ipv6 ping"; $C ping -q -c 20 -i 0.05 2001:db8:80::80 | tail -2
echo "== tcp download over ipv6"; $C iperf3 -c 2001:db8:80::80 -t 10 -R -f m | grep receiver | tail -1
