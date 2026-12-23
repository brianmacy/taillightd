#!/bin/sh
# A call-like flow for 40 s while the direct path between client and exit node flaps: from 5 s on,
# the client's UDP to and from the exit node's port is dropped for 3 s, then let through for 4 s,
# five times. Packets then have to go through DERP until the direct path is found again. $1: the
# exit node's WireGuard port (41641 for taillightd, 41642 for Go's).
PORT=${1:?the exit node\'s port}
C="ip netns exec client"
$C python3 /bench/scripts/udpgap.py send 203.0.113.80 5005 40 > /tmp/flap.txt &
$C nft add table inet flap
$C nft add chain inet flap out '{ type filter hook output priority 0; }'
$C nft add chain inet flap in '{ type filter hook input priority 0; }'
sleep 5
for _ in 1 2 3 4 5; do
  $C nft add rule inet flap out ip daddr 10.99.0.2 udp dport "$PORT" drop
  $C nft add rule inet flap in ip saddr 10.99.0.2 udp sport "$PORT" drop
  sleep 3
  $C nft flush chain inet flap out
  $C nft flush chain inet flap in
  sleep 4
done
wait %1 2>/dev/null
$C nft delete table inet flap
cat /tmp/flap.txt
