#!/bin/sh
# A call-like flow for 45 s; the exit node's uplink goes away at 5 s for 10 s. The gap it leaves
# is the outage plus how long the exit node takes to carry the flow again.
C="ip netns exec client"
$C python3 /bench/scripts/udpgap.py send 203.0.113.80 5005 45 > /tmp/uplink.txt &
sleep 5
ip -n exitns link set wan down
sleep 10
ip -n exitns link set wan up
# Linux drops IPv6 addresses and the routes when the link goes down.
ip -n exitns addr replace 2001:db8:18::2/64 dev wan nodad
ip -n exitns route replace default via 198.18.0.1
ip -n exitns -6 route replace default via 2001:db8:18::1
wait %1 2>/dev/null
cat /tmp/uplink.txt
