#!/bin/sh
# The bench's networks: a LAN bridge (control at 10.99.0.1, exit node .2, client .3) and the
# "internet" (198.18.0.1, behind the exit node only).
set -e
ip link add lan0 type bridge; ip addr add 10.99.0.1/24 dev lan0; ip link set lan0 up
for pair in "exitns 2" "client 3"; do
  set -- $pair
  ip netns add $1
  ip link add $1-l type veth peer name eth-lan netns $1
  ip link set $1-l master lan0 up
  ip -n $1 addr add 10.99.0.$2/24 dev eth-lan
  ip -n $1 link set eth-lan up
  ip -n $1 link set lo up
done
ip netns add inet
ip link add wan type veth peer name eth0 netns inet
ip link set wan netns exitns
ip -n exitns addr add 198.18.0.2/24 dev wan
ip -n exitns link set wan up
ip -n inet addr add 198.18.0.1/24 dev eth0
ip -n inet addr add 2001:db8:18::1/64 dev eth0 nodad
ip -n exitns addr add 2001:db8:18::2/64 dev wan nodad
ip -n inet link set eth0 up
ip -n inet link set lo up
ip -n exitns route add default via 198.18.0.1
ip -n exitns -6 route add default via 2001:db8:18::1
ip -n client route add default via 10.99.0.1
mkdir -p /dev/net; [ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200
echo topology ready
