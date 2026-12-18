#!/bin/sh
# Go's tailscaled as the client, in the client namespace.
mkdir -p /var/lib/ts-client
ip netns exec client /bench/bin/tailscaled --state=/var/lib/ts-client/state \
  --socket=/run/ts-client.sock --tun=tailscale0 --port=41641 --statedir=/var/lib/ts-client > /var/log/ts-client.log 2>&1 &
sleep 2
ip netns exec client /bench/bin/tailscale --socket=/run/ts-client.sock up --login-server=http://10.99.0.1:8080 \
  --authkey="$(cat /root/authkey)" --hostname=client --accept-dns=false --accept-routes=false
