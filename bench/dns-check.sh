#!/bin/sh
# DNS through the exit node's peer API, as Go clients use it: once over DoH by hand, then with
# the Go client's own resolver. Needs the client using exit-rs as its exit node.
C="ip netns exec client"; TS="$C ${BENCH_BIN:-/bench/bin}/tailscale --socket=/run/ts-client.sock"
ip -n inet addr add 203.0.113.53/32 dev lo 2>/dev/null
ip netns exec inet python3 /bench/scripts/dnsserver.py 203.0.113.53 &
mkdir -p /etc/netns/exitns /etc/netns/client
echo "nameserver 203.0.113.53" > /etc/netns/exitns/resolv.conf
echo "nameserver 127.0.0.1" > /etc/netns/client/resolv.conf
EXIT=$($TS status --json | python3 -c 'import json,sys
for p in json.load(sys.stdin)["Peer"].values():
    if p["HostName"] == "exit-rs": print(p["TailscaleIPs"][0])')
Q=$(python3 -c 'import base64; q = bytes.fromhex("123401000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"; print(base64.urlsafe_b64encode(q).decode().rstrip("="))')
echo "== DoH GET to $EXIT"
$C curl -sS -o /tmp/doh.bin -w "%{http_code} %{content_type}\n" "http://$EXIT:5252/dns-query?dns=$Q"
python3 -c 'import sys; a = open("/tmp/doh.bin","rb").read(); print("answer", ".".join(map(str, a[-4:])))'
echo "== the Go client's resolver"
$TS set --accept-dns=true
sleep 2
$TS dns query example.com A 2>&1 | head -8
$TS set --accept-dns=false
kill %1
