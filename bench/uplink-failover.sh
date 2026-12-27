#!/bin/sh
# Cut the exit node's uplink for 15 s, and time how long until the client sees the exit routes
# withdrawn, then offered again. Needs exit-rs running with bench/taillightd.yaml.
ip netns exec inet python3 -m http.server 80 --bind :: > /dev/null 2>&1 &
# Prints how many seconds pass until the client's netmap says exit-rs offers ($1 = 1) or not (0).
until_offered() {
  ip netns exec client python3 - "$1" <<'PY'
import json, os, subprocess, sys, time
want, start = sys.argv[1] == "1", time.monotonic()
while True:
    cli = os.environ.get("BENCH_BIN", "/bench/bin") + "/tailscale"
    out = subprocess.run([cli, "--socket=/run/ts-client.sock", "status", "--json"],
                         capture_output=True, text=True).stdout
    peers = json.loads(out)["Peer"].values()
    if any(p.get("ExitNodeOption") for p in peers if p["HostName"] == "exit-rs") == want:
        print(f"{time.monotonic() - start:.1f}")
        break
    time.sleep(0.25)
PY
}
sleep 12
echo "offered: $(until_offered 1) s"
ip -n exitns link set wan down; echo "uplink cut"
echo "withdrawn after $(until_offered 0) s"
sleep 15
ip -n exitns link set wan up
# Linux drops IPv6 addresses when the link goes down.
ip -n exitns addr replace 2001:db8:18::2/64 dev wan nodad
ip -n exitns route replace default via 198.18.0.1
ip -n exitns -6 route replace default via 2001:db8:18::1; echo "uplink back"
echo "offered again after $(until_offered 1) s"
kill %1
