#!/bin/sh
# Starts the bench in a Linux VM on a Mac with Apple's `container`, and sets it up (control-up.sh).
# Publishes no ports: the VM only makes outbound connections, for its packages.
#   KERNEL  Kata Containers' vmlinux (3.32: opt/kata/share/kata-containers/vmlinux-6.18.35-197 in
#           kata-static-3.32.0-arm64.tar.zst). `container`'s own kernel has no TUN.
#   BIN     a folder with Go's tailscaled, tailscale, derper and headscale 0.29.8, built for Linux.
#           The scripts find them at /bench/bin, or in BENCH_BIN where a container has them elsewhere.
#   TL      taillightd built for Linux with `--features insecure-bench-control`.
#   CPUS, MEMORY, CLIENTS, CLIENT_CPUS: the VM's size, how many clients, and the cores that the clients
#           and iperf3 run on (compare.sh pins the exit node to the others): for compare.sh,
#           CPUS=8 MEMORY=8g CLIENTS=4 CLIENT_CPUS=4-7.
set -eu
: "${KERNEL:?} ${BIN:?} ${TL:?}"
BENCH=$(cd "$(dirname "$0")" && pwd)
NAME=${NAME:-tl-bench}
container run -d --name "$NAME" -k "$KERNEL" -c "${CPUS:-4}" -m "${MEMORY:-4g}" --cap-add ALL \
  -v "$BIN:/bench/bin" -v "$BENCH:/bench/scripts" -v "$BENCH/headscale:/bench/hs" -v "$BENCH:/bench/cfg" \
  -v "$(dirname "$TL"):/bench/tl" \
  debian:bookworm-slim sleep infinity
container exec -e CLIENTS="${CLIENTS:-1}" -e CLIENT_CPUS="${CLIENT_CPUS:-}" "$NAME" sh /bench/scripts/control-up.sh
for n in $(seq 1 "${CLIENTS:-1}"); do
  container exec -e CLIENT_CPUS="${CLIENT_CPUS:-}" "$NAME" sh /bench/scripts/client-up.sh "$n"
done
echo "taillightd: container exec $NAME sh /bench/scripts/rs-up.sh; remove with: container rm -f $NAME"
