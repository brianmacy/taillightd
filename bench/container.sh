#!/bin/sh
# Starts the bench in a Linux VM on a Mac with Apple's `container`, and sets it up (control-up.sh).
# Publishes no ports: the VM only makes outbound connections, for its packages.
#   KERNEL  Kata Containers' vmlinux (3.32: opt/kata/share/kata-containers/vmlinux-6.18.35-197 in
#           kata-static-3.32.0-arm64.tar.zst). `container`'s own kernel has no TUN.
#   BIN     a folder with Go's tailscaled, tailscale, derper and headscale 0.29.8, built for Linux.
#   TL      taillightd built for Linux with `--features insecure-bench-control`.
set -eu
: "${KERNEL:?} ${BIN:?} ${TL:?}"
BENCH=$(cd "$(dirname "$0")" && pwd)
NAME=${NAME:-tl-bench}
container run -d --name "$NAME" -k "$KERNEL" -c 4 -m 4g --cap-add ALL \
  -v "$BIN:/bench/bin" -v "$BENCH:/bench/scripts" -v "$BENCH/headscale:/bench/hs" -v "$BENCH:/bench/cfg" \
  -v "$(dirname "$TL"):/bench/tl" \
  debian:bookworm-slim sleep infinity
container exec "$NAME" sh /bench/scripts/control-up.sh
echo "taillightd: container exec $NAME sh /bench/scripts/rs-up.sh; remove with: container rm -f $NAME"
