#!/bin/bash
# Build the package for Debian and Ubuntu, and a tar archive for others, in target/package. Runs on Linux, for the machine's
# own processor. The program is static, so it needs no C library. Needs musl-tools and Rust's musl target.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(package/version.sh)
ARCH=$(dpkg --print-architecture)
TARGET=${CARGO_TARGET_DIR:-target}
OUT=$TARGET/package
STAGE=$OUT/stage
MUSL=$(uname -m)-unknown-linux-musl
PROGRAM=$TARGET/$MUSL/release/taillightd
rustc -vV | package/stable-rust.sh
cargo build --release --locked --target "$MUSL"
if readelf --program-headers --dynamic "$PROGRAM" | grep -E "INTERP|NEEDED"; then
    echo "$PROGRAM is not static" >&2
    exit 1
fi
rm -rf "$OUT"
install -D -m 755 "$PROGRAM" "$STAGE/usr/bin/taillightd"
install -D -m 644 config/taillightd.example.yaml "$STAGE/etc/taillightd/taillightd.yaml"
install -D -m 644 dist/99-taillightd.conf "$STAGE/usr/lib/sysctl.d/99-taillightd.conf"
install -D -m 644 -t "$STAGE/usr/lib/systemd/system" dist/*.service
# For OpenRC, to copy to /etc/init.d: there, systemd would take them for old init scripts.
install -D -m 755 -t "$STAGE/usr/share/taillightd/openrc" dist/openrc/*
install -D -m 644 dist/taillightd.tmpfiles "$STAGE/usr/lib/tmpfiles.d/taillightd.conf"
install -D -m 644 -t "$STAGE/usr/share/doc/taillightd" README.md LICENSE docs/firewall.md docs/status.md
tar -C "$STAGE" --owner=0 --group=0 -czf "$OUT/taillightd-$VERSION-linux-$ARCH.tar.gz" usr etc

mkdir "$STAGE/DEBIAN"
install -m 755 -t "$STAGE/DEBIAN" package/debian/*
echo /etc/taillightd/taillightd.yaml > "$STAGE/DEBIAN/conffiles"
cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: taillightd
Version: $VERSION
Architecture: $ARCH
Maintainer: Brian Macy <24964308+brianmacy@users.noreply.github.com>
Depends: nftables, iproute2
Recommends: iptables
Suggests: openssh-sftp-server
Section: net
Priority: optional
Homepage: https://github.com/brianmacy/taillightd
Description: Tailscale exit node built on tailscale-rs
 Signs this machine into a tailnet as an exit node, and forwards what its
 devices send to the internet. Post-quantum handshakes only.
CONTROL
dpkg-deb --root-owner-group --build "$STAGE" "$OUT/taillightd_${VERSION}_$ARCH.deb"
rm -rf "$STAGE"
(cd "$OUT" && sha256sum -- * > "SHA256SUMS-$ARCH")
cat "$OUT/SHA256SUMS-$ARCH"
