#!/bin/bash
# Fails unless the Rust compiler is a stable or beta release. Reads `rustc -vV` from standard input.
# curve25519-dalek 4.1.3, which tailscale-rs's crypto_box brings in, picks its AVX-512 code on x86-64 CPUs that have
# it when built with a nightly compiler, and that code multiplies wrongly (RUSTSEC-2026-0620). Built otherwise, it
# never uses that code, which is why deny.toml waives the advisory.
set -euo pipefail
release=$(sed -n 's/^release: //p')
case $release in
"")
    echo "no release in rustc -vV" >&2
    exit 1
    ;;
*-nightly | *-dev)
    echo "rustc $release is not a stable release: build with a stable one (RUSTSEC-2026-0620)" >&2
    exit 1
    ;;
esac
