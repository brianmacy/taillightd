#!/bin/bash
# Fails when Cargo.toml pins the tailscale-rs fork at an older tag than its newest `0.8.0+brianmacy.N`, so that
# taillightd does not fall behind the fork's fixes. Needs git and the network.
set -euo pipefail
cd "$(dirname "$0")/.."
FORK=https://github.com/brianmacy/tailscale-rs
PREFIX=0.8.0+brianmacy.
pinned=$(grep -o "tag = \"${PREFIX//./\\.}[0-9]*\"" Cargo.toml | grep -o '[0-9]*"$' | tr -d '"' | sort -un)
if [[ -z $pinned ]]; then
    echo "Cargo.toml pins no ${PREFIX}N tag of the fork" >&2
    exit 1
fi
if [[ $(wc -l <<<"$pinned") -ne 1 ]]; then
    echo "Cargo.toml pins the fork at several tags:" "$pinned" >&2
    exit 1
fi
# Outside the checkout, which ls-remote does not need.
newest=$(cd / && git ls-remote --tags --refs "$FORK" | sed -n "s|.*refs/tags/${PREFIX//./\\.}\([0-9]*\)$|\1|p" | sort -n | tail -1)
if [[ -z $newest ]]; then
    echo "the fork has no ${PREFIX}N tag" >&2
    exit 1
fi
if ((pinned < newest)); then
    echo "Cargo.toml pins the fork at ${PREFIX}$pinned, but ${PREFIX}$newest is out: move to it" >&2
    exit 1
fi
echo "on the fork's newest tag, ${PREFIX}$pinned"
