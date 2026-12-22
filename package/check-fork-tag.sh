#!/bin/bash
# Fails when a Cargo.toml pins an older tag of our tailscale-rs fork than the newest one the fork has: taillightd must not
# fall behind its own fork. The fork's address comes from the Cargo.toml files themselves.
#
# Usage: package/check-fork-tag.sh [REPOSITORY_ROOT]
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
prefix='0.8.0+brianmacy.'

manifests=()
while IFS= read -r -d '' file; do
    manifests+=("$file")
done < <(find "$root" -name Cargo.toml -not -path '*/target/*' -print0)

# Each fork dependency's address and tag, as "url tag" lines.
pins=$(grep -hoE 'git = "[^"]*tailscale-rs[^"]*", tag = "[^"]+"' "${manifests[@]}" \
    | sed -E 's/git = "([^"]*)", tag = "([^"]+)"/\1 \2/' | sort -u || true)
if [[ -z "$pins" ]]; then
    echo "no tailscale-rs fork dependency found" >&2
    exit 1
fi

status=0
while read -r url; do
    newest=$(git ls-remote --tags "$url" | while read -r _ ref; do
        n="${ref#"refs/tags/$prefix"}"
        if [[ "$n" != "$ref" && "$n" =~ ^[0-9]+$ ]]; then echo "$n"; fi
    done | sort -n | tail -1)
    if [[ -z "$newest" ]]; then
        echo "$url has no ${prefix}N tag, or can't be reached" >&2
        exit 1
    fi
    while read -r pinned_url tag; do
        [[ "$pinned_url" == "$url" ]] || continue
        n="${tag#"$prefix"}"
        if ! [[ "$n" =~ ^[0-9]+$ ]]; then
            echo "$tag is not a ${prefix}N tag" >&2
            status=1
        elif ((n < newest)); then
            echo "the fork's newest tag is ${prefix}${newest}, but a Cargo.toml pins $tag: move every fork dependency to it" >&2
            status=1
        fi
    done <<<"$pins"
    if ((status == 0)); then
        echo "every fork dependency is on ${prefix}${newest}, the newest tag"
    fi
done < <(cut -d' ' -f1 <<<"$pins" | sort -u)
exit "$status"
