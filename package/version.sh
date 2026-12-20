#!/bin/sh
# Print taillightd's version, which only Cargo.toml has.
set -eu
cd "$(dirname "$0")/.."
sed -nE '/^\[package\]/,/^\[dep/s/^version = "(.*)"/\1/p' Cargo.toml
