#!/bin/sh
# Stop one bench daemon: go-exit, go-client or rs.
case $1 in
  go-exit) for p in $(pgrep -x tailscaled); do grep -q ts-exit.sock /proc/$p/cmdline && kill -TERM $p; done ;;
  go-client) for p in $(pgrep -x tailscaled); do grep -q ts-client.sock /proc/$p/cmdline && kill -TERM $p; done ;;
  rs) pkill -TERM -x taillightd ;;
esac
