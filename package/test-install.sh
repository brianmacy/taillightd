#!/bin/bash
# Install the package on this machine, start the service, and see it ask for a sign-in. Nobody signs in, so nothing joins a
# tailnet. For throwaway machines with systemd. Usage: test-install.sh DEB
set -euo pipefail
DEB=$(realpath "$1")
sudo apt-get install -y "$DEB"
# It brings no sysctl.d file: forwarding is the daemon's to turn on, after its rules (#21).
if dpkg -L taillightd | grep -q sysctl.d; then
    echo "the package brings a sysctl.d file" >&2
    exit 1
fi
systemd-analyze verify taillightd.service taillightd-ssh.service taillightd-block.service
# The boot step does nothing with settings that use no exit node: no rule of table 52.
sudo systemctl start taillightd-block.service
if ip rule show | grep -q "lookup 52"; then
    echo "taillightd-block held the machine back without an exit node to use" >&2
    exit 1
fi
sudo taillightd check /etc/taillightd/taillightd.yaml
sudo systemctl start taillightd
# `grep -q` would end at the first match, and the program before it fails then.
asked() { sudo journalctl -u taillightd --no-pager | grep "sign in to add this node" >/dev/null; }
for _ in {1..30}; do asked && break; sleep 1; done
sudo journalctl -u taillightd --no-pager | sed -E 's|https://login[^ ]*|<link>|g' | tail -20
asked
sudo taillightd status
sudo taillightd status --json | grep '"state": "needs_sign_in"' >/dev/null
# The sandbox lets it take iptables-legacy's lock, and write nothing else in /run.
pid=$(systemctl show -p MainPID --value taillightd)
sudo nsenter -t "$pid" -m sh -c 'flock -n /run/xtables.lock true'
if sudo nsenter -t "$pid" -m sh -c 'touch /run/taillightd-probe' 2>/dev/null; then
    echo "the service may write anywhere in /run" >&2
    exit 1
fi
# It may set accept_ra as it turns IPv6 forwarding on (#21): the sandbox leaves those sysctls writable.
for f in /proc/sys/net/ipv6/conf/default/accept_ra /proc/sys/net/ipv6/conf/all/forwarding; do
    sudo nsenter -t "$pid" -m sh -c "v=\$(cat $f) && echo \"\$v\" > $f"
done
# A second one refuses to start beside it.
if sudo taillightd run 2>/tmp/second; then
    echo "a second taillightd ran" >&2
    exit 1
fi
grep -q "already runs" /tmp/second
# Nor with a state folder of its own: the table and rules are the machine's.
sed 's|^key_file: .*|key_file: /tmp/taillightd-other/keys.json|' /etc/taillightd/taillightd.yaml >/tmp/other.yaml
if sudo taillightd run /tmp/other.yaml 2>/tmp/second; then
    echo "a second taillightd ran with another state folder" >&2
    exit 1
fi
grep -q "already runs" /tmp/second
# One started by hand keeps its lock and socket while the service fails to start beside it.
sudo systemctl stop taillightd
sudo sh -c 'taillightd run >/tmp/by-hand 2>&1' &
for _ in {1..30}; do sudo taillightd status >/dev/null 2>&1 && break; sleep 1; done
sudo systemctl start taillightd || true
# Long enough for more starts than the five after which systemd gives up on a service by default.
sleep 8
[[ $(systemctl show -p Result --value taillightd) != start-limit-hit ]]
sudo taillightd status >/dev/null
# Only root may look into that folder.
sudo test -S /run/taillightd/control.sock
sudo test -e /run/taillightd/taillightd.lock
sudo pkill -f 'taillightd run$'
for _ in {1..10}; do pgrep -f 'taillightd run$' >/dev/null || break; sleep 1; done
sudo systemctl restart taillightd
systemd-analyze security taillightd --no-pager | tail -1
# Without `ssh` in the settings, its service has nothing to do.
sudo systemctl start taillightd-ssh
# Nothing is forwarded or let through before somebody has signed in.
if sudo iptables -S | grep taillightd >/dev/null; then
    echo "there are rules already" >&2
    exit 1
fi
# One that hangs says nothing to systemd's watchdog, which kills it and starts another.
stopped=$(systemctl show -p MainPID --value taillightd)
sudo kill -STOP "$stopped"
restarted() { pid=$(systemctl show -p MainPID --value taillightd); [[ $pid != 0 && $pid != "$stopped" ]]; }
for _ in {1..60}; do restarted && break; sleep 1; done
restarted
sudo journalctl -u taillightd --no-pager | grep "Watchdog timeout" >/dev/null
# `taillightd down` outlasts a crash, after which systemd starts it again, but not a restart (#45).
held() { sudo taillightd status --json 2>/dev/null | grep "\"held_down\": $1" >/dev/null; }
for _ in {1..30}; do held false && break; sleep 1; done
sudo taillightd down >/dev/null
stopped=$(systemctl show -p MainPID --value taillightd)
sudo kill -KILL "$stopped"
for _ in {1..30}; do restarted && held true && break; sleep 1; done
restarted
held true
sudo systemctl restart taillightd
for _ in {1..30}; do held false && break; sleep 1; done
held false
# The keys are only root's.
[[ $(sudo stat -c '%a %U' /var/lib/taillightd) == "700 root" ]]
# An exit node's rules left in place by a stop with `when_gone: block` (with an empty table here,
# so that nothing goes anywhere else) stay through an upgrade, and go with the package (ADR 0002).
sudo ip rule add pref 5270 lookup 52
sudo ip tuntap add dev taillight-drop mode tun
exit_rule() { ip rule show pref 5270 | grep -q 'lookup 52'; }
drop_link() { ip link show dev taillight-drop >/dev/null 2>&1; }
sudo apt-get install -y --reinstall "$DEB"
if ! exit_rule || ! drop_link; then
    echo "an upgrade took the exit node's rules or drop link away" >&2
    exit 1
fi
sudo apt-get purge -y taillightd
if exit_rule || drop_link; then
    echo "removing the package left the exit node's rules or drop link" >&2
    exit 1
fi
[[ ! -e /var/lib/taillightd && ! -e /usr/bin/taillightd ]]
# Removing the package keeps the settings, a conffile, as they are: a reinstall uses the same exit
# node again. Nobody signs in, so the boot step's rules show that it does.
sudo apt-get install -y "$DEB"
sudo systemctl start taillightd
# The running node offers itself: it follows only after a restart, and the command says so.
if sudo taillightd exit-node use egress-2 2>&1 | tee /tmp/use; then
    echo "a node that offers itself was said to use an exit node at once" >&2
    exit 1
fi
grep -q "no longer offers itself" /tmp/use
grep -q "once it starts again" /tmp/use
sudo systemctl restart taillightd
sudo apt-get remove -y taillightd
if exit_rule; then
    echo "removing the package left the exit node's rules" >&2
    exit 1
fi
grep -q 'use: "egress-2"' /etc/taillightd/taillightd.yaml
sudo apt-get install -y "$DEB"
grep -q 'use: "egress-2"' /etc/taillightd/taillightd.yaml
# With a strict reverse-path check on the uplink, its gateway is routed by it, and refused in the
# marks table (ADR 0002, 5). The machine's own traffic goes nowhere from the boot block to the
# purge, the CI runner's connection included: so all of it runs in one root shell with a time
# limit, which says when each step starts and, on a failure or at the limit, stops taillightd and
# lifts the block, so that the machine is never left cut off.
uplink=$(ip route show default | awk '{print $5; exit}')
was_rp=$(sysctl -n "net.ipv4.conf.$uplink.rp_filter")
was_all=$(sysctl -n net.ipv4.conf.all.rp_filter)
lift="systemctl stop taillightd taillightd-block; taillightd exit-node off --rules-only; \
sysctl -q net.ipv4.conf.$uplink.rp_filter=$was_rp net.ipv4.conf.all.rp_filter=$was_all"
blocked=$(cat <<'BLOCKED'
step() { echo "$(date +%T.%3N) $*"; }
trap 'code=$?; set +e; [ "$code" = 0 ] || { step "failed ($code): lifting the block"; eval "$lift"; }' EXIT
trap 'exit 124' TERM
exit_rule() { ip rule show pref 5270 | grep -q 'lookup 52'; }
refused() { nft list table inet taillightd_marks 2>/dev/null | grep -q "oifname \"$uplink\".*reject"; }
# The boot block's own reload, which a reload of nftables brings, ends after that one's: up to 5 s.
refused_soon() {
    for _ in $(seq 50); do
        refused && return 0
        sleep 0.1
    done
    return 1
}
step "strict reverse-path check on $uplink, boot block"
sysctl -q "net.ipv4.conf.$uplink.rp_filter=1" net.ipv4.conf.all.rp_filter=1
systemctl start taillightd-block.service
exit_rule
refused
# A reload or restart of nftables, which flushes the ruleset, runs the boot block again while
# taillightd is stopped, and the refusal is back (#43).
step "nftables"
systemctl start nftables
for how in reload restart; do
    step "nftables $how"
    systemctl "$how" nftables
    if ! refused_soon; then
        echo "the refusal of the uplink's gateway was gone after an nftables $how" >&2
        exit 1
    fi
done
step "taillightd start"
systemctl start taillightd
# While taillightd runs, the boot block leaves its rules to it and asks it to put them back:
# here it waits for a sign-in, and puts them back itself.
since=$(date '+%Y-%m-%d %H:%M:%S')
step "nftables reload while taillightd waits"
systemctl reload nftables
for _ in $(seq 50); do
    journalctl -u taillightd-block --since "$since" --no-pager | grep -q "keeps its rules itself" && break
    sleep 0.1
done
journalctl -u taillightd-block --since "$since" --no-pager | grep "keeps its rules itself" >/dev/null
if ! refused_soon; then
    echo "the refusal of the uplink's gateway was gone after an nftables reload while taillightd waits" >&2
    exit 1
fi
step "status"
taillightd status | grep egress-2 >/dev/null
sysctl -q "net.ipv4.conf.$uplink.rp_filter=$was_rp" "net.ipv4.conf.all.rp_filter=$was_all"
step "purge"
apt-get purge -y taillightd
step "done"
BLOCKED
)
if ! sudo timeout -k 10 300 env uplink="$uplink" was_rp="$was_rp" was_all="$was_all" lift="$lift" \
    bash -euo pipefail -c "$blocked"; then
    echo "the part under the block failed or took too long" >&2
    sudo bash -c "$lift" || true
    exit 1
fi
if exit_rule; then
    echo "purging the package left the exit node's rules" >&2
    exit 1
fi
# Settings that taillightd can't read don't keep the package from being removed: it takes away
# what is recognizably its own, and says so.
sudo apt-get install -y "$DEB"
echo "exit_node: [" | sudo tee /etc/taillightd/taillightd.yaml > /dev/null
removed=$(sudo apt-get purge -y taillightd 2>&1) || { echo "$removed" >&2; exit 1; }
grep -q "taking away only what is taillightd's own" <<< "$removed"
[[ ! -e /usr/bin/taillightd ]]
