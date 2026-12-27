#!/bin/sh
# Install the tar archive on Alpine, start the services with OpenRC, and see it ask for a sign-in. Nobody signs
# in, so nothing joins a tailnet. For throwaway Alpine containers, run as root with --init and the rights to
# make a TUN device and firewall rules. The init matters: without one that reaps orphans, a service's
# supervise-daemon stays a zombie once it has stopped its program, and `rc-service ... stop` waits for it
# forever. Usage: test-openrc.sh ARCHIVE
set -eu
ARCHIVE=$(realpath "$1")
# Its own step, so that a mirror it can't reach says so.
apk update
apk add -q openrc busybox-openrc nftables iproute2 iptables ip6tables util-linux-login musl-utils openssh-sftp-server
tar -xzf "$ARCHIVE" -C /
install -m 755 /usr/share/taillightd/openrc/* /etc/init.d/
taillightd check /etc/taillightd/taillightd.yaml
# OpenRC as in a container: no networking service, so start without dependencies (-D).
mkdir -p /run/openrc
touch /run/openrc/softlevel
rc-service syslog start
log() { grep -h "$1" /var/log/messages; }
wait_for() {
    for _ in $(seq 30); do log "$1" >/dev/null && return; sleep 1; done
    echo "the log never said: $1" >&2
    tail -20 /var/log/messages >&2
    exit 1
}

# The boot step does nothing with settings that use no exit node: no rule of table 52.
rc-service -D taillightd-block start
if ip rule show | grep -q "lookup 52"; then
    echo "taillightd-block held the machine back without an exit node to use" >&2
    exit 1
fi
rc-service -D taillightd start
wait_for "sign in to add this node"
taillightd status
taillightd status --json | grep -q '"state": "needs_sign_in"'
pid=$(pidof taillightd)
grep -Eq "Max open files +65536" "/proc/$pid/limits"
# Its sandbox: no capability but the three it needs, and none gained through a setuid program.
grep -Eq "^CapBnd:[[:space:]]+0000000000003400$" "/proc/$pid/status"
grep -Eq "^NoNewPrivs:[[:space:]]+1$" "/proc/$pid/status"
[ "$(stat -c '%a %U' /var/lib/taillightd /run/taillightd | sort -u)" = "700 root" ]

# It is started again when it dies.
kill -9 "$pid"
for _ in $(seq 10); do
    again=$(pidof taillightd || true)
    [ -n "$again" ] && [ "$again" != "$pid" ] && break
    sleep 1
done
[ -n "$again" ] && [ "$again" != "$pid" ]
rc-service taillightd status

# Without `ssh` in the settings, its service doesn't start, as it would only be started again and again.
if rc-service -D taillightd-ssh start; then
    echo "taillightd-ssh started without ssh in the settings" >&2
    exit 1
fi
sed -i 's|^# ssh: {}|ssh: {}|' /etc/taillightd/taillightd.yaml
rc-service -D taillightd-ssh start
# It finds Alpine's sftp server by itself.
wait_for 'sftp and scp run this path="/usr/lib/ssh/sftp-server"'
rc-service taillightd-ssh status

rc-service taillightd-ssh stop
rc-service taillightd stop
if pidof taillightd; then
    echo "taillightd still runs" >&2
    exit 1
fi
# Nothing is left in the firewall.
if nft list tables | grep -q taillightd; then
    echo "the table is still there" >&2
    exit 1
fi
