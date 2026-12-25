#!/usr/bin/env python3
"""Sums up idle.sh's files: per node, the pings right after the start and after a minute of rest, the time
each ping spent inside the exit node (from tcpdump on eth-lan and on the TUN device), wake-ups per second,
and whether the slow pings come with a period, as a timer's would."""

import cmath
import collections
import glob
import math
import os
import re
import sys

PING = re.compile(r'^\[([\d.]+)\].*icmp_seq=(\d+).*time=([\d.]+) ms')
# The encrypted packet of one ping: WireGuard's 16-byte header and 16-byte tag around 84 bytes padded to 96.
LAN = re.compile(r'^([\d.]+) IP (\S+)\.\d+ > (\S+)\.\d+: UDP, length 128$')
TUN = re.compile(r'^([\d.]+) IP .*ICMP echo (request|reply), id \d+, seq (\d+),')
CLIENT, EXIT = '10.99.0.3', '10.99.0.2'
PERIODS = (1, 2, 5, 10, 15, 30)
# A round of the exit node's own work: the programs it starts, or its uplink check's connections, within this
# many seconds of each other.
ROUND = 1.0
# A ping sent this long before a round starts, or up to this long after, may wait for it.
NEAR = (0.02, 0.3)


def pings(path):
    """{seq: (sent at, rtt ms)} from `ping -D`."""
    out = {}
    for line in open(path):
        m = PING.match(line)
        if m:
            rtt = float(m[3])
            out[int(m[2])] = (float(m[1]) - rtt / 1000, rtt)
    return out


def inside(lan_path, tun_path):
    """{seq: [(request seen at, in ms, out ms)]}: from the encrypted request on eth-lan to the plain one on the
    TUN device, and from the plain reply there to the encrypted one on eth-lan. A seq can come more than once,
    as each `ping` starts at 1."""
    came, went = [], []
    for line in open(lan_path):
        m = LAN.match(line)
        if m and m[2] == CLIENT and m[3] == EXIT:
            came.append(float(m[1]))
        elif m and m[2] == EXIT and m[3] == CLIENT:
            went.append(float(m[1]))
    req, rep = {}, {}
    i = j = 0
    for line in open(tun_path):
        m = TUN.match(line)
        if not m:
            continue
        t, seq = float(m[1]), int(m[3])
        if m[2] == 'request':
            while i + 1 < len(came) and came[i + 1] <= t:
                i += 1
            if came and came[i] <= t and t - came[i] < 0.05:
                req[seq] = (t, (t - came[i]) * 1000)
        else:
            while j < len(went) and went[j] < t:
                j += 1
            if j < len(went) and went[j] - t < 0.05 and seq in req:
                at, a = req.pop(seq)
                rep.setdefault(seq, []).append((at, a, (went[j] - t) * 1000))
    return rep


def rounds(f):
    """When the exit node started a round: from the programs it started (forks.py) and its uplink check's
    SYNs (tcpdump on wan)."""
    def times(path, keep):
        if not os.path.exists(path):
            return []
        return [float(line.split()[0]) for line in open(path) if keep(line)]
    out = {}
    for kind, ts in (('programs', times(f + '-forks.txt', lambda l: True)),
                     ('uplink', times(f + '-uplink.txt', lambda l: 'Flags [S]' in l))):
        starts = []
        for t in sorted(ts):
            if not starts or t - starts[-1][-1] > ROUND:
                starts.append([t])
            starts[-1].append(t)
        out[kind] = [r[0] for r in starts]
    return out


def near(t, starts):
    return any(s - NEAR[0] <= t <= s + NEAR[1] for s in starts)


def q(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p))] if v else float('nan')


def stats(v):
    return (f'p50 {q(v, .5):5.2f}  p90 {q(v, .9):5.2f}  p99 {q(v, .99):6.2f}  p99.9 {q(v, .999):6.2f}  '
            f'max {max(v, default=float("nan")):6.2f}  n {len(v)}')


def period(times):
    """For each period, how strongly the slow pings' phases cluster (Rayleigh's R, 0 to 1) and the chance of
    that much clustering without a timer."""
    out = []
    for p in PERIODS:
        if len(times) < 5:
            break
        r = abs(sum(cmath.exp(2j * math.pi * (t % p) / p) for t in times)) / len(times)
        out.append(f'{p} s: R {r:.2f} (p {math.exp(-len(times) * r * r):.3f})')
    return '; '.join(out) or 'too few slow pings'


def main(d):
    files = collections.defaultdict(list)
    for f in glob.glob(os.path.join(d, '*-rest.txt')):
        files[os.path.basename(f).rsplit('-', 2)[0]].append(f[:-len('-rest.txt')])
    for node, runs in sorted(files.items()):
        start, rest, slow, wake = [], [], [], []
        # For each kind of round: slow pings near one, all pings near one, the gaps between rounds.
        by = {k: [0, 0, 0, []] for k in ('programs', 'uplink')}
        parts = {k: collections.defaultdict(list) for k in ('rest', 'self')}
        for f in sorted(runs):
            start += [r for _, r in pings(f + '-start.txt').values()]
            if os.path.exists(f + '-wakeups.txt'):
                wake.append(int(open(f + '-wakeups.txt').read()))
            for k in parts:
                ps = pings(f'{f}-{k}.txt')
                ins = inside(f + '-lan.txt', f + '-tun.txt')
                rtts = [r for _, r in ps.values()]
                if k == 'rest':
                    rest += rtts
                    cut = max(3 * q(rtts, .5), q(rtts, .99))
                    slowly = [t for t, r in ps.values() if r >= cut]
                    slow += slowly
                    for kind, starts in rounds(f).items():
                        b = by[kind]
                        b[0] += sum(near(t, starts) for t in slowly)
                        b[1] += sum(near(t, starts) for t, _ in ps.values())
                        b[2] += len(ps)
                        b[3] += [y - x for x, y in zip(starts, starts[1:])]
                for seq, (t, r) in ps.items():
                    parts[k]['rtt'].append(r)
                    seen = [(a, b) for at, a, b in ins.get(seq, ()) if abs(at - t) < 0.1]
                    if seen:
                        a, b = seen[0]
                        parts[k]['inside'].append(a + b)
                        parts[k]['in'].append(a)
                        parts[k]['out'].append(b)
                        parts[k]['outside'].append(r - a - b)
        print(f'== {node}: {len(runs)} runs; wake-ups per second idle: {sorted(wake)}')
        print(f'  first 200 after the start     {stats(start)}')
        print(f'  after 60 s of rest            {stats(rest)}')
        for k, what in (('rest', 'to the target'), ('self', "to the node's own address")):
            for part in ('rtt', 'inside', 'in', 'out', 'outside'):
                if parts[k][part]:
                    print(f'  {what:26} {part:8} {stats(parts[k][part])}')
        print(f'  slow pings after rest (>= 3x median, or the top 1%): {len(slow)}; period: {period(slow)}')
        for kind, (s_near, a_near, a_all, gaps) in by.items():
            if not gaps:
                print(f'  {kind} rounds: none seen')
            else:
                print(f'  {kind} rounds every {q(gaps, .5):.1f} s: {s_near} of {len(slow)} slow pings near one '
                      f'({s_near / max(1, len(slow)):.0%}), against {a_near / a_all:.0%} of all pings')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '/tmp/idle')
