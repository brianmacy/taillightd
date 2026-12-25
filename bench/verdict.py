#!/usr/bin/env python3
"""Judges compare.sh's results: for each case, the medians over the rounds, and whether a build is
behind Go, or behind the accepted numbers in the baseline, by more than the spread of the rounds.

    verdict.py RESULTS BASELINE [--check NAME] [--accept NAME]

--check NAME judges that build only (default: each build but Go). --accept NAME writes its medians
into BASELINE as the accepted numbers, once a run has passed. Exits 1 if a build is behind, 2 if it
is worse than Go in speed or ping only within the spread of too few rounds: run more.
"""

import re
import statistics
import sys
from collections import defaultdict

# Whether more is better, for each metric that is judged.
# The conditions, each against Go and against the accepted numbers: speed, ping (median and p99)
# and pings lost, CPU per GB, packets the exit node dropped, and TCP's resends.
METRICS = {'gbps': True, 'ping_p50': False, 'ping_p99': False, 'ping_lost': False,
           'cpu_s_per_gb': False, 'drops_exit': False, 'retr': False}
# The numbers that decide parity: each round's values are shown, and a build that is worse than Go
# but within the rounds' spread after fewer than ENOUGH rounds is to be measured again with more.
DECIDING = ('gbps', 'ping_p50', 'ping_p99')
ENOUGH = 5
# Below this, a difference is noise whatever the rounds say: Gbit/s, ms, pings, CPU s per GB, and
# drops and resends in a run.
FLOOR = {'gbps': 0.1, 'ping_p50': 0.2, 'ping_p99': 0.5, 'ping_lost': 1, 'cpu_s_per_gb': 0.05,
         'drops_exit': 10, 'retr': 10}


def results(path):
    runs = defaultdict(list)  # (node, case, metric) -> values over the rounds
    for line in open(path):
        if line.startswith('#') or '=' not in line:
            continue
        _, node, case, *fields = line.split()
        for field in fields:
            key, _, value = field.partition('=')
            try:
                runs[node, case, key].append(float(value))
            except ValueError:
                pass
    return runs


def baseline(path):
    """The baseline's simple YAML: `tolerance: x`, `build: text`, and `case: {metric: value, ...}`."""
    accepted, tolerance, build = {}, 0.05, ''
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        return accepted, tolerance, build
    for line in lines:
        line = line.split('#', 1)[0].rstrip()
        if m := re.match(r'^tolerance:\s*([\d.]+)$', line):
            tolerance = float(m[1])
        elif m := re.match(r'^\s+build:\s*(.+)$', line):
            build = m[1].strip()
        elif m := re.match(r'^\s+([\w-]+):\s*\{(.*)\}$', line):
            accepted[m[1]] = {k.strip(): float(v) for k, v in (kv.split(':') for kv in m[2].split(','))}
    return accepted, tolerance, build


def worse(value, than, more_is_better):
    return than - value if more_is_better else value - than


def main():
    args = sys.argv[1:]
    path, base = args[0], args[1]
    check = args[args.index('--check') + 1] if '--check' in args else None
    accept = args[args.index('--accept') + 1] if '--accept' in args else None
    runs = results(path)
    accepted, tolerance, build = baseline(base)
    nodes = sorted({n for n, _, _ in runs if n != 'go'})
    cases = list(dict.fromkeys(c for _, c, _ in runs))
    behind, unsure = [], []
    print(f"{'case':8} {'metric':13} {'go':>16} " + ' '.join(f'{n:>16}' for n in nodes) + '  accepted')
    for case in cases:
        for metric, more in METRICS.items():
            go = runs.get(('go', case, metric))
            if not go and not any(runs.get((n, case, metric)) for n in nodes):
                continue
            cells = []
            for node in ['go', *nodes]:
                v = runs.get((node, case, metric))
                cells.append(f'{statistics.median(v):7.2f} ±{(max(v) - min(v)) / 2:5.2f}' if v else ' ' * 14)
            was = accepted.get(case, {}).get(metric)
            line = f'{case:8} {metric:13} ' + ' '.join(f'{c:>16}' for c in cells) + (f'  {was:.2f}' if was is not None else '')
            notes = []
            for node in nodes:
                if check and node != check:
                    continue
                v = runs.get((node, case, metric))
                if not v:
                    continue
                spread = max(max(v) - min(v), FLOOR[metric])
                if go:
                    spread_go = max(spread, max(go) - min(go))
                    gap = worse(statistics.median(v), statistics.median(go), more)
                    # Or every round worse than Go's worst, by more than noise.
                    apart = min(go) - max(v) if more else min(v) - max(go)
                    if gap > spread_go or (min(len(v), len(go)) >= ENOUGH and apart > FLOOR[metric]):
                        notes.append(f'{node} behind Go')
                    elif metric in DECIDING and gap > 0 and min(len(v), len(go)) < ENOUGH:
                        notes.append(f'{node} worse within the spread: more rounds')
                        unsure.append(f'{case} {metric}: {node}')
                if was is not None and worse(statistics.median(v), was, more) > max(spread, abs(was) * tolerance):
                    notes.append(f'{node} behind accepted')
            behind += [f'{case} {metric}: {n}' for n in notes if 'more rounds' not in n]
            print(line + ('  <- ' + ', '.join(notes) if notes else ''))
            if metric in DECIDING:
                print(' ' * 23 + '  '.join(
                    f"{n}: {' '.join(f'{x:g}' for x in runs[n, case, metric])}"
                    for n in ['go', *nodes] if runs.get((n, case, metric))))
    if accept:
        write(base, accept, runs, cases, tolerance, accepted)
    if unsure:
        print(f'\nworse than Go within the spread, after fewer than {ENOUGH} rounds ({len(unsure)}):')
        print('\n'.join('  ' + u for u in unsure))
    if behind:
        print(f'\nbehind ({len(behind)}), accepted build: {build or "none"}:')
        print('\n'.join('  ' + b for b in behind))
        sys.exit(1)
    if unsure:
        sys.exit(2)
    print('\nnothing behind')


def write(path, node, runs, cases, tolerance, accepted):
    """The accepted numbers with this run's cases of `node` in place of theirs; others are kept."""
    lines = [
        "# The accepted numbers for compare.sh's cases: medians over the rounds of the build named.",
        '# verdict.py fails a build that is worse than these by more than its spread over the rounds',
        '# or `tolerance` (a share), whichever is more. Written by verdict.py --accept.',
        f'tolerance: {tolerance}',
        'accepted:',
        f'  build: {node}',
    ]
    merged = dict(accepted)
    for case in cases:
        values = {m: statistics.median(runs[node, case, m]) for m in METRICS if runs.get((node, case, m))}
        if values:
            merged[case] = values
    for case, values in merged.items():
        lines.append(f'  {case}: {{' + ', '.join(f'{m}: {v:.3f}' for m, v in values.items()) + '}')
    open(path, 'w').write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
