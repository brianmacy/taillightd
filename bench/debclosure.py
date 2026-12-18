import sys, re
pk, st, want = sys.argv[1], sys.argv[2], sys.argv[3:]
def parse(path):
    d = {}
    for block in open(path).read().split('\n\n'):
        f = {}
        for line in block.split('\n'):
            m = re.match(r'([A-Za-z-]+): (.*)', line)
            if m: f[m.group(1)] = m.group(2)
        if 'Package' in f: d.setdefault(f['Package'], f)
        for p in f.get('Provides', '').split(','):
            p = p.strip().split(' ')[0]
            if p: d.setdefault(p, f)
    return d
pkgs = parse(pk)
inst = {k for k, v in parse(st).items() if 'installed' in v.get('Status', '')}
out, todo = {}, list(want)
while todo:
    n = todo.pop()
    if n in inst or n in out: continue
    f = pkgs[n]; out[n] = f['Filename']
    for field in ('Depends', 'Pre-Depends'):
        for alt in f.get(field, '').split(','):
            alt = alt.strip()
            if not alt: continue
            names = [a.strip().split(' ')[0].split(':')[0] for a in alt.split('|')]
            if any(x in inst or x in out for x in names): continue
            todo.append(next(x for x in names if x in pkgs))
for fn in sorted(set(out.values())): print(fn)
