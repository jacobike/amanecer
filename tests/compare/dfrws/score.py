"""score.py targets.json YEAR DIR -> JSON: per target, exact (whole-file md5) or prefix match (the file
followed by trailing bytes), and the number of output files. Reads files only; never runs them."""
import hashlib, json, os, sys
T = json.load(open(sys.argv[1]))[sys.argv[2]]
by_md5 = {}
for t in T:
    by_md5.setdefault((t["size"], t["md5"]), t["name"])
sizes = sorted({t["size"] for t in T})
exact, prefix, n = {}, {}, 0
for root, _d, fs in os.walk(sys.argv[3]):
    for f in fs:
        p = os.path.join(root, f)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        n += 1
        L = os.path.getsize(p)
        h = hashlib.md5(); pos = 0
        with open(p, "rb") as fh:
            for s in sizes:
                if s > L:
                    break
                h.update(fh.read(s - pos)); pos = s
                nm = by_md5.get((s, h.hexdigest()))
                if nm:
                    (exact if s == L else prefix).setdefault(nm, os.path.relpath(p, sys.argv[3]))
print(json.dumps(dict(outputs=n, exact=sorted(exact), prefix_only=sorted(set(prefix) - set(exact)))))
