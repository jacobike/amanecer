"""Build targets.json (name, size, md5, complete-in-image, fragments) for DFRWS 2006 / 2007."""
import csv, hashlib, json, os, sys
keys, files2006, out = sys.argv[1:4]
T = {"2006": [], "2007": []}
for n in sorted(os.listdir(files2006)):
    b = open(os.path.join(files2006, n), "rb").read()
    T["2006"].append(dict(name=n, size=len(b), md5=hashlib.md5(b).hexdigest(), complete=True))
info = {r["IMG NAME"]: r for r in csv.DictReader(open(os.path.join(keys, "2007-challenge_master_challenge-file-info.txt")))}
lay = {}
for r in csv.DictReader(open(os.path.join(keys, "2007-challenge_master_challenge-layout.txt"))):
    if "not" in r["ImageSectorOffset"]:
        continue
    a, b = r["FileSectorOffset"].split("-")
    lay.setdefault(r["Name"], []).append((int(a), int(b), int(r["FileIdx"])))
for n, r in info.items():
    size = int(r["SIZE"]); need = (size + 511) // 512
    have = set()
    for a, b, _ in lay.get(n, []):
        have.update(range(a, b + 1))
    T["2007"].append(dict(name=n, size=size, md5=r["MD5"].lower(), complete=set(range(need)) <= have,
                          in_image=n in lay, fragments=len(lay.get(n, []))))
json.dump(T, open(out, "w"), indent=1)
print({k: (len(v), sum(x["complete"] for x in v)) for k, v in T.items()})
