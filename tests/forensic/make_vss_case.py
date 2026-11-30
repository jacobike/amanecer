#!/usr/bin/env python3
"""Runs INSIDE the amanecer-test container (ntfs-3g, mkntfs, qemu-img, FUSE). Builds a host NTFS
volume in three states, for the shadow-copy end-to-end test:

  s0.raw   a VHDX (guest NTFS with files) is a live file; shadow-storage files exist
  s1.raw   later: some host files added and removed
  cur.raw  now: the VHDX deleted and its clusters overwritten by a new file

and truth.json (guest file hashes, the shadow-storage files' extents). The VSS structures are
then written on the host side by tests/forensic/vsswriter.py. Everything is synthetic.
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys

sys.path.insert(0, "/src")
from amanecer.fs import ntfs  # noqa: E402

MiB = 1 << 20
OUT = sys.argv[1]
R = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
W = "/tmp/vss"
os.makedirs(W, exist_ok=True)
os.makedirs("/mnt/x", exist_ok=True)
VSSID = "{3808876b-c176-4e48-b7ae-04046e6cc752}"


def sh(c):
    subprocess.run(c, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# guest
part = f"{W}/guest.raw"
sh(f"truncate -s 64M {part} && mkntfs -q -F -Q -c 4096 -L GUEST {part} && ntfs-3g {part} /mnt/x")
truth = {}
os.makedirs("/mnt/x/Docs", exist_ok=True)
for i in range(30):
    if i % 3 == 0:
        data = R.randbytes(R.randint(50_000, 600_000))
        name = f"Docs/blob_{i:02d}.bin"
    else:
        line = f"synthetic shadow-copy test line {i} ".encode()
        data = (line * 40000)[:R.randint(5_000, 300_000)]
        name = f"Docs/note_{i:02d}.txt"
    with open(f"/mnt/x/{name}", "wb") as f:
        f.write(data)
    truth[name] = hashlib.sha256(data).hexdigest()
sh("sync; umount /mnt/x")
sh(f"qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M {part} {W}/vm.vhdx")

host = f"{W}/host.raw"
sh(f"truncate -s 192M {host} && mkntfs -q -F -Q -c 4096 -L HOST {host} && ntfs-3g {host} /mnt/x")
os.makedirs("/mnt/x/System Volume Information", exist_ok=True)
with open(f"/mnt/x/System Volume Information/{VSSID}", "wb") as f:              # catalog
    f.write(bytes(512 * 1024))
with open(f"/mnt/x/System Volume Information/{{6a1b2c3d-0000-4000-8000-00000000abcd}}{VSSID}", "wb") as f:
    f.write(bytes(56 * MiB))                                                    # store
for k in range(4):
    with open(f"/mnt/x/keep_{k}.bin", "wb") as f:
        f.write(R.randbytes(3 * MiB))
os.makedirs("/mnt/x/VMs", exist_ok=True)
shutil.copyfile(f"{W}/vm.vhdx", "/mnt/x/VMs/vm.vhdx")
sh("sync; umount /mnt/x")
shutil.copyfile(host, f"{OUT}/s0.raw")

sh(f"ntfs-3g {host} /mnt/x")
with open("/mnt/x/later.txt", "wb") as f:
    f.write(b"written after the first snapshot\n" * 5000)
os.remove("/mnt/x/keep_1.bin")
sh("sync; umount /mnt/x")
shutil.copyfile(host, f"{OUT}/s1.raw")

sh(f"ntfs-3g {host} /mnt/x")
os.remove("/mnt/x/VMs/vm.vhdx")
sh("sync")
with open("/mnt/x/new_big.bin", "wb") as f:       # reuses the freed clusters
    f.write(R.randbytes(40 * MiB))
sh("sync; umount /mnt/x")
shutil.copyfile(host, f"{OUT}/cur.raw")

# extents of the shadow-storage files (same in every state)
def extents(path, name_pred):
    with open(path, "rb") as f:
        b = f.read()
    v = ntfs.Volume(lambda o, n: b[o:o + n], 0)
    out = {}
    for n in range(v.mft_record_count()):
        r = v.record(n)
        if r and r.in_use and name_pred(r.best_name() or ""):
            d = r.data_attr()
            out[r.best_name()] = [(h, ln) for _fo, ln, h in ntfs.runs_to_extents(d.runs, v.boot.cluster) if h is not None]
    return out


ex = extents(f"{OUT}/cur.raw", lambda s: VSSID in s)
json.dump(dict(guest_files=truth, storage=ex, vhdx_sha256=hashlib.sha256(open(f"{W}/vm.vhdx", "rb").read()).hexdigest()),
          open(f"{OUT}/truth.json", "w"), indent=1)
print("ok")
