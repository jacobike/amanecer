#!/usr/bin/env python3
"""Build a harder, more realistic recovery case. Runs INSIDE the amanecer-test container.

Compared with make_case.py:
  * the host is aged: rounds of file creation and deletion leave thousands of free extents;
  * the target VHDX grows in chunks, interleaved with other host writes and deletions, the way a
    running guest's disk grows, so its fragments start and end at arbitrary places;
  * an older copy of the same VM's disk was written and deleted earlier (a decoy in free space);
  * a second VM's disk stays live on the host (its guest NTFS has the same record numbers);
  * after the target is deleted, more files are written (scattered overwrites) and others deleted
    (so freed extents merge and fragment edges no longer coincide with free-extent edges);
  * the guest is aged too (deleted files, appended files that fragment inside the guest), and its
    files have varied, structurally valid content (text, CSV, PNG, DOCX/XLSX, PDF) plus opaque data;
  * ground truth comes from The Sleuth Kit (istat -r), not from amanecer's parser.

Writes to --out: host.raw, host-nomft.raw, truth.json, truth-runlist.json.
"""
import argparse, hashlib, io, json, os, random, re, struct, subprocess, zipfile, zlib

MiB = 1 << 20
ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--host-mb", type=int, default=2600)
ap.add_argument("--guest-mb", type=int, default=640)
ap.add_argument("--files", type=int, default=260)
ap.add_argument("--block-mb", type=int, default=32)
ap.add_argument("--overwrite-mb", type=int, default=0, help="new host data written after the deletion")
ap.add_argument("--no-decoys", action="store_true")
ap.add_argument("--age-files", type=int, default=140, help="host files written per aging round")
ap.add_argument("--age-max-kb", type=int, default=6144, help="largest aging file")
a = ap.parse_args()
R = random.Random(a.seed)
os.makedirs(a.out, exist_ok=True)
W = "/tmp/case"; os.makedirs(W, exist_ok=True); os.makedirs("/mnt/x", exist_ok=True)
WORDS = ("table window river stone paper garden letter number colour morning winter summer bridge "
         "market corner signal engine harbour valley meadow copper silver marble cotton timber "
         "lantern compass anchor ribbon basket candle mirror pencil ladder shelf kettle blanket "
         "orchard station tunnel island forest desert canyon glacier lagoon prairie plateau summit").split()


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# --- varied, structurally valid content -----------------------------------------------------------
def prose(n):
    out, size = [], 0
    while size < n:
        s = " ".join(R.choice(WORDS) for _ in range(R.randint(6, 18))).capitalize()
        s += R.choice([".", ".", "?", "; see attached.", f" ({R.randint(1, 999)})."]) + (" " if R.random() < .8 else "\n\n")
        out.append(s); size += len(s)
    return "".join(out)[:n].encode()


def csv(n):
    rows = ["date,account,amount,memo"]
    while sum(len(r) + 1 for r in rows) < n:
        rows.append(f"2026-{R.randint(1,12):02d}-{R.randint(1,28):02d},{R.randint(1000,9999)},"
                    f"{R.uniform(-5000,5000):.2f},{R.choice(WORDS)} {R.choice(WORDS)}")
    return ("\n".join(rows) + "\n").encode()


def png(w, h):
    raw = bytearray()
    fx, fy, ph = R.uniform(.01, .2), R.uniform(.01, .2), R.random() * 6
    for y in range(h):
        raw.append(0)
        for x in range(w):
            v = int(127 + 60 * ((x * fx + y * fy + ph) % 2 - 1)) & 255
            raw += bytes((v, (v + y) & 255, (v * 3 + x) & 255))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    z = zlib.compress(bytes(raw), 6)
    idat = b"".join(chunk(b"IDAT", z[k:k + 8192]) for k in range(0, len(z), 8192))   # libpng's default split
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + idat + chunk(b"IEND", b""))


def office(kind, n):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml",
                   "<doc>" + prose(n).decode() + "</doc>")
        if R.random() < .5:
            z.writestr("media/image1.png", png(R.randint(64, 400), R.randint(64, 300)))
    return bio.getvalue()


def pdf(n):
    """A multi-page PDF: one content stream per page (~4-16 KB each), with a real xref table."""
    pages = []
    while sum(len(p) for p in pages) < n:
        pages.append(prose(R.randint(4000, 16000)))
    k = len(pages)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % (3 + 2 * i) for i in range(k)) + b"] /Count %d >>" % k]
    for i, body in enumerate(pages):
        objs.append(b"<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>" % (4 + 2 * i))
        objs.append(b"<< /Length %d >>\nstream\n" % len(body) + body + b"\nendstream")
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out)); out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    return bytes(out)


def make_file(i):
    kind = R.choice(["txt", "txt", "csv", "png", "png", "docx", "xlsx", "pdf", "pdf", "dat"])
    n = int(R.lognormvariate(10.5, 1.3))                     # median ~36 KB, long tail
    n = max(500, min(n, 12 * MiB))
    data = {"txt": lambda: prose(n), "csv": lambda: csv(n), "png": lambda: png(R.randint(200, 1400), R.randint(150, 1000)),
            "docx": lambda: office("docx", n), "xlsx": lambda: office("xlsx", n), "pdf": lambda: pdf(n),
            "dat": lambda: R.randbytes(n)}[kind]()
    return kind, data


# --- guest: an aged NTFS volume -------------------------------------------------------------------
def build_guest(tag, nfiles, rounds=3):
    part = f"{W}/{tag}-part.raw"
    sh(f"truncate -s {a.guest_mb}M {part} && mkntfs -q -F -Q -c 4096 -p {2048} -L {tag.upper()} {part}")
    sh(f"ntfs-3g {part} /mnt/x")
    dirs = ["Alpha/One", "Alpha/Two/2026", "Media/Set", "Ledger", "Notes/Long Name", "Misc", "Archive/Old"]
    for d in dirs:
        os.makedirs(f"/mnt/x/{d}", exist_ok=True)
    live, budget, used, i = {}, int(a.guest_mb * MiB * 0.6), 0, 0
    for rnd in range(rounds):
        for _ in range(nfiles // rounds):
            kind, data = make_file(i)
            if used + len(data) > budget:
                break
            name = f"{R.choice(dirs)}/{kind}_{i:04d}.{kind}"
            open(f"/mnt/x/{name}", "wb").write(data)
            live[name] = data; used += len(data); i += 1
        for name in R.sample(sorted(live), k=len(live) // 5):          # delete some
            os.remove(f"/mnt/x/{name}"); used -= len(live.pop(name))
        for name in R.sample(sorted(live), k=min(len(live), 6)):       # grow some: fragments inside the guest
            if name.endswith((".txt", ".csv", ".dat")):
                extra = prose(R.randint(20_000, 400_000)) if not name.endswith(".dat") else R.randbytes(R.randint(20_000, 400_000))
                with open(f"/mnt/x/{name}", "ab") as f:
                    f.write(extra)
                live[name] += extra
        sh("sync")
    sh("umount /mnt/x")
    return part, live


def make_disk(part, tag):
    disk = f"{W}/{tag}-disk.raw"                                  # GPT disk, data partition at 1 MiB
    sh(f"truncate -s {a.guest_mb + 2}M {disk}")
    sh(f"echo 'label: gpt\\nstart=2048, size={a.guest_mb * 2048}, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' | sfdisk -q {disk}")
    sh(f"dd if={part} of={disk} bs=1M seek=1 conv=notrunc status=none")
    return disk


def to_vhdx(disk, path):
    """Dynamic VHDX with payload blocks allocated in random order, as a running guest does."""
    bs = a.block_mb * MiB
    size = os.path.getsize(disk)
    sh(f"qemu-img create -q -f vhdx -o subformat=dynamic,block_size={a.block_mb}M,log_size=1M {path} {size}")
    D = open(disk, "rb").read()
    order = [k for k in range(0, size, bs) if D[k:k + bs].count(0) != len(D[k:k + bs])]
    R.shuffle(order)
    cmds = []
    for n, k in enumerate(order):
        open(f"{W}/chunk{n}", "wb").write(D[k:k + bs])
        cmds += ["-c", f"write -q -s {W}/chunk{n} {k} {min(bs, size - k)}"]
    subprocess.run(["qemu-io", "-f", "vhdx"] + cmds + [path], check=True, stdout=subprocess.DEVNULL)
    for n in range(len(order)):
        os.remove(f"{W}/chunk{n}")
    return open(path, "rb").read()


part, truth_files = build_guest("guest", a.files)
if not a.no_decoys:
    # The decoy: the same VM's disk in a different state, written to the host and deleted long ago.
    # Copy the guest volume and change it: delete some files, rewrite others, add new ones.
    sh(f"cp {part} {W}/old-part.raw && ntfs-3g {W}/old-part.raw /mnt/x")
    names = sorted(truth_files)
    for n in R.sample(names, k=len(names) // 6):
        os.remove(f"/mnt/x/{n}")
    for n in R.sample(names, k=len(names) // 6):
        if os.path.exists(f"/mnt/x/{n}"):
            open(f"/mnt/x/{n}", "wb").write(make_file(0)[1])
    for k in range(20):
        open(f"/mnt/x/Archive/Old/older_{k:03d}.dat", "wb").write(make_file(k)[1])
    sh("sync"); sh("umount /mnt/x")
    V_old = to_vhdx(make_disk(f"{W}/old-part.raw", "old"), f"{W}/guest-old.vhdx")
    other_part, _ = build_guest("other", a.files // 2, rounds=2)
    V_other = to_vhdx(make_disk(other_part, "other"), f"{W}/other-vm.vhdx")
V = to_vhdx(make_disk(part, "guest"), f"{W}/guest.vhdx")

# --- host: aged, then the container grows interleaved with other writes ----------------------------
host = f"{W}/host.raw"
sh(f"truncate -s {a.host_mb}M {host} && mkntfs -q -F -Q -L HOST {host}")
sh(f"ntfs-3g {host} /mnt/x")
os.makedirs("/mnt/x/Users/Public/Documents", exist_ok=True)
noise, nid = [], 0


def write_noise(lo, hi):
    global nid
    p = f"/mnt/x/Users/Public/Documents/n{nid:05d}.bin"; nid += 1
    with open(p, "wb") as f:
        f.write(R.randbytes(R.randint(lo, hi)))
    noise.append(p)


def delete_noise(k):
    for p in R.sample(noise, k=min(k, len(noise))):
        os.remove(p); noise.remove(p)


for _ in range(3):                                       # age the host
    for _ in range(a.age_files):
        write_noise(4096, a.age_max_kb * 1024)
    delete_noise(len(noise) // 2)
    sh("sync")
if not a.no_decoys:
    open("/mnt/x/guest-old.vhdx", "wb").write(V_old)    # an older copy, later deleted
    sh("sync")
    for _ in range(40):
        write_noise(4096, 4 * MiB)
    os.remove("/mnt/x/guest-old.vhdx")
    delete_noise(20)
    sh("sync")
    os.makedirs("/mnt/x/VMs", exist_ok=True)
    open("/mnt/x/VMs/other-vm.vhdx", "wb").write(V_other)  # a second VM, still live
    sh("sync")
# the target grows in chunks while the host keeps working
os.makedirs("/mnt/x/VMs", exist_ok=True)
pos = 0
with open("/mnt/x/VMs/guest.vhdx", "wb") as f:
    while pos < len(V):
        n = min(len(V) - pos, R.randint(1, 24) * MiB + R.randrange(0, 64) * 4096)
        f.write(V[pos:pos + n]); f.flush(); os.fsync(f.fileno()); pos += n
        if R.random() < .7:
            write_noise(4096, 8 * MiB)
        if R.random() < .4:
            delete_noise(R.randint(1, 3))
sh("sync"); sh("umount /mnt/x")

# ground truth runlist from The Sleuth Kit
inode = subprocess.run(["ifind", "-n", "VMs/guest.vhdx", host], capture_output=True, text=True).stdout.strip()
ist = subprocess.run(["istat", "-r", host, inode], capture_output=True, text=True).stdout
fsstat = subprocess.run(["fsstat", host], capture_output=True, text=True).stdout
cl = int(re.search(r"Cluster Size: (\d+)", fsstat).group(1))
sect = ist[ist.index("Type: $DATA"):]
size = int(re.search(r"size: (\d+)", sect).group(1))
RUNLIST, fo = [], 0
for m in re.finditer(r"Starting address: (\d+), length: (\d+)", sect):
    lcn, ln = int(m.group(1)), int(m.group(2)) * cl
    RUNLIST.append(dict(file_offset=fo, length=min(ln, size - fo), host_offset=lcn * cl))
    fo += ln
assert size == len(V) and fo >= size, (size, len(V), fo)
json.dump(RUNLIST, open(f"{a.out}/truth-runlist.json", "w"))
# the container's own block table, for the headerless oracle (the host copy may be destroyed later)
import sys; sys.path.insert(0, "/src")
from amanecer.containers.vhdx.assemble import layout as _vhdx_layout
_L = _vhdx_layout(lambda o, n: V[o:o + n])
json.dump(dict(block_size=_L.block_size, virtual_size=_L.virtual_size, blocks={str(k): v for k, v in _L.blocks.items()}),
          open(f"{a.out}/truth-blocks.json", "w"))

# delete the target, then keep using the host
sh(f"ntfs-3g {host} /mnt/x")
os.remove("/mnt/x/VMs/guest.vhdx")
sh("sync")
delete_noise(25)                                           # neighbours freed: free extents merge
written = 0
while written < a.overwrite_mb * MiB:                      # scattered new data
    n = R.randint(4096, 3 * MiB); write_noise(n, n); written += n
sh("sync"); sh("umount /mnt/x")

H = bytearray(open(host, "rb").read())
open(f"{a.out}/host.raw", "wb").write(H)
name = "guest.vhdx".encode("utf-16-le")
i, wiped, wiped_at = 0, 0, []
while True:
    i = H.find(name, i)
    if i < 0:
        break
    r = i - i % 1024
    if H[r:r + 4] == b"FILE" and H.find("guest-old".encode("utf-16-le"), r, r + 1024) < 0:
        H[r:r + 1024] = bytes(1024); wiped += 1; wiped_at.append(r)
    i += 1
open(f"{a.out}/host-nomft.raw", "wb").write(H)
json.dump(wiped_at, open(f"{a.out}/nomft-records.json", "w"))   # lets the harness drop host-nomft.raw
json.dump(dict(params=vars(a), files=truth_files and {k: sha(v) for k, v in truth_files.items()},
               format="vhdx", container_sha256=sha(V), container_size=len(V), partition_offset=MiB,
               fragments=[dict(file_offset=e["file_offset"], file_end=e["file_offset"] + e["length"],
                               host_offset=e["host_offset"]) for e in RUNLIST],
               mft_records_wiped=wiped, host_size=len(H), truth_source="sleuthkit istat -r",
               decoys=dict(old_copy=not a.no_decoys, other_vm=not a.no_decoys)),
          open(f"{a.out}/truth.json", "w"), indent=1)
print(f"files={len(truth_files)} vhdx={len(V) / MiB:.1f}MiB fragments={len(RUNLIST)} host={len(H) / MiB:.0f}MiB")
