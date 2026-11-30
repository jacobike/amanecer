#!/usr/bin/env python3
"""Build a synthetic recovery case. Runs INSIDE the amanecer-test container
(needs ntfs-3g, mkntfs, qemu-img, sfdisk, FUSE). Writes to --out:

  host.raw            host NTFS image with the container deleted (record kept)
  host-nomft.raw      same, with the container's MFT FILE record zeroed
  truth.json          file hashes, container hash, exact fragment layout, parameters

Container formats: vhdx (dynamic), vhd (dynamic), vhd-fixed, vmdk (monolithic sparse), qcow2 (v3),
qcow2-v2c (v2, compressed clusters), qcow2-extl2 (extended L2, 128 KiB clusters), qcow2-zstd
(zstd-compressed), vdi, vmdk-stream (qemu's stream-optimized layout), vmdk-stream-vmware
(grain tables and footer at the end, as VMware tools write them), ova (that VMDK in a tar).
--chain puts a parent and a differencing child on the host (vhdx: .avhdx written by
diffgen.py; vhd: VHD differencing by diffgen.py; vmdk/qcow2: qemu-img convert -B) and deletes
both. --vhdx-log leaves the last changes only in the VHDX log (diffgen.py vhdxlog).
--hyperv approximates what Hyper-V and a Windows guest produce, as far as open tools allow:
a Windows-style GPT (EFI system FAT32, MSR, NTFS data, NTFS recovery), 32 MiB VHDX blocks,
payload blocks allocated in a random order rather than in virtual-disk order, and uneven
host holes so the file fragments at arbitrary sizes.

Everything is synthetic: random bytes and generated text only.
"""
import argparse, hashlib, io, json, os, random, struct, subprocess, zipfile

MiB = 1 << 20
ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--frags", type=int, default=2, help="target number of host holes")
ap.add_argument("--gpt", action="store_true", help="guest disk with a GPT partition table")
ap.add_argument("--guest-mb", type=int, default=256)
ap.add_argument("--block-mb", type=int, default=1)
ap.add_argument("--files", type=int, default=80)
ap.add_argument("--overwrite-mb", type=int, default=0, help="new host file written after the deletion")
ap.add_argument("--format", default="vhdx", choices=("vhdx", "vhd", "vhd-fixed", "vmdk", "qcow2", "qcow2-v2c",
                                                     "qcow2-extl2", "qcow2-zstd", "vdi", "vmdk-stream",
                                                     "vmdk-stream-vmware", "ova", "qcow2-snap", "qcow2-aes",
                                                     "qcow2-luks", "vmdk-flat", "vmdk-split-flat",
                                                     "vmdk-split-sparse", "vmdk-vmfs", "vmdk-vmfsthin",
                                                     "vmdk-split-delta"))
ap.add_argument("--chain", action="store_true",
                help="parent + differencing child (avhdx / VHD differencing / VMDK delta / qcow2 overlay), "
                     "both deleted; truth is the child's guest")
ap.add_argument("--vhdx-log", action="store_true", help="VHDX whose last changes are only in its log")
ap.add_argument("--new-files", type=int, default=12, help="files added in the second state (--chain, --vhdx-log)")
ap.add_argument("--hyperv", action="store_true", help="Windows/Hyper-V-like layout (see module docstring)")
ap.add_argument("--uneven", action="store_true", help="host holes of random sizes")
ap.add_argument("--guest-fs", default="ntfs",
                choices=("ntfs", "ext4", "ext4-nocsum", "ext3", "ext2", "xfs", "xfs4", "fat32", "exfat"),
                help="guest file system (Linux kinds and FAT32: kernel mount on a loop device, needs --privileged; "
                     "exFAT: exfat-fuse; xfs4 (v4, no CRCs; this kernel cannot mount it): populated by mkfs.xfs -p)")
ap.add_argument("--shuffle", action="store_true",
                help="VHDX payload blocks in random order, as a running guest allocates them, with the blocks "
                     "holding the partition table and the guest file system's start written last, so fragment 0 "
                     "holds no readable guest metadata")
ap.add_argument("--container", help="put this existing container file on the host instead of generating one (--format names its kind; no guest is generated)")
ap.add_argument("--truth", help="with --container: JSON {guest path: sha256} of the reference file hashes")
ap.add_argument("--partition-offset", type=int, default=0,
                help="with --container: byte offset in the guest disk of the volume --truth describes")
a = ap.parse_args()
R = random.Random(a.seed)
os.makedirs(a.out, exist_ok=True)
W = "/tmp/case"; os.makedirs(W, exist_ok=True); os.makedirs("/mnt/x", exist_ok=True)


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def loop_mount(img, ro=False):
    """Mount a Linux guest image through an explicitly attached loop device (Docker Desktop shares
    one kernel between containers; the device is detached again before anything reads the image)."""
    dev = subprocess.run(["losetup", "-f", "--show"] + (["-r"] if ro else []) + [img],
                         check=True, capture_output=True, text=True).stdout.strip()
    if a.guest_fs == "exfat":
        r = subprocess.run(["mount.exfat-fuse"] + (["-o", "ro"] if ro else []) + [dev, "/mnt/x"],
                           capture_output=True, text=True)
    else:
        opts = (["-o", "ro,nouuid,norecovery" if a.guest_fs == "xfs" else ("ro" if a.guest_fs in ("fat32", "ext2") else "ro,noload")]
                if ro else (["-o", "nouuid"] if a.guest_fs == "xfs" else []))
        r = subprocess.run(["mount"] + opts + [dev, "/mnt/x"], capture_output=True, text=True)
    if r.returncode:
        subprocess.run(["losetup", "-d", dev])
        raise RuntimeError(r.stderr + subprocess.run("dmesg | tail -4", shell=True, capture_output=True, text=True).stdout)
    return dev


def loop_umount(dev, snapshot=None):
    """Unmount; with snapshot, first copy the image while the file system is frozen. Freezing writes
    all metadata in place (XFS checkpoints its log), so the copy is consistent even if the kernel
    keeps the superblock alive after umount, which Docker Desktop's shared kernel was seen to do."""
    sh("sync")
    if a.guest_fs in ("exfat", "fat32"):
        sh("umount /mnt/x")                    # FUSE / vfat: written back on umount; no freeze needed
        subprocess.run(["losetup", "-d", dev], check=True)
        if snapshot:
            sh(f"cp --sparse=always {snapshot[0]} {snapshot[1]}")
        return
    if snapshot:
        sh("fsfreeze -f /mnt/x")
        sh(f"cp --sparse=always {snapshot[0]} {snapshot[1]}")
        sh("fsfreeze -u /mnt/x")
    sh("umount /mnt/x")
    subprocess.run(["losetup", "-d", dev], check=True)


def sha(b):
    return hashlib.sha256(b).hexdigest()


SET, PSET, SNAP, PASSPHRASE = None, None, {}, None      # (set by the generator branch below)
if a.container:
    # A container written by someone else (a vendor image, a public test file). Its guest was not
    # generated here, so there is no generated truth: --truth gives the reference file hashes (path -> sha256,
    # e.g. from The Sleuth Kit), and the container bytes go onto the host unchanged.
    import shutil, tarfile
    cont = f"{W}/{os.path.basename(a.container)}"
    shutil.copyfile(a.container, cont)
    truth = json.load(open(a.truth)) if a.truth else {}
    PARENT, INNER, CROSS, TRUTH_BEFORE, part_offset = None, 0, {}, None, a.partition_offset
    src = cont
    if a.format == "ova":
        with tarfile.open(cont) as t:
            m = next(m for m in t.getmembers() if m.name.lower().endswith(".vmdk"))
            INNER = m.offset_data
        INNER_V = open(cont, "rb").read()[INNER:INNER + m.size]
        src = f"{W}/inner.vmdk"; open(src, "wb").write(INNER_V)
    disk = f"{W}/disk.raw"
    sh(f"qemu-img convert -O raw {src} {disk}")
else:
    # --- guest volume with files --------------------------------------------------
    part = f"{W}/part.raw"
    # Windows records the partition start in the boot sector ("hidden sectors"); do the same.
    hidden = (1 + 100 + 16) * 2048 if a.hyperv else (2048 if a.gpt else 0)
    MKFS = {"ext4": "mkfs.ext4 -q -F -L GUEST", "ext4-nocsum": "mkfs.ext4 -q -F -O ^metadata_csum -L GUEST",
            "ext3": "mkfs.ext3 -q -F -L GUEST", "ext2": "mkfs.ext2 -q -F -L GUEST", "xfs": "mkfs.xfs -q -f -L GUEST",
            "fat32": "mkfs.vfat -F 32 -s 8 -n GUEST", "exfat": "mkfs.exfat -L GUEST"}
    MNT = "/mnt/x"
    if a.guest_fs == "ntfs":
        sh(f"truncate -s {a.guest_mb}M {part} && mkntfs -q -F -Q -c 4096 -p {hidden} -L GUEST {part}")
        sh(f"ntfs-3g {part} /mnt/x")
    elif a.guest_fs == "xfs4":
        # The kernel here has no v4 XFS support: stage the files, then mkfs.xfs -p builds the file system
        # from a prototype file (mkfs.xfs(8), "-p protofile").
        MNT = "/tmp/stage"; os.makedirs(MNT, exist_ok=True)
    else:
        sh(f"truncate -s {a.guest_mb}M {part} && {MKFS[a.guest_fs]} {part}")
        LOOP = loop_mount(part)
    truth = {}
    dirs = ["Alpha/One", "Alpha/Two/2026", "Media/Set", "Ledger", "Notes/Long Name"]
    if a.guest_fs == "xfs4":
        dirs = [d.replace(" ", "_") for d in dirs]   # prototype files are whitespace-separated
    for d in dirs:
        os.makedirs(f"{MNT}/{d}", exist_ok=True)
    budget = int(a.guest_mb * MiB * 0.55)
    used = 0
    for i in range(a.files):
        kind = R.choice(["txt", "txt", "jpg", "pdf", "docx", "csv"])
        d = R.choice(dirs)
        if kind in ("txt", "csv"):
            line = f"Synthetic {kind} record {i} line ".encode()
            data = (line * (R.randint(200, 6000) // len(line) * 10))[:R.randint(3000, 400000)]
        elif kind == "jpg":
            data = b"\xff\xd8\xff\xe0" + R.randbytes(R.randint(100_000, 5 * MiB)) + b"\xff\xd9"
        elif kind == "pdf":
            data = b"%PDF-1.4\n" + R.randbytes(R.randint(20_000, 2 * MiB)) + b"\n%%EOF\n"
        else:
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w") as z:
                z.writestr("word/document.xml", f"<doc>synthetic {i}</doc>" * R.randint(10, 2000))
                z.writestr("media/blob.bin", R.randbytes(R.randint(1000, 500_000)))
            data = bio.getvalue()
        if used + len(data) > budget:
            break
        used += len(data)
        name = f"{d}/{kind}_{i:04d}.{kind}"
        with open(f"{MNT}/{name}", "wb") as f:
            f.write(data)
        truth[name] = sha(data)
    if a.guest_fs != "ntfs":
        # Linux-specific metadata worth anchoring: a large directory (ext4 htree / XFS leaf-node
        # directory) and files grown by interleaved appends, so their block maps fragment (ext4 extent
        # tree blocks, XFS bmap B+tree blocks).
        os.makedirs(f"{MNT}/Logs/many", exist_ok=True)
        for i in range(1500):
            with open(f"{MNT}/Logs/many/entry_{i:05d}.log", "wb") as f:
                data = f"synthetic log entry {i}\n".encode() * 20
                f.write(data)
            truth[f"Logs/many/entry_{i:05d}.log"] = sha(data)
        grow = {f"Logs/grown_{k}.txt": bytearray() for k in range(4)}
        hs = {k: open(f"{MNT}/{k}", "wb") for k in grow}
        for step in range(600):
            for k, f in hs.items():
                chunk = f"step {step} of {k} synthetic line\n".encode() * R.randint(50, 200)
                f.write(chunk); f.flush(); os.fsync(f.fileno())
                grow[k] += chunk
        for k, f in hs.items():
            f.close()
            truth[k] = sha(bytes(grow[k]))
    if a.guest_fs == "ntfs":
        sh("sync"); sh("umount /mnt/x")
    elif a.guest_fs == "xfs4":
        def proto(d, ind):
            out = []
            for n in sorted(os.listdir(d)):
                p = os.path.join(d, n)
                if os.path.isdir(p):
                    out += [f"{ind}{n} d--755 0 0"] + proto(p, ind + " ") + [f"{ind}$"]
                else:
                    out.append(f"{ind}{n} ---644 0 0 {p}")
            return out
        open(f"{W}/proto", "w").write("\n".join(["/dev/null", "0 0", "d--755 0 0"] + proto(MNT, " ") + ["$", ""]))
        sh(f"truncate -s {a.guest_mb}M {part} && mkfs.xfs -q -f -m crc=0 -L GUEST -p {W}/proto {part}")
    else:
        loop_umount(LOOP, (part, part + ".frozen"))
        os.replace(part + ".frozen", part)
        # the guest image must hold what truth.json says (guards against a write lost in the loop device)
        LOOP = loop_mount(part, ro=True)
        n_found = sum(len(fs) for _, _, fs in os.walk("/mnt/x"))
        loop_umount(LOOP)
        assert n_found >= len(truth), f"guest holds {n_found} files, truth {len(truth)}"

    # --- guest disk (optionally GPT) and container --------------------------------
    disk = part
    part_offset = 0
    if a.hyperv:
        # Windows-style GPT: ESP 100 MiB (FAT32), MSR 16 MiB, data (the generated NTFS), recovery 64 MiB (NTFS)
        disk = f"{W}/disk.raw"
        esp, msr, rec = 100, 16, 64
        part_offset = (1 + esp + msr) * MiB
        sh(f"truncate -s {1 + esp + msr + a.guest_mb + rec + 1}M {disk}")
        S = MiB // 512
        sh(f"echo 'label: gpt\n"
           f"start={S}, size={esp * S}, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\n"
           f"start={(1 + esp) * S}, size={msr * S}, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE\n"
           f"start={(1 + esp + msr) * S}, size={a.guest_mb * S}, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n"
           f"start={(1 + esp + msr + a.guest_mb) * S}, size={rec * S}, type=DE94BBA4-06D1-4D40-A16A-BFD50179D6AC' "
           f"| sfdisk -q {disk}")
        sh(f"truncate -s {esp}M {W}/esp.raw && mkfs.vfat -F 32 -n SYSTEM {W}/esp.raw")
        sh(f"truncate -s {rec}M {W}/rec.raw && mkntfs -q -F -Q -c 4096 -L Recovery {W}/rec.raw")
        sh(f"dd if={W}/esp.raw of={disk} bs=1M seek=1 conv=notrunc status=none")
        sh(f"dd if={part} of={disk} bs=1M seek={1 + esp + msr} conv=notrunc status=none")
        sh(f"dd if={W}/rec.raw of={disk} bs=1M seek={1 + esp + msr + a.guest_mb} conv=notrunc status=none")
    elif a.gpt:
        disk = f"{W}/disk.raw"
        part_offset = 1 * MiB
        sh(f"truncate -s {a.guest_mb + 2}M {disk}")
        sects = a.guest_mb * MiB // 512
        ptype = ("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" if a.guest_fs in ("ntfs", "fat32", "exfat")
                 else "0FC63DAF-8483-4772-8E79-3D69D8477DE4")
        sh(f"echo 'label: gpt\nstart=2048, size={sects}, type={ptype}' | sfdisk -q {disk}")
        sh(f"dd if={part} of={disk} bs=1M seek=1 conv=notrunc status=none")

    # --- second guest state (checkpoint child / state reached through the VHDX log) ----------------
    diskB = None
    TRUTH_BEFORE = None
    if a.chain or a.vhdx_log or a.format == "qcow2-snap":
        TRUTH_BEFORE = dict(truth)                 # the first state (parent / before the log), for scoring
        R2 = random.Random(a.seed + 7919)          # separate stream: the first state stays as before
        partB = f"{W}/partB.raw"
        sh(f"cp --sparse=never {part} {partB}")
        sh(f"ntfs-3g {partB} /mnt/x")
        names = sorted(truth)
        for name in R2.sample(names, max(1, len(names) // 8)):        # rewrite some files in place
            old_len = os.path.getsize(f"/mnt/x/{name}")
            kind = name.rsplit(".", 1)[-1]
            if kind in ("txt", "csv"):
                line = f"Synthetic {kind} revision {name} line ".encode()
                data = (line * (old_len // len(line) + 2))[:max(200, old_len)]
            elif kind == "jpg":
                data = b"\xff\xd8\xff\xe0" + R2.randbytes(max(100, old_len - 6)) + b"\xff\xd9"
            elif kind == "pdf":
                data = b"%PDF-1.4\n" + R2.randbytes(max(100, old_len - 16)) + b"\n%%EOF\n"
            else:
                bio = io.BytesIO()
                with zipfile.ZipFile(bio, "w") as z:
                    z.writestr("word/document.xml", "<doc>synthetic revision</doc>" * R2.randint(10, 2000))
                    z.writestr("media/blob.bin", R2.randbytes(max(100, old_len // 2)))
                data = bio.getvalue()
            with open(f"/mnt/x/{name}", "r+b") as f:
                f.write(data)
                f.truncate(len(data))
            truth[name] = sha(data)
        os.makedirs("/mnt/x/Checkpoint", exist_ok=True)
        for i in range(a.new_files):                                  # and add new ones
            data = (f"Synthetic checkpoint note {i} ".encode() * R2.randint(50, 4000)) if i % 2 else \
                b"%PDF-1.4\n" + R2.randbytes(R2.randint(20_000, 600_000)) + b"\n%%EOF\n"
            name = f"Checkpoint/new_{i:03d}.{'txt' if i % 2 else 'pdf'}"
            with open(f"/mnt/x/{name}", "wb") as f:
                f.write(data)
            truth[name] = sha(data)
        sh("sync"); sh("umount /mnt/x")
        diskB = f"{W}/diskB.raw"
        if disk == part:
            sh(f"cp --sparse=never {partB} {diskB}")
        else:
            sh(f"cp --sparse=never {disk} {diskB} && dd if={partB} of={diskB} bs=1M seek={part_offset // MiB} "
               f"conv=notrunc status=none")


    def to_vmware_stream(src, dst):
        """Rewrite qemu-img's stream-optimized VMDK (tables in the header area) the way VMware tools
        lay one out: header with gdOffset = GD_AT_END, grains, then grain table markers, the grain
        directory, a footer (header copy naming the GD) and the end-of-stream marker."""
        S = open(src, "rb").read()
        (_m, ver, flags, cap, gs, doff, dsz, gtes, rgd, gd, over) = struct.unpack_from("<4sIIQQQQIQQQ", S, 0)
        ngt = -(-cap // (gs * gtes))
        gdl = struct.unpack_from(f"<{ngt}I", S, gd * 512)
        grains = []
        for i, gt in enumerate(gdl):
            if not gt:
                continue
            ents = struct.unpack_from(f"<{gtes}I", S, gt * 512)
            for j, g in enumerate(ents):
                if g > 1:
                    lba, size = struct.unpack_from("<QI", S, g * 512)
                    grains.append((i * gtes + j, S[g * 512:g * 512 + -(-(12 + size) // 512) * 512]))
        hdr = bytearray(S[:512])
        struct.pack_into("<QQ", hdr, 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4, 0, 0xFFFFFFFFFFFFFFFF)   # rgd 0, gd at end
        out = bytearray(hdr) + S[512:over * 512]
        for k in range(1, over):                                   # drop the qemu tables from the header area
            if k * 512 >= doff * 512 + dsz * 512:
                out[k * 512:(k + 1) * 512] = bytes(512)
        offs = {}
        for g, blob in grains:
            offs[g] = len(out) // 512
            out += blob
        gt_secs = -(-gtes * 4 // 512)
        gtpos = []
        for i in range(ngt):
            ents = [offs.get(i * gtes + j, 0) for j in range(gtes)]
            if not any(ents):
                gtpos.append(0)
                continue
            out += struct.pack("<QII", gt_secs, 0, 1).ljust(512, b"\0")
            gtpos.append(len(out) // 512)
            out += struct.pack(f"<{gtes}I", *ents).ljust(gt_secs * 512, b"\0")
        gd_secs = -(-ngt * 4 // 512)
        out += struct.pack("<QII", gd_secs, 0, 2).ljust(512, b"\0")
        gd_at = len(out) // 512
        out += struct.pack(f"<{ngt}I", *gtpos).ljust(gd_secs * 512, b"\0")
        out += struct.pack("<QII", 1, 0, 3).ljust(512, b"\0")
        foot = bytearray(hdr)
        struct.pack_into("<QQ", foot, 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4, 0, gd_at)
        out += foot + bytes(512)                                   # footer, end-of-stream marker
        open(dst, "wb").write(out)


    EXT = {"vhdx": "vhdx", "vhd": "vhd", "vhd-fixed": "vhd", "vmdk": "vmdk", "qcow2": "qcow2", "qcow2-v2c": "qcow2",
           "qcow2-extl2": "qcow2", "qcow2-zstd": "qcow2", "vdi": "vdi", "vmdk-stream": "vmdk",
           "vmdk-stream-vmware": "vmdk", "ova": "ova", "qcow2-snap": "qcow2", "qcow2-aes": "qcow2",
           "qcow2-luks": "qcow2"}.get(a.format, "vmdk")
    cont = f"{W}/guest.{EXT}"
    QOPT = {"qcow2": "", "qcow2-v2c": "-c -o compat=0.10", "qcow2-extl2": "-o extended_l2=on,cluster_size=128k",
            "qcow2-zstd": "-c -o compression_type=zstd"}
    # synthetic test key (truth.json records it; the harness passes it like --passphrase-file)
    PASSPHRASE = f"synthetic-key-{a.seed}"
    SECRET = f"--object secret,id=sec0,data={PASSPHRASE}"
    QOPT.update({"qcow2-aes": f"{SECRET} -o encrypt.format=aes,encrypt.key-secret=sec0",
                 "qcow2-luks": f"{SECRET} -o encrypt.format=luks,encrypt.key-secret=sec0,encrypt.iter-time=50"})
    SNAP = {}
    PARENT = None
    INNER = 0
    # VMDK descriptor sets (tests/gen/vmdkset.py): the descriptor and its extent files, in order
    VSET = {"vmdk-flat": "monolithicFlat", "vmdk-split-flat": "twoGbMaxExtentFlat",
            "vmdk-split-sparse": "twoGbMaxExtentSparse", "vmdk-vmfs": "vmfs", "vmdk-vmfsthin": "vmfsThin"}
    SET, PSET = None, None
    sys_path_gen = "/gen"


    def build_set(kind, raw, name, parent_desc=None):
        import sys as _s
        _s.path.insert(0, sys_path_gen)
        import vmdkset
        d = f"{W}/set-{name}"
        os.makedirs(d, exist_ok=True)
        r = vmdkset.build(kind, raw, d, name, 3, parent_desc, a.seed)
        CROSS[f"qemu_reads_back_{name}"] = r["qemu_reads_back"]
        return [f"{d}/{f}" for f in r["files"]]
    CROSS = {}
    if a.chain:
        # parent holds the first state; the child (checkpoint / differencing / delta / overlay) the second
        PARENT = f"{W}/base.{EXT}"
        if a.format == "vhdx":
            cont = f"{W}/guest.avhdx"
            sh(f"qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size={a.block_mb}M {disk} {PARENT}")
            sh(f"python3 /gen/diffgen.py avhdx {PARENT} {disk} {diskB} {cont} --seed {a.seed}")
        elif a.format == "vhd":
            sh(f"qemu-img convert -f raw -O vpc -o subformat=dynamic,force_size=on {disk} {PARENT}")
            sh(f"python3 /gen/diffgen.py vhddiff {PARENT} {disk} {diskB} {cont} --seed {a.seed}")
        elif a.format == "vmdk":
            sh(f"qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse {disk} {PARENT}")
            sh(f"qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse -B {PARENT} -F vmdk {diskB} {cont}")
        elif a.format == "vmdk-split-delta":
            # parent: a monolithicFlat set (first state); child: a split sparse delta link (second state)
            PSET = build_set("monolithicFlat", disk, "base")
            os.makedirs(f"{W}/set-guest", exist_ok=True)
            sh(f"cp {disk} {W}/set-guest/parent.raw && cp {PSET[0]} {W}/set-guest/")
            sh(f"cp {PSET[1]} {W}/set-guest/")
            SET = build_set("twoGbMaxExtentSparse", diskB, "guest", f"{W}/set-guest/{os.path.basename(PSET[0])}")
            os.remove(f"{W}/set-guest/parent.raw")
            PARENT = None
        elif a.format.startswith("qcow2"):
            sh(f"qemu-img convert -f raw -O qcow2 {QOPT[a.format]} {disk} {PARENT}")
            sh(f"qemu-img convert -f raw -O qcow2 {QOPT[a.format].replace('-c ', '')} -B {PARENT} -F qcow2 "
               f"{diskB} {cont}")
        else:
            raise SystemExit("--chain: vhdx, vhd, vmdk or qcow2*")
        if a.format in ("vhdx", "vhd"):
            # independent check of the generator: libvhdi merges child and parent. libvhdi 20210425
            # does not honour sparse VHD sector bitmaps, so for VHD it checks a twin child whose
            # absent sectors hold the parent's bytes (headers, BAT, locators and linkage are the same).
            os.makedirs("/mnt/vh", exist_ok=True)
            chk = cont
            if a.format == "vhd":
                chk = f"{W}/twin.vhd"
                sh(f"python3 /gen/diffgen.py vhddiff {PARENT} {disk} {diskB} {chk} --seed {a.seed} --fill-absent")
            r = subprocess.run(["vhdimount", chk, "/mnt/vh"], capture_output=True, cwd=W)
            ok = r.returncode == 0 and os.path.exists("/mnt/vh/vhdi2")
            if ok:
                with open("/mnt/vh/vhdi2", "rb") as f1, open(diskB, "rb") as f2:
                    ok = f1.read() == f2.read()
            subprocess.run(["umount", "/mnt/vh"], capture_output=True)
            CROSS = {"libvhdi_merge_matches": ok}
        disk = diskB
    elif a.vhdx_log:
        clean = f"{W}/clean.vhdx"
        sh(f"qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size={a.block_mb}M,log_size=16M {disk} {clean}")
        sh(f"python3 /gen/diffgen.py vhdxlog {clean} {disk} {diskB} {cont} --seed {a.seed}")
        # independent check of the generator: qemu replays the log and must reach the second state
        sh(f"cp {cont} {W}/qreplay.vhdx && (qemu-img check -q -r all {W}/qreplay.vhdx || true) && "
           f"qemu-img convert -O raw {W}/qreplay.vhdx {W}/qreplay.raw")
        CROSS = {"qemu_log_replay_matches": open(f"{W}/qreplay.raw", "rb").read() == open(diskB, "rb").read()}
        os.remove(f"{W}/qreplay.raw"); os.remove(f"{W}/qreplay.vhdx")
        disk = diskB
    elif a.format in VSET:
        SET = build_set(VSET[a.format], disk, "guest")
    elif a.format == "qcow2-snap":
        # internal snapshot of the first state, then the second state written into the active image
        sh(f"qemu-img convert -f raw -O qcow2 {disk} {cont}")
        sh(f"qemu-img snapshot -c before-update {cont}")
        D1, D2 = open(disk, "rb").read(), open(diskB, "rb").read()
        cmds, n = [], 0
        for k in range(0, len(D2), 65536):
            if D1[k:k + 65536] != D2[k:k + 65536]:
                open(f"{W}/chunk{n}", "wb").write(D2[k:k + 65536])
                cmds += ["-c", f"write -q -s {W}/chunk{n} {k} 65536"]
                n += 1
        subprocess.run(["qemu-io", "-f", "qcow2"] + cmds + [cont], check=True, stdout=subprocess.DEVNULL)
        for k in range(n):
            os.remove(f"{W}/chunk{k}")
        # independent check: qemu reads the snapshot back as the first state, the active image as the second
        sh(f"qemu-img convert -O raw -l snapshot.name=before-update {cont} {W}/snap.raw")
        sh(f"qemu-img convert -O raw {cont} {W}/act.raw")
        CROSS = {"qemu_snapshot_matches": open(f"{W}/snap.raw", "rb").read() == D1,
                 "qemu_active_matches": open(f"{W}/act.raw", "rb").read() == D2}
        os.remove(f"{W}/snap.raw"); os.remove(f"{W}/act.raw")
        SNAP = dict(id="1", name="before-update", guest_disk_sha256=sha(D1))
        disk = diskB
    elif a.format in QOPT:
        sh(f"qemu-img convert -f raw -O qcow2 {QOPT[a.format]} {disk} {cont}")
        if a.format in ("qcow2-aes", "qcow2-luks"):
            # independent check: qemu decrypts the image back to the guest disk
            sh(f"qemu-img convert {SECRET} --image-opts driver=qcow2,file.filename={cont},encrypt.key-secret=sec0 "
               f"-O raw {W}/dec.raw")
            CROSS = {"qemu_decrypt_matches": open(f"{W}/dec.raw", "rb").read() == open(disk, "rb").read()}
            os.remove(f"{W}/dec.raw")
    elif a.format == "vdi":
        sh(f"qemu-img convert -f raw -O vdi {disk} {cont}")
    elif a.format in ("vmdk-stream", "vmdk-stream-vmware", "ova"):
        sv = f"{W}/stream.vmdk"
        sh(f"qemu-img convert -f raw -O vmdk -o subformat=streamOptimized {disk} {sv}")
        if a.format == "vmdk-stream-vmware" or a.format == "ova":
            to_vmware_stream(sv, f"{W}/vm.vmdk")
            sv = f"{W}/vm.vmdk"
        if a.format == "ova":
            import tarfile
            ovf = (b'<?xml version="1.0"?>\n<Envelope><References><File ovf:href="disk1.vmdk"/></References>'
                   b'<!-- synthetic appliance --></Envelope>\n')
            open(f"{W}/appliance.ovf", "wb").write(ovf)
            with tarfile.open(cont, "w", format=tarfile.USTAR_FORMAT) as t:
                t.add(f"{W}/appliance.ovf", "appliance.ovf")
                t.add(sv, "disk1.vmdk")
            INNER = 512 + -(-len(ovf) // 512) * 512 + 512
            assert open(cont, "rb").read()[INNER:INNER + 4] == b"KDMV"
            INNER_V = open(sv, "rb").read()
        else:
            sh(f"cp {sv} {cont}")
    elif a.format == "vhdx" and (a.hyperv or a.shuffle):
        # allocate payload blocks in random order, as a running guest does
        bs = a.block_mb * MiB
        size = os.path.getsize(disk)
        sh(f"qemu-img create -q -f vhdx -o subformat=dynamic,block_size={a.block_mb}M,log_size=1M {cont} {size}")
        D = open(disk, "rb").read()
        order = [k for k in range(0, size, bs) if D[k:k + bs].count(0) != len(D[k:k + bs])]
        R.shuffle(order)
        if a.shuffle:
            # the partition table and the guest file system's first 1 MiB go last: fragment 0 then holds
            # container metadata and guest blocks that are unreadable without them
            late = [k for k in order if k < part_offset + MiB]
            order = [k for k in order if k >= part_offset + MiB] + late
        cmds = []
        for n, k in enumerate(order):
            chunk = D[k:k + bs]
            open(f"{W}/chunk{n}", "wb").write(chunk)
            cmds += ["-c", f"write -q -s {W}/chunk{n} {k} {len(chunk)}"]
        subprocess.run(["qemu-io", "-f", "vhdx"] + cmds + [cont], check=True, stdout=subprocess.DEVNULL)
        for n in range(len(order)):
            os.remove(f"{W}/chunk{n}")
    elif a.format == "vhdx":
        sh(f"qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size={a.block_mb}M {disk} {cont}")
    elif a.format == "vhd":
        sh(f"qemu-img convert -f raw -O vpc -o subformat=dynamic,force_size=on {disk} {cont}")
    elif a.format == "vhd-fixed":
        sh(f"qemu-img convert -f raw -O vpc -o subformat=fixed,force_size=on {disk} {cont}")
    else:
        sh(f"qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse {disk} {cont}")
if SET:
    cont = SET[0]
V = open(cont, "rb").read()
CNAME = os.path.basename(cont)
PV = open(PARENT, "rb").read() if PARENT else b""
PNAME = os.path.basename(PARENT) if PARENT else None
VALL = len(V) + len(PV)
SETFILES = (PSET or []) + (SET or [])                    # copied in this order
if SETFILES:
    VALL = sum(os.path.getsize(f) for f in SETFILES)

# --- host volume: holes force fragmentation ------------------------------------
hole = (VALL // a.frags) + 3 * MiB
holes = [hole] * a.frags
if a.uneven:
    w = [R.uniform(0.3, 1.7) for _ in range(a.frags)]
    holes = [int(VALL * x / sum(w)) // 4096 * 4096 + R.randrange(1, 64) * 4096 for x in w]
host = f"{W}/host.raw"
host_mb = (2 * sum(holes) + VALL // 3) // MiB + 48
sh(f"truncate -s {host_mb}M {host} && mkntfs -q -F -Q -L HOST {host}")
sh(f"ntfs-3g {host} /mnt/x")
for k in range(2 * a.frags):
    with open(f"/mnt/x/filler_{k:02d}.bin", "wb") as f:
        f.write(R.randbytes(holes[k // 2] if k % 2 else R.choice(holes)))
sh("sync")
for k in range(1, 2 * a.frags, 2):
    os.remove(f"/mnt/x/filler_{k:02d}.bin")
sh("sync")
if PARENT:
    sh(f"cp --sparse=never {PARENT} /mnt/x/{PNAME} && sync")
if SETFILES:
    for f in SETFILES:
        sh(f"cp --sparse=never {f} /mnt/x/{os.path.basename(f)} && sync")
else:
    sh(f"cp --sparse=never {cont} /mnt/x/{CNAME} && sync")
sh("umount /mnt/x")
sh("umount /mnt/x 2>/dev/null || true")
# exact layout before anything can overwrite it (uses amanecer's NTFS parser from /src)
import sys; sys.path.insert(0, "/src")
from amanecer.fs import ntfs as _ntfs
from amanecer.core.image import Image as _Image
RUNLISTS = {}
with _Image(host) as _img:
    _v = _ntfs.Volume(_img.read, 0)
    for _n in range(_v.mft_record_count()):
        _r = _v.record(_n)
        if _r and _r.best_name() in (CNAME, PNAME) + tuple(os.path.basename(f) for f in SETFILES):
            _d = _r.data_attr()
            RUNLISTS[_r.best_name()] = [dict(file_offset=fo, length=min(ln, _d.data_size - fo), host_offset=h)
                                        for fo, ln, h in _ntfs.runs_to_extents(_d.runs, _v.boot.cluster)
                                        if h is not None]
SETTRUTH = None
if SETFILES:
    # every file of the set(s): its runlist, or where its resident text lies in the host MFT
    Hb = open(host, "rb").read()
    SETTRUTH = {}
    for grp, files in (("parent", PSET or []), ("child", SET or [])):
        if not files:
            continue
        ent = []
        for f in files:
            nm = os.path.basename(f)
            data = open(f, "rb").read()
            rl = RUNLISTS.get(nm) or []
            e = dict(name=nm, size=len(data), sha256=sha(data), runlist=rl)
            if not rl:
                e["resident_at"] = Hb.find(data[:64])
            ent.append(e)
        SETTRUTH[grp] = ent
    del Hb
    RUNLISTS[CNAME] = RUNLISTS.get(CNAME) or []
RUNLIST = RUNLISTS[CNAME]
json.dump(RUNLIST, open(f"{a.out}/truth-runlist.json", "w"))
if PARENT:
    json.dump(RUNLISTS[PNAME], open(f"{a.out}/truth-runlist-parent.json", "w"))
if SETFILES:
    sh(f"ntfs-3g {host} /mnt/x && rm " + " ".join(f"/mnt/x/{os.path.basename(f)}" for f in SETFILES) + " && sync")
else:
    sh(f"ntfs-3g {host} /mnt/x && rm /mnt/x/{CNAME} && sync")
if PARENT:
    sh(f"rm /mnt/x/{PNAME} && sync")
if a.overwrite_mb:
    with open("/mnt/x/after_deletion.bin", "wb") as f:
        f.write(R.randbytes(a.overwrite_mb * MiB))
    sh("sync")
sh("umount /mnt/x")
H = bytearray(open(host, "rb").read())

# --- exact fragment truth by unique 4 KiB matches -------------------------------
C = 4096
idx = {}
for o in range(0, len(H), C):
    k = bytes(H[o:o + C])
    if k.count(0) != C:
        idx.setdefault(k, []).append(o)


def fragments_of(V):
    segs = []
    for f in range(0, len(V), C):
        k = V[f:f + C]
        if k.count(0) == C:
            continue
        hs = idx.get(k)
        if hs and len(hs) == 1:
            base = hs[0] - f
            if segs and segs[-1][2] == base:
                segs[-1][1] = f + C
            else:
                segs.append([f, f + C, base])
    return [dict(file_offset=s, file_end=e, host_offset=s + b) for s, e, b in segs]


frags = [x for f in SETFILES[1 if not PSET else 0:] for x in fragments_of(open(f, "rb").read())] if SETFILES \
    else fragments_of(V)

open(f"{a.out}/host.raw", "wb").write(H)
wiped, wiped_at = 0, []
# (sets: the extents' records are wiped; a descriptor's resident record survives as deleted)
for nm in ([os.path.basename(f) for f in SETFILES if not f.endswith(("/guest.vmdk", "/base.vmdk"))] if SETFILES
           else [CNAME] + ([PNAME] if PNAME else [])):
    name = nm.encode("utf-16-le")
    i = 0
    while True:
        i = H.find(name, i)
        if i < 0:
            break
        r = i - i % 1024
        if H[r:r + 4] == b"FILE":
            H[r:r + 1024] = bytes(1024); wiped += 1; wiped_at.append(r)
        i += 1
open(f"{a.out}/host-nomft.raw", "wb").write(H)
json.dump(wiped_at, open(f"{a.out}/nomft-records.json", "w"))   # lets the harness drop host-nomft.raw
extra = dict(cross_check=CROSS) if CROSS else {}
if TRUTH_BEFORE is not None:
    extra["files_before"] = TRUTH_BEFORE
if PARENT:
    extra["chain"] = dict(parent_name=PNAME, parent_sha256=sha(PV), parent_size=len(PV),
                          parent_fragments=fragments_of(PV))
if INNER:
    extra["inner_offset"] = INNER                     # the container starts this far into the host file
FMT = {"vmdk-stream": "vmdk", **{f: "vmdk" for f in ("vmdk-flat", "vmdk-split-sparse", "vmdk-split-flat",
                                                     "vmdk-vmfs", "vmdk-vmfsthin", "vmdk-split-delta")}, "vmdk-stream-vmware": "vmdk", "ova": "vmdk", "vdi": "vdi"}.get(
    a.format, "qcow2" if a.format.startswith("qcow2") else a.format)
json.dump(dict(params=vars(a), files=truth, format=FMT, variant=a.format, guest_fs=a.guest_fs,
               container_sha256=sha(INNER_V if INNER else V), container_size=len(INNER_V) if INNER else len(V),
               guest_disk_sha256=sha(open(disk, "rb").read()), partition_offset=part_offset,
               fragments=frags, mft_records_wiped=wiped, host_size=len(H), **extra,
               **({"passphrase": PASSPHRASE} if a.format in ("qcow2-aes", "qcow2-luks") else {}),
               **({"snapshot": SNAP} if SNAP else {}), **({"set": SETTRUTH} if SETTRUTH else {})),
          open(f"{a.out}/truth.json", "w"), indent=1)
print(f"files={len(truth)} {a.format}={len(V) / MiB:.1f}MiB fragments={len(frags)} host={len(H) / MiB:.0f}MiB")
