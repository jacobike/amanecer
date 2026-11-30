# Handling recovered files safely

Everything amanecer writes out of evidence (recovered, extracted, carved, salvaged files, decrypted
images) is **untrusted data**. It may be the malware that caused the incident. amanecer never opens,
previews or runs an output, and does the following for every command that writes `--output`:

- **No execute bits.** Outputs are created with mode `0644` whatever the umask, and every file in the
  output is set to `0644` after the run (`0444` with `--read-only-outputs`). A recovered script or
  binary cannot be started by a double-click or `./name` without someone changing its mode first.
- **Danger flags.** `OUTPUT/output-safety.json` lists every output that is *potentially dangerous*,
  judged from its content (not only its name): Windows PE/MZ, ELF and Mach-O executables, scripts
  (`#!` lines, `.ps1`, `.vbs`, `.js`, `.bat`, `.hta`, ...), Windows shortcuts (LNK), Office documents
  with macros (`vbaProject.bin` in OOXML, a VBA project in legacy OLE files), archives holding
  executables, and PDFs with JavaScript, Launch actions or embedded files. The command also prints
  how many outputs were flagged.
- **Virus scan (`--scan`).** Runs ClamAV (`clamdscan` if available, else `clamscan`) over the outputs
  and records engine version and findings in `output-safety.json`. If ClamAV is not installed, the
  command says so and records `"status": "not available"`; nothing is scanned silently. A clean scan
  means only that ClamAV's current signatures found nothing.
- **Quarantine archive (`--quarantine-archive`).** Moves the recovered files into
  `QUARANTINE-untrusted-recovered-files-DO-NOT-OPEN-ON-A-WORKSTATION.zip` inside the output folder
  (amanecer's own top-level reports stay outside). The archive has **no password**: encryption would
  hide the files from virus scanners and mail filters, and a well-known password protects no one. The
  name is the warning. Members are stored with mode `0644`.

## Guidance

1. Work on a copy of the evidence, and write outputs to a **different disk** from the evidence
   (see "Same device" below).
2. Examine recovered files in an isolated environment: a virtual machine without network access and
   without shared folders, snapshotted before you start, or a dedicated analysis machine.
3. Do not open flagged files on a workstation. Open documents with macros disabled, in a viewer that
   does not run scripts (or convert them to PDF/text inside the isolated environment first).
4. Hash outputs before you hand them on, and pass on `output-safety.json` with them.
5. Keep the quarantine archive closed until it is inside the isolated environment; extracting it
   there restores the files with mode `0644`.

## Same device

Writing to the disk you are recovering from can overwrite the very deleted data you want back. Before
each command amanecer compares the output location with every input:

- for an image file, the file systems (`st_dev`) of the output folder and of the input;
- for a block or character device (`/dev/sdb`, `/dev/disk4`, `/dev/rdisk4`), the device, its whole
  disk and its partitions against the device holding the output: on Linux through
  `/sys/dev/block` (partitions, and dm-crypt/LVM/md devices through `slaves`/`holders`), on macOS
  through the `/dev/disk*` names and `diskutil info` (the whole disk and, for APFS, the physical
  stores of the container).

A match prints a warning; with `--strict` the command refuses to run (exit code 2). The warning is
also recorded in `output-safety.json`. Limits: network and FUSE file systems, and Linux file systems
that report an anonymous device number (btrfs subvolumes, overlayfs), cannot always be traced to a
physical disk; a missing warning is not a proof that the disks differ.
