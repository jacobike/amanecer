# Capturing a Hyper-V host

`tests/realwin/media/hyperv.ps1` makes containers with Hyper-V itself, deletes them and images
the host disk. The result tests recovery of disks created by `New-VHD` and of a checkpoint
(an AVHDX on its parent). The results of one capture are in
[research/validation.md](../research/validation.md#hyper-v-host).

## What the script needs

- A Windows Server host with the Hyper-V role installed. Nested virtualisation works: the host
  can itself be a virtual machine.
- One empty, uninitialised data disk of exactly `-HostGiB` GiB (default 8). The script takes the
  first disk of that size with no partition table and stops if there is none. It zeroes the
  whole disk before formatting it, so the compressed image is about the size of the data written.
- An administrator or SYSTEM session.
- An output folder (`-Out`, default `C:\cap`) on another disk, with room for the compressed
  image of the data disk.

```
hyperv.ps1 -Out C:\cap -HostGiB 8
```

## What it creates and deletes

On the data disk the script creates a GPT partition `H:` formatted NTFS (label `HOSTHV`) and
turns delete notifications (TRIM) off. On it, with filler files written in between so that the
containers grow in pieces:

1. a dynamic VHDX with 140 files;
2. a fixed VHDX with 80 files, allocated into holes left by deleted fillers;
3. a dynamic VHD with 100 files;
4. a dynamic VHDX with 70 files, attached to a virtual machine named `cap`. A standard
   checkpoint (`Checkpoint-VM`) gives it an AVHDX child, into which the script writes 50 more
   files and rewrites 8 of the parent's.

Each disk holds one GPT partition formatted NTFS. All content is generated from fixed seeds:
word lists and random bytes.

Before deleting anything the script records, for every container, its size, SHA-256, file ID and
extents (`fsutil file queryextents`) and the SHA-256 of every guest file. It then deletes the
five disk files directly, with the machine still registered (removing the machine first would
merge the checkpoint into its parent), writes and deletes more fillers, dismounts `H:`, sets the
disk offline and images it.

The script leaves the virtual machine `cap` registered, its configuration under `H:\vmcfg` on
the imaged disk, and the data disk offline. Remove the machine and wipe the disk afterwards. It
changes nothing else on the host apart from the volume-wide TRIM setting.

## What it writes out

Into the `-Out` folder:

| File | Content |
|---|---|
| `host.raw.gz` | the whole data disk after deletion and aging |
| `host-image.json` | size and SHA-256 of the uncompressed image |
| `case-<name>.json` | per container: path, size, SHA-256, extents, file ID, partition offset and the guest files' SHA-256; for the checkpoint also the parent and the files before the checkpoint |
| `getvhd-<name>.json` | `Get-VHD` output: format, type, block size, sector sizes, parent path |
| `host-HOSTHV.json`, `fsinfo-H.txt` | host disk size, partition offset, cluster size, `fsutil fsinfo ntfsinfo` |
| `windows.json`, `hyperv.json` | Windows edition and build; Hyper-V module and `vmms.exe` versions |
| `vm-before.json`, `vm-after.json` | the machine's disk before and after the checkpoint |
| `files-before-delete.json`, `files-after.json` | file listings of the host volume |
| `transcript.txt`, `DONE.txt` | the PowerShell transcript; a marker written when the run completes |

## Comparing the result

1. Copy the output folder off the host. Decompress `host.raw.gz` and check its SHA-256 against
   `host-image.json`.
2. Run both implementations on the image:

   ```sh
   rust/target/release/amanecer recover host.raw -o out-rust --extract
   AMANECER_IMPL=python python3 -m amanecer recover host.raw -o out-python --extract
   ```

3. Compare the two output trees. Apart from the run manifests they must be identical.
4. For each `case-<name>.json`, hash the extracted guest files and count those whose SHA-256
   equals the recorded one. A file changed after the checkpoint counts only with the hash recorded
   after the change.
5. Check that no file with a different hash has the status `intact` or `complete (unchecked)`.
   NTFS system files have no recorded hash and are left out of this check.
6. For the fixed VHDX, compare the recovered container's SHA-256 with the recorded one.

A clean checkpoint chain does not exercise VHDX log replay. A disk with a pending log is a
separate case: image it before Windows replays the log, and compare with a copy that Windows
replayed.

## Other Windows captures

`refs.ps1` makes ReFS hosts and `run.ps1` an NTFS host with a shadow copy. For ReFS, the
metadata validator and the CLI comparison take the folder Windows wrote and the exported hosts:

```sh
python3 tests/realwin/validate_refs.py WINDOWS_OUT HOST_IMAGES --require-all --json refs-report.json
python3 tests/realwin/compare_refs_cli.py WINDOWS_OUT HOST_IMAGES \
  --rust rust/target/release/amanecer --json refs-cli-parity.json
```

`--require-all` stops when a capture is missing. The CLI comparison checks guest and undeleted
file digests against the Windows records and that live containers are skipped. It runs three
pairs per workload, alternating which implementation goes first, and records each elapsed time;
`--pairs 1` runs one pass, and `--capture REFS4K=/path/to/capture.raw` selects one host.

For the shadow copy, the verifier compares the shadow ID Windows recorded, the exported snapshot
volume and the container hashes taken before deletion:

```sh
python3 tests/realwin/compare_vss_cli.py WINDOWS_OUT HOST_IMAGES/hostntfs.raw \
  --rust rust/target/release/amanecer --json windows-vss-parity.json
```
