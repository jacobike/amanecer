# Installing

The 0.2 preview installs the standalone Rust binary as `amanecer`. The package
also includes the Python reference at `python -m amanecer`. This guide covers
Linux, macOS and Windows. [Preview coverage](../rust/README.md) · [Release checks](../rust/RELEASE.md)

## Portable use

The `amanecer` executable is self-contained. Copy it to any folder or removable drive and run
it; nothing is installed. The tool index, the operation schemas, the adapter manifests and the
MCP server are built into it, and it needs neither Python nor the rest of this repository.

- It writes only where you point it: the output folder, a case folder, and the run manifest
  next to the output. It keeps no configuration or cache elsewhere.
- macOS builds use only libraries that ship with the system. Linux builds are static. Windows
  builds use only DLLs that ship with Windows.
- Adapters run other tools (`qemu-img`, The Sleuth Kit, PhotoRec and others) and need those
  tools, or a container engine, on the machine. `amanecer adapter check` lists what it finds.
  Recovery, undelete, salvage and the image commands do not use adapters.
- Check a copied executable against the `SHA256SUMS` file from its release package before use.

A release package is the executable with `LICENSE`, `NOTICE` and `SHA256SUMS`. Build one from a
checkout with `python3 tools/check_rust_release.py --output out/release-check`.

## From a checkout

Use Python 3.10 or later, the pinned Rust 1.100.1 toolchain with Cargo, a C
compiler and the platform SDK. Pip builds the native binary and installs it
into the virtual environment.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/amanecer --version
.venv/bin/python -m amanecer --version
```

To use a wheel built for your platform, pass its path to `python -m pip install`.
The wheel contains the Rust binary and the Python reference.

For the Python reference, install `.[fast]` to add NumPy for PST scanning or
`.[crypto]` for BitLocker, LUKS and encrypted qcow2. The standalone binary
includes its own PST scanner and cryptography.

## Linux

Work on a **copy or read-only image** of the evidence, never on the original device. To image a disk read-only on Linux:

```
sudo blockdev --setro /dev/sdX
sudo dd if=/dev/sdX of=disk.img bs=4M conv=noerror,sync status=progress
sha256sum disk.img > disk.img.sha256
```

## macOS

From source, use the macOS SDK and C compiler provided by the command-line tools.
To read a raw device, image it first (`sudo dd if=/dev/rdiskN ...`) after
unmounting it with `diskutil unmountDisk`. The end-to-end tests use Docker.

## Windows

The Rust executable runs on Windows. The release target is `x86_64-pc-windows-msvc`; build it
from a checkout with the pinned Rust toolchain and the MSVC build tools. Work on an image file
of the evidence, as on the other systems.

Windows is tested less than Linux and macOS. The continuous-integration job on Windows runs the
Rust tests and compares the installed executable with the Python reference on image
information, verification, conversion, probing and the tool list. An `x86_64-pc-windows-gnu`
build ran in a Windows 11 guest: version, `image info` on raw and E01 media, digest verification
and conversion to raw. The recovery commands (`recover`, `undelete`, `carve`, `salvage`) are not
measured on Windows, and the `x86_64-pc-windows-msvc` executable has no recorded run.
[Test results](../research/validation.md) · [Release checks](../rust/RELEASE.md)

The same commands also run under WSL 2 with the Linux instructions. Copy large images into the
WSL file system to avoid the overhead of reading them through `/mnt/c/...`.

## Running the end-to-end tests

They build synthetic disks with `mkntfs`, ntfs-3g and `qemu-img` inside a container (`tests/gen/Dockerfile`). The containers run with `--network none` and `--privileged`, which FUSE mounts need. On Linux with Docker:

```
python3 tests/run_cases.py /tmp/amanecer-cases
```

Each case needs roughly 1–3 GB of scratch space.
