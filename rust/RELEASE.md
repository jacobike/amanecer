# Rust release verification

amanecer 0.2 is complete when Rust is the default production CLI, the supported
workflows preserve CLI, recovery and manifest behavior against the Python
reference, and the capability catalogue, adapters, MCP and UTCP pass their
conformance checks. Archive the before-and-after benchmark samples and close
the [differential retirement criteria](../docs/design/0.2-architecture.md#44-retirement-gate-per-module)
and the release gates below on the final sources. These include target runtime
validation, Windows evidence, and signed release artifacts. Continue work on
independent gates when a check requires external access.

From the repository root, with Python 3.10 or later and Rust 1.100.1 on `PATH`:

```sh
cargo fetch --locked --manifest-path rust/Cargo.toml
python3 tools/check_rust_release.py --output out/release-check
```

`cargo fetch` populates the local cache and can be skipped when the dependencies are
already present. The checker uses `cargo build --locked --offline`. A missing dependency
or target toolchain fails the check. Prepare the target compiler, linker and SDK before
running cross-target checks. Pass `--target` to select a Rust target. The Linux musl
check also needs `readelf` to verify that the executable has no dynamic interpreter or
shared dependencies.

The checker snapshots the current Cargo sources and embedded assets and builds them from
two different paths with separate Cargo target directories. It compares both the built
files and the complete `.tar.gz` packages. It normalizes source paths, package timestamps,
file modes and ownership. The timestamp defaults to `SOURCE_DATE_EPOCH` or the current
Git commit time and can be set explicitly with `--source-date-epoch`. The package includes
the CLI, license notices and `SHA256SUMS`. `--c-api` also includes the static and shared C
libraries and `amanecer.h`. The JSON report identifies the source snapshot and compiler,
records the payload and archive hashes, and records the runtime smoke tests on the host.
Cross-target builds require a smoke test on the target as well.

For Linux musl, the checker requests static CRT linkage for the CLI and uses a separate
build with dynamic CRT linkage for the C libraries. This lets Cargo emit both the static
archive and the shared library while keeping the executable static. On the target Linux
architecture, the check builds and runs consumers of both libraries. It uses `cc` on a
musl-native toolchain, `musl-gcc` on other Linux toolchains, or the compiler selected by
`CC_<target_with_underscores>`. Use Alpine GCC or a musl sysroot with a musl build of
`libgcc_s` for the shared C library. Debian’s `musl-tools` covers the static CLI build.

## Dependency and source artifacts

```sh
cargo install cargo-cyclonedx --version 0.5.10 --locked
python3 tools/check_rust_release.py --c-api --sbom --vendor-source --output out/release-full-check
```

`--sbom` includes CycloneDX 1.5 inventories for the selected target's CLI and the Rust
extension used by the abi3 wheel. It also writes a separate inventory of external adapter
versions and checksums from the pin manifests. The checker compares the normalized SBOM
bytes from both independent checkouts. [Cargo CycloneDX](https://github.com/CycloneDX/cyclonedx-rust-cargo)

`--vendor-source` uses the populated Cargo cache to create a source archive with versioned
crate directories. It builds from both the staged source and the extracted archive with
separate, empty Cargo caches. The `vendored_source` result records the archive hash and
the successful offline rebuild. The archive includes the Rust workspace, shared kernels,
and the assets the workspace embeds at build time.

To rebuild the CLI from that archive on a machine with the release toolchain:

```sh
source_dir=$(mktemp -d)
cache_dir=$(mktemp -d)
tar -xzf out/release-full-check/amanecer-vendored-source.tar.gz -C "$source_dir"
cd "$source_dir/rust"
CARGO_HOME="$cache_dir" cargo build --release --locked --offline -p amanecer-cli
```

### Release wheel

Use an environment with pip and the native release toolchain. On Alpine, install
`patchelf` for wheel repair.

```sh
python3 -m pip install --only-binary=:all: 'maturin==1.16.0'
python3 tools/check_release_wheel.py out/release-full-check
```

The checker builds from two separate extractions of the vendored archive with
empty Cargo caches, separate target directories and the release timestamp. It
compares the complete wheel archives and verifies the embedded CycloneDX SBOM,
`LICENSE` and `NOTICE` against the release checksums. It also compares the
encoder license in the wheel to `zlib-third-party-license.txt` in the vendored
sources. It installs each wheel offline in a separate directory, imports it,
and checks raw image information and logged verification. It compares the
input SHA-256 against Python's digest and uses the installed extension to
verify its own manifest. It writes the verified wheel and
`release-wheel-check.json` in the release output directory. Linux artifacts are
tagged `musllinux_1_2`, for Python environments using musl. [Maturin SBOM options](https://www.maturin.rs/sbom) · [Wheel compatibility](https://www.maturin.rs/distribution) · [Wheel license files](https://packaging.python.org/en/latest/specifications/binary-distribution-format/#the-dist-info-licenses-directory)

To recheck a built wheel against other CPython versions, run
`python3 tools/check_wheel_interpreters.py --wheel WHEEL --cli PACKAGED_CLI --python INTERPRETER`.
Repeat `--python` for each interpreter. The checker installs the wheel offline
in a fresh environment, verifies a raw-image manifest, and compares E01 stored
hash verification against the packaged CLI. Both macOS architectures passed on
CPython 3.10 through 3.14. [Interpreter versions and artifact hashes](../research/data/rust-macos-abi-interpreters.json)

## Independent CI builds

Run [Rust release reproducibility](../.github/workflows/rust-release-check.yml)
against the candidate commit from the repository’s Actions tab. The workflow uses
two fresh runners for each of the five supported targets. Each runner creates a
vendored archive, extracts it, builds with an empty Cargo cache, and runs the
packaged CLI and C ABI smoke checks. It builds and smoke-tests one abi3 wheel
from a separate extraction of the same vendored archive. The final job verifies
the downloaded package, source archive, wheel and three CycloneDX sidecars
against their reported SHA-256 hashes. It checks every file in the package
against its reported digest and verifies the embedded `SHA256SUMS`. It then compares each target’s two reports
and checks that all five targets used the same source snapshot and timestamp.

The workflow uses native macOS and Windows runners and builds both musl targets
in Alpine containers on their respective Linux architectures. Hosted runner
availability depends on the repository and account. [GitHub-hosted runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

The downloadable `proof-TARGET-first` and `proof-TARGET-second` directories also
support local verification with `python3 tools/compare_rust_release.py DIR --with-wheel`.
Pass `--target` to compare an individual pair. Collect Windows fixture parity
and signing evidence separately.

The [Rust parity workflow](../.github/workflows/rust.yml) is scheduled nightly
and can be run manually. Its Linux ARM64 adapter job verifies the image's binary
pins, runs known-answer checks against both CLIs, and uploads the conformance
report with image and binary identities and affected file hashes.

Workspace tests run a deterministic malformed-media smoke test for native disk
and partition readers. Run it alone with
`cargo test --manifest-path rust/Cargo.toml --locked -p amanecer-fs --test malformed_media`.
The retirement gate also requires coverage-guided fuzz campaigns and real
corpus results.

## Local release evidence

The installed arm64 macOS CLI passed all 51 differential scripts that take
`--rust` in the `client-interop` job. This included both protocol clients,
salvage, container recovery, filesystem recovery, and manifest verification.
The binding oracle checked the actual size and SHA-256 of each recorded output
for eleven operations using the installed engine wheel. The report identifies
both wheels and the executable used in that run.
[Per-script exit codes and SHA-256 hashes](../research/data/rust-installed-cli-interop.json)

On an arm64 candidate with binding job polling, two clean builds
produced the same engine wheel. Its C and Python bindings matched the packaged
CLI on all eleven output operations, approval handling and job status. The wheel
passed the offline installation and manifest checks on all five supported CPython
minor versions. [Binding candidate results and source hash](../research/data/rust-macos-arm64-binding-proof.json)

The native runtime check writes an image verification manifest, compares its
software digest with the packaged executable, and verifies the manifest. The
release comparator checks that digest against the recorded payload checksum.
The arm64 macOS check also reproduced the abi3 wheel from two isolated builds.
[Verified archive, executable, wheel and license hashes](../research/data/rust-macos-arm64-release-proof.json)

The same executable passed ten operations through six adapters in a pinned
Linux ARM64 container. All nine tool binaries matched their version and hash
pins. The oracle compared the sandbox command, recovered bytes, parsed reports
and manifests with Python, and checked each Rust manifest's executable digest.
[Adapter operations, input hashes and recovered file hashes](../research/data/rust-arm64-pinned-adapter-conformance.json)

These checks used local source snapshots. Compare the source SHA-256 across
the final release matrix before issuing signatures.

| Target | Verified scope |
| --- | --- |
| `aarch64-apple-darwin` | Independent build paths reproduced the CLI, static and shared C libraries, release package, and three SBOM sidecars. The extracted vendor archive built with an empty Cargo cache. Two independent runs produced byte-identical abi3 wheels. The installed wheel matched the packaged CLI on image information and verification across 24 media fixtures. Its embedded SBOM matched the release sidecar. |
| `x86_64-apple-darwin` | Under Rosetta, separate offline builds reproduced the CLI, C libraries, release package, and abi3 wheel from the same vendored source as the arm64 macOS proof. The installed wheel passed manifest verification on CPython 3.10 through 3.14. The wheel, packaged CLI, and Python reference matched on 24 media fixtures. Static and dynamic C clients matched the CLI on E01. The wheel's three license files and CycloneDX SBOM matched their source digests. |
| `aarch64-unknown-linux-musl` | Independent offline builds reproduced the CLI and both C libraries on Alpine GCC 15.2.0 in OrbStack. The packaged CLI had no dynamic interpreter or shared dependencies. C programs linked to the packaged static and shared libraries matched the CLI on a raw image and the E01 fixture. The release wheel installed on Alpine and passed the image, SBOM, and license-file checks. |
| `x86_64-unknown-linux-musl` | Independent offline builds reproduced the static CLI and both C libraries on Alpine under OrbStack x86-64 emulation. The CLI and both C libraries matched on raw input. The packaged CLI also passed the E01 smoke test. |
| `x86_64-pc-windows-msvc` | Obtain target build, reproducibility, and runtime evidence. |

Bundled SQLite is the sole C library in the default CLI build. The
stock-compatible DEFLATE encoder for salvage and VHDX repair uses Rust, as do
the XZ and Zstandard readers and ARM64 SHA-2. The musl ELF check measures the
linked executable's runtime dependencies. The design's C-free source build
gate remains open.

| Release gate | Required evidence |
| --- | --- |
| Independent release builds | Matching payload and package hashes from independent CI environments for all five release targets. The local checker verifies two clean builds on one machine. |
| Runtime coverage | Native smoke tests for the CLI, C ABI and installed abi3 wheel on the supported targets. The release matrix also needs the forensic parity and adapter-conformance results defined in the architecture. |
| Windows evidence | One Hyper-V host, Windows 11 ReFS hosts and one shadow-copy host are measured ([results](../research/validation.md#disks-written-by-windows)). Open: captures from VMware hosts, a second Hyper-V host and Windows build ([capture procedure](../docs/testing-hyper-v.md)), and build, reproducibility and runtime evidence for the `x86_64-pc-windows-msvc` executable. The repository holds the capture scripts, transcripts and truth manifests, not the images; replaying an image check requires the original media or a new capture. |
| SBOM and offline source | Run the checks against the final release sources on each target. Repeat the embedded wheel SBOM and full archive check for the remaining wheel targets. |
| Release identity | Verify the final executable against the SHA-256 recorded by CLI software provenance. Obtain Sigstore signatures and CI provenance from the authorized release workflow, and an offline verification key and signature from the maintainer. |

The full criteria are in the [0.2 release design](../docs/design/0.2-architecture.md#11-release-sbom-signing).
