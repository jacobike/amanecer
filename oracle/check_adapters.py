"""Compare the Rust adapter inventory and pin reports with the Python CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from amanecer.interface import adapters  # noqa: E402


def compare(rust, args, env=None):
    result = []
    for command in ([sys.executable, "-m", "amanecer"], [str(rust)]):
        run = subprocess.run(
            [*command, "adapter", *args, "--json"], cwd=ROOT, env=env,
            capture_output=True, timeout=60,
        )
        message = json.loads(run.stdout)
        result.append((run.returncode, message["result"], message["error"]))
    assert result[0] == result[1], (args, result)
    return result[0]


def versions(rust, root):
    versioner = root / "qemu-img"
    versioner.write_text("#!/bin/sh\nprintf 'qemu-img version 0.0.0-test\\n' >&2\n")
    versioner.chmod(0o755)
    tool = root / "ewfinfo"
    tool.write_text("#!/bin/sh\nprintf 'ewfinfo 12345\\n'\n")
    tool.chmod(0o755)
    inspector = root / "podman"
    inspector.write_text("#!/bin/sh\n[ \"$1\" = image ] && [ \"$2\" = inspect ] && [ \"$3\" = oracle-local ]\n")
    inspector.chmod(0o755)
    noexec = root / "fls"
    noexec.write_text("#!/bin/sh\nexit 0\n")
    env = dict(os.environ, PATH=str(root), AMANECER_ADAPTER_IMAGES='{"qemu-img":"oracle-local"}')

    code, result, error = compare(rust, ["check", "qemu-img", "libewf", "sleuthkit"], env)
    assert code == 0 and error is None
    qemu, ewf, sleuthkit = result["adapters"]
    binary = qemu["binaries"][0]
    assert qemu["installed"] and qemu["sandbox"] == "podman"
    assert binary["version"] == "0.0.0-test" and binary["path"] == str(versioner)
    assert binary["sha256"] == hashlib.sha256(versioner.read_bytes()).hexdigest()
    pin = "mismatch" if platform.system() in ("Darwin", "Linux") and platform.machine() in ("aarch64", "arm64") else "unpinned"
    assert binary["pin"] == pin
    assert not ewf["installed"] and ewf["binaries"][0]["version"] == "12345"
    assert not sleuthkit["installed"] and not sleuthkit["binaries"][0]["installed"]


def portable_host_adapter(rust, fixture, root):
    tools = root / "tool binaries"
    tools.mkdir()
    binary = tools / ("bulk_extractor.EXE" if os.name == "nt" else "bulk_extractor")
    shutil.copy2(fixture, binary)
    env = dict(os.environ, PATH=str(tools), PATHEXT=".EXE", AMANECER_ADAPTER_IMAGES="{}")
    code, result, error = compare(rust, ["check", "bulk_extractor"], env)
    assert code == 0 and error is None
    adapter, = result["adapters"]
    report, = adapter["binaries"]
    assert adapter["installed"] and adapter["sandbox"] == "none"
    assert report == dict(name="bulk_extractor", installed=True, path=str(binary),
                          version="0.0.0-oracle", sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                          pin="unpinned")

    evidence = root / "fixture evidence.raw"
    content = b"# Synthetic fixture\n0\toracle@example.invalid\tfixture context\n"
    evidence.write_bytes(content)
    args = ["run", "bulk_extractor", "scan", str(evidence), str(root / "refused output")]
    code, _, error = compare(rust, args, env)
    assert code == 2 and "no sandbox available" in error["message"]
    assert not (root / "refused output").exists()

    trace, _ = compare_run(rust, evidence, root / "feature output", "bulk_extractor", "scan",
                           ["--unsandboxed", "--param", "threads=2"], env, separate_outputs=True)
    result, _, payloads, _ = trace
    assert result["binaries"] == [report] and result["unsandboxed"] and result["exit_code"] == 0
    assert result["summary"] == {"feature_files": 0, "features": 0}
    assert payloads == {"features/oracle.txt": content}
    assert evidence.read_bytes() == content
    print("Portable adapter matched Python for version, digest, pin status, sandbox refusal and output verification")


def invoke(command, args, env):
    run = subprocess.run([*command, *args], cwd=ROOT, capture_output=True, env=env, timeout=60)
    return run.returncode, json.loads(run.stdout), run.stderr.decode()


def compare_tools_check(rust):
    commands = ([sys.executable, "-m", "amanecer"], [str(rust)])
    for ids in ([], ["autopsy", "qemu-img", "autopsy"], ["unknown-catalogued-tool"]):
        observations = []
        for command in commands:
            code, envelope, stderr = invoke(command, ["tools", "check", "--json", "--", *ids], None)
            envelope.pop("amanecer_version")
            observations.append((code, envelope, stderr if not code else None))
        assert observations[0] == observations[1], (ids, observations)
    args = ["tools", "check", "autopsy", "qemu-img"]
    outputs = [subprocess.check_output([*command, *args], cwd=ROOT, timeout=60) for command in commands]
    assert outputs[0] == outputs[1], outputs
    print("Tool catalogue checks matched Python for adapter and catalogue-only entries")


def compare_capabilities(rust):
    commands = ([sys.executable, "-m", "amanecer"], [str(rust)])
    evidence = ROOT / "tests" / "fixtures" / "fx.E01"
    for options in ([], ["--include-reference"], ["--image", str(evidence)]):
        observations = []
        for command in commands:
            code, envelope, stderr = invoke(command, ["capabilities", *options, "--json"], None)
            assert code == 0 and not stderr, (command, code, stderr)
            observations.append(envelope["result"])
        assert observations[0] == observations[1], options
    args = ["capabilities", "--image", str(evidence)]
    outputs = [subprocess.check_output([*command, *args], cwd=ROOT, timeout=60) for command in commands]
    assert outputs[0] == outputs[1], outputs
    print("Capability listings matched Python for the full index and selected image layers")


def benchmark_catalogue(rust, repeats):
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(rust)]}
    evidence = ROOT / "tests" / "fixtures" / "fx.E01"
    workloads = []
    for label, args in (
        ("two tool statuses", ["tools", "check", "autopsy", "qemu-img"]),
        ("full capability catalogue", ["capabilities", "--include-reference"]),
        ("E01 capability catalogue", ["capabilities", "--image", str(evidence)]),
    ):
        samples = {mode: [] for mode in commands}
        for i in range(repeats + 1):
            envelopes = {}
            for mode in commands if i % 2 == 0 else reversed(commands):
                start = time.perf_counter()
                completed = subprocess.run([*commands[mode], *args, "--json"], check=True,
                                           cwd=ROOT, capture_output=True, timeout=60)
                elapsed = (time.perf_counter() - start) * 1000
                envelope = json.loads(completed.stdout)
                assert envelope["ok"] and not completed.stderr
                envelopes[mode] = envelope["result"]
                if i:
                    samples[mode].append(round(elapsed, 4))
            assert envelopes["python"] == envelopes["rust"], label
        medians = {mode: statistics.median(values) for mode, values in samples.items()}
        print(label, medians, "ms")
        workloads.append(dict(workload=label, median_ms=medians, samples_ms=samples))
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                workloads=workloads)


def normalize_destination(value, destination):
    if isinstance(value, dict):
        return {key: normalize_destination(item, destination) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_destination(item, destination) for item in value]
    if isinstance(value, str):
        # A warning quotes the path, which doubles each backslash of a Windows path.
        quoted = str(destination).replace("\\", "\\\\")
        return value.replace(quoted, "<output>").replace(str(destination), "<output>")
    return value


def compare_run(rust, input, output, aid, operation, flags, env=None, volatile_outputs=(), rust_first=False,
                separate_outputs=False):
    traces, elapsed = [], {}
    commands = (("python", [sys.executable, "-m", "amanecer"]), ("rust", [str(rust)]))
    for mode, command in reversed(commands) if rust_first else commands:
        destination = output.with_name(f"{output.name}-{mode}") if separate_outputs else output
        args = ["adapter", "run", aid, operation, str(input), str(destination), *flags, "--json"]
        started = time.perf_counter()
        code, reply, _ = invoke(command, args, env)
        elapsed[mode] = (time.perf_counter() - started) * 1000
        assert code == 0, reply
        result = reply["result"]
        on_disk = json.loads((destination / "adapter-result.json").read_bytes())
        assert on_disk == result
        result.pop("duration_seconds")
        document = json.loads((destination / "amanecer-run.json").read_bytes())
        manifest = document["deterministic"]
        assert manifest["facts"]["adapter"]["adapter"] == aid
        for file in manifest["outputs"]:
            path = destination / file["path"]
            assert hashlib.sha256(path.read_bytes()).hexdigest() == file["sha256"]
            if os.name != "nt":
                expected = 0o444 if "--read-only-outputs" in flags else 0o644
                assert path.stat().st_mode & 0o777 == expected
        code, verified, _ = invoke([str(rust)], ["verify-output", str(destination), "--json"], env)
        assert code == 0 and verified["result"]["manifest_self_consistent"], verified
        assert len(manifest["outputs"]) == verified["result"]["ok"]
        software = manifest.pop("software")
        if mode == "rust":
            assert software["executable_sha256"] == hashlib.sha256(rust.read_bytes()).hexdigest()
        fact = manifest["facts"]["adapter"]
        fact.pop("duration_seconds")
        manifest["outputs"] = [entry for entry in manifest["outputs"] if entry["path"] != "adapter-result.json"]
        safety = json.loads((destination / "output-safety.json").read_bytes())
        payloads = {}
        for path in sorted(destination.rglob("*")):
            if not path.is_file() or path.name in ("adapter-result.json", "amanecer-run.json", "amanecer-run.txt", "output-safety.json"):
                continue
            relative = path.relative_to(destination).as_posix()
            if relative in volatile_outputs:
                continue
            if path.name.startswith("QUARANTINE-"):
                with zipfile.ZipFile(path) as archive:
                    payloads.update({member: archive.read(member) for member in archive.namelist()})
                manifest["outputs"] = [entry for entry in manifest["outputs"] if entry["path"] != path.name]
            else:
                payloads[relative] = path.read_bytes()
        manifest["outputs"] = [entry for entry in manifest["outputs"]
                               if entry["path"] != "output-safety.json" and entry["path"] not in volatile_outputs]
        if separate_outputs:
            result = normalize_destination(result, destination)
            safety = normalize_destination(safety, destination)
            manifest = normalize_destination(manifest, destination)
        traces.append((result, safety, payloads, manifest))
        shutil.rmtree(destination)
    assert traces[0] == traces[1], (aid, operation, traces)
    return traces[0], elapsed


def simulated_sandboxes(rust, root):
    bindir = root / "synthetic binaries"
    bindir.mkdir()
    image = root / "evidence café.img"
    image.write_bytes(b"reference bytes")
    podman = bindir / "podman"
    podman.write_text(f"#!{sys.executable}\n" + r'''
import json
import os
from pathlib import Path
import sys
import time

args = sys.argv[1:]
image_id, container_id, tool_id = "a" * 64, "b" * 64, "c" * 64
if args == ["image", "inspect", "oracle-local"]:
    sys.exit(0)
if args == ["image", "inspect", "--format", "{{json .}}", "oracle-local"]:
    print(json.dumps({"Id": image_id, "Os": "linux",
                      "Architecture": os.environ.get("AMANECER_ORACLE_ARCH", "amd64")}))
    sys.exit(0)
if args[0] == "create":
    assert args[-1] == image_id and "-v" not in args and "--pull=never" in args
    print(container_id)
    sys.exit(0)
if args[0] == "cp":
    assert args[1] == "-L" and args[2].startswith(container_id + ":/usr/bin/")
    Path(args[3]).write_bytes(b"synthetic " + args[2].rsplit("/", 1)[1].encode())
    sys.exit(0)
if args == ["rm", "-fv", container_id]:
    sys.exit(0)
if args == ["rm", "-fv", tool_id]:
    Path(__file__).with_name("running-tool").unlink()
    Path(__file__).with_name("stopped-tool").write_text(tool_id)
    sys.exit(0)
assert args[0] == "run" and all(x in args for x in ("--rm", "--read-only", "no-new-privileges", "--pull=never"))
assert args[args.index("--network") + 1] == "none"
assert args[args.index("--cap-drop") + 1] == "ALL"
entrypoint = args[args.index("--entrypoint") + 1]
subargs = [Path(entrypoint).name] + args[args.index(image_id) + 1:]
if "-v" not in args:
    if entrypoint == "/bin/sh":
        print("/usr/bin/" + subargs[-1])
    # Other preflight calls only query the version. Simulated binaries have no
    # platform pin here. The deliberate ARM64 mismatch must never reach one.
    else:
        if os.environ.get("AMANECER_ORACLE_ARCH", "amd64") != "amd64":
            Path(__file__).with_name("mismatched-probe-started").touch()
    sys.exit(0)
binds = [args[i + 1] for i, word in enumerate(args) if word == "-v"]
input = Path(binds[0].rsplit(":", 2)[0])
output = Path(binds[1].rsplit(":", 2)[0])
assert binds[0].endswith(":ro") and binds[1].endswith(":/out:rw")
if output.name == "claimed timeout":
    cidfile = Path(args[args.index("--cidfile") + 1])
    assert not cidfile.is_relative_to(output) and not cidfile.is_relative_to(input)
    Path(__file__).with_name("running-tool").write_text(tool_id)
    cidfile.write_text(tool_id)
    time.sleep(20)
command = subargs[0]
if command == "mmls":
    print("002:  000:000   0000002048   0000004095   0000002048   Linux")
elif command == "fls":
    assert "-o" in subargs and subargs[subargs.index("-o") + 1] == "2048"
    print("0|/café (deleted)|12|r/rrw-r--r--|0|0|7|1|2|3|4")
    print("not a bodyfile row")
elif command == "icat":
    assert subargs[-1] == "64-128-1"
    sys.stdout.buffer.write(input.read_bytes())
elif command in ("ewfinfo", "vshadowinfo"):
    print("Overview:\n\tNumber of stores:\t1\nStore 1:\n Identifier: abc")
elif command == "ewfverify":
    print("MD5 hash calculated over data: 0123456789abcdef0123456789abcdef")
    print("MD5 hash stored in file: 0123456789abcdef0123456789abcdef")
    print("ewfverify: SUCCESS")
elif command == "qemu-img" and subargs[1] == "info":
    print(json.dumps({"format": "raw", "virtual-size": len(input.read_bytes())}))
elif command == "qemu-img":
    (output / "disk.raw").write_bytes(input.read_bytes())
elif command == "pffexport":
    (output / "email").mkdir()
    (output / "email" / "Message.txt").write_bytes(b"example message")
elif command == "photorec":
    file = output / "recovered.sh"
    file.write_bytes(b"#!/bin/sh\n")
    file.chmod(0o755)
    (output / "report.xml").write_bytes(b"<report/>")
elif command == "bulk_extractor":
    (output / "email.txt").write_bytes(b"# note\n\n   \n   1\tx@example.net\tstuff\n")
    (output / "email_histogram.txt").write_bytes(b"1 email\n")
else:
    raise ValueError(command)
''', encoding="utf-8")
    podman.chmod(0o755)
    env = dict(os.environ, PATH=str(bindir), AMANECER_ADAPTER_IMAGES=json.dumps({
        path.stem: "oracle-local" for path in (ROOT / "adapters").glob("*.json")}))
    for adapter, operations in adapters.load_all().items():
        for operation in operations["operations"]:
            flags = ["--read-only-outputs"]
            if (adapter, operation) == ("sleuthkit", "list"):
                flags += ["--param", "offset=002048"]
            if (adapter, operation) == ("sleuthkit", "extract"):
                flags += ["--param", "inode=64-128-1"]
            if (adapter, operation) == ("photorec", "carve"):
                flags += ["--scan", "--quarantine-archive"]
            result, _ = compare_run(rust, image, root / "same destination", adapter, operation, flags, env)
            pinned = result[0]["binaries"]
            assert pinned["container_image"] == "sha256:" + "a" * 64
            assert pinned["container_platform"] == "linux-x86_64"
            assert pinned["binary"]["pin"] == "unpinned"
            expected = hashlib.sha256(b"synthetic " + pinned["binary"]["name"].encode()).hexdigest()
            assert pinned["binary"]["sha256"] == expected
            if (adapter, operation) in (("qemu-img", "convert"), ("sleuthkit", "extract")):
                payload, = result[2].values()
                assert payload == image.read_bytes()

    unavailable = dict(env, AMANECER_ADAPTER_IMAGES="{}")
    output = root / "fresh refusal"
    code, reply, _ = invoke([str(rust)], ["adapter", "run", "qemu-img", "info", str(image), str(output), "--json"], unavailable)
    assert code == 2 and "no sandbox available" in reply["error"]["message"] and not output.exists()
    code, reply, _ = invoke([str(rust)], ["adapter", "run", "sleuthkit", "extract", str(image), str(output),
                                        "--param=inode=--help", "--json"], env)
    assert code == 2 and not output.exists()
    wrong_pin = dict(env, AMANECER_ORACLE_ARCH="arm64")
    for binary in ([sys.executable, "-m", "amanecer"], [str(rust)]):
        code, reply, _ = invoke(binary, ["adapter", "run", "qemu-img", "info", str(image), str(output), "--json"], wrong_pin)
        assert code == 2 and "does not match the pinned version/hash" in reply["error"]["message"]
        assert not output.exists()
        assert not (bindir / "mismatched-probe-started").exists()
    output.mkdir()
    sentinel = output / "supplied.txt"
    sentinel.write_bytes(b"keep")
    code, reply, _ = invoke([str(rust)], ["adapter", "run", "qemu-img", "info", str(image), str(output), "--json"], env)
    assert code == 2 and "not a new or empty directory" in reply["error"]["message"]
    assert list(output.iterdir()) == [sentinel] and sentinel.read_bytes() == b"keep"
    timeout = root / "timeout output"
    code, reply, _ = invoke([str(rust)], ["adapter", "run", "qemu-img", "info", str(image), str(timeout),
                                        "--timeout", "0.00001", "--json"], env)
    assert code == 2 and (timeout / "amanecer-run.json").is_file()
    report = json.loads((timeout / "adapter-result.json").read_bytes())
    assert report["exit_code"] == 124 and report["stderr_tail"].endswith("timed out")
    claimed = root / "claimed timeout"
    reports = []
    for binary in ([sys.executable, "-m", "amanecer"], [str(rust)]):
        code, reply, _ = invoke(binary, ["adapter", "run", "qemu-img", "info", str(image), str(claimed),
                                         "--timeout", "1", "--json"], env)
        assert code == 2 and (claimed / "amanecer-run.json").is_file(), reply
        report = json.loads((claimed / "adapter-result.json").read_bytes())
        assert report["exit_code"] == 124 and not (bindir / "running-tool").exists()
        stopped = bindir / "stopped-tool"
        assert stopped.read_text() == "c" * 64
        stopped.unlink()
        report.pop("duration_seconds")
        reports.append(report)
        shutil.rmtree(claimed)
    assert reports[0] == reports[1], reports

def real_qemu(rust, root, repeats):
    env = dict(os.environ, AMANECER_ADAPTER_IMAGES="{}")
    binary = adapters.check("qemu-img")["binaries"][0]
    if not binary["installed"] or binary["pin"] == "mismatch":
        return None
    raw = root / "media.raw"
    raw.write_bytes(b"amanecer" * 4096 + bytes(1 << 20))
    qcow = root / "media.qcow2"
    subprocess.run([binary["path"], "convert", "-O", "qcow2", raw, qcow], check=True)
    flags = ["--unsandboxed", "--param", "format=qcow2"]
    destination = root / "qemu output"
    compare_run(rust, qcow, destination, "qemu-img", "info", flags, env)
    result, _ = compare_run(rust, qcow, destination, "qemu-img", "convert", flags, env)
    assert result[2]["disk.raw"] == raw.read_bytes()
    print("Pinned QEMU inspected the fixture and recovered identical raw bytes and verdicts")
    samples = {"python": [], "rust": []}
    for i in range(repeats + 1) if repeats else ():
        for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            command = [sys.executable, "-m", "amanecer"] if mode == "python" else [str(rust)]
            args = ["adapter", "run", "qemu-img", "convert", str(qcow), str(destination), *flags, "--json"]
            start = time.perf_counter()
            code, reply, _ = invoke(command, args, env)
            elapsed = (time.perf_counter() - start) * 1000
            assert code == 0 and reply["result"]["files"][0]["status"] == "complete (unchecked)"
            assert (destination / "disk.raw").read_bytes() == raw.read_bytes()
            shutil.rmtree(destination)
            if i:
                samples[mode].append(round(elapsed, 4))
    if repeats:
        median = {mode: statistics.median(values) for mode, values in samples.items()}
        print("Case-equivalent qemu-img adapter conversion", median, "ms")
        return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                    input_bytes=qcow.stat().st_size, output_bytes=raw.stat().st_size,
                    tool_version=binary["version"], median_ms=median, samples_ms=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--host-fixture", type=lambda path: Path(path).resolve(),
                        help="native oracle_adapter_fixture example executable")
    parser.add_argument("--real-qemu", action="store_true")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--catalogue-repeats", type=int, default=0)
    parser.add_argument("--catalogue-output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    if args.catalogue_repeats < 0 or (args.catalogue_output and not args.catalogue_repeats):
        parser.error("--catalogue-output requires positive --catalogue-repeats")
    rust = args.rust.with_suffix(".exe") if os.name == "nt" else args.rust
    code, inventory, error = compare(rust, ["list"])
    assert code == 0 and error is None
    assert {adapter["id"] for adapter in inventory["adapters"]} == {path.stem for path in (ROOT / "adapters").glob("*.json")}
    code, _, error = compare(rust, ["check", "invalid-adapter"])
    assert code == 2 and error["class"] == "usage"
    compare_tools_check(rust)
    compare_capabilities(rust)
    if args.host_fixture:
        fixture = args.host_fixture.with_suffix(".exe") if os.name == "nt" else args.host_fixture
        with tempfile.TemporaryDirectory(prefix="amanecer-host-adapter-oracle-") as folder:
            portable_host_adapter(rust, fixture, Path(folder))
    if args.catalogue_repeats:
        measured = benchmark_catalogue(rust, args.catalogue_repeats)
        if args.catalogue_output:
            args.catalogue_output.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        with tempfile.TemporaryDirectory(prefix="amanecer-adapter-oracle-") as folder:
            root = Path(folder)
            versions(rust, root)
            simulated_sandboxes(rust, root)
            if args.real_qemu or args.repeats:
                benchmark = real_qemu(rust, root, args.repeats)
                if args.output:
                    assert benchmark is not None
                    args.output.write_text(json.dumps(benchmark, indent=2) + "\n", encoding="utf-8")
        print("All adapter operations matched Python fixtures, including reports, output bytes and verdicts")
    else:
        print("Adapter inventory and usage errors matched")


if __name__ == "__main__":
    main()
