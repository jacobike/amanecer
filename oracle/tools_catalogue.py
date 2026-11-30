"""Compare catalogue maintenance commands and measure equivalent CLI workloads."""

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = [sys.executable, "-m", "amanecer"]
REFRESH_HARNESS = (
    "import os, runpy; from amanecer.interface import toolsdb; "
    "toolsdb.ROOT = os.environ['AMANECER_ORACLE_CATALOGUE_ROOT']; "
    "runpy.run_module('amanecer', run_name='__main__')"
)


def run(command, args, env, *, as_json=True, cwd=ROOT):
    argv = [*command, "tools", *args, *(["--json"] if as_json else [])]
    start = time.perf_counter()
    completed = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=30)
    elapsed = (time.perf_counter() - start) * 1000
    if as_json:
        result = json.loads(completed.stdout)
        result.pop("amanecer_version")
    else:
        result = completed.stdout.decode("utf-8").replace("\r\n", "\n")
    return (completed.returncode, result), elapsed


def check_portable(rust, env):
    for args in (["install", name] for name in (
        "qemu-img", "libvshadow", "aleapp", "volatility3", "autopsy", "photorec",
        "no-such-catalogue-entry",
    )):
        expected, _ = run(PYTHON, args, env)
        native, _ = run(rust, args, env)
        assert expected == native, (args, expected, native)
        if expected[0] == 0:
            assert run(PYTHON, args, env, as_json=False)[0] == run(rust, args, env, as_json=False)[0]
    for args in (["stale"], ["stale", "--days=0"], ["stale", "--days", "-1"], ["stale", "--days", "20000"]):
        expected, _ = run(PYTHON, args, env)
        native, _ = run(rust, args, env)
        assert expected == native, (args, expected, native)
        assert run(PYTHON, args, env, as_json=False)[0] == run(rust, args, env, as_json=False)[0]
    if os.name == "posix":
        for zone in ("UTC+12", "UTC-14"):
            changed = dict(env, TZ=zone)
            assert run(PYTHON, ["stale", "--days=0"], changed)[0] == run(rust, ["stale", "--days=0"], changed)[0]


def source_checkout(source, rust_exe):
    scripts = source / "tools" / "catalogue"
    scripts.mkdir(parents=True)
    (source / "pyproject.toml").touch()
    schemas = source / "schemas" / "ops"
    schemas.mkdir(parents=True)
    (schemas / "tools.refresh.json").touch()
    for script in ("build_tools.py", "enrich.py"):
        shutil.copyfile(ROOT / "tools" / "catalogue" / script, scripts / script)
    source_exe = source / rust_exe.name
    shutil.copy2(rust_exe, source_exe)
    return source_exe, [str(scripts / script) for script in ("build_tools.py", "enrich.py")]


def small_catalogue(source):
    catalogue = source / "catalogue"

    def write(relative, value):
        path = catalogue / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    repo = "Owner/fixture"
    url = f"https://github.com/{repo}.git"
    write("curation.json", {"adapters": {"fixture": {"name": "Fixture Café", "repo": url,
          "spdx": "MIT", "match": ["tool-alias"], "install": {"pip": "fixture"},
          "caps": [["fs/ntfs", "list", "intact"]]}}, "closed": {"names": ["Closed Product"]}})
    write("sources/upstream.json", {})
    tool = {"name": "Closed Product", "fields": {"developer_website": "not a URL"}}
    write("sources/nist/snapshot.json", {"fetched_at": "2025-01-01", "content": {"functions": [
        {"ff_id": 10, "tools": [tool]}, {"ff_id": 1, "tools": [tool]}]}})
    citation = {"upstream": "https://example.com/fixture", "licence": "MIT", "commit": "f1"}
    lists = ("awesome-forensics", "awesome-incident-response", "awesome-memory-forensics")
    for name in lists:
        entries = [{"name": "Duplicate Repo", "url": url, "section": "Analyser's café"}] if name == lists[0] else []
        write(f"sources/awesome/{name}.json", {**citation, "entries": entries})
    write("sources/kape/modules.json", {**citation, "modules": [
        {"path": "Modules/Fixture.mkape", "processors": [{"Executable": "Folder\\tool-alias.EXE"}]}]})
    write("sources/turbinia/jobs.json", {**citation, "jobs": [{"name": "FixtureJob", "binaries": ["tool-alias"]}]})
    write("sources/forensicswiki/pages.json", {**citation, "site": "https://example.com/wiki/",
                                               "pages": ["Fixture_Café"]})
    cached = {"fetched_at": "2025-01-01", "http_status": 200}
    write("cache/ecosystems/GitHub_Owner_fixture.json", {**cached, "derived": {
        "pushed_at": "2024-06-23T00:00:00Z", "latest_tag": "v1.0", "open_issues": 2, "licence": "other"}})
    write("cache/depsdev/github.com_Owner_fixture.json", {**cached, "derived": {"licence": "MIT"}})
    write("cache/clearlydefined/pypi_fixture.json", {**cached, "derived": {"declared": "MIT"}})
    write("tools/stale.yaml", {})


def catalogue_bytes(source):
    catalogue = source / "catalogue"
    return {path.relative_to(catalogue): path.read_bytes() for path in catalogue.rglob("*") if path.is_file()}


def check_refresh(rust_exe, env, temporary):
    # Source-only and installed behavior are exercised without invoking the real checkout's builders.
    source = temporary / "catalogue checkout"
    source_exe, expected_paths = source_checkout(source, rust_exe)
    small_catalogue(source)
    seed = temporary / "seed"
    shutil.copytree(source / "catalogue", seed)

    def reset():
        shutil.rmtree(source / "catalogue")
        shutil.copytree(seed, source / "catalogue")

    installed_exe = temporary / rust_exe.name
    shutil.copy2(rust_exe, installed_exe)
    reference = [sys.executable, "-c", REFRESH_HARNESS]
    for root, native in ((source, source_exe), (temporary, installed_exe)):
        reference_env = dict(env, AMANECER_ORACLE_CATALOGUE_ROOT=str(root))
        for flags in ([], ["--online"], ["--run"], ["--online", "--run"]):
            for as_json in (True, False):
                reset()
                baseline = catalogue_bytes(source)
                args = ["refresh", *flags]
                expected, _ = run(reference, args, reference_env, as_json=as_json)
                generated = catalogue_bytes(source)
                reset()
                actual, _ = run([str(native)], args, env, as_json=as_json, cwd=ROOT)
                # The standalone binary looks up its interpreter. It may find a PATH alias for
                # the same Python rather than the reference interpreter's invoked spelling.
                if root == source:
                    if as_json:
                        for i, command in enumerate(actual[1]["result"]["commands"]):
                            interpreter, rest = command.split(expected_paths[i], 1)
                            assert Path(interpreter.rstrip()).samefile(sys.executable), command
                            actual[1]["result"]["commands"][i] = f"{sys.executable} {expected_paths[i]}{rest}"
                    else:
                        lines = actual[1].splitlines(keepends=True)
                        for i, script in enumerate(expected_paths):
                            interpreter, rest = lines[i].split(script, 1)
                            assert Path(interpreter.rstrip()).samefile(sys.executable), lines[i]
                            lines[i] = f"{sys.executable} {script}{rest}"
                        actual = actual[0], "".join(lines)
                assert actual == expected, (args, expected, actual)
                assert catalogue_bytes(source) == generated, args
                if "--run" in flags and root == source:
                    assert Path("tools/fixture.yaml") in generated and Path("tools/stale.yaml") not in generated
                    assert Path("generated/enrichment.json") in generated
                else:
                    assert generated == baseline
    reset()
    no_python = {key: value for key, value in env.items() if key != "VIRTUAL_ENV"}
    no_python["PATH"] = str(temporary / "empty-path")
    for script in expected_paths:
        Path(script).write_text("raise AssertionError('the standalone refresher executed Python')\n", encoding="utf-8")
    independent, _ = run([str(source_exe)], ["refresh", "--online", "--run"], no_python)
    assert independent[0] == 0 and independent[1]["result"]["exit_codes"] == [0, 0], independent
    assert set(catalogue_bytes(source)) >= {Path("tools/fixture.yaml"), Path("generated/enrichment.json")}
    if os.name == "posix":
        reset()
        missing_cache = source / "catalogue/cache/ecosystems/GitHub_Owner_fixture.json"
        missing_cache.unlink()
        binaries = temporary / "fake transports"
        binaries.mkdir()
        curl = binaries / "curl"
        curl.write_text(
            "#!/bin/sh\n"
            'for arg in "$@"; do final=$arg; done\n'
            '[ "$final" = "https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/Owner%2Ffixture" ] || exit 3\n'
            'printf \'%s\\n200\' \'{"license":"MIT","archived":true,"latest_tag_name":"v2","uncached":"ignored"}\'\n',
            encoding="utf-8",
        )
        curl.chmod(0o755)
        online, _ = run([str(source_exe)], ["refresh", "--online", "--run"], dict(no_python, PATH=str(binaries)))
        assert online[1]["result"]["exit_codes"] == [0, 0], online
        cached = json.loads(missing_cache.read_text(encoding="utf-8"))
        assert cached["http_status"] == 200 and cached["derived"]["archived"] is True
        assert cached["derived"]["latest_tag"] == "v2" and "uncached" not in cached["derived"]
    reset()
    baseline = catalogue_bytes(source)
    guard = subprocess.run([str(source_exe), "call", "tools.refresh", '{"run":true}',
                            "--case", str(temporary / "case"), "--json"], cwd=ROOT, env=env,
                           capture_output=True, timeout=30)
    assert guard.returncode != 0, guard.stdout
    assert catalogue_bytes(source) == baseline
    case = temporary / "case" / "nested"
    case.mkdir(parents=True, exist_ok=True)
    (case.parent / "amanecer-steps.jsonl").touch()
    refusal, _ = run([str(source_exe)], ["refresh", "--run"], env, cwd=case)
    assert refusal[0] == 2 and "case output directory" in refusal[1]["error"]["message"], refusal
    assert catalogue_bytes(source) == baseline

    if os.name == "posix":
        tools = source / "catalogue" / "tools"
        shutil.rmtree(tools)
        unrelated = source / "unrelated"
        unrelated.mkdir()
        preserved = unrelated / "must-keep.yaml"
        preserved.write_text("untouched", encoding="utf-8")
        tools.symlink_to(unrelated, target_is_directory=True)
        refusal, _ = run([str(source_exe)], ["refresh", "--run"], env)
        assert refusal[1]["result"]["exit_codes"] == [1, 1], refusal
        assert list(unrelated.iterdir()) == [preserved] and preserved.read_text(encoding="utf-8") == "untouched"


def full_refresh(rust_exe, env, temporary, repeats):
    source = temporary / "full catalogue checkout"
    source_exe, _ = source_checkout(source, rust_exe)
    shutil.copytree(ROOT / "adapters", source / "adapters")
    env = dict(env, AMANECER_ORACLE_CATALOGUE_ROOT=str(source))
    commands = {"python": [sys.executable, "-c", REFRESH_HARNESS], "rust": [str(source_exe)]}

    def invoke(command):
        result, elapsed = run(command, ["refresh", "--run"], env)
        assert result[0] == 0 and result[1]["result"]["exit_codes"] == [0, 0], result
        return elapsed

    copies = []
    for command in commands.values():
        shutil.copytree(ROOT / "catalogue", source / "catalogue")
        invoke(command)
        copies.append(catalogue_bytes(source))
        shutil.rmtree(source / "catalogue")
    assert copies[0] == copies[1], sorted(path for path in copies[0].keys() | copies[1].keys()
                                           if copies[0].get(path) != copies[1].get(path))[:10]

    if not repeats:
        return None
    shutil.copytree(ROOT / "catalogue", source / "catalogue")
    for command in commands.values():
        invoke(command)
    expected = catalogue_bytes(source)
    samples = {mode: [] for mode in commands}
    for iteration in range(repeats):
        for mode in commands if iteration % 2 == 0 else reversed(commands):
            samples[mode].append(round(invoke(commands[mode]), 4))
            assert catalogue_bytes(source) == expected
    median = {kind: statistics.median(series) for kind, series in samples.items()}
    name = "offline refresh of checked-in catalogue sources and cache"
    print(name, median, "ms")
    return dict(workload=name, median_ms=median, samples_ms=samples)


def benchmark(rust, env, repeats, refresh):
    workloads = []
    for name, args in (("tool installation recipe", ["install", "qemu-img"]),
                       ("stale catalogue report", ["stale"])):
        samples = {"python": [], "rust": []}
        commands = {"python": PYTHON, "rust": rust}
        for i in range(repeats + 1):
            results = {}
            for kind in commands if i % 2 == 0 else reversed(commands):
                results[kind], elapsed = run(commands[kind], args, env)
                if i:
                    samples[kind].append(round(elapsed, 4))
            assert results["python"] == results["rust"], (name, results)
        medians = {kind: statistics.median(series) for kind, series in samples.items()}
        print(name, medians, "ms")
        workloads.append(dict(workload=name, median_ms=medians, samples_ms=samples))
    if refresh:
        workloads.append(refresh)
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats, workloads=workloads)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires a positive --repeats")
    executable = args.rust.resolve()
    if sys.platform == "win32" and executable.suffix != ".exe":
        executable = executable.with_suffix(".exe")
    rust = [str(executable)]
    env = dict(os.environ, PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", ""),
               PYTHONIOENCODING="utf-8")
    if sys.prefix != sys.base_prefix:
        env["VIRTUAL_ENV"] = sys.prefix
    check_portable(rust, env)
    with tempfile.TemporaryDirectory(prefix="amanecer-tools-") as root:
        temporary = Path(root).resolve()
        check_refresh(executable, env, temporary)
        refresh = full_refresh(executable, env, temporary, args.repeats)
    print("Tool install plans, stale reports, and source-only refresh matched Python text and JSON")
    if args.repeats:
        report = benchmark(rust, env, args.repeats, refresh)
        if args.output:
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
