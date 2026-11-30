"""Input images are opened read-only. Nothing is ever written next to them: every command refuses an
output that is, contains or lies inside one of its inputs, and creates new files only (an existing
output file is refused; output folders must be new or empty).
Run `amanecer COMMAND --help` for each command's options.

Exit codes: 0 success; 1 a check failed (e.g. image verify, verify-output); 2 usage or input error (missing or
unreadable input, output overlapping an input or already existing); 3 the input is empty or nothing
was found. Errors are one line; --debug shows the traceback."""
# Each package contributes its own subcommands through `register(subparsers)`;
# list the module in COMMANDS. See docs/architecture.md.
from __future__ import annotations

import argparse
import importlib
import sys

from . import __version__
from .banner import banner

COMMANDS = [
    "amanecer.containers.cli",     # scan, recover
    "amanecer.containers.repair",  # repair
    "amanecer.core.cli",           # capacity
    "amanecer.mail.pst.cli",       # pst rebuild, pst export
    "amanecer.mail.match",         # match-attachments
    "amanecer.fs.cli",             # shadows list, shadows extract
    "amanecer.salvage.cli",        # salvage
    "amanecer.fs.deleted.cli",     # undelete
    "amanecer.carve.cli",          # carve
    "amanecer.core.provenance",    # verify-output
    "amanecer.interface.cli",      # probe, capabilities, plan, run, job, replay, approve, evidence,
                                   # call, mcp, utcp, adapter, tools
]


def _leaves(parser, path=()):
    """(command path, leaf parser) for every subcommand."""
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):
            for name, sub in act.choices.items():
                yield from _leaves(sub, path + (name,))
            return
    yield " ".join(path), parser

def main(argv=None):
    # Lines end with a bare newline on every platform, as in the Rust executable.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(newline="\n")
    p = argparse.ArgumentParser(prog="amanecer", description=banner(__version__) + "\n" + __doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--debug", action="store_true", help="show tracebacks for errors")
    sp = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")
    for m in COMMANDS:
        importlib.import_module(m).register(sp)
    from .core import outputsafety, provenance
    outputsafety.add_args(p)
    provenance.add_run_options(p, suppress=False)
    p.add_argument("--json", action="store_true",
                   help="print one machine-readable JSON result (see schemas/ops) instead of the text")
    for path, leaf in _leaves(p):
        if path in provenance.COMMANDS:
            provenance.add_run_options(leaf, suppress=True)
        leaf.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                          help="print one machine-readable JSON result (see schemas/ops)")
    argv = sys.argv[1:] if argv is None else list(argv)
    want_json = "--json" in argv[:argv.index("--")] if "--" in argv else "--json" in argv
    if want_json:
        return _main_json(p, argv)
    a = p.parse_args(argv)
    return _execute(a, argv)


def _execute(a, argv):
    from .core import provenance
    run = provenance.Run(a, argv) if provenance.command_path(a) in provenance.COMMANDS else None
    a._run = run
    try:
        code, err = _run(a, run)
    except BaseException as e:      # --debug traceback, Ctrl-C: still record the aborted run
        if run is not None and getattr(run, "out_tee", None):
            run.finish(130 if isinstance(e, KeyboardInterrupt) else 2, f"aborted: {type(e).__name__}: {e}")
        raise
    a._error = err
    return run.finish(code, err) if run is not None and getattr(run, "out_tee", None) else code


def _main_json(p, argv):
    """--json: the command's own stdout is captured; exactly one JSON object is printed instead."""
    import io
    import json
    from .interface import envelope, registry
    real, buf, err_buf = sys.stdout, io.StringIO(), io.StringIO()
    real_err = sys.stderr
    sys.stdout = buf
    try:
        try:
            sys.stderr = err_buf            # argparse usage errors: reported in the JSON instead
            a = p.parse_args(argv)
        except SystemExit as e:
            msg = (err_buf.getvalue().strip().splitlines() or [f"exit {e.code}"])[-1]
            if e.code == 0:                 # --help / --version
                sys.stdout = real
                real.write(buf.getvalue())
                return 0
            out = envelope.usage_error(None, msg)
            code = 2
        else:
            sys.stderr = real_err
            a.json = True
            op_id = registry.op_id_for_args(a)
            op = registry.get(op_id) if op_id else dict(id=provenance_path(a), result_from="stdout_lines")
            try:
                code = _execute(a, argv)
            except Exception as e:  # noqa: BLE001 - --json promises one JSON object, whatever happens
                if getattr(a, "debug", False):
                    raise
                code, a._error = 2, f"{type(e).__name__}: {e}"
            out = envelope.build(op, a, code, getattr(a, "_error", None), buf.getvalue(), getattr(a, "_run", None))
    finally:
        sys.stdout, sys.stderr = real, real_err
    line = json.dumps(out, sort_keys=True, ensure_ascii=False, default=str) + "\n"
    raw = getattr(real, "buffer", None)
    if raw is None:
        real.write(line)
    else:                   # UTF-8 and a bare newline on every platform, as the Rust CLI writes it
        real.flush()
        raw.write(line.encode("utf-8"))
    real.flush()
    return code


def provenance_path(a):
    from .core import provenance
    return provenance.command_path(a).replace(" ", ".")


def _run(a, run):
    """(exit code, one-line error or None)."""
    from .core.errors import EXIT_NOTHING, EXIT_USAGE, NothingFound
    try:
        if run is not None:
            run.begin()                 # inputs hashed as stored (the ciphertext), before any unlock
        from .core import outputsafety
        outputsafety.before(a)
        try:
            return a.fn(a) or 0, None
        finally:
            # also after a failure: whatever was written gets the same care. This runs before
            # run.finish(), so the manifest hashes the final (hardened, archived) files.
            outputsafety.after(a)
    except NothingFound as e:
        if a.debug:
            raise
        print(f"amanecer: {e}", file=sys.stderr)
        return EXIT_NOTHING, str(e)
    except (OSError, ValueError) as e:
        if a.debug:
            raise
        msg = f"{e.strerror}: {e.filename}" if isinstance(e, OSError) and e.filename and e.strerror else str(e)
        print(f"amanecer: error: {msg or type(e).__name__}", file=sys.stderr)
        return EXIT_USAGE, msg or type(e).__name__


if __name__ == "__main__":
    sys.exit(main())
