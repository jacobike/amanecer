# Contributing

Thank you for helping. amanecer is meant to be easy to extend: one package per format, small interfaces between them, and tests that compare every change against an oracle.

## Where things go

Read [docs/architecture.md](docs/architecture.md) first. In short:

| You want to add | Put it in | Guide |
|---|---|---|
| a container format (qcow2, VDI, AVHDX, ...) | `amanecer/containers/<name>/` (a `Layout` plus a header finder; the reassembly loop is shared) | [docs/adding-a-container.md](docs/adding-a-container.md) |
| a guest file system (ext4, XFS, ReFS, ...) | `amanecer/fs/<name>.py`, plus anchors in `fs/anchors.py` | see below |
| a file-type signature | `amanecer/core/signatures.py` | one line in `MAGIC` |
| a mail or database store | `amanecer/mail/<name>/` or a new top-level package | copy `mail/pst/` |
| a command | a `cli.py` with `register(subparsers)` in your package, listed in `amanecer/cli.py` | |

**A new guest file system** needs:
- a `Volume`-like reader over a `read(offset, n)` callable;
- a finder in `fs/partitions.py`;
- anchor builders: facts like "the bytes at virtual offset V start with an inode table". The containers use those to place fragments.

Keep anchor checks cheap and specific. A weak check, such as "looks like text", needs a low weight.

## Ground rules

- **Never write to the input.** Open images read-only, and put outputs only under the output path the user gives.
- **Standard library only** for required code. An optional accelerator must have a pure-Python fallback that gives identical results, tested both ways in CI.
- **Synthetic data only** in the repository, tests, issues and pull requests. Don't attach real disk images, mailboxes or screenshots of real data, even redacted.
- **Report against the oracle.** An end-to-end change should show the `tests/run_cases.py` table before and after, including any case that gets worse. The `false-intact` count must stay 0: a file may only be called intact when the evidence supports it.
- **Say what is unknown.** If a byte range can't be placed or verified, record that in the report. Don't fill it silently.

## Development setup (Linux)

```
git clone <repo> && cd amanecer
python3 -m venv .venv && .venv/bin/pip install -e '.[fast]'
.venv/bin/python -m unittest discover -s tests          # seconds
.venv/bin/python tests/run_cases.py /tmp/amanecer-cases  # minutes, needs Docker
```

The code style is plain and explicit: type hints on public functions, docstrings that say what a function assumes, no clever metaprogramming. Line length is 120.

## Pull requests

- Keep each one to a single change.
- Describe the recovery problem it solves, with a synthetic case that shows it.
- Include unit tests for parsers, and an end-to-end case for anything that changes placement or extraction.
- New file formats need a reference to the specification you implemented (for example MS-VHDX, MS-PST or VMware's VMDK spec), and its section numbers in the docstrings where it helps. Implement from the specification, not from another project's code, unless its licence is compatible with GPL-3.0-or-later (for example GPL-2.0-or-later, LGPL, MIT, BSD or Apache-2.0); keep its copyright notice and say where it came from. By contributing you agree to license your contribution under GPL-3.0-or-later.

## Security and privacy

If you find a way amanecer could write to its input, or a crash an attacker-controlled image can trigger, report it privately to the maintainers rather than in a public issue.
