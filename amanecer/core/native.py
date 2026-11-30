"""Optional compiled kernels: the `amanecer_native` module, built from the Rust crate in native/.

Every kernel has a pure-Python version with the same API and the same output; callers use
`get()` and fall back when it returns None. The extension is used when it imports, unless the
environment sets AMANECER_NATIVE=0. Tests and benchmarks switch with `force(True/False/None)`.
"""
from __future__ import annotations

import os

try:  # pragma: no cover - depends on the build
    import amanecer_native as _mod  # type: ignore
except ImportError:  # pragma: no cover
    _mod = None

HAVE_NATIVE = _mod is not None
_override: bool | None = None


def enabled() -> bool:
    if _mod is None:
        return False
    if _override is not None:
        return _override
    return os.environ.get("AMANECER_NATIVE", "1") != "0"


def get():
    """The extension module, or None when it is missing or switched off."""
    return _mod if enabled() else None


def force(on: bool | None) -> None:
    """True / False selects a path for this process (tests); None restores the default."""
    global _override
    _override = on
