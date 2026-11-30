"""Counterfeit ("fake capacity") storage: infer the real capacity from an image.

Fake drives report a large size but physically store far less. Writes beyond the
real capacity are either *discarded* (reads return zeros or a constant) or
*wrap around* (logical offset x lands on physical x mod R, overwriting earlier
data, so reads beyond R mirror the low region).

Without the device, only the image is available, so this works from evidence:
  - wrap: content at x and x + R is identical far more often than chance;
  - discard: past R, every sampled chunk is constant, *while the host file
    system says clusters there are allocated* (data was written but not kept).
"""
from __future__ import annotations

from dataclasses import dataclass, field

MiB, GiB = 1 << 20, 1 << 30


@dataclass
class CapacityReport:
    reported_size: int
    real_capacity: int | None          # None: no evidence of fake capacity
    mode: str                          # "genuine", "discard", "wrap", "unknown"
    evidence: list[str] = field(default_factory=list)

    def stored(self, host_offset: int) -> bool:
        return self.real_capacity is None or host_offset < self.real_capacity


def _constant(b: bytes) -> bool:
    return b.count(b[:1]) == len(b) if b else True


def detect(image, allocated=None, sample: int = 64 * 1024, probes: int = 512) -> CapacityReport:
    """`allocated`: optional list of (offset, length) the host file system marks allocated."""
    size = image.size
    from ..fs.ntfs import rust_selected
    if rust_selected() and isinstance(allocated, (list, tuple, type(None))):
        try:
            from amanecer_engine import detect_capacity
            result = detect_capacity(image.read, size, allocated or [], sample, probes)
            if result is not None:
                return CapacityReport(size, *result)
        except (ImportError, OverflowError, TypeError):
            pass
    rep = CapacityReport(size, None, "genuine")

    # --- wrap: test candidate periods (powers of two, plus common marketing sizes)
    cands = set()
    p = 64 * MiB
    while p < size:
        cands.add(p)
        p <<= 1
    for g in (2, 4, 8, 16, 32, 64, 128, 256, 512):
        for factor in (1000 ** 3 / GiB, 0.93, 0.95):
            c = int(g * GiB * factor) // MiB * MiB
            if 0 < c < size:
                cands.add(c)
    best = None
    for period in sorted(cands):
        same = tested = 0
        step = max(sample, (size - period) // probes)
        for x in range(period, size - sample, step):
            a = image.read(x, sample)
            if _constant(a):
                continue
            tested += 1
            same += a == image.read(x - period, sample)
        if tested >= 8 and same / tested > 0.9:
            if best is None or period < best[0]:
                best = (period, same, tested)
    if best:
        rep.real_capacity, rep.mode = best[0], "wrap"
        rep.evidence.append(f"{best[1]}/{best[2]} non-constant probes beyond {best[0] / MiB:.0f} MiB "
                            f"repeat the data {best[0] / MiB:.0f} MiB lower")
        return rep

    # --- discard: find the last non-constant chunk
    last = 0
    step = max(sample, size // (probes * 8))
    for x in range(0, size, step):
        if not _constant(image.read(x, sample)):
            last = x + sample
    if last >= size - step:
        return rep
    # refine the boundary to 1 MiB
    lo, hi = max(0, last - step) // MiB * MiB, min(size, last + step)
    edge = lo
    for x in range(lo, hi, MiB):
        if not _constant(image.read(x, MiB)):
            edge = x + MiB
    tail = size - edge
    if allocated:
        alloc_beyond = sum(max(0, o + n - max(o, edge)) for o, n in allocated if o + n > edge)
        if alloc_beyond > 16 * MiB:
            rep.real_capacity, rep.mode = edge, "discard"
            rep.evidence.append(f"{alloc_beyond / MiB:.0f} MiB marked allocated by the file system lies beyond "
                                f"{edge / MiB:.0f} MiB, where every sample reads constant")
            return rep
    rep.mode = "unknown"
    rep.evidence.append(f"data ends at {edge / MiB:.0f} MiB; the last {tail / MiB:.0f} MiB read constant. "
                        f"Consistent with unused space or with a discarding fake drive")
    return rep
