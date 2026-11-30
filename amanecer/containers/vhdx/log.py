"""VHDX log replay (MS-VHDX v1.0 section 2.3).

The log is a circular buffer at Header.LogOffset of Header.LogLength bytes. A writer first
records metadata (and, rarely, payload) updates there as log entries, then applies them in
place. If it stopped in between, the header's LogGuid is non-zero and the updates in the log's
active sequence must be replayed before the file is consistent.

Entry (4 KiB aligned, EntryLength a multiple of 4 KiB):
  header (64 bytes): "loge", Checksum (CRC-32C over the whole entry, field zeroed), EntryLength,
    Tail (log offset of the first entry of the sequence still needed), SequenceNumber,
    DescriptorCount, Reserved, LogGuid, FlushedFileOffset, LastFileOffset
  descriptors (32 bytes each, header + descriptors padded to 4 KiB):
    "zero": Reserved, ZeroLength, FileOffset, SequenceNumber
    "desc": TrailingBytes(4), LeadingBytes(8), FileOffset, SequenceNumber
  data sectors (4 KiB each, one per "desc", in order):
    "data", SequenceHigh, 4084 data bytes, SequenceLow
  A data descriptor writes 4 KiB at FileOffset: LeadingBytes + the 4084 data bytes + TrailingBytes.

The active sequence (2.3.3) is the run of consecutive valid entries, sequence numbers increasing
by one, whose last entry has the highest sequence number and whose first entry is the one the
last entry's Tail names. Its entries are replayed in order.
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

from . import format as vhdx

KiB = 1024
SECTOR = 4 * KiB


@dataclass
class Entry:
    offset: int                 # within the log
    length: int
    tail: int
    sequence: int
    log_guid: uuid.UUID
    flushed_file_offset: int
    last_file_offset: int
    writes: list = field(default_factory=list)     # (file_offset, bytes)
    zeros: list = field(default_factory=list)      # (file_offset, length)


def parse_entry(buf: bytes, offset: int) -> Entry | None:
    """One entry from `buf`, the log bytes starting at the entry; None unless it checks out."""
    if len(buf) < SECTOR or buf[:4] != b"loge":
        return None
    cks, length, tail, seq, ndesc, _r = struct.unpack_from("<IIIQII", buf, 4)
    if length < SECTOR or length % SECTOR or length > len(buf) or tail % SECTOR:
        return None
    if vhdx.crc32c(buf[:4] + b"\0\0\0\0" + buf[8:length]) != cks:
        return None
    guid = uuid.UUID(bytes_le=bytes(buf[32:48]))
    flushed, last = struct.unpack_from("<QQ", buf, 48)
    e = Entry(offset, length, tail, seq, guid, flushed, last)
    data_at = -(-(64 + 32 * ndesc) // SECTOR) * SECTOR
    for i in range(ndesc):
        d = buf[64 + 32 * i:96 + 32 * i]
        if len(d) < 32:
            return None
        if d[:4] == b"zero":
            _r2, zlen, foff, dseq = struct.unpack_from("<IQQQ", d, 4)
            if dseq != seq or foff % SECTOR or zlen % SECTOR:
                return None
            e.zeros.append((foff, zlen))
        elif d[:4] == b"desc":
            trail, = struct.unpack_from("<I", d, 4)
            lead = d[8:16]
            foff, dseq = struct.unpack_from("<QQ", d, 16)
            if dseq != seq or foff % SECTOR:
                return None
            s = buf[data_at:data_at + SECTOR]
            data_at += SECTOR
            if len(s) < SECTOR or s[:4] != b"data":
                return None
            hi, = struct.unpack_from("<I", s, 4)
            lo, = struct.unpack_from("<I", s, SECTOR - 4)
            if (hi << 32 | lo) != seq:
                return None
            e.writes.append((foff, lead + s[8:SECTOR - 4] + struct.pack("<I", trail)))
        else:
            return None
    if data_at > length:
        return None
    return e


@dataclass
class Replay:
    log_guid: uuid.UUID | None
    entries: list = field(default_factory=list)    # the active sequence, in replay order
    patches: list = field(default_factory=list)    # (file_offset, bytes), in order
    notes: list = field(default_factory=list)

    def summary(self) -> dict:
        return dict(log_guid=str(self.log_guid) if self.log_guid else None,
                    entries_replayed=len(self.entries),
                    sequence=[e.sequence for e in self.entries][:1] + [e.sequence for e in self.entries][-1:],
                    sectors_written=sum(len(e.writes) for e in self.entries),
                    bytes_zeroed=sum(n for e in self.entries for _o, n in e.zeros),
                    file_offsets=sorted({o for e in self.entries for o, _b in e.writes}
                                        | {o for e in self.entries for o, _n in e.zeros})[:200],
                    last_file_offset=max([e.last_file_offset for e in self.entries] + [0]),
                    log_offset=getattr(self, "log_offset", None),
                    notes=self.notes)


def find_entries(log: bytes, guid: uuid.UUID) -> dict:
    """offset -> Entry for every valid entry of this log GUID (entries may wrap around the end)."""
    out = {}
    n = len(log)
    for o in range(0, n, SECTOR):
        if log[o:o + 4] != b"loge":
            continue
        ln, = struct.unpack_from("<I", log, o + 8)
        if ln < SECTOR or ln > n:
            continue
        buf = log[o:o + ln] if o + ln <= n else log[o:] + log[:o + ln - n]
        e = parse_entry(buf, o)
        if e is not None and e.log_guid == guid:
            out[o] = e
    return out


def active_sequence(entries: dict, log_len: int) -> list:
    """The active sequence (MS-VHDX 2.3.3), or [] if none is complete."""
    for last in sorted(entries.values(), key=lambda e: -e.sequence):
        seq, cur = [], entries.get(last.tail)
        while cur is not None and len(seq) <= len(entries):
            seq.append(cur)
            if cur is last:
                return seq
            nxt = entries.get((cur.offset + cur.length) % log_len)
            if nxt is None or nxt.sequence != cur.sequence + 1:
                break
            cur = nxt
    return []


def replay(read, info: vhdx.VhdxInfo) -> Replay:
    """The updates a dirty log still holds, as patches over the file (nothing is written)."""
    h = info.current_header
    if h is None or not h.log_guid or h.log_guid.int == 0:
        return Replay(None)
    r = Replay(h.log_guid)
    r.log_offset = h.log_offset
    if not h.log_length or h.log_offset % (1 << 20) or h.log_length % (1 << 20):
        r.notes.append("header names a log with an invalid offset or length")
        return r
    log = read(h.log_offset, h.log_length)
    entries = find_entries(log, h.log_guid)
    seq = active_sequence(entries, h.log_length)
    if not seq:
        r.notes.append(f"log GUID set but no complete active sequence ({len(entries)} valid entries): "
                       f"nothing replayed")
        return r
    r.entries = seq
    for e in seq:
        for o, n in e.zeros:
            r.patches.append((o, bytes(n)))
        r.patches += e.writes
    # A replayed file has an empty log: rewrite the current header with LogGuid zero and a higher
    # sequence number, so recovered-replayed.vhdx opens without replay in other tools.
    hb = bytearray(read(h.offset, 4 * KiB))
    hb[48:64] = bytes(16)
    struct.pack_into("<Q", hb, 8, h.sequence + 1)
    hb[4:8] = b"\0\0\0\0"
    struct.pack_into("<I", hb, 4, vhdx.crc32c(bytes(hb)))
    other = [x for x in vhdx.HEADER_OFFSETS if x != h.offset][0]
    r.header_patch = [(h.offset, bytes(hb))]
    hb2 = bytearray(hb)
    struct.pack_into("<Q", hb2, 8, h.sequence + 2)
    hb2[4:8] = b"\0\0\0\0"
    struct.pack_into("<I", hb2, 4, vhdx.crc32c(bytes(hb2)))
    r.header_patch.append((other, bytes(hb2)))
    return r
