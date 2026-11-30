"""Infer node-table (NBT) entries from data blocks alone, for a PST/OST whose node B-tree pages are
all lost (zeroed, overwritten or encrypted) but whose data blocks survive.

The block B-tree is rebuilt from block trailers (rebuild.py); this module then works out which
blocks are the data of which node, using only what the blocks themselves say:

  1. internal blocks: XBLOCK/XXBLOCK (type 1) list the blocks of a data tree; SLBLOCK/SIBLOCK
     (type 2) list subnodes (nid, bidData, bidSub). A block that no other block references is the
     root of a top-level node's data, or a top-level subnode tree;
  2. each data-tree root that is a heap-on-node (signature 0xEC, [MS-PST] 2.3.1.2) is a property
     context (client 0xBC) or a table context (0x7C). Property contexts are classified by their
     properties: a message has PidTagMessageClass; a folder has PidTagDisplayName and
     PidTagContentCount; the message store has PidTagRecordKey and the IPM subtree entry ID;
  3. a message's subnode tree (recipients, attachments) is not referenced by the message's own
     blocks. It is paired with a top-level SLBLOCK/SIBLOCK that satisfies every constraint the
     message gives: each property stored in a subnode (HNID with NID bits) must be in it; an
     attachment table (NID 0x671) must be present exactly when PidTagMessageFlags has
     MSGFLAG_HASATTACH; it must hold a recipient or attachment table. Among the trees that
     satisfy them, the nearest following block ID wins (writers allocate them together);
  4. node IDs and folders come from the surviving tables where they can: a contents-table row
     (PidTagLtpRowId, subject, delivery time) that matches exactly one message gives that
     message's real NID; a contents table whose row count is the content count of exactly one
     folder gives the parent folder; a hierarchy-table row with a folder's name and counts gives
     the folder's NID. Anything else gets a new NID under the folder "Recovered without index".

Every entry written this way is marked inferred (dwPadding = INFERRED_MARK in its NBT entry);
`pst export` labels those messages, and the rebuild report says how each was inferred.
"""
from __future__ import annotations

import struct
import json

from . import reader as R

INFERRED_MARK = R.INFERRED_MARK          # b"AINF" little-endian, in the NBT entry's padding
NID_INFERRED_FOLDER = R.NID_INFERRED_FOLDER
NID_STORE, NID_NAMEMAP = 0x21, 0x61
NID_ATTACHMENT_TABLE = 0x671
MSGFLAG_HASATTACH = 0x10


def _raw_props(p: R.Pst, bid: int):
    """pid -> (ptype, hnid-or-value) straight from the BTH, without resolving values."""
    hn = R.HeapOnNode(p.blocks(bid), p.layout.hid_shift)
    if hn.client != 0xBC:
        return None
    out = {}
    for k, v in hn.bth(hn.root):
        pid = struct.unpack("<H", k)[0]
        ptype, hnid = struct.unpack("<HI", v)
        out[pid] = (ptype, hnid)
    return out


def _fixed(ptype):
    return ptype in (R.PT_I2, R.PT_I4, R.PT_R4, R.PT_BOOL, R.PT_ERR)


def _when(rec):
    v = rec.get(R.P_DELIVERY, (0, None))[1]
    return int.from_bytes(v[:8], "little") if isinstance(v, bytes) else v


def infer(path: str, log=print) -> tuple[list, dict]:
    """-> (NBT entries [(nid, raw32)], report). Opens the rebuilt file read-only."""
    p = R.Pst(path)
    try:
        if p._native is not None:
            try:
                entries, info = p._native.infer(p._read_at)
            except (ValueError, OverflowError):
                pass
            else:
                report = json.loads(info)
                log(f"inferred {len(entries)} nodes from data blocks ({report['messages']} messages)")
                return entries, report
        return _infer(p, log)
    finally:
        p.close()


def _infer(p: R.Pst, log):
    data_ref, sub_ref, subtrees = set(), set(), set()
    for b in sorted(p.bbt):
        if not b & 2:
            continue
        try:
            raw = p._raw(b)
            btype, lvl, cent = struct.unpack_from("<BBH", raw)
            if btype == 1:
                data_ref.update(struct.unpack_from(f"<{cent}Q", raw, 8))
            elif btype == 2:
                subtrees.add(b)
                if lvl == 0:
                    for k in range(cent):
                        _n, bd, bs = struct.unpack_from("<QQQ", raw, 8 + 24 * k)
                        data_ref.add(bd)
                        if bs:
                            sub_ref.add(bs)
                else:
                    for k in range(cent):
                        sub_ref.add(struct.unpack_from("<QQ", raw, 8 + 16 * k)[1])
        except (R.PstError, struct.error):
            continue
    roots = [b for b in sorted(p.bbt) if b not in data_ref and b not in sub_ref and b not in subtrees]
    top_sub = sorted(b for b in subtrees if b not in sub_ref)
    subs = {}
    for b in top_sub:
        try:
            subs[b] = p.subnodes(b)
        except R.PstError:
            pass
    messages, folders, tcs, special = [], [], [], {}
    for b in roots:
        try:
            hn = R.HeapOnNode(p.blocks(b), p.layout.hid_shift)
        except R.PstError:
            continue
        if hn.client == 0x7C:
            tcs.append(b)
            continue
        if hn.client != 0xBC:
            continue
        try:
            rp = _raw_props(p, b)
        except R.PstError:
            continue
        if rp is None:
            continue
        if R.P_CLASS in rp:
            messages.append((b, rp))
        elif 0x3602 in rp and R.P_DISPLAY_NAME in rp:
            folders.append((b, rp))
        elif 0x0FF9 in rp and 0x35E0 in rp:
            special.setdefault(NID_STORE, b)
        elif 0x0001 in rp and 0x0002 in rp and 0x0003 in rp:
            special.setdefault(NID_NAMEMAP, b)

    # -- 3. pair each message with its subnode tree --------------------------------------------
    def fits(rp, sb):
        s = subs.get(sb)
        if s is None:
            return False
        if R.NID_RECIPIENT_TABLE not in s and NID_ATTACHMENT_TABLE not in s:
            return False
        for ptype, h in rp.values():
            if not _fixed(ptype) and h & 0x1F and h not in s:
                return False
        flags = rp.get(0x0E07, (0, 0))[1]
        return bool(flags & MSGFLAG_HASATTACH) == (NID_ATTACHMENT_TABLE in s)

    cand = {}
    for b, rp in messages:
        cand[b] = [sb for sb in subs if fits(rp, sb)]
    pairs, used = {}, set()
    order = sorted(((sb - b if sb > b else (1 << 62) + b - sb), b, sb) for b, c in cand.items() for sb in c)
    for _d, b, sb in order:
        if b in pairs or sb in used:
            continue
        pairs[b] = sb
        used.add(sb)
    how_sub = {b: ("none needed" if not cand[b] and b not in pairs else
                   "only consistent subnode tree" if len(cand[b]) == 1 else
                   f"nearest of {len(cand[b])} consistent subnode trees (block-ID proximity)")
               for b, _rp in messages}
    for b, rp in messages:
        if b not in pairs:
            need = any(not _fixed(t) and h & 0x1F for t, h in rp.values()) or \
                rp.get(0x0E07, (0, 0))[1] & MSGFLAG_HASATTACH
            how_sub[b] = "subnode tree not found (attachments/recipients lost)" if need else "no subnode tree"

    # -- 4. node IDs and folders from surviving tables -----------------------------------------
    contents, hierarchy = [], []
    for b in tcs:
        try:
            rows = p.table(b, 0)
        except R.PstError:
            continue
        if not rows:
            continue
        if all(R.NID_TYPE(r.get(0x67F2, (0, 0))[1]) == R.NT_MESSAGE for r in rows) and any(R.P_SUBJECT in r for r in rows):
            contents.append((b, rows))
        elif all(R.NID_TYPE(r.get(0x67F2, (0, 0))[1]) == R.NT_FOLDER for r in rows):
            hierarchy.append((b, rows))
    fold_nid, folder_rep = {}, []
    hrows = [r for _b, rows in hierarchy for r in rows]
    taken = set()
    for b, rp in folders:
        try:
            pr = p.properties(b, 0)
        except R.PstError:
            continue
        name, cnt = R.Pst.value(pr, R.P_DISPLAY_NAME), R.Pst.value(pr, 0x3602)
        hit = [r[0x67F2][1] for r in hrows if R.Pst.value(r, R.P_DISPLAY_NAME) == name and
               R.Pst.value(r, 0x3602) == cnt]
        if len(set(hit)) == 1 and hit[0] not in taken:
            fold_nid[b] = hit[0]
            taken.add(hit[0])
            folder_rep.append(dict(name=name, nid=hit[0], how="hierarchy-table row (name and content count)"))
    msg_key = {}
    for b, _rp in messages:
        try:
            pr = p.properties(b, pairs.get(b, 0))
        except R.PstError:
            continue
        msg_key[b] = (R.Pst.value(pr, R.P_SUBJECT), _when(pr))
    row_of, parent_of_tc = {}, {}
    fcount = {}
    for b, rp in folders:
        if b in fold_nid:
            try:
                fcount.setdefault(R.Pst.value(p.properties(b, 0), 0x3602), []).append(fold_nid[b])
            except R.PstError:
                pass
    for tb, rows in contents:
        f = fcount.get(len(rows), [])
        parent_of_tc[tb] = f[0] if len(f) == 1 else None
        for r in rows:
            key = (R.Pst.value(r, R.P_SUBJECT), _when(r))
            row_of.setdefault(key, []).append((r[0x67F2][1], tb))
    entries, rep_nodes, used_nids = {}, [], set(fold_nid.values()) | set(special)
    for b, rp in folders:
        if b in fold_nid:
            entries[fold_nid[b]] = (b, 0, 0)
    for nid, b in special.items():
        entries[nid] = (b, 0, 0)
    nxt = 0x7F000
    need_inferred_folder = False
    for b, _rp in messages:
        key = msg_key.get(b)
        hits = row_of.get(key, []) if key and key[0] else []
        nid = parent = None
        if len(hits) == 1 and hits[0][0] not in used_nids:
            nid, tb = hits[0]
            parent = parent_of_tc.get(tb)
            how_nid = "contents-table row (subject and delivery time)"
        if nid is None:
            while ((nxt << 5) | R.NT_MESSAGE) in used_nids:
                nxt += 1
            nid = (nxt << 5) | R.NT_MESSAGE
            nxt += 1
            how_nid = "new NID (no unique contents-table row)"
        if parent is None:
            parent = NID_INFERRED_FOLDER
            need_inferred_folder = True
        used_nids.add(nid)
        entries[nid] = (b, pairs.get(b, 0), parent)
        rep_nodes.append(dict(nid=nid, data_block=b, subnode_block=pairs.get(b, 0), folder=parent,
                              nid_from=how_nid, subnodes_from=how_sub[b],
                              folder_from="contents table matched by row count" if parent != NID_INFERRED_FOLDER
                              else "unknown: put in 'Recovered without index'"))
    out = [(nid, struct.pack("<QQQII", nid, bd, bs, par, INFERRED_MARK)) for nid, (bd, bs, par) in sorted(entries.items())]
    report = dict(inferred=True, data_tree_roots=len(roots), top_level_subnode_trees=len(top_sub),
                  messages=len(messages), messages_with_real_nid=sum(1 for n in rep_nodes if n["nid_from"].startswith("contents")),
                  messages_with_subnodes=len(pairs), folders=len(folders), folders_identified=len(fold_nid),
                  folder_tables=dict(contents=len(contents), hierarchy=len(hierarchy)),
                  recovered_without_index_folder=need_inferred_folder, folders_named=folder_rep, nodes=rep_nodes,
                  note="NBT entries inferred from data blocks (no node B-tree page survived); each is marked "
                       "inferred. Block contents are CRC-verified; the grouping of blocks into messages is inferred.")
    log(f"inferred {len(out)} nodes from data blocks ({len(messages)} messages)")
    return out, report
