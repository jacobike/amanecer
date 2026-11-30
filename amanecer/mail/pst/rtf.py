"""Compressed RTF bodies: decompression ([MS-OXRTFCP]) and de-encapsulation ([MS-OXRTFEX]).

Outlook often stores a message body only as PidTagRtfCompressed. When the
message was written in HTML or plain text, the RTF wraps the original
(\\fromhtml1 / \\fromtext) and the original can be recovered from it.
"""
from __future__ import annotations

import struct
import zlib
from . import _rust_selected

COMPRESSED, UNCOMPRESSED = 0x75465A4C, 0x414C454D     # "LZFu", "MELA"

# [MS-OXRTFCP] 2.1.2.1: initial dictionary contents (207 bytes)
_PREBUF = (b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript "
           b"\\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n"
           b"\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx")
assert len(_PREBUF) == 207


class RtfError(Exception):
    pass


def _crc(b: bytes) -> int:
    # [MS-OXRTFCP] 2.1.3.2: standard table, initial value 0, no final XOR
    return zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF


def decompress(data: bytes, check_crc: bool = True) -> bytes:
    """[MS-OXRTFCP] 2.2: decompress PidTagRtfCompressed."""
    if _rust_selected():
        try:
            from amanecer_engine import pst_decompress_rtf
            return pst_decompress_rtf(data, check_crc)
        except (ImportError, ValueError):
            pass
    if len(data) < 16:
        raise RtfError("short header")
    compsize, rawsize, comptype, crc = struct.unpack_from("<IIII", data)
    body = data[16:4 + compsize]
    if comptype == UNCOMPRESSED:
        return data[16:16 + rawsize]
    if comptype != COMPRESSED:
        raise RtfError(f"unknown COMPTYPE {comptype:#x}")
    if check_crc and _crc(body) != crc:
        raise RtfError("CRC mismatch")
    d = bytearray(4096)
    d[:207] = _PREBUF
    wp = 207
    out = bytearray()
    i, n = 0, len(body)
    while i < n:
        ctl = body[i]
        i += 1
        for bit in range(8):
            if i >= n:
                break
            if ctl & (1 << bit):
                if i + 2 > n:
                    raise RtfError("truncated reference")
                ref = (body[i] << 8) | body[i + 1]
                i += 2
                off, ln = ref >> 4, (ref & 0xF) + 2
                if off == wp:
                    return bytes(out[:rawsize])
                for _ in range(ln):
                    c = d[off]
                    off = (off + 1) & 0xFFF
                    out.append(c)
                    d[wp] = c
                    wp = (wp + 1) & 0xFFF
            else:
                c = body[i]
                i += 1
                out.append(c)
                d[wp] = c
                wp = (wp + 1) & 0xFFF
    return bytes(out[:rawsize])


# ---------------------------------------------------------------- RTF tokens
def _tokens(rtf: bytes):
    """Yield ('{',), ('}',), ('ctl', word, param|None), ('hex', byte), ('sym', ch), ('text', bytes)."""
    i, n = 0, len(rtf)
    while i < n:
        c = rtf[i]
        if c == 0x7B:
            yield ("{",)
            i += 1
        elif c == 0x7D:
            yield ("}",)
            i += 1
        elif c == 0x5C:
            i += 1
            if i >= n:
                break
            c = rtf[i]
            if 0x61 <= (c | 0x20) <= 0x7A:
                j = i
                while j < n and 0x61 <= (rtf[j] | 0x20) <= 0x7A:
                    j += 1
                word = rtf[i:j].decode("ascii")
                k = j
                if k < n and (rtf[k] == 0x2D or 0x30 <= rtf[k] <= 0x39):
                    k += 1
                    while k < n and 0x30 <= rtf[k] <= 0x39:
                        k += 1
                param = int(rtf[j:k]) if k > j and rtf[j:k] != b"-" else None
                if k < n and rtf[k] == 0x20:
                    k += 1
                yield ("ctl", word, param)
                i = k
            elif c == 0x27:                                  # \'hh
                try:
                    yield ("hex", int(rtf[i + 1:i + 3], 16))
                except ValueError:
                    pass
                i += 3
            elif c in (0x0D, 0x0A):                          # "\<newline>" is \par
                yield ("ctl", "par", None)
                i += 1
            else:
                yield ("sym", chr(c))
                i += 1
        elif c in (0x0D, 0x0A):
            i += 1
        else:
            j = i
            while j < n and rtf[j] not in (0x7B, 0x7D, 0x5C, 0x0D, 0x0A):
                j += 1
            yield ("text", rtf[i:j])
            i = j


_CHARSET_CP = {0: 1252, 2: 1252, 77: 10000, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253,
               162: 1254, 163: 1258, 177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250}
_SYMBOLS = {"lquote": "‘", "rquote": "’", "ldblquote": "“", "rdblquote": "”",
            "bullet": "•", "endash": "–", "emdash": "—", "emspace": " ",
            "enspace": " ", "qmspace": " "}
_SKIP_DEST = {"fonttbl", "colortbl", "stylesheet", "info", "pict", "header", "footer", "headerl", "headerr",
              "headerf", "footerl", "footerr", "footerf", "listtable", "listoverridetable", "rsidtbl",
              "generator", "xmlnstbl", "themedata", "colorschememapping", "latentstyles", "datastore",
              "object", "objdata", "fldinst", "filetbl", "revtbl", "pgdsctbl", "mmathPr", "pntext", "pntxta",
              "pntxtb", "pn", "listtext", "nonshppict", "shp", "shpinst", "sp", "comment", "author", "title"}


def encapsulation(rtf: bytes) -> str:
    """'html', 'text' or 'rtf', inspecting the first 10 tokens ([MS-OXRTFEX] 2.2.3.1)."""
    if not rtf.startswith(b"{\\rtf1"):
        return "rtf"
    for k, t in enumerate(_tokens(rtf)):
        if k >= 10 or t[0] not in ("{", "ctl"):
            break
        if t[0] == "ctl" and t[1] == "fromhtml" and t[2] == 1:
            return "html"
        if t[0] == "ctl" and t[1] == "fromtext":
            return "text"
    return "rtf"


def extract(rtf: bytes) -> tuple[str, str]:
    """Return (kind, text): the original HTML or plain text for encapsulated RTF ([MS-OXRTFEX] 2.2.3.2-3),
    or the visible text of a pure RTF document (kind 'rtf'). Formatting is dropped."""
    if _rust_selected():
        try:
            from amanecer_engine import pst_extract_rtf
            return pst_extract_rtf(rtf)
        except (ImportError, ValueError):
            pass
    kind = encapsulation(rtf)
    html = kind == "html"
    out: list[str] = []
    pend = bytearray()
    st = dict(htmlrtf=False, skip=False, tag=False, font=None, uc=1, dest=None, star=False)
    stack: list[dict] = []
    fonts: dict[int, int] = {}
    default_cp = [1252]
    cur_font_def = [None]
    cp = lambda: fonts.get(st["font"], default_cp[0]) if not st["tag"] else default_cp[0]
    skip_chars = 0
    first_in_group = False

    def flush():
        if pend:
            try:
                out.append(bytes(pend).decode(f"cp{cp()}", "replace"))
            except LookupError:
                out.append(bytes(pend).decode("cp1252", "replace"))
            pend.clear()

    def visible():
        return not st["skip"] and (st["tag"] or not st["htmlrtf"])

    for t in _tokens(rtf):
        kindt = t[0]
        if kindt == "{":
            flush()
            stack.append(dict(st))
            st["star"] = False
            first_in_group = True
            continue
        if kindt == "}":
            flush()
            if st["dest"] == "fonttbl_entry" and cur_font_def[0] is not None:
                cur_font_def[0] = None
            if stack:
                st = stack.pop()
            first_in_group = False
            continue
        starting, first_in_group = first_in_group, False
        if skip_chars and kindt in ("text", "hex", "sym"):
            if kindt == "text":
                b = t[1]
                take = min(skip_chars, len(b))
                skip_chars -= take
                t = ("text", b[take:])
                if not t[1]:
                    continue
            else:
                skip_chars -= 1
                continue
        if kindt == "ctl":
            w, p = t[1], t[2]
            if st["dest"] in ("fonttbl", "fonttbl_entry"):        # remember code pages per font
                if w == "f" and p is not None:
                    cur_font_def[0] = p
                    st["dest"] = "fonttbl_entry"
                    fonts.setdefault(p, default_cp[0])
                elif w == "fcharset" and cur_font_def[0] is not None and p in _CHARSET_CP:
                    fonts[cur_font_def[0]] = _CHARSET_CP[p]
                elif w == "cpg" and cur_font_def[0] is not None and p:
                    fonts[cur_font_def[0]] = p
                continue
            if w == "ansicpg" and p:
                default_cp[0] = p
                continue
            if st["star"] or starting:
                if w == "htmltag" and st["star"]:
                    flush()
                    st.update(tag=html, skip=not html, dest="htmltag", star=False)
                    continue
                if w == "mhtmltag" and st["star"]:
                    st.update(skip=True, dest="mhtmltag", star=False)
                    continue
                if w == "fonttbl":
                    st.update(skip=True, dest="fonttbl", star=False)
                    continue
                if st["star"] or w in _SKIP_DEST:
                    st.update(skip=True, dest=w, star=False)
                    continue
            if w == "htmlrtf":
                if not st["tag"]:
                    flush()
                    st["htmlrtf"] = p != 0
                continue
            if w == "f" and p is not None:
                flush()
                st["font"] = p
                continue
            if w == "uc" and p is not None:
                st["uc"] = p
                continue
            if not visible():
                if w == "u":
                    skip_chars = st["uc"]
                continue
            if w in ("par", "line"):
                flush()
                out.append("\r\n")
            elif w == "tab":
                flush()
                out.append("\t")
            elif w == "u" and p is not None:
                flush()
                out.append(chr(p + 65536 if p < 0 else p))
                skip_chars = st["uc"]
            elif w in _SYMBOLS:
                flush()
                out.append(_SYMBOLS[w])
            continue
        if kindt == "sym":
            ch = t[1]
            if ch == "*":
                st["star"] = True
                continue
            if not visible():
                continue
            if ch in "{}\\":
                pend += ch.encode()
            elif ch == "~":
                flush()
                out.append(" ")
            elif ch == "_":
                flush()
                out.append("­")
            continue
        if not visible():
            continue
        if kindt == "hex":
            pend.append(t[1])
        else:
            pend += t[1]
    flush()
    return kind, "".join(out)
