"""Core pure-Python PDF graphics/text stream analyzer for leaky black-box redactions.

Detects dark filled rectangles, dark closed polygons, thick dark marker strokes,
and dark /Redact or /Square annotations that overlap still-extractable underlying
PDF text runs (BT ... Tj/TJ ... ET) across uncompressed and FlateDecode streams.
"""

from __future__ import annotations

import dataclasses
import math
import pathlib
import re
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


# ---------------------------------------------------------------------------
# Public report dataclasses
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class BoxFinding:
    source: str  # "content_rect" | "content_polygon" | "content_stroke" | "annot_redact" | "annot_square"
    bbox: Tuple[float, float, float, float]
    leaked_spans: int
    leaked_chars: int
    leaked_preview: Optional[str] = None

    def to_dict(self, reveal: bool = False) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "source": self.source,
            "bbox": [round(v, 2) for v in self.bbox],
            "leaked_spans": self.leaked_spans,
            "leaked_chars": self.leaked_chars,
        }
        if reveal and self.leaked_preview is not None:
            out["leaked_preview"] = self.leaked_preview
        return out


@dataclasses.dataclass
class PageAudit:
    page: int
    redaction_boxes: int
    leaky_boxes: int
    leaked_spans: int
    leaked_chars: int
    total_text_spans: int
    findings: List[BoxFinding] = dataclasses.field(default_factory=list)

    def to_dict(self, reveal: bool = False) -> Dict[str, Any]:
        return {
            "page": self.page,
            "redaction_boxes": self.redaction_boxes,
            "leaky_boxes": self.leaky_boxes,
            "leaked_spans": self.leaked_spans,
            "leaked_chars": self.leaked_chars,
            "total_text_spans": self.total_text_spans,
            "findings": [f.to_dict(reveal=reveal) for f in self.findings],
        }


@dataclasses.dataclass
class AuditReport:
    file: str
    pages_audited: int
    leaky_pages: List[int]
    total_redaction_boxes: int
    total_leaky_boxes: int
    total_leaked_spans: int
    total_leaked_chars: int
    is_leaky: bool
    pages: List[PageAudit]

    def to_dict(self, reveal: bool = False) -> Dict[str, Any]:
        return {
            "file": self.file,
            "pages_audited": self.pages_audited,
            "is_leaky": self.is_leaky,
            "leaky_pages": self.leaky_pages,
            "total_redaction_boxes": self.total_redaction_boxes,
            "total_leaky_boxes": self.total_leaky_boxes,
            "total_leaked_spans": self.total_leaked_spans,
            "total_leaked_chars": self.total_leaked_chars,
            "pages": [p.to_dict(reveal=reveal) for p in self.pages],
        }


# ---------------------------------------------------------------------------
# Low-level PDF object & stream parser (stdlib only)
# ---------------------------------------------------------------------------

OBJ_RE = re.compile(rb"(?:^|[\r\n])\s*(\d+)\s+(\d+)\s+obj\b(.*?)endobj", re.DOTALL)
REF_RE = re.compile(rb"(\d+)\s+\d+\s+R\b")
NUM_RE = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")


def _extract_dict_bytes(raw: bytes) -> bytes:
    """Return the top-level << ... >> dictionary slice from an object body."""
    start = raw.find(b"<<")
    if start < 0:
        return b""
    depth = 0
    i = start
    n = len(raw)
    in_paren = 0
    while i < n:
        ch = raw[i : i + 1]
        if ch == b"\\" and in_paren > 0:
            i += 2
            continue
        if ch == b"(":
            in_paren += 1
            i += 1
            continue
        if ch == b")" and in_paren > 0:
            in_paren -= 1
            i += 1
            continue
        if in_paren == 0:
            if raw[i : i + 2] == b"<<":
                depth += 1
                i += 2
                continue
            if raw[i : i + 2] == b">>":
                depth -= 1
                i += 2
                if depth == 0:
                    return raw[start:i]
                continue
        i += 1
    return raw[start:]


def _decode_stream(dict_bytes: bytes, stream_bytes: bytes) -> bytes:
    """Decode /FlateDecode and /ASCIIHexDecode streams cleanly."""
    data = stream_bytes
    if b"/ASCIIHexDecode" in dict_bytes or b"/AHx" in dict_bytes:
        cleaned = re.sub(rb"\s+", b"", data).rstrip(b">")
        if len(cleaned) % 2 == 1:
            cleaned += b"0"
        try:
            data = bytes.fromhex(cleaned.decode("ascii"))
        except ValueError:
            pass
    if b"/FlateDecode" in dict_bytes or b"/Fl" in dict_bytes:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS | 32):
            try:
                return zlib.decompress(data, wbits)
            except zlib.error:
                continue
        # Retry with trimmed trailing whitespace if needed
        trimmed = data.strip()
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompress(trimmed, wbits)
            except zlib.error:
                continue
    return data


def _parse_pdf_objects(pdf_bytes: bytes) -> Dict[int, Dict[str, Any]]:
    """Parse indirect PDF objects (including PDF 1.5+ /ObjStm compressed objects)."""
    objects: Dict[int, Dict[str, Any]] = {}
    for m in OBJ_RE.finditer(pdf_bytes):
        obj_num = int(m.group(1))
        body = m.group(3)
        stream_idx = body.find(b"stream")
        dict_bytes = _extract_dict_bytes(body[:stream_idx] if stream_idx >= 0 else body)
        stream_data: Optional[bytes] = None
        if stream_idx >= 0:
            after = stream_idx + 6
            if body[after : after + 2] == b"\r\n":
                after += 2
            elif body[after : after + 1] in (b"\n", b"\r"):
                after += 1
            end_idx = body.rfind(b"endstream")
            if end_idx >= after:
                raw_stream = body[after:end_idx]
                if raw_stream.endswith(b"\r\n"):
                    raw_stream = raw_stream[:-2]
                elif raw_stream.endswith((b"\n", b"\r")):
                    raw_stream = raw_stream[:-1]
                stream_data = _decode_stream(dict_bytes, raw_stream)
        objects[obj_num] = {
            "raw": body,
            "dict": dict_bytes,
            "stream": stream_data,
        }

    # Unpack compressed /ObjStm objects (PDF 1.5+)
    for obj in list(objects.values()):
        d = obj["dict"]
        if b"/Type" in d and re.search(rb"/Type\s*/ObjStm\b", d) and obj["stream"]:
            first_m = re.search(rb"/First\s+(\d+)", d)
            n_m = re.search(rb"/N\s+(\d+)", d)
            if first_m and n_m:
                first_off = int(first_m.group(1))
                count = int(n_m.group(1))
                header = obj["stream"][:first_off].decode("latin1", errors="ignore").split()
                pairs = []
                for idx in range(0, min(len(header) - 1, count * 2), 2):
                    try:
                        pairs.append((int(header[idx]), int(header[idx + 1])))
                    except ValueError:
                        break
                payload = obj["stream"][first_off:]
                for idx, (o_num, rel_off) in enumerate(pairs):
                    end_off = pairs[idx + 1][1] if idx + 1 < len(pairs) else len(payload)
                    chunk = payload[rel_off:end_off]
                    if o_num not in objects:
                        objects[o_num] = {
                            "raw": chunk,
                            "dict": _extract_dict_bytes(chunk),
                            "stream": None,
                        }
    return objects


def _dict_entry_slice(dict_bytes: bytes, key: bytes) -> bytes:
    """Extract the value slice immediately following /Key in a PDF dictionary."""
    m = re.search(re.escape(key) + rb"(?=[\s\[<(/]|$)", dict_bytes)
    if not m:
        return b""
    rest = dict_bytes[m.end() :].lstrip()
    if not rest:
        return b""
    if rest.startswith(b"["):
        depth = 0
        for i, b_val in enumerate(rest):
            if b_val == ord("["):
                depth += 1
            elif b_val == ord("]"):
                depth -= 1
                if depth == 0:
                    return rest[: i + 1]
        return rest
    if rest.startswith(b"<<"):
        return _extract_dict_bytes(rest)
    # Single ref like "12 0 R" or token
    ref_m = re.match(rb"\d+\s+\d+\s+R\b", rest)
    if ref_m:
        return ref_m.group(0)
    tok_m = re.match(rb"[^\s\[\]<>/]+|/[A-Za-z0-9_.+-]+", rest)
    return tok_m.group(0) if tok_m else b""


def _find_pages(objects: Dict[int, Dict[str, Any]]) -> List[int]:
    """Return ordered list of /Page object numbers."""
    # Try walking from /Catalog -> /Pages -> /Kids first
    root_pages: Optional[int] = None
    for obj in objects.values():
        d = obj["dict"]
        if re.search(rb"/Type\s*/Catalog\b", d):
            pages_slice = _dict_entry_slice(d, b"/Pages")
            m = REF_RE.search(pages_slice)
            if m:
                root_pages = int(m.group(1))
                break

    ordered: List[int] = []
    visited = set()

    def walk_node(num: int) -> None:
        if num in visited or num not in objects:
            return
        visited.add(num)
        d = objects[num]["dict"]
        if re.search(rb"/Type\s*/Pages\b", d):
            kids = _dict_entry_slice(d, b"/Kids")
            for km in REF_RE.finditer(kids):
                walk_node(int(km.group(1)))
        elif re.search(rb"/Type\s*/Page\b", d):
            ordered.append(num)

    if root_pages is not None:
        walk_node(root_pages)

    if not ordered:
        for num in sorted(objects.keys()):
            d = objects[num]["dict"]
            if re.search(rb"/Type\s*/Page\b", d) and not re.search(rb"/Type\s*/Pages\b", d):
                ordered.append(num)

    return ordered


def _parse_number_array(raw: bytes) -> List[float]:
    return [float(m.group(0)) for m in NUM_RE.finditer(raw)]


def _get_page_mediabox(page_num: int, objects: Dict[int, Dict[str, Any]]) -> Tuple[float, float, float, float]:
    """Resolve /MediaBox from page or parent /Pages node (default US Letter 612x792)."""
    cur: Optional[int] = page_num
    seen = set()
    while cur is not None and cur not in seen and cur in objects:
        seen.add(cur)
        d = objects[cur]["dict"]
        mb = _dict_entry_slice(d, b"/MediaBox")
        nums = _parse_number_array(mb)
        if len(nums) == 4:
            return (nums[0], nums[1], nums[2], nums[3])
        parent = _dict_entry_slice(d, b"/Parent")
        pm = REF_RE.search(parent)
        cur = int(pm.group(1)) if pm else None
    return (0.0, 0.0, 612.0, 792.0)


def _get_page_xobjects(page_dict: bytes, objects: Dict[int, Dict[str, Any]]) -> Dict[str, int]:
    """Map /XObject resource names (e.g., '/Fm1') to indirect object numbers."""
    res_slice = _dict_entry_slice(page_dict, b"/Resources")
    if res_slice and not res_slice.startswith(b"<<"):
        rm = REF_RE.search(res_slice)
        if rm and int(rm.group(1)) in objects:
            res_slice = objects[int(rm.group(1))]["dict"]
    if not res_slice:
        return {}
    xobj_slice = _dict_entry_slice(res_slice, b"/XObject")
    if xobj_slice and not xobj_slice.startswith(b"<<"):
        xm = REF_RE.search(xobj_slice)
        if xm and int(xm.group(1)) in objects:
            xobj_slice = objects[int(xm.group(1))]["dict"]
    if not xobj_slice:
        return {}
    mapping: Dict[str, int] = {}
    for m in re.finditer(rb"(/[A-Za-z0-9_.+-]+)\s+(\d+)\s+\d+\s+R\b", xobj_slice):
        mapping[m.group(1).decode("latin1")] = int(m.group(2))
    return mapping


# ---------------------------------------------------------------------------
# Content stream tokenizer & graphics/text state interpreter
# ---------------------------------------------------------------------------

def _decode_pdf_literal(raw: bytes) -> str:
    """Decode a PDF literal string (contents inside outer parentheses)."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 92 and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == ord("n"):
                out.append(10)
                i += 2
            elif nxt == ord("r"):
                out.append(13)
                i += 2
            elif nxt == ord("t"):
                out.append(9)
                i += 2
            elif nxt == ord("b"):
                out.append(8)
                i += 2
            elif nxt == ord("f"):
                out.append(12)
                i += 2
            elif nxt in (ord("("), ord(")"), 92):
                out.append(nxt)
                i += 2
            elif nxt in (10, 13):
                # Line continuation
                i += 2
                if nxt == 13 and i < n and raw[i] == 10:
                    i += 1
            elif 48 <= nxt <= 55:  # octal \ddd
                oct_digits = bytes([nxt])
                i += 2
                for _ in range(2):
                    if i < n and 48 <= raw[i] <= 55:
                        oct_digits += bytes([raw[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits, 8) & 0xFF)
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(b)
            i += 1
    if out.startswith(b"\xfe\xff"):
        return out[2:].decode("utf-16-be", errors="replace")
    return out.decode("latin1", errors="replace")


def _decode_pdf_hex(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", hex_bytes)
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    try:
        raw = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    # UTF-16BE heuristic for CID fonts (every other byte is 0x00 on ASCII ranges)
    if len(raw) >= 2 and len(raw) % 2 == 0 and raw[0] == 0 and raw[1] >= 0x20:
        return raw.decode("utf-16-be", errors="replace")
    return raw.decode("latin1", errors="replace")


def _tokenize_content_stream(stream: bytes) -> List[Tuple[str, Any]]:
    """Tokenize a PDF content stream into typed tokens."""
    tokens: List[Tuple[str, Any]] = []
    i = 0
    n = len(stream)
    ws = b" \t\r\n\x0c\x00"
    delims = b" \t\r\n\x0c\x00()<>[]{}/%"

    while i < n:
        c = stream[i]
        if c in ws:
            i += 1
            continue
        if c == 37:  # '%' comment
            while i < n and stream[i] not in (10, 13):
                i += 1
            continue
        if c == 40:  # '(' literal string
            depth = 1
            i += 1
            start = i
            while i < n and depth > 0:
                ch = stream[i]
                if ch == 92:  # escape
                    i += 2
                    continue
                if ch == 40:
                    depth += 1
                elif ch == 41:
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            tokens.append(("str", _decode_pdf_literal(stream[start:i])))
            i += 1
            continue
        if c == 60:  # '<' hex string or '<<' dict
            if i + 1 < n and stream[i + 1] == 60:
                tokens.append(("dict_start", "<<"))
                i += 2
                continue
            i += 1
            start = i
            while i < n and stream[i] != 62:
                i += 1
            tokens.append(("str", _decode_pdf_hex(stream[start:i])))
            i += 1
            continue
        if c == 62:  # '>' or '>>'
            if i + 1 < n and stream[i + 1] == 62:
                tokens.append(("dict_end", ">>"))
                i += 2
            else:
                i += 1
            continue
        if c == 91:  # '['
            tokens.append(("arr_start", "["))
            i += 1
            continue
        if c == 93:  # ']'
            tokens.append(("arr_end", "]"))
            i += 1
            continue
        if c == 47:  # '/' name
            start = i
            i += 1
            while i < n and stream[i] not in delims:
                i += 1
            tokens.append(("name", stream[start:i].decode("latin1")))
            continue
        # Number or operator
        start = i
        while i < n and stream[i] not in delims:
            i += 1
        word = stream[start:i].decode("latin1")
        try:
            val = float(word)
            tokens.append(("num", val))
        except ValueError:
            tokens.append(("op", word))
    return tokens


def _mat_mul(
    m1: Tuple[float, float, float, float, float, float],
    m2: Tuple[float, float, float, float, float, float],
) -> Tuple[float, float, float, float, float, float]:
    """Multiply two PDF 2D affine matrices (a, b, c, d, e, f) as m1 * m2."""
    a1, b1, c1, d1, e1, f1 = m1
    a2, b2, c2, d2, e2, f2 = m2
    return (
        a1 * a2 + b1 * c2,
        a1 * b2 + b1 * d2,
        c1 * a2 + d1 * c2,
        c1 * b2 + d1 * d2,
        e1 * a2 + f1 * c2 + e2,
        e1 * b2 + f1 * d2 + f2,
    )


def _apply_mat(
    m: Tuple[float, float, float, float, float, float], x: float, y: float
) -> Tuple[float, float]:
    a, b, c, d, e, f = m
    return (a * x + c * y + e, b * x + d * y + f)


def _rect_bbox(
    ctm: Tuple[float, float, float, float, float, float],
    x: float,
    y: float,
    w: float,
    h: float,
) -> Tuple[float, float, float, float]:
    pts = [
        _apply_mat(ctm, x, y),
        _apply_mat(ctm, x + w, y),
        _apply_mat(ctm, x, y + h),
        _apply_mat(ctm, x + w, y + h),
    ]
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    return (min(xs), min(ys), max(xs), max(ys))


def _rgb_luminance(r: float, g: float, b: float) -> float:
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _cmyk_luminance(c: float, m: float, y: float, k: float) -> float:
    r = (1.0 - c) * (1.0 - k)
    g = (1.0 - m) * (1.0 - k)
    b = (1.0 - y) * (1.0 - k)
    return _rgb_luminance(r, g, b)


def _color_array_luminance(nums: Sequence[float]) -> Optional[float]:
    if len(nums) == 1:
        return nums[0]
    if len(nums) == 3:
        return _rgb_luminance(nums[0], nums[1], nums[2])
    if len(nums) == 4:
        return _cmyk_luminance(nums[0], nums[1], nums[2], nums[3])
    return None


@dataclasses.dataclass
class _TextSpan:
    text: str
    bbox: Tuple[float, float, float, float]


@dataclasses.dataclass
class _RedactionBox:
    source: str
    bbox: Tuple[float, float, float, float]


def _interpret_stream(
    stream: bytes,
    objects: Dict[int, Dict[str, Any]],
    xobjects: Dict[str, int],
    page_area: float,
    darkness_threshold: float,
    min_box_width: float,
    min_box_height: float,
    max_page_coverage: float,
    initial_ctm: Tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0),
    depth: int = 0,
) -> Tuple[List[_RedactionBox], List[_TextSpan]]:
    tokens = _tokenize_content_stream(stream)

    boxes: List[_RedactionBox] = []
    spans: List[_TextSpan] = []

    # Graphics state
    ctm = initial_ctm
    fill_lum: float = 0.0  # PDF spec default DeviceGray fill is 0 (black)
    stroke_lum: float = 0.0
    line_width: float = 1.0
    gstack: List[Tuple[Tuple[float, float, float, float, float, float], float, float, float]] = []

    # Path state
    path_rects: List[Tuple[float, float, float, float]] = []
    path_pts: List[Tuple[float, float]] = []

    # Text state
    in_text = False
    tm: Tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    tlm: Tuple[float, float, float, float, float, float] = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    font_size: float = 12.0
    leading: float = 0.0
    horiz_scale: float = 1.0

    operands: List[Tuple[str, Any]] = []
    in_array = False
    cur_array: List[Tuple[str, Any]] = []

    def _maybe_record_box(source: str, bbox: Tuple[float, float, float, float]) -> None:
        x0, y0, x1, y1 = bbox
        w = x1 - x0
        h = y1 - y0
        if w < min_box_width or h < min_box_height:
            return
        if page_area > 0 and (w * h) / page_area > max_page_coverage:
            return
        boxes.append(_RedactionBox(source=source, bbox=bbox))

    def _emit_text(text: str) -> None:
        nonlocal tm
        if not text:
            return
        # Effective text rendering matrix: Tm * CTM
        trm = _mat_mul(tm, ctm)
        sx = math.hypot(trm[0], trm[1]) or 1.0
        sy = math.hypot(trm[2], trm[3]) or 1.0
        eff_h = max(abs(font_size) * sy, 4.0)
        # Standard proportional-font average advance ~0.52 em
        raw_advance = len(text) * abs(font_size) * 0.52 * horiz_scale
        eff_w = max(raw_advance * sx, 2.0)
        ox, oy = trm[4], trm[5]
        bbox = (ox, oy - eff_h * 0.22, ox + eff_w, oy + eff_h * 0.85)
        spans.append(_TextSpan(text=text, bbox=bbox))
        # Advance text matrix horizontally
        tm = _mat_mul((1.0, 0.0, 0.0, 1.0, raw_advance, 0.0), tm)

    for kind, val in tokens:
        if kind == "arr_start":
            in_array = True
            cur_array = []
            continue
        if kind == "arr_end":
            in_array = False
            operands.append(("arr", cur_array))
            continue
        if in_array:
            cur_array.append((kind, val))
            continue
        if kind != "op":
            operands.append((kind, val))
            continue

        op = val
        nums = [v for k, v in operands if k == "num"]

        if op == "q":
            gstack.append((ctm, fill_lum, stroke_lum, line_width))
        elif op == "Q":
            if gstack:
                ctm, fill_lum, stroke_lum, line_width = gstack.pop()
        elif op == "cm" and len(nums) >= 6:
            m = (nums[-6], nums[-5], nums[-4], nums[-3], nums[-2], nums[-1])
            ctm = _mat_mul(m, ctm)
        elif op == "w" and len(nums) >= 1:
            line_width = abs(nums[-1])
        # Fill color operators
        elif op == "g" and len(nums) >= 1:
            fill_lum = nums[-1]
        elif op == "rg" and len(nums) >= 3:
            fill_lum = _rgb_luminance(nums[-3], nums[-2], nums[-1])
        elif op == "k" and len(nums) >= 4:
            fill_lum = _cmyk_luminance(nums[-4], nums[-3], nums[-2], nums[-1])
        elif op in ("sc", "scn"):
            lum = _color_array_luminance(nums)
            if lum is not None:
                fill_lum = lum
        # Stroke color operators
        elif op == "G" and len(nums) >= 1:
            stroke_lum = nums[-1]
        elif op == "RG" and len(nums) >= 3:
            stroke_lum = _rgb_luminance(nums[-3], nums[-2], nums[-1])
        elif op == "K" and len(nums) >= 4:
            stroke_lum = _cmyk_luminance(nums[-4], nums[-3], nums[-2], nums[-1])
        elif op in ("SC", "SCN"):
            lum = _color_array_luminance(nums)
            if lum is not None:
                stroke_lum = lum
        # Path construction
        elif op == "re" and len(nums) >= 4:
            x, y, w, h = nums[-4], nums[-3], nums[-2], nums[-1]
            path_rects.append(_rect_bbox(ctm, x, y, w, h))
        elif op in ("m", "l") and len(nums) >= 2:
            path_pts.append(_apply_mat(ctm, nums[-2], nums[-1]))
        elif op == "c" and len(nums) >= 6:
            path_pts.append(_apply_mat(ctm, nums[-2], nums[-1]))
        # Path painting
        elif op in ("f", "F", "f*", "B", "B*", "b", "b*"):
            if fill_lum <= darkness_threshold:
                for rb in path_rects:
                    _maybe_record_box("content_rect", rb)
                if len(path_pts) >= 3:
                    xs = [p[0] for p in path_pts]
                    ys = [p[1] for p in path_pts]
                    _maybe_record_box("content_polygon", (min(xs), min(ys), max(xs), max(ys)))
            path_rects.clear()
            path_pts.clear()
        elif op in ("S", "s"):
            # Detect thick black marker strokes (e.g., Apple Pencil / Preview black highlighter)
            scale = math.hypot(ctm[0], ctm[1]) or 1.0
            eff_lw = line_width * scale
            if stroke_lum <= darkness_threshold and eff_lw >= min_box_height and len(path_pts) >= 2:
                xs = [p[0] for p in path_pts]
                ys = [p[1] for p in path_pts]
                half = eff_lw / 2.0
                _maybe_record_box(
                    "content_stroke",
                    (min(xs) - half, min(ys) - half, max(xs) + half, max(ys) + half),
                )
            path_rects.clear()
            path_pts.clear()
        elif op == "n":
            path_rects.clear()
            path_pts.clear()
        # Form XObject recursion
        elif op == "Do" and depth < 4:
            names = [v for k, v in operands if k == "name"]
            if names and names[-1] in xobjects:
                xnum = xobjects[names[-1]]
                xobj = objects.get(xnum)
                if xobj and xobj["stream"] and re.search(rb"/Subtype\s*/Form\b", xobj["dict"]):
                    sub_ctm = ctm
                    mat_slice = _dict_entry_slice(xobj["dict"], b"/Matrix")
                    mnums = _parse_number_array(mat_slice)
                    if len(mnums) == 6:
                        sub_ctm = _mat_mul(tuple(mnums), ctm)  # type: ignore[arg-type]
                    sub_xobjs = _get_page_xobjects(xobj["dict"], objects) or xobjects
                    sub_boxes, sub_spans = _interpret_stream(
                        xobj["stream"],
                        objects,
                        sub_xobjs,
                        page_area,
                        darkness_threshold,
                        min_box_width,
                        min_box_height,
                        max_page_coverage,
                        initial_ctm=sub_ctm,
                        depth=depth + 1,
                    )
                    boxes.extend(sub_boxes)
                    spans.extend(sub_spans)
        # Text object operators
        elif op == "BT":
            in_text = True
            tm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            tlm = tm
        elif op == "ET":
            in_text = False
        elif op == "Tf" and len(nums) >= 1:
            font_size = abs(nums[-1]) or 12.0
        elif op == "TL" and len(nums) >= 1:
            leading = nums[-1]
        elif op == "Tz" and len(nums) >= 1:
            horiz_scale = nums[-1] / 100.0
        elif in_text and op == "Tm" and len(nums) >= 6:
            tm = (nums[-6], nums[-5], nums[-4], nums[-3], nums[-2], nums[-1])
            tlm = tm
        elif in_text and op == "Td" and len(nums) >= 2:
            tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, nums[-2], nums[-1]), tlm)
            tm = tlm
        elif in_text and op == "TD" and len(nums) >= 2:
            leading = -nums[-1]
            tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, nums[-2], nums[-1]), tlm)
            tm = tlm
        elif in_text and op == "T*":
            tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -leading), tlm)
            tm = tlm
        elif in_text and op == "Tj":
            strs = [v for k, v in operands if k == "str"]
            if strs:
                _emit_text(strs[-1])
        elif in_text and op == "'":
            tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -leading), tlm)
            tm = tlm
            strs = [v for k, v in operands if k == "str"]
            if strs:
                _emit_text(strs[-1])
        elif in_text and op == '"':
            tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -leading), tlm)
            tm = tlm
            strs = [v for k, v in operands if k == "str"]
            if strs:
                _emit_text(strs[-1])
        elif in_text and op == "TJ":
            arrs = [v for k, v in operands if k == "arr"]
            if arrs:
                buf: List[str] = []
                for item_kind, item_val in arrs[-1]:
                    if item_kind == "str":
                        buf.append(item_val)
                    elif item_kind == "num" and item_val < -180:
                        # Large negative kerning offset represents a word space
                        buf.append(" ")
                if buf:
                    _emit_text("".join(buf))

        operands.clear()

    return boxes, spans


def _collect_annot_redactions(
    page_dict: bytes,
    objects: Dict[int, Dict[str, Any]],
    darkness_threshold: float,
    min_box_width: float,
    min_box_height: float,
) -> List[_RedactionBox]:
    """Detect /Redact annotations and dark filled /Square annotations on a page."""
    annots_slice = _dict_entry_slice(page_dict, b"/Annots")
    if not annots_slice:
        return []
    if not annots_slice.startswith(b"["):
        am = REF_RE.search(annots_slice)
        if am and int(am.group(1)) in objects:
            annots_slice = objects[int(am.group(1))]["raw"]

    out: List[_RedactionBox] = []
    for ref_m in REF_RE.finditer(annots_slice):
        anum = int(ref_m.group(1))
        aobj = objects.get(anum)
        if not aobj:
            continue
        ad = aobj["dict"]
        is_redact = bool(re.search(rb"/Subtype\s*/Redact\b", ad))
        is_square = bool(re.search(rb"/Subtype\s*/Square\b", ad))
        if not (is_redact or is_square):
            continue
        rect_nums = _parse_number_array(_dict_entry_slice(ad, b"/Rect"))
        if len(rect_nums) != 4:
            continue
        x0, y0 = min(rect_nums[0], rect_nums[2]), min(rect_nums[1], rect_nums[3])
        x1, y1 = max(rect_nums[0], rect_nums[2]), max(rect_nums[1], rect_nums[3])
        if (x1 - x0) < min_box_width or (y1 - y0) < min_box_height:
            continue
        if is_redact:
            out.append(_RedactionBox(source="annot_redact", bbox=(x0, y0, x1, y1)))
        else:
            ic_nums = _parse_number_array(_dict_entry_slice(ad, b"/IC"))
            c_nums = _parse_number_array(_dict_entry_slice(ad, b"/C"))
            lum = _color_array_luminance(ic_nums) if ic_nums else _color_array_luminance(c_nums)
            if lum is not None and lum <= darkness_threshold:
                out.append(_RedactionBox(source="annot_square", bbox=(x0, y0, x1, y1)))
    return out


def _overlap_segment(
    box: Tuple[float, float, float, float],
    span: _TextSpan,
    pad: float = 1.5,
) -> str:
    """Return the portion of span.text geometrically covered by box (or '')."""
    bx0, by0, bx1, by1 = box[0] - pad, box[1] - pad, box[2] + pad, box[3] + pad
    sx0, sy0, sx1, sy1 = span.bbox

    # Check vertical overlap
    ov_y = min(by1, sy1) - max(by0, sy0)
    if ov_y <= 0:
        return ""
    # Check horizontal overlap
    ov_x0 = max(bx0, sx0)
    ov_x1 = min(bx1, sx1)
    if ov_x1 <= ov_x0:
        return ""

    span_w = sx1 - sx0
    text = span.text
    if span_w <= 0 or (ov_x0 <= sx0 + 1.0 and ov_x1 >= sx1 - 1.0):
        return text.strip()

    # Proportional slice when a black box covers part of a single Tj text line
    n = len(text)
    start_idx = max(0, int(math.floor(((ov_x0 - sx0) / span_w) * n)))
    end_idx = min(n, int(math.ceil(((ov_x1 - sx0) / span_w) * n)))
    return text[start_idx:end_idx].strip()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def audit_pdf_bytes(
    pdf_bytes: bytes,
    *,
    filename: str = "<memory>",
    darkness_threshold: float = 0.15,
    min_box_width: float = 8.0,
    min_box_height: float = 5.0,
    max_page_coverage: float = 0.75,
    reveal: bool = False,
) -> AuditReport:
    """Audit raw PDF bytes for dark redaction boxes overlapping extractable text."""
    if not pdf_bytes.lstrip().startswith(b"%PDF-"):
        raise ValueError(f"Not a valid PDF file (missing %PDF- header): {filename}")

    objects = _parse_pdf_objects(pdf_bytes)
    page_nums = _find_pages(objects)

    page_audits: List[PageAudit] = []
    leaky_pages: List[int] = []
    total_boxes = 0
    total_leaky_boxes = 0
    total_leaked_spans = 0
    total_leaked_chars = 0

    for page_idx, pnum in enumerate(page_nums, start=1):
        pdict = objects[pnum]["dict"]
        mb = _get_page_mediabox(pnum, objects)
        page_area = max(0.0, (mb[2] - mb[0]) * (mb[3] - mb[1]))
        xobjects = _get_page_xobjects(pdict, objects)

        # Gather all /Contents streams for this page
        contents_slice = _dict_entry_slice(pdict, b"/Contents")
        stream_chunks: List[bytes] = []
        for rm in REF_RE.finditer(contents_slice):
            cobj = objects.get(int(rm.group(1)))
            if cobj and cobj["stream"]:
                stream_chunks.append(cobj["stream"])
        combined_stream = b"\n".join(stream_chunks)

        boxes, spans = _interpret_stream(
            combined_stream,
            objects,
            xobjects,
            page_area,
            darkness_threshold,
            min_box_width,
            min_box_height,
            max_page_coverage,
        )
        annot_boxes = _collect_annot_redactions(
            pdict, objects, darkness_threshold, min_box_width, min_box_height
        )
        boxes.extend(annot_boxes)

        findings: List[BoxFinding] = []
        page_leaked_spans = 0
        page_leaked_chars = 0

        for box in boxes:
            matched_segments: List[str] = []
            for span in spans:
                seg = _overlap_segment(box.bbox, span)
                if seg:
                    matched_segments.append(seg)
            if matched_segments:
                char_count = sum(len(s) for s in matched_segments)
                preview = " | ".join(matched_segments) if reveal else None
                findings.append(
                    BoxFinding(
                        source=box.source,
                        bbox=box.bbox,
                        leaked_spans=len(matched_segments),
                        leaked_chars=char_count,
                        leaked_preview=preview,
                    )
                )
                page_leaked_spans += len(matched_segments)
                page_leaked_chars += char_count

        pa = PageAudit(
            page=page_idx,
            redaction_boxes=len(boxes),
            leaky_boxes=len(findings),
            leaked_spans=page_leaked_spans,
            leaked_chars=page_leaked_chars,
            total_text_spans=len(spans),
            findings=findings,
        )
        page_audits.append(pa)

        total_boxes += pa.redaction_boxes
        total_leaky_boxes += pa.leaky_boxes
        total_leaked_spans += pa.leaked_spans
        total_leaked_chars += pa.leaked_chars
        if pa.leaky_boxes > 0:
            leaky_pages.append(page_idx)

    return AuditReport(
        file=filename,
        pages_audited=len(page_audits),
        leaky_pages=leaky_pages,
        total_redaction_boxes=total_boxes,
        total_leaky_boxes=total_leaky_boxes,
        total_leaked_spans=total_leaked_spans,
        total_leaked_chars=total_leaked_chars,
        is_leaky=total_leaky_boxes > 0,
        pages=page_audits,
    )


def audit_pdf(
    path: Union[str, pathlib.Path],
    *,
    darkness_threshold: float = 0.15,
    min_box_width: float = 8.0,
    min_box_height: float = 5.0,
    max_page_coverage: float = 0.75,
    reveal: bool = False,
) -> AuditReport:
    """Audit a PDF file on disk for leaky black-box redactions."""
    p = pathlib.Path(path)
    return audit_pdf_bytes(
        p.read_bytes(),
        filename=str(p),
        darkness_threshold=darkness_threshold,
        min_box_width=min_box_width,
        min_box_height=min_box_height,
        max_page_coverage=max_page_coverage,
        reveal=reveal,
    )
