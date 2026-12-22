"""Synthetic demo PDF generator (leaky black-box redaction vs safely rasterized PDF).

Creates valid, minimal PDF 1.4 files using purely fictional placeholder data
(Jane Doe / 000-00-0000) so developers can test and benchmark redaction audits
without touching real documents.
"""

from __future__ import annotations

import pathlib
import zlib
from typing import List, Tuple, Union


def _build_pdf(objects: List[bytes]) -> bytes:
    """Assemble a valid PDF 1.4 byte buffer with an accurate xref table."""
    chunks: List[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
    offsets: List[int] = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(sum(len(c) for c in chunks))
        chunks.append(f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n")

    xref_pos = sum(len(c) for c in chunks)
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))
    chunks.extend(xref_lines)
    chunks.append(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return b"".join(chunks)


def _flate_stream_obj(content: bytes) -> bytes:
    compressed = zlib.compress(content)
    return (
        f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
        + compressed
        + b"\nendstream"
    )


def build_leaky_demo_pdf() -> bytes:
    """Build a synthetic 2-page PDF with black boxes covering extractable text."""
    # Page 1: synthetic HR/tax form where Jane Doe & SSN 000-00-0000 sit under black boxes
    page1_stream = (
        b"BT\n"
        b"/F1 16 Tf\n"
        b"1 0 0 1 72 720 Tm (Synthetic Verification Notice - Demo Only) Tj\n"
        b"/F1 12 Tf\n"
        b"1 0 0 1 72 670 Tm (Applicant Name:) Tj\n"
        b"1 0 0 1 190 670 Tm (Jane Doe) Tj\n"
        b"1 0 0 1 72 640 Tm (Taxpayer SSN:) Tj\n"
        b"1 0 0 1 190 640 Tm (000-00-0000) Tj\n"
        b"1 0 0 1 72 610 Tm (Public Reference:) Tj\n"
        b"1 0 0 1 190 610 Tm (REF-2026-PUBLIC) Tj\n"
        b"ET\n"
        # Thin decorative underline (must NOT be flagged as a redaction box)
        b"0 0 0 rg 72 708 468 1.5 re f\n"
        # Leaky black rectangles visually covering 'Jane Doe' and '000-00-0000'
        b"0 0 0 rg 186 665 80 18 re f\n"
        b"0 0 0 rg 186 635 110 18 re f\n"
    )

    # Page 2: clean public appendix (zero redactions, zero leaks)
    page2_stream = (
        b"BT\n"
        b"/F1 12 Tf\n"
        b"1 0 0 1 72 720 Tm (Appendix: Public Filing Instructions - No Sensitive Data) Tj\n"
        b"ET\n"
    )

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        _flate_stream_obj(page1_stream),
        _flate_stream_obj(page2_stream),
    ]
    return _build_pdf(objects)


def build_safe_rasterized_demo_pdf() -> bytes:
    """Build a synthetic 1-page safely rasterized PDF (/Image XObject, 0 text streams)."""
    # 64x32 RGB raster image: warm paper background with burned-in black pixel band
    width, height = 64, 32
    rows = bytearray()
    for y in range(height):
        for x in range(width):
            if 10 <= y <= 18 and 18 <= x <= 46:
                rows.extend(b"\x00\x00\x00")  # permanently burned-in black pixels
            else:
                rows.extend(b"\xf7\xf4\xec")  # clean paper background
    img_compressed = zlib.compress(bytes(rows))
    img_obj = (
        f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
        f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode "
        f"/Length {len(img_compressed)} >>\nstream\n".encode("ascii")
        + img_compressed
        + b"\nendstream"
    )

    page_stream = b"q\n468 0 0 234 72 480 cm\n/Im1 Do\nQ\n"

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>",
        img_obj,
        _flate_stream_obj(page_stream),
    ]
    return _build_pdf(objects)


def generate_demo_pdfs(out_dir: Union[str, pathlib.Path]) -> Tuple[pathlib.Path, pathlib.Path]:
    """Write both synthetic demo PDFs into out_dir and return their paths."""
    target = pathlib.Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    leaky_path = target / "leaky-black-box-demo.pdf"
    safe_path = target / "safe-rasterized-demo.pdf"
    leaky_path.write_bytes(build_leaky_demo_pdf())
    safe_path.write_bytes(build_safe_rasterized_demo_pdf())
    return leaky_path, safe_path
