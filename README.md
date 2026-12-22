# pdf-redaction-audit

Zero-dependency, privacy-first CLI and library (available for both **Python** and **Node.js**) that audits PDF files locally for **leaky black-box redactions** — black rectangles, closed polygons, thick marker strokes, or unapplied `/Redact`/`/Square` annotations drawn visually over still-extractable text streams.

**No cloud uploads. Zero third-party dependencies. Never prints your PII to stdout by default.**

---

## Why Black-Box PDF Redactions Fail

Drawing a black rectangle in a PDF viewer, presentation tool, or annotation editor rarely removes the text underneath. Inside the PDF content stream (even inside `/FlateDecode` compressed streams), both layers coexist:

```pdf
BT
  /F1 12 Tf
  1 0 0 1 190 640 Tm (000-00-0000) Tj   % <- Original text remains 100% extractable
ET
0 0 0 rg 186 635 110 18 re f            % <- Black box painted visually on top
```

Anyone receiving the file can press `Cmd+A` / `Ctrl+C`, run `pdftotext`, or extract the stream programmatically and read every covered character.

`pdf-redaction-audit` parses raw PDF objects, decompresses `/FlateDecode` & `/ASCIIHexDecode` streams (including `/ObjStm` object streams and `/Form` XObjects), tracks the PDF graphics state (`q`/`Q`, `cm` transformation matrices, fill/stroke luminance `g`/`rg`/`k`/`G`/`RG`/`K`), and checks geometric overlap between dark redaction shapes and underlying text bounding boxes (`BT ... Tf/Tm/Td/Tj/TJ ... ET`).

### Redaction Method Benchmark

| Redaction Technique | Underlying Text Stream Deleted? | Copy-Paste / `pdftotext` Safe? | `pdf-redaction-audit` Result |
|---|---:|---:|---|
| Black shape overlay (`0 0 0 rg ... re f`) | No | **NO (Leaks 100% of chars)** | `LEAK DETECTED` (exit `2`) |
| Thick black highlighter / Apple Pencil stroke (`0 G 14 w ... S`) | No | **NO (Leaks 100% of chars)** | `LEAK DETECTED` (exit `2`) |
| Unapplied `/Redact` or black `/Square` annotation | No | **NO (Leaks 100% of chars)** | `LEAK DETECTED` (exit `2`) |
| True rasterized burn-in redaction (`/Image` XObject, no text stream) | **Yes** | **Yes (0 extractable chars)** | `CLEAN` (exit `0`) |

Need to fix a leaky PDF right away without uploading sensitive tax, legal, or immigration documents to a server? Use [Formise's zero-upload browser PDF redactor](https://formise.app/tools/redact-pdf), which burns redactions into flattened raster pixels strictly inside local browser memory.

---

## Quick Start

### Python (PyPI — zero dependencies, Python 3.9+)

```bash
pip install pdf-redaction-audit
pdf-redaction-audit ./contract-redacted.pdf
```

Or run directly from source:

```bash
python3 -m pdf_redaction_audit ./samples/leaky-black-box-demo.pdf
```

### Node.js (npm — zero dependencies, Node 18+)

```bash
npx pdf-redaction-audit ./contract-redacted.pdf
```

Or install globally:

```bash
npm install -g pdf-redaction-audit
pdf-redaction-audit --json ./samples/leaky-black-box-demo.pdf
```

---

## Privacy-First Output Example

By default, `pdf-redaction-audit` reports **exact page numbers**, **bounding boxes**, and **leaked character counts** without printing the underlying sensitive text to terminal logs or CI output:

```text
[LEAK DETECTED] samples/leaky-black-box-demo.pdf
  Pages audited: 2 | Dark redaction boxes: 2 | Leaky boxes: 2 | Leaked chars: 19
  Page 1: 2 leaky box(es) covering 2 text span(s) (19 extractable chars)
    #1 [content_rect] rect=[186.0, 665.0, 266.0, 683.0] -> 8 leaked char(s) across 1 span(s)
    #2 [content_rect] rect=[186.0, 635.0, 296.0, 653.0] -> 11 leaked char(s) across 1 span(s)
  (Underlying text hidden by default to avoid printing PII; pass --reveal to inspect locally.)
  Fix: re-redact by rasterizing pages so underlying text streams are destroyed (e.g. https://formise.app/tools/redact-pdf).
```

On a properly rasterized PDF:

```text
[CLEAN] samples/safe-rasterized-demo.pdf
  Pages audited: 1 | Dark redaction boxes: 0 | Leaky boxes: 0 | Leaked chars: 0
```

Pass `--reveal` **only** when inspecting synthetic/local test files and you want to see the overlapping text snippets.

---

## CI / Pre-Send Exit Codes & Options

| Exit Code | Meaning |
|---:|---|
| `0` | Clean — zero dark redaction boxes overlap extractable text |
| `2` | **Leak detected** — fail CI/pre-commit hook before sending or publishing |
| `1` | CLI usage error or invalid/unreadable PDF |

### CLI Options

| Flag | Default | Description |
|---|---|---|
| `--json` | off | Emit structured JSON report (`is_leaky`, `leaky_pages`, `total_leaked_chars`, per-page findings) |
| `--reveal` | off | Include overlapping text preview (off by default to protect PII) |
| `--darkness-threshold <0..1>` | `0.15` | Maximum relative luminance treated as a dark redaction fill/stroke |
| `--min-box-width <pt>` | `8.0` | Ignore thin vertical borders narrower than this threshold |
| `--min-box-height <pt>` | `5.0` | Ignore thin horizontal underlines/rules shorter than this threshold |
| `--generate-demo <dir>` | — | Generate synthetic `leaky-black-box-demo.pdf` (`Jane Doe / 000-00-0000`) & `safe-rasterized-demo.pdf` |

---

## Synthetic Demo Generator

Generate a clean pair of synthetic test fixtures anytime (fictional `Jane Doe / 000-00-0000` only):

```bash
pdf-redaction-audit --generate-demo ./samples
pdf-redaction-audit ./samples/leaky-black-box-demo.pdf   # exit 2 (19 leaked chars on Page 1)
pdf-redaction-audit ./samples/safe-rasterized-demo.pdf   # exit 0 (0 leaked chars)
```

---

## Programmatic API

### Python

```python
from pdf_redaction_audit import audit_pdf

report = audit_pdf("samples/leaky-black-box-demo.pdf")
assert report.is_leaky
print(report.leaky_pages, report.total_leaked_chars)
```

### Node.js (ESM)

```js
import { auditPdfFile } from 'pdf-redaction-audit';

const report = auditPdfFile('samples/leaky-black-box-demo.pdf');
console.log(report.is_leaky, report.leaky_pages, report.total_leaked_chars);
```

---

## Development & Tests

```bash
# Python unit tests
python3 -m unittest discover -s tests -v

# Node unit tests + Python↔Node JSON parity check
npm test
```

## License

MIT © 2026 [Leon Varga](https://github.com/leonvarga-dev)
