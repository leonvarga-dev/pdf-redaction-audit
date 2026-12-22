"""Command-line interface for pdf-redaction-audit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from . import __version__
from .audit import AuditReport, audit_pdf
from .demo import generate_demo_pdfs


def _format_human_report(report: AuditReport, reveal: bool = False) -> str:
    status = "LEAK DETECTED" if report.is_leaky else "CLEAN"
    lines = [
        f"[{status}] {report.file}",
        (
            f"  Pages audited: {report.pages_audited} | "
            f"Dark redaction boxes: {report.total_redaction_boxes} | "
            f"Leaky boxes: {report.total_leaky_boxes} | "
            f"Leaked chars: {report.total_leaked_chars}"
        ),
    ]
    if report.is_leaky:
        for p in report.pages:
            if p.leaky_boxes == 0:
                continue
            lines.append(
                f"  Page {p.page}: {p.leaky_boxes} leaky box(es) covering "
                f"{p.leaked_spans} text span(s) ({p.leaked_chars} extractable chars)"
            )
            for idx, finding in enumerate(p.findings, start=1):
                coords = ", ".join(f"{v:.1f}" for v in finding.bbox)
                entry = (
                    f"    #{idx} [{finding.source}] rect=[{coords}] -> "
                    f"{finding.leaked_chars} leaked char(s) across {finding.leaked_spans} span(s)"
                )
                if reveal and finding.leaked_preview is not None:
                    entry += f" | text={finding.leaked_preview!r}"
                lines.append(entry)
        if not reveal:
            lines.append(
                "  (Underlying text hidden by default to avoid printing PII; pass --reveal to inspect locally.)"
            )
        lines.append(
            "  Fix: re-redact by rasterizing pages so underlying text streams are destroyed "
            "(e.g. https://formise.app/tools/redact-pdf)."
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdf-redaction-audit",
        description=(
            "Audit PDF files locally for leaky black-box redactions (dark rectangles "
            "drawn over still-extractable underlying text streams). Privacy-first: "
            "never prints leaked text unless --reveal is passed."
        ),
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="One or more PDF file paths to audit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--reveal",
        action="store_true",
        help="Include overlapping text snippets in output (disabled by default to protect PII).",
    )
    parser.add_argument(
        "--darkness-threshold",
        type=float,
        default=0.15,
        help="Maximum relative luminance [0.0-1.0] treated as a black/dark redaction box (default: 0.15).",
    )
    parser.add_argument(
        "--min-box-width",
        type=float,
        default=8.0,
        help="Minimum redaction box width in PDF points (default: 8.0).",
    )
    parser.add_argument(
        "--min-box-height",
        type=float,
        default=5.0,
        help="Minimum redaction box height in PDF points (default: 5.0).",
    )
    parser.add_argument(
        "--generate-demo",
        metavar="DIR",
        help="Generate synthetic leaky-black-box-demo.pdf and safe-rasterized-demo.pdf in DIR.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.generate_demo:
        leaky_path, safe_path = generate_demo_pdfs(args.generate_demo)
        if args.as_json:
            print(json.dumps({"leaky_demo": str(leaky_path), "safe_demo": str(safe_path)}, indent=2))
        else:
            print(f"Generated synthetic demos:\n  Leaky: {leaky_path}\n  Safe:  {safe_path}")
        if not args.files:
            return 0

    if not args.files:
        parser.print_help(sys.stderr)
        return 1

    reports: List[AuditReport] = []
    any_leaky = False
    for file_path in args.files:
        try:
            report = audit_pdf(
                file_path,
                darkness_threshold=args.darkness_threshold,
                min_box_width=args.min_box_width,
                min_box_height=args.min_box_height,
                reveal=args.reveal,
            )
        except Exception as exc:
            print(f"ERROR: {file_path}: {exc}", file=sys.stderr)
            return 1
        reports.append(report)
        if report.is_leaky:
            any_leaky = True

    if args.as_json:
        payload = (
            reports[0].to_dict(reveal=args.reveal)
            if len(reports) == 1
            else {"reports": [r.to_dict(reveal=args.reveal) for r in reports], "any_leaky": any_leaky}
        )
        print(json.dumps(payload, indent=2))
    else:
        for report in reports:
            print(_format_human_report(report, reveal=args.reveal))

    return 2 if any_leaky else 0


if __name__ == "__main__":
    sys.exit(main())
