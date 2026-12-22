"""Zero-dependency PDF black-box redaction leak auditor."""

from .audit import AuditReport, BoxFinding, PageAudit, audit_pdf, audit_pdf_bytes

__all__ = [
    "AuditReport",
    "BoxFinding",
    "PageAudit",
    "audit_pdf",
    "audit_pdf_bytes",
]
__version__ = "1.0.0"
