"""Module entry point for `python -m pdf_redaction_audit`."""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
