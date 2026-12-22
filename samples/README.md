# Synthetic PDF Redaction Audit Fixtures

- `leaky-black-box-demo.pdf`: Synthetic document (`Jane Doe / 000-00-0000`) with black rectangles drawn over still-extractable text (triggers exit code `2`).
- `safe-rasterized-demo.pdf`: Flattened rasterized PDF with zero extractable text stream (passes with exit code `0`).
