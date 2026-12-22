// Synthetic demo PDF generator (Node zero-dependency parity with pdf_redaction_audit/demo.py)

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

function buildPdf(objects) {
  const chunks = [Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a])];
  const offsets = [0];
  let cursor = chunks[0].length;
  objects.forEach((body, idx) => {
    offsets.push(cursor);
    const header = Buffer.from(`${idx + 1} 0 obj\n`, 'ascii');
    const footer = Buffer.from('\nendobj\n', 'ascii');
    chunks.push(header, body, footer);
    cursor += header.length + body.length + footer.length;
  });
  const xrefPos = cursor;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  chunks.push(Buffer.from(xref, 'ascii'));
  return Buffer.concat(chunks);
}

function flateStreamObj(contentStr) {
  const compressed = zlib.deflateSync(Buffer.from(contentStr, 'latin1'));
  return Buffer.concat([
    Buffer.from(`<< /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`, 'ascii'),
    compressed,
    Buffer.from('\nendstream', 'ascii'),
  ]);
}

export function buildLeakyDemoPdf() {
  const page1 = [
    'BT',
    '/F1 16 Tf',
    '1 0 0 1 72 720 Tm (Synthetic Verification Notice - Demo Only) Tj',
    '/F1 12 Tf',
    '1 0 0 1 72 670 Tm (Applicant Name:) Tj',
    '1 0 0 1 190 670 Tm (Jane Doe) Tj',
    '1 0 0 1 72 640 Tm (Taxpayer SSN:) Tj',
    '1 0 0 1 190 640 Tm (000-00-0000) Tj',
    '1 0 0 1 72 610 Tm (Public Reference:) Tj',
    '1 0 0 1 190 610 Tm (REF-2026-PUBLIC) Tj',
    'ET',
    '0 0 0 rg 72 708 468 1.5 re f',
    '0 0 0 rg 186 665 80 18 re f',
    '0 0 0 rg 186 635 110 18 re f',
    '',
  ].join('\n');

  const page2 = [
    'BT',
    '/F1 12 Tf',
    '1 0 0 1 72 720 Tm (Appendix: Public Filing Instructions - No Sensitive Data) Tj',
    'ET',
    '',
  ].join('\n');

  return buildPdf([
    Buffer.from('<< /Type /Catalog /Pages 2 0 R >>', 'ascii'),
    Buffer.from('<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>', 'ascii'),
    Buffer.from('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>', 'ascii'),
    Buffer.from('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>', 'ascii'),
    Buffer.from('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>', 'ascii'),
    flateStreamObj(page1),
    flateStreamObj(page2),
  ]);
}

export function buildSafeRasterizedDemoPdf() {
  const width = 64;
  const height = 32;
  const rows = Buffer.alloc(width * height * 3);
  let pos = 0;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      if (y >= 10 && y <= 18 && x >= 18 && x <= 46) {
        rows[pos++] = 0x00; rows[pos++] = 0x00; rows[pos++] = 0x00;
      } else {
        rows[pos++] = 0xf7; rows[pos++] = 0xf4; rows[pos++] = 0xec;
      }
    }
  }
  const imgCompressed = zlib.deflateSync(rows);
  const imgObj = Buffer.concat([
    Buffer.from(
      `<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${imgCompressed.length} >>\nstream\n`,
      'ascii',
    ),
    imgCompressed,
    Buffer.from('\nendstream', 'ascii'),
  ]);

  const pageStream = 'q\n468 0 0 234 72 480 cm\n/Im1 Do\nQ\n';

  return buildPdf([
    Buffer.from('<< /Type /Catalog /Pages 2 0 R >>', 'ascii'),
    Buffer.from('<< /Type /Pages /Kids [3 0 R] /Count 1 >>', 'ascii'),
    Buffer.from('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>', 'ascii'),
    imgObj,
    flateStreamObj(pageStream),
  ]);
}

export function generateDemoPdfs(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const leakyPath = path.join(outDir, 'leaky-black-box-demo.pdf');
  const safePath = path.join(outDir, 'safe-rasterized-demo.pdf');
  fs.writeFileSync(leakyPath, buildLeakyDemoPdf());
  fs.writeFileSync(safePath, buildSafeRasterizedDemoPdf());
  return { leakyPath, safePath };
}
