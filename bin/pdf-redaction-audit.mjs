#!/usr/bin/env node
// Standalone zero-dependency Node CLI for pdf-redaction-audit.

import { auditPdfFile } from '../lib/audit.mjs';
import { generateDemoPdfs } from '../lib/demo.mjs';

const VERSION = '1.0.0';

function printHelp(stream = process.stdout) {
  stream.write(
    [
      'Usage: pdf-redaction-audit [options] <file.pdf> [...]',
      '',
      'Audit PDF files locally for leaky black-box redactions (dark rectangles drawn',
      'over still-extractable underlying text streams). Privacy-first: never prints',
      'leaked text unless --reveal is passed.',
      '',
      'Options:',
      '  --json                        Emit machine-readable JSON output',
      '  --reveal                      Include leaked text snippets (off by default)',
      '  --darkness-threshold <0..1>   Max luminance for redaction boxes (default: 0.15)',
      '  --min-box-width <pt>          Minimum box width in PDF points (default: 8.0)',
      '  --min-box-height <pt>         Minimum box height in PDF points (default: 5.0)',
      '  --generate-demo <dir>         Write synthetic leaky & safe demo PDFs into <dir>',
      '  -v, --version                 Show version number',
      '  -h, --help                    Show this help text',
      '',
      'Exit codes:',
      '  0  Clean (no leaky black-box redactions detected)',
      '  2  Leaky redactions detected',
      '  1  CLI / file error',
      '',
    ].join('\n'),
  );
}

function formatHuman(report, reveal) {
  const status = report.is_leaky ? 'LEAK DETECTED' : 'CLEAN';
  const lines = [
    `[${status}] ${report.file}`,
    `  Pages audited: ${report.pages_audited} | Dark redaction boxes: ${report.total_redaction_boxes} | Leaky boxes: ${report.total_leaky_boxes} | Leaked chars: ${report.total_leaked_chars}`,
  ];
  if (report.is_leaky) {
    for (const p of report.pages) {
      if (p.leaky_boxes === 0) continue;
      lines.push(
        `  Page ${p.page}: ${p.leaky_boxes} leaky box(es) covering ${p.leaked_spans} text span(s) (${p.leaked_chars} extractable chars)`,
      );
      p.findings.forEach((f, idx) => {
        const coords = f.bbox.map((v) => v.toFixed(1)).join(', ');
        let entry = `    #${idx + 1} [${f.source}] rect=[${coords}] -> ${f.leaked_chars} leaked char(s) across ${f.leaked_spans} span(s)`;
        if (reveal && f.leaked_preview !== undefined) {
          entry += ` | text=${JSON.stringify(f.leaked_preview)}`;
        }
        lines.push(entry);
      });
    }
    if (!reveal) {
      lines.push(
        '  (Underlying text hidden by default to avoid printing PII; pass --reveal to inspect locally.)',
      );
    }
    lines.push(
      '  Fix: re-redact by rasterizing pages so underlying text streams are destroyed (e.g. https://formise.app/tools/redact-pdf).',
    );
  }
  return lines.join('\n');
}

function parseArgs(argv) {
  const opts = {
    asJson: false,
    reveal: false,
    darknessThreshold: 0.15,
    minBoxWidth: 8.0,
    minBoxHeight: 5.0,
    generateDemo: null,
    files: [],
    help: false,
    version: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') opts.asJson = true;
    else if (arg === '--reveal') opts.reveal = true;
    else if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--darkness-threshold') opts.darknessThreshold = Number(argv[++i]);
    else if (arg === '--min-box-width') opts.minBoxWidth = Number(argv[++i]);
    else if (arg === '--min-box-height') opts.minBoxHeight = Number(argv[++i]);
    else if (arg === '--generate-demo') opts.generateDemo = argv[++i];
    else if (arg.startsWith('-')) throw new Error(`Unknown option: ${arg}`);
    else opts.files.push(arg);
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`ERROR: ${err.message}\n`);
    return 1;
  }

  if (opts.version) {
    process.stdout.write(`pdf-redaction-audit ${VERSION}\n`);
    return 0;
  }
  if (opts.help) {
    printHelp(process.stdout);
    return 0;
  }

  if (opts.generateDemo) {
    const { leakyPath, safePath } = generateDemoPdfs(opts.generateDemo);
    if (opts.asJson) {
      process.stdout.write(`${JSON.stringify({ leaky_demo: leakyPath, safe_demo: safePath }, null, 2)}\n`);
    } else {
      process.stdout.write(`Generated synthetic demos:\n  Leaky: ${leakyPath}\n  Safe:  ${safePath}\n`);
    }
    if (opts.files.length === 0) return 0;
  }

  if (opts.files.length === 0) {
    printHelp(process.stderr);
    return 1;
  }

  const reports = [];
  let anyLeaky = false;
  for (const filePath of opts.files) {
    try {
      const report = auditPdfFile(filePath, {
        darknessThreshold: opts.darknessThreshold,
        minBoxWidth: opts.minBoxWidth,
        minBoxHeight: opts.minBoxHeight,
        reveal: opts.reveal,
      });
      reports.push(report);
      if (report.is_leaky) anyLeaky = true;
    } catch (err) {
      process.stderr.write(`ERROR: ${filePath}: ${err.message}\n`);
      return 1;
    }
  }

  if (opts.asJson) {
    const payload = reports.length === 1 ? reports[0] : { reports, any_leaky: anyLeaky };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    for (const report of reports) {
      process.stdout.write(`${formatHuman(report, opts.reveal)}\n`);
    }
  }

  return anyLeaky ? 2 : 0;
}

process.exit(main());
