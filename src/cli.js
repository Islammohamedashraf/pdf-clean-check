'use strict';

const fs = require('node:fs');
const { checkPdf, formatTextReport, VERSION } = require('./index');

const HELP = `pdf-clean-check ${VERSION} — offline PDF privacy checker

Usage:
  pdf-clean-check [options] <file.pdf> [more.pdf ...]
  pdf-clean-check [options] -            read one PDF from stdin

Options:
  --json             print the report as JSON (array when several files)
  --redact           hide metadata values, attachment names, hidden-text samples
  --fail-below <n>   exit 1 if any score is below n (0-100)
  --fail-on <level>  exit 1 if any finding is at or above level:
                     low | medium | high | critical
  -h, --help         show this help
  -v, --version      show version

Exit codes:
  0  checked (and any --fail-* threshold passed)
  1  a --fail-* threshold was not met
  2  usage error, unreadable file, or not a PDF

Nothing is uploaded; files are read locally and never modified.`;

const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function parseArgs(argv) {
  const opts = { files: [], json: false, redact: false, failBelow: null, failOn: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--redact') opts.redact = true;
    else if (arg === '--fail-below') {
      const value = Number(argv[i + 1]);
      if (!Number.isFinite(value) || value < 0 || value > 100) {
        throw new Error('--fail-below needs a number between 0 and 100');
      }
      opts.failBelow = value;
      i += 1;
    } else if (arg === '--fail-on') {
      const value = String(argv[i + 1] || '').toLowerCase();
      if (!(value in SEVERITY_ORDER) || value === 'info') {
        throw new Error('--fail-on needs one of: low, medium, high, critical');
      }
      opts.failOn = value;
      i += 1;
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`unknown option: ${arg}`);
    } else {
      opts.files.push(arg);
    }
  }
  return opts;
}

function readInput(file) {
  if (file === '-') return fs.readFileSync(0);
  return fs.readFileSync(file);
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`pdf-clean-check: ${err.message}\n\n${HELP}\n`);
    return 2;
  }
  if (opts.help) { process.stdout.write(`${HELP}\n`); return 0; }
  if (opts.version) { process.stdout.write(`${VERSION}\n`); return 0; }
  if (opts.files.length === 0) {
    process.stderr.write(`pdf-clean-check: no input file\n\n${HELP}\n`);
    return 2;
  }

  const reports = [];
  let hadError = false;
  for (const file of opts.files) {
    try {
      const report = checkPdf(readInput(file), { redact: opts.redact });
      reports.push({ file: file === '-' ? '<stdin>' : file, ...report });
    } catch (err) {
      hadError = true;
      process.stderr.write(`pdf-clean-check: ${file}: ${err.message}\n`);
    }
  }
  if (hadError) return 2;

  if (opts.json) {
    const payload = reports.length === 1 ? reports[0] : reports;
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    process.stdout.write(`${reports.map((r) => formatTextReport(r, { fileName: r.file })).join('\n\n')}\n`);
  }

  if (opts.failBelow !== null && reports.some((r) => r.score < opts.failBelow)) return 1;
  if (opts.failOn !== null) {
    const threshold = SEVERITY_ORDER[opts.failOn];
    const hit = reports.some((r) => r.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)
      || (opts.failOn === 'critical' && r.risk === 'critical'));
    if (hit) return 1;
  }
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { main, parseArgs };
