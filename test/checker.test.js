'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { checkPdf, formatTextReport } = require('../src/index');
const { simplePdf, streamObject, literal, utf16Hex } = require('./fixtures');

const BIN = path.join(__dirname, '..', 'bin', 'pdf-clean-check.js');

function withTempPdf(buffer, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdf-clean-check-'));
  const file = path.join(dir, 'sample.pdf');
  fs.writeFileSync(file, buffer);
  try {
    return fn(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('clean PDF scores 100 with no findings', () => {
  const report = checkPdf(simplePdf());
  assert.equal(report.isPdf, true);
  assert.equal(report.pdfVersion, '1.7');
  assert.equal(report.pageCount, 1);
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
  assert.equal(report.risk, 'low');
  assert.deepEqual(report.findings, []);
  assert.equal(report.encrypted, false);
  assert.equal(report.inspectionComplete, true);
});

test('Info metadata fields are extracted', () => {
  const pdf = simplePdf({
    info: '<< /Title (Quarterly Report) /Author (Jane Doe) /Producer (Acme PDF 2.0) '
      + '/CreationDate (D:20260101090000Z) >>',
  });
  const report = checkPdf(pdf);
  assert.equal(report.metadata.info.Title, 'Quarterly Report');
  assert.equal(report.metadata.info.Author, 'Jane Doe');
  assert.equal(report.metadata.info.Producer, 'Acme PDF 2.0');
  assert.equal(report.metadata.info.CreationDate, 'D:20260101090000Z');
  assert.equal(report.summary.metadataFields, 4);
  assert.ok(report.findings.some((f) => f.id === 'metadata-info'));
  assert.equal(report.score, 100 - 12); // 4 fields × 3
});

test('literal-string escapes and nested parentheses survive', () => {
  const pdf = simplePdf({ info: `<< /Title ${literal('Report (final) \\ v2')} >>` });
  assert.equal(checkPdf(pdf).metadata.info.Title, 'Report (final) \\ v2');
});

test('UTF-16BE hex metadata is decoded (Arabic title)', () => {
  const pdf = simplePdf({ info: `<< /Title ${utf16Hex('تقرير سنوي')} >>` });
  assert.equal(checkPdf(pdf).metadata.info.Title, 'تقرير سنوي');
});

test('XMP packet is detected and common fields read', () => {
  const xmp = '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>'
    + '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
    + 'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    + '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" '
    + 'xmlns:pdf="http://ns.adobe.com/pdf/1.3/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
    + '<dc:title><rdf:Alt><rdf:li xml:lang="x-default">Secret Plans</rdf:li></rdf:Alt></dc:title>'
    + '<dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>'
    + '<pdf:Producer>Acme PDF 2.0</pdf:Producer>'
    + '<xmp:CreateDate>2026-01-01T09:00:00Z</xmp:CreateDate>'
    + '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>';
  const pdf = simplePdf({
    catalogExtra: '/Metadata 6 0 R',
    extraObjects: [streamObject({ Type: '/Metadata', Subtype: '/XML' }, xmp)],
  });
  const report = checkPdf(pdf);
  assert.equal(report.metadata.xmp.present, true);
  assert.equal(report.metadata.xmp.fields.title, 'Secret Plans');
  assert.equal(report.metadata.xmp.fields.creator, 'Jane Doe');
  assert.equal(report.metadata.xmp.fields.producer, 'Acme PDF 2.0');
  assert.equal(report.metadata.xmp.fields.createDate, '2026-01-01T09:00:00Z');
  assert.ok(report.findings.some((f) => f.id === 'metadata-xmp'));
});

test('JavaScript with OpenAction is a high-severity finding', () => {
  const pdf = simplePdf({
    catalogExtra: '/OpenAction 6 0 R',
    extraObjects: ['<< /Type /Action /S /JavaScript /JS (app.alert("hi")) >>'],
  });
  const report = checkPdf(pdf);
  assert.equal(report.javascript.present, true);
  assert.equal(report.javascript.openAction, true);
  assert.equal(report.summary.javascript, true);
  assert.equal(report.risk, 'high');
  assert.ok(report.findings.some((f) => f.id === 'javascript' && f.severity === 'high'));
  assert.ok(report.findings.some((f) => f.id === 'open-action'));
  assert.equal(report.score, 100 - 25 - 10);
});

test('document-level JavaScript name tree is detected without OpenAction', () => {
  const pdf = simplePdf({
    catalogExtra: '/Names << /JavaScript << /Names [(init) 6 0 R] >> >>',
    extraObjects: ['<< /S /JavaScript /JS (console.println("x")) >>'],
  });
  const report = checkPdf(pdf);
  assert.equal(report.javascript.present, true);
  assert.equal(report.javascript.nameTree, true);
  assert.equal(report.javascript.openAction, false);
});

test('words inside page content do not false-positive as JavaScript', () => {
  const pdf = simplePdf({
    content: 'BT /F1 12 Tf 72 720 Td (About /JavaScript and /OpenAction) Tj ET',
  });
  const report = checkPdf(pdf);
  assert.equal(report.javascript.present, false);
  assert.equal(report.javascript.openAction, false);
  assert.equal(report.score, 100);
});

test('embedded file attachment is detected with its name', () => {
  const pdf = simplePdf({
    catalogExtra: '/Names << /EmbeddedFiles << /Names [(data.csv) 6 0 R] >> >>',
    extraObjects: [
      '<< /Type /Filespec /F (data.csv) /UF (data.csv) /Desc (raw numbers) '
        + '/EF << /F 7 0 R >> >>',
      streamObject({ Type: '/EmbeddedFile', Params: '<< /Size 5 >>' }, 'a,b,c'),
    ],
  });
  const report = checkPdf(pdf);
  assert.equal(report.embeddedFiles.present, true);
  assert.equal(report.embeddedFiles.count, 1);
  assert.equal(report.embeddedFiles.files[0].name, 'data.csv');
  assert.equal(report.embeddedFiles.files[0].description, 'raw numbers');
  assert.ok(report.findings.some((f) => f.id === 'embedded-files' && f.severity === 'high'));
  assert.equal(report.score, 80);
});

test('annotations and comments are counted by subtype', () => {
  const pdf = simplePdf({
    pageExtra: '/Annots [6 0 R 7 0 R 8 0 R]',
    extraObjects: [
      '<< /Type /Annot /Subtype /Text /Rect [0 0 20 20] /Contents (check this) >>',
      '<< /Type /Annot /Subtype /Highlight /Rect [0 0 90 12] /Contents (important) >>',
      '<< /Type /Annot /Subtype /Link /Rect [0 0 90 12] /A << /S /URI /URI (https://example.com) >> >>',
    ],
  });
  const report = checkPdf(pdf);
  assert.equal(report.annotations.present, true);
  assert.equal(report.annotations.count, 3);
  assert.equal(report.annotations.comments, 2);
  assert.deepEqual(report.annotations.bySubtype, { Text: 1, Highlight: 1, Link: 1 });
  assert.ok(report.findings.some((f) => f.id === 'annotations' && f.severity === 'medium'));
});

test('hidden text (render mode 3) in a plain content stream', () => {
  const pdf = simplePdf({
    content: 'BT /F1 12 Tf 72 720 Td (Visible) Tj ET '
      + 'BT /F1 12 Tf 3 Tr 72 700 Td (invisible keywords) Tj ET',
  });
  const report = checkPdf(pdf);
  assert.equal(report.hiddenText.present, true);
  assert.equal(report.hiddenText.count, 1);
  assert.deepEqual(report.hiddenText.snippets, ['invisible keywords']);
  assert.ok(report.findings.some((f) => f.id === 'hidden-text' && f.severity === 'high'));
  assert.equal(report.score, 80);
});

test('hidden text inside a FlateDecode content stream', () => {
  const pdf = simplePdf({
    content: 'BT /F1 12 Tf 3 Tr 72 700 Td (compressed secret) Tj 0 Tr (shown) Tj ET',
    compressContent: true,
  });
  const report = checkPdf(pdf);
  assert.equal(report.hiddenText.count, 1);
  assert.deepEqual(report.hiddenText.snippets, ['compressed secret']);
});

test('multiple render-mode-3 settings are all counted', () => {
  const pdf = simplePdf({
    content: 'BT 3 Tr (one) Tj 0 Tr (two) Tj 3.0 Tr (three) Tj ET',
  });
  assert.equal(checkPdf(pdf).hiddenText.count, 2);
});

test('encryption flag and standard-handler fields are reported', () => {
  const pdf = simplePdf({
    encrypt: '<< /Filter /Standard /V 5 /R 6 /Length 256 /P -3904 '
      + '/O (ownerhash) /U (userhash) >>',
  });
  const report = checkPdf(pdf);
  assert.equal(report.encrypted, true);
  assert.equal(report.encryption.filter, 'Standard');
  assert.equal(report.encryption.version, 5);
  assert.equal(report.encryption.revision, 6);
  assert.equal(report.encryption.permissions, -3904);
  assert.equal(report.inspectionComplete, false);
  // Encryption itself is not penalised; it is flagged as partial inspection.
  assert.equal(report.score, 100);
  assert.ok(report.findings.some((f) => f.id === 'encryption' && f.severity === 'info'));
});

test('a dirty PDF accumulates deductions into a low grade', () => {
  const pdf = simplePdf({
    content: 'BT 3 Tr (hidden) Tj ET',
    catalogExtra: '/OpenAction 6 0 R '
      + '/Names << /EmbeddedFiles << /Names [(x.bin) 7 0 R] >> >>',
    pageExtra: '/Annots [9 0 R]',
    extraObjects: [
      '<< /S /JavaScript /JS (app.alert(1)) >>', // 6
      '<< /Type /Filespec /F (x.bin) /EF << /F 8 0 R >> >>', // 7
      streamObject({ Type: '/EmbeddedFile' }, 'payload'), // 8
      '<< /Type /Annot /Subtype /Text /Rect [0 0 9 9] /Contents (note) >>', // 9
    ],
    info: '<< /Author (Jane Doe) /Creator (Acme) /Producer (Acme PDF) >>',
  });
  const report = checkPdf(pdf);
  // 100 − 9 info − 25 JS − 10 openAction − 20 embedded − 8 annot − 20 hidden
  assert.equal(report.score, 8);
  assert.equal(report.grade, 'F');
  assert.equal(report.risk, 'critical');
  assert.ok(report.findings.length >= 6);
});

test('redact hides metadata values, names, and hidden-text samples', () => {
  const pdf = simplePdf({
    content: 'BT 3 Tr (top secret words) Tj ET',
    info: '<< /Author (Jane Doe) /Title (Secret Plans) >>',
  });
  const report = checkPdf(pdf, { redact: true });
  const json = JSON.stringify(report);
  assert.ok(!json.includes('Jane Doe'));
  assert.ok(!json.includes('Secret Plans'));
  assert.ok(!json.includes('top secret words'));
  assert.match(report.metadata.info.Author, /^\[redacted: \d+ chars\]$/);
  // Structure and score are unchanged by redaction.
  assert.equal(report.score, checkPdf(pdf).score);
});

test('accepts Uint8Array and latin1 string input', () => {
  const pdf = simplePdf();
  assert.equal(checkPdf(new Uint8Array(pdf)).score, 100);
  assert.equal(checkPdf(pdf.toString('latin1')).score, 100);
});

test('non-PDF and empty input throw INVALID_PDF', () => {
  assert.throws(() => checkPdf(Buffer.from('just some text')),
    (err) => err.code === 'INVALID_PDF');
  assert.throws(() => checkPdf(Buffer.alloc(0)),
    (err) => err.code === 'INVALID_PDF');
  assert.throws(() => checkPdf(42), TypeError);
});

test('text report shows score and findings', () => {
  const report = checkPdf(simplePdf({ info: '<< /Author (Jane Doe) >>' }));
  const text = formatTextReport(report, { fileName: 'a.pdf' });
  assert.match(text, /pdf-clean-check — a\.pdf/);
  assert.match(text, /Score: 97\/100 \(grade A, risk medium\)/);
  assert.match(text, /\[MEDIUM\] Document Info metadata present/);
  assert.match(text, /Author: Jane Doe/);
});

test('CLI --json prints a parseable report and exits 0', () => {
  const pdf = simplePdf({ info: '<< /Author (Jane Doe) >>' });
  withTempPdf(pdf, (file) => {
    const run = spawnSync(process.execPath, [BIN, '--json', file], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(run.stdout);
    assert.equal(report.file, file);
    assert.equal(report.metadata.info.Author, 'Jane Doe');
    assert.equal(report.score, 97);
  });
});

test('CLI --fail-below and --fail-on gate the exit code', () => {
  const dirty = simplePdf({
    catalogExtra: '/OpenAction 6 0 R',
    extraObjects: ['<< /S /JavaScript /JS (app.alert(1)) >>'],
  });
  withTempPdf(dirty, (file) => {
    assert.equal(spawnSync(process.execPath, [BIN, file]).status, 0);
    assert.equal(spawnSync(process.execPath, [BIN, '--fail-below', '80', file]).status, 1);
    assert.equal(spawnSync(process.execPath, [BIN, '--fail-on', 'high', file]).status, 1);
    assert.equal(spawnSync(process.execPath, [BIN, '--fail-below', '10', file]).status, 0);
  });
  withTempPdf(simplePdf(), (file) => {
    assert.equal(spawnSync(process.execPath, [BIN, '--fail-below', '100', file]).status, 0);
  });
});

test('CLI reads stdin with "-" and reports usage errors with exit 2', () => {
  const run = spawnSync(process.execPath, [BIN, '--json', '-'],
    { input: simplePdf(), encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).score, 100);

  assert.equal(spawnSync(process.execPath, [BIN]).status, 2);
  assert.equal(spawnSync(process.execPath, [BIN, '/no/such/file.pdf']).status, 2);
  assert.equal(spawnSync(process.execPath, [BIN, '--bogus']).status, 2);
  const help = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);
});
