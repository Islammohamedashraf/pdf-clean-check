'use strict';

/**
 * Example: generate a synthetic PDF with a few privacy issues, check it
 * as a library, then check the same bytes redacted.
 *
 * Run:  node examples/example.js     (or: npm run example)
 */

const { checkPdf, formatTextReport } = require('../src/index');
const { simplePdf } = require('../test/fixtures');

const pdf = simplePdf({
  content: 'BT /F1 24 Tf 72 720 Td (Hello) Tj ET '
    + 'BT /F1 12 Tf 3 Tr 72 690 Td (invisible keywords) Tj ET',
  pageExtra: '/Annots [6 0 R]',
  extraObjects: [
    '<< /Type /Annot /Subtype /Text /Rect [0 0 20 20] /Contents (review note) >>',
  ],
  info: '<< /Title (Draft Report) /Author (Jane Doe) /Producer (Acme PDF 2.0) >>',
});

const report = checkPdf(pdf);
console.log(formatTextReport(report, { fileName: 'synthetic.pdf' }));
console.log('\n--- JSON summary ---');
console.log(JSON.stringify(
  { score: report.score, grade: report.grade, risk: report.risk, summary: report.summary },
  null, 2,
));

console.log('\n--- redacted (safe to paste into an issue) ---');
console.log(formatTextReport(checkPdf(pdf, { redact: true }), { fileName: 'synthetic.pdf' }));
