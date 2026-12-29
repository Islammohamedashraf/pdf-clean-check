'use strict';

/**
 * Synthetic PDF generator for tests and examples.
 *
 * Builds small, structurally valid PDFs (correct xref offsets) from a
 * list of indirect-object bodies. No binary fixture files are needed,
 * so every test states exactly what its PDF contains.
 */

const zlib = require('node:zlib');

/** Escape a JS string as a PDF literal string, e.g. (Hello \(world\)). */
function literal(value) {
  return `(${String(value).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)')})`;
}

/** Encode a JS string as a UTF-16BE hex string with BOM, e.g. <FEFF...>. */
function utf16Hex(value) {
  let hex = 'FEFF';
  for (const ch of String(value)) {
    hex += ch.charCodeAt(0).toString(16).padStart(4, '0').toUpperCase();
  }
  return `<${hex}>`;
}

/** A stream object body; compresses with FlateDecode when asked. */
function streamObject(dict, data, { compress = false } = {}) {
  const raw = Buffer.isBuffer(data) ? data : Buffer.from(data, 'latin1');
  const payload = compress ? zlib.deflateSync(raw) : raw;
  const entries = { ...dict, Length: payload.length };
  if (compress) entries.Filter = '/FlateDecode';
  const dictText = Object.entries(entries)
    .map(([k, v]) => `/${k} ${v}`)
    .join(' ');
  return Buffer.concat([
    Buffer.from(`<< ${dictText} >>\nstream\n`, 'latin1'),
    payload,
    Buffer.from('\nendstream', 'latin1'),
  ]);
}

/**
 * Assemble a PDF.
 *
 * @param {Array<string|Buffer>} objects body of object 1, 2, 3, ...
 * @param {{ root?: number, info?: number, encrypt?: number,
 *           version?: string }} [trailer]
 * @returns {Buffer}
 */
function buildPdf(objects, trailer = {}) {
  const version = trailer.version || '1.7';
  const chunks = [Buffer.from(`%PDF-${version}\n%\xe2\xe3\xcf\xd3\n`, 'latin1')];
  let offset = chunks[0].length;
  const offsets = [0];

  objects.forEach((body, index) => {
    const num = index + 1;
    offsets[num] = offset;
    const head = Buffer.from(`${num} 0 obj\n`, 'latin1');
    const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1');
    const tail = Buffer.from('\nendobj\n', 'latin1');
    chunks.push(head, bodyBuf, tail);
    offset += head.length + bodyBuf.length + tail.length;
  });

  const xrefAt = offset;
  const count = objects.length + 1;
  let xref = `xref\n0 ${count}\n0000000000 65535 f \n`;
  for (let num = 1; num < count; num += 1) {
    xref += `${String(offsets[num]).padStart(10, '0')} 00000 n \n`;
  }
  const trailerEntries = [`/Size ${count}`];
  if (trailer.root) trailerEntries.push(`/Root ${trailer.root} 0 R`);
  if (trailer.info) trailerEntries.push(`/Info ${trailer.info} 0 R`);
  if (trailer.encrypt) trailerEntries.push(`/Encrypt ${trailer.encrypt} 0 R`);
  xref += `trailer\n<< ${trailerEntries.join(' ')} >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  chunks.push(Buffer.from(xref, 'latin1'));
  return Buffer.concat(chunks);
}

/** Minimal one-page PDF; extra objects/catalog entries can be injected. */
function simplePdf({ content = 'BT /F1 24 Tf 72 720 Td (Hello) Tj ET', compressContent = false,
  catalogExtra = '', pageExtra = '', extraObjects = [], info = null, encrypt = null } = {}) {
  // Object plan: 1 catalog, 2 pages, 3 page, 4 content, 5 font,
  // then extraObjects, then optional Info / Encrypt objects.
  const objects = [
    `<< /Type /Catalog /Pages 2 0 R ${catalogExtra} >>`,
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R `
      + `/Resources << /Font << /F1 5 0 R >> >> ${pageExtra} >>`,
    streamObject({}, content, { compress: compressContent }),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ...extraObjects,
  ];
  const trailer = { root: 1 };
  if (info) {
    objects.push(info);
    trailer.info = objects.length;
  }
  if (encrypt) {
    objects.push(encrypt);
    trailer.encrypt = objects.length;
  }
  return buildPdf(objects, trailer);
}

module.exports = { buildPdf, simplePdf, streamObject, literal, utf16Hex };
