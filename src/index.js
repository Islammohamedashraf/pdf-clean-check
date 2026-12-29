'use strict';

/**
 * pdf-clean-check — offline PDF privacy checker (subset parser).
 *
 * Zero dependencies. Uses only node:zlib to inflate FlateDecode streams.
 * This is a *checker*, not a sanitizer: it never modifies the input and
 * it does not decrypt, render, or fully parse a PDF. See README "Limits".
 */

const zlib = require('node:zlib');

const VERSION = '0.1.0';

const INFO_FIELDS = [
  'Title', 'Author', 'Subject', 'Keywords', 'Creator',
  'Producer', 'CreationDate', 'ModDate', 'Trapped',
];

const ANNOTATION_SUBTYPES = [
  'Text', 'FreeText', 'Highlight', 'Underline', 'Squiggly', 'StrikeOut',
  'Square', 'Circle', 'Polygon', 'PolyLine', 'Ink', 'Stamp', 'Caret',
  'FileAttachment', 'Sound', 'Movie', 'Link', 'Widget', 'Popup',
  'Watermark', 'Redact', 'Projection', 'RichMedia', 'Screen',
  'PrinterMark', 'TrapNet', '3D',
];

// Subtypes that typically carry a human comment / markup.
const COMMENT_SUBTYPES = new Set([
  'Text', 'FreeText', 'Highlight', 'Underline', 'Squiggly', 'StrikeOut',
  'Square', 'Circle', 'Polygon', 'PolyLine', 'Ink', 'Stamp', 'Caret',
]);

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

function toBuffer(input) {
  if (typeof input === 'string') return Buffer.from(input, 'latin1');
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) {
    return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return Buffer.from(input);
  throw new TypeError('checkPdf: input must be a Buffer, Uint8Array, ArrayBuffer, or string');
}

function cleanSnippet(value, max = 120) {
  const s = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function redactValue(value) {
  if (value === null || value === undefined || value === '') return value;
  return `[redacted: ${String(value).length} chars]`;
}

/** Decode a PDF string's raw (latin1) bytes: UTF-16BE/LE BOM, else latin1. */
function decodePdfStringBytes(raw) {
  if (raw.length >= 2 && raw.charCodeAt(0) === 0xfe && raw.charCodeAt(1) === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < raw.length; i += 2) {
      out += String.fromCharCode((raw.charCodeAt(i) << 8) | raw.charCodeAt(i + 1));
    }
    return out;
  }
  if (raw.length >= 2 && raw.charCodeAt(0) === 0xff && raw.charCodeAt(1) === 0xfe) {
    let out = '';
    for (let i = 2; i + 1 < raw.length; i += 2) {
      out += String.fromCharCode((raw.charCodeAt(i + 1) << 8) | raw.charCodeAt(i));
    }
    return out;
  }
  // PDFDocEncoding is close to latin1 for the common range; we do not
  // implement its full table (documented limit).
  return raw;
}

/**
 * Parse a literal string starting at text[pos] === '('.
 * Returns { value, end } where end is the index just past ')'.
 */
function parseLiteralString(text, pos) {
  let i = pos + 1;
  let depth = 1;
  let raw = '';
  while (i < text.length && depth > 0) {
    const ch = text[i];
    if (ch === '\\') {
      const next = text[i + 1];
      if (next === 'n') { raw += '\n'; i += 2; } else if (next === 'r') { raw += '\r'; i += 2; } else if (next === 't') { raw += '\t'; i += 2; } else if (next === 'b') { raw += '\b'; i += 2; } else if (next === 'f') { raw += '\f'; i += 2; } else if (next === '(' || next === ')' || next === '\\') { raw += next; i += 2; } else if (next === '\r' || next === '\n') {
        // Line continuation: backslash + EOL contributes nothing.
        i += 2;
        if (next === '\r' && text[i] === '\n') i += 1;
      } else if (next >= '0' && next <= '7') {
        let oct = '';
        let j = i + 1;
        while (j < text.length && oct.length < 3 && text[j] >= '0' && text[j] <= '7') {
          oct += text[j]; j += 1;
        }
        raw += String.fromCharCode(parseInt(oct, 8) & 0xff);
        i = j;
      } else if (next === undefined) { i += 1; } else { raw += next; i += 2; }
    } else if (ch === '(') {
      depth += 1; raw += ch; i += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth > 0) raw += ch;
      i += 1;
    } else {
      raw += ch; i += 1;
    }
  }
  return { value: decodePdfStringBytes(raw), end: i };
}

/** Parse a hex string starting at text[pos] === '<' (not '<<'). */
function parseHexString(text, pos) {
  const close = text.indexOf('>', pos + 1);
  if (close === -1) return { value: '', end: text.length };
  let hex = text.slice(pos + 1, close).replace(/\s+/g, '');
  if (hex.length % 2 === 1) hex += '0';
  let raw = '';
  for (let i = 0; i + 1 < hex.length; i += 2) {
    const byte = parseInt(hex.slice(i, i + 2), 16);
    if (!Number.isNaN(byte)) raw += String.fromCharCode(byte);
  }
  return { value: decodePdfStringBytes(raw), end: close + 1 };
}

/**
 * Read the value after /Key in a dictionary-ish text fragment.
 * Supports literal/hex strings, names, numbers, booleans, and indirect
 * references (returned as { ref: [num, gen] } for the caller to resolve).
 * Returns undefined when the key is absent.
 */
function dictValue(text, key) {
  const re = new RegExp(`/${key}(?![A-Za-z0-9])\\s*`);
  const m = re.exec(text);
  if (!m) return undefined;
  const pos = m.index + m[0].length;
  const ch = text[pos];
  if (ch === '(') return parseLiteralString(text, pos).value;
  if (ch === '<' && text[pos + 1] !== '<') return parseHexString(text, pos).value;
  if (ch === '/') {
    const name = /^\/([^\s/<>()[\]{}%]+)/.exec(text.slice(pos));
    return name ? name[1] : undefined;
  }
  const rest = text.slice(pos, pos + 64);
  const ref = /^(\d+)\s+(\d+)\s+R\b/.exec(rest);
  if (ref) return { ref: [Number(ref[1]), Number(ref[2])] };
  const num = /^-?\d+(?:\.\d+)?/.exec(rest);
  if (num) return Number(num[0]);
  if (/^true\b/.test(rest)) return true;
  if (/^false\b/.test(rest)) return false;
  return undefined;
}

function countMatches(text, regex) {
  const matches = text.match(regex);
  return matches ? matches.length : 0;
}

/* ------------------------------------------------------------------ */
/* Stream extraction                                                   */
/* ------------------------------------------------------------------ */

/**
 * Find stream...endstream regions. Returns the streams (with decoded
 * text where FlateDecode inflation succeeds) plus a copy of the file
 * text with stream payloads blanked out, so dictionary searches do not
 * false-positive on words that merely appear inside page content.
 */
function extractStreams(buffer, text) {
  const streams = [];
  const masked = text.split('');
  let searchFrom = 0;

  for (;;) {
    const kw = text.indexOf('stream', searchFrom);
    if (kw === -1) break;
    // Skip the 'stream' inside 'endstream'.
    if (kw >= 3 && text.slice(kw - 3, kw) === 'end') { searchFrom = kw + 6; continue; }
    let contentStart = kw + 6;
    if (text.startsWith('\r\n', contentStart)) contentStart += 2;
    else if (text[contentStart] === '\n' || text[contentStart] === '\r') contentStart += 1;
    else { searchFrom = kw + 6; continue; } // not a stream keyword

    const endKw = text.indexOf('endstream', contentStart);
    if (endKw === -1) break;
    let contentEnd = endKw;
    // The EOL immediately before endstream is not part of the data.
    if (contentEnd >= 2 && text.slice(contentEnd - 2, contentEnd) === '\r\n') contentEnd -= 2;
    else if (text[contentEnd - 1] === '\n' || text[contentEnd - 1] === '\r') contentEnd -= 1;

    // Dictionary context: from the previous 'obj'/'endobj' boundary.
    const boundary = Math.max(text.lastIndexOf('endobj', kw), text.lastIndexOf(' obj', kw));
    const dictContext = text.slice(Math.max(0, boundary), kw);

    const raw = buffer.subarray(contentStart, contentEnd);
    let decoded = raw;
    let inflated = false;
    if (/\/FlateDecode(?![A-Za-z0-9])/.test(dictContext)) {
      try {
        decoded = zlib.inflateSync(raw);
        inflated = true;
      } catch {
        try {
          decoded = zlib.inflateRawSync(raw);
          inflated = true;
        } catch {
          decoded = raw; // keep raw; searches will simply find less
        }
      }
    }

    streams.push({
      dictContext,
      inflated,
      isMetadata: /\/Type\s*\/Metadata(?![A-Za-z0-9])/.test(dictContext)
        || /\/Subtype\s*\/XML(?![A-Za-z0-9])/.test(dictContext),
      isEmbeddedFile: /\/Type\s*\/EmbeddedFile(?![A-Za-z0-9])/.test(dictContext),
      text: decoded.toString('latin1'),
      utf8Text: decoded.toString('utf8'),
    });

    for (let i = contentStart; i < endKw; i += 1) masked[i] = ' ';
    searchFrom = endKw + 9;
  }

  return { streams, maskedText: masked.join('') };
}

/** Body text of indirect object `num gen`, or null. */
function findObject(maskedText, num, gen) {
  const re = new RegExp(`(?:^|[^0-9])${num}\\s+${gen}\\s+obj\\b`);
  const m = re.exec(maskedText);
  if (!m) return null;
  const start = m.index + m[0].length;
  const end = maskedText.indexOf('endobj', start);
  return maskedText.slice(start, end === -1 ? undefined : end);
}

/** Resolve a dictValue result that may be an indirect string reference. */
function resolveString(maskedText, value) {
  if (value && typeof value === 'object' && Array.isArray(value.ref)) {
    const body = findObject(maskedText, value.ref[0], value.ref[1]);
    if (body === null) return undefined;
    const trimmed = body.trimStart();
    if (trimmed.startsWith('(')) return parseLiteralString(trimmed, 0).value;
    if (trimmed.startsWith('<') && trimmed[1] !== '<') return parseHexString(trimmed, 0).value;
    return undefined;
  }
  return value;
}

/* ------------------------------------------------------------------ */
/* Section detectors                                                   */
/* ------------------------------------------------------------------ */

function detectInfo(maskedText) {
  const info = {};
  // Trailer /Info reference (use the last one: incremental updates win).
  let dictText = null;
  const refs = [...maskedText.matchAll(/\/Info(?![A-Za-z0-9])\s+(\d+)\s+(\d+)\s+R\b/g)];
  if (refs.length > 0) {
    const last = refs[refs.length - 1];
    dictText = findObject(maskedText, Number(last[1]), Number(last[2]));
  }
  if (dictText === null) {
    const direct = /\/Info(?![A-Za-z0-9])\s*<</.exec(maskedText);
    if (direct) dictText = maskedText.slice(direct.index, direct.index + 4096);
  }
  if (dictText === null) return info;

  for (const field of INFO_FIELDS) {
    const value = resolveString(maskedText, dictValue(dictText, field));
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      info[field] = String(value);
    }
  }
  return info;
}

const XMP_TAG_FIELDS = [
  ['title', /<dc:title>[\s\S]*?<rdf:li[^>]*>([^<]*)<\/rdf:li>/],
  ['creator', /<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]*)<\/rdf:li>/],
  ['description', /<dc:description>[\s\S]*?<rdf:li[^>]*>([^<]*)<\/rdf:li>/],
  ['producer', /<pdf:Producer>([^<]*)<\/pdf:Producer>/],
  ['keywords', /<pdf:Keywords>([^<]*)<\/pdf:Keywords>/],
  ['creatorTool', /<xmp:CreatorTool>([^<]*)<\/xmp:CreatorTool>/],
  ['createDate', /<xmp:CreateDate>([^<]*)<\/xmp:CreateDate>/],
  ['modifyDate', /<xmp:ModifyDate>([^<]*)<\/xmp:ModifyDate>/],
  ['documentId', /<xmpMM:DocumentID>([^<]*)<\/xmpMM:DocumentID>/],
  ['instanceId', /<xmpMM:InstanceID>([^<]*)<\/xmpMM:InstanceID>/],
];

function detectXmp(streams, maskedText) {
  const fields = {};
  let present = /\/Type\s*\/Metadata(?![A-Za-z0-9])/.test(maskedText);
  for (const stream of streams) {
    const body = stream.utf8Text;
    if (!stream.isMetadata && !body.includes('xmpmeta') && !body.includes('<rdf:RDF')) continue;
    present = true;
    for (const [name, re] of XMP_TAG_FIELDS) {
      if (fields[name]) continue;
      const m = re.exec(body);
      if (m && m[1].trim() !== '') fields[name] = m[1].trim();
      // Attribute form, e.g. pdf:Producer="..." or xmp:CreatorTool="..."
    }
    const attrRe = /(?:pdf:Producer|pdf:Keywords|xmp:CreatorTool|xmp:CreateDate|xmp:ModifyDate|xmpMM:DocumentID|xmpMM:InstanceID)="([^"]*)"/g;
    const attrNames = {
      'pdf:Producer': 'producer', 'pdf:Keywords': 'keywords',
      'xmp:CreatorTool': 'creatorTool', 'xmp:CreateDate': 'createDate',
      'xmp:ModifyDate': 'modifyDate', 'xmpMM:DocumentID': 'documentId',
      'xmpMM:InstanceID': 'instanceId',
    };
    let attr;
    while ((attr = attrRe.exec(body)) !== null) {
      const key = attr[0].slice(0, attr[0].indexOf('='));
      const name = attrNames[key];
      if (name && !fields[name] && attr[1].trim() !== '') fields[name] = attr[1].trim();
    }
  }
  return { present, fields };
}

function detectJavaScript(maskedText) {
  const actionCount = countMatches(maskedText, /\/S\s*\/JavaScript(?![A-Za-z0-9])/g);
  const nameTree = /\/JavaScript(?![A-Za-z0-9])\s*<</.test(maskedText)
    || /\/Names(?![A-Za-z0-9])[\s\S]{0,200}?\/JavaScript(?![A-Za-z0-9])/.test(maskedText);
  const jsKeys = countMatches(maskedText, /\/JS(?![A-Za-z0-9])/g);
  const openAction = /\/OpenAction(?![A-Za-z0-9])/.test(maskedText);
  const additionalActions = /\/AA(?![A-Za-z0-9])\s*<</.test(maskedText);
  const launch = /\/S\s*\/Launch(?![A-Za-z0-9])/.test(maskedText);
  const submitForm = /\/S\s*\/SubmitForm(?![A-Za-z0-9])/.test(maskedText);
  return {
    present: actionCount > 0 || nameTree || jsKeys > 0,
    actionCount,
    nameTree,
    openAction,
    additionalActions,
    launch,
    submitForm,
  };
}

function detectEmbeddedFiles(maskedText) {
  const files = [];
  const objectRe = /(\d+)\s+(\d+)\s+obj\b([\s\S]*?)endobj/g;
  let m;
  while ((m = objectRe.exec(maskedText)) !== null) {
    const body = m[3];
    if (!/\/Type\s*\/Filespec(?![A-Za-z0-9])/.test(body) && !/\/EF(?![A-Za-z0-9])\s*<</.test(body)) continue;
    const uf = resolveString(maskedText, dictValue(body, 'UF'));
    const f = resolveString(maskedText, dictValue(body, 'F'));
    const desc = resolveString(maskedText, dictValue(body, 'Desc'));
    files.push({
      name: typeof uf === 'string' && uf ? uf : (typeof f === 'string' && f ? f : null),
      description: typeof desc === 'string' && desc ? desc : null,
    });
  }
  const nameTree = /\/EmbeddedFiles(?![A-Za-z0-9])/.test(maskedText);
  const efStreams = countMatches(maskedText, /\/Type\s*\/EmbeddedFile(?![A-Za-z0-9])/g);
  return {
    present: nameTree || files.length > 0 || efStreams > 0,
    nameTree,
    count: Math.max(files.length, efStreams),
    files,
  };
}

function detectAnnotations(maskedText) {
  const bySubtype = {};
  let count = 0;
  let comments = 0;
  const subtypeRe = /\/Subtype\s*\/([A-Za-z0-9]+)/g;
  let m;
  while ((m = subtypeRe.exec(maskedText)) !== null) {
    const subtype = m[1];
    if (!ANNOTATION_SUBTYPES.includes(subtype)) continue;
    // /Subtype /Widget etc. only count in an annotation context is hard
    // to prove in a subset parser; annotation subtypes are distinctive
    // enough that we count them and say so in the limits.
    bySubtype[subtype] = (bySubtype[subtype] || 0) + 1;
    count += 1;
    if (COMMENT_SUBTYPES.has(subtype)) comments += 1;
  }
  const annotsArrays = countMatches(maskedText, /\/Annots(?![A-Za-z0-9])/g);
  return {
    present: count > 0 || annotsArrays > 0,
    count,
    comments,
    bySubtype,
    pagesWithAnnots: annotsArrays,
  };
}

function detectHiddenText(streams) {
  let count = 0;
  const snippets = [];
  for (const stream of streams) {
    if (stream.isMetadata || stream.isEmbeddedFile) continue;
    const body = stream.text;
    if (!body.includes('Tr')) continue;
    // Render mode 3 = invisible text:  "3 Tr"
    const re = /(?<![0-9.])3(?:\.0+)?\s+Tr(?![A-Za-z0-9])/g;
    let m;
    while ((m = re.exec(body)) !== null) {
      count += 1;
      if (snippets.length < 5) {
        // First literal string shown after the mode is set, if any.
        const after = body.slice(m.index, m.index + 512);
        const open = after.indexOf('(');
        if (open !== -1 && /\b(?:Tj|TJ|'|")\b/.test(after.slice(open))) {
          const parsed = parseLiteralString(after, open);
          if (parsed.value.trim() !== '') snippets.push(cleanSnippet(parsed.value));
        }
      }
    }
  }
  return { present: count > 0, count, snippets };
}

function detectEncryption(maskedText) {
  let dictText = null;
  const refs = [...maskedText.matchAll(/\/Encrypt(?![A-Za-z0-9])\s+(\d+)\s+(\d+)\s+R\b/g)];
  if (refs.length > 0) {
    const last = refs[refs.length - 1];
    dictText = findObject(maskedText, Number(last[1]), Number(last[2]));
  }
  if (dictText === null) {
    const direct = /\/Encrypt(?![A-Za-z0-9])\s*<</.exec(maskedText);
    if (direct) dictText = maskedText.slice(direct.index, direct.index + 2048);
  }
  if (dictText === null && !/\/Encrypt(?![A-Za-z0-9])/.test(maskedText)) {
    return { encrypted: false, filter: null, version: null, revision: null, permissions: null };
  }
  const filter = dictText ? dictValue(dictText, 'Filter') : undefined;
  const version = dictText ? dictValue(dictText, 'V') : undefined;
  const revision = dictText ? dictValue(dictText, 'R') : undefined;
  const permissions = dictText ? dictValue(dictText, 'P') : undefined;
  return {
    encrypted: true,
    filter: typeof filter === 'string' ? filter : null,
    version: typeof version === 'number' ? version : null,
    revision: typeof revision === 'number' ? revision : null,
    permissions: typeof permissions === 'number' ? permissions : null,
  };
}

/* ------------------------------------------------------------------ */
/* Scoring                                                             */
/* ------------------------------------------------------------------ */

/**
 * Deductions (documented in README, capped per category):
 *   Info metadata   3 per non-empty field, cap 15
 *   XMP metadata    10 if present (+2 if it carries an ID/date, cap 12)
 *   JavaScript      25 if present
 *   OpenAction      10, additional actions (AA) 5, Launch 15 (cap 20 extra)
 *   Embedded files  20
 *   Annotations     5 + 1 per annotation, cap 12 (comments at least 8)
 *   Hidden text     20
 *   Encryption      0 — it protects content, but inspection is partial,
 *                   so the report flags inspectionComplete=false instead.
 */
function scoreAndFindings(parts, redact) {
  const findings = [];
  let score = 100;
  const add = (finding, deduction) => {
    findings.push(finding);
    score -= deduction;
  };
  const show = (v) => (redact ? redactValue(v) : cleanSnippet(v));

  const infoEntries = Object.entries(parts.metadata.info);
  if (infoEntries.length > 0) {
    add({
      id: 'metadata-info',
      category: 'metadata',
      severity: infoEntries.some(([k]) => k === 'Author' || k === 'Creator') ? 'medium' : 'low',
      title: `Document Info metadata present (${infoEntries.length} field${infoEntries.length === 1 ? '' : 's'})`,
      detail: infoEntries.map(([k, v]) => `${k}: ${show(v)}`).join('; '),
    }, Math.min(15, infoEntries.length * 3));
  }

  if (parts.metadata.xmp.present) {
    const xmpEntries = Object.entries(parts.metadata.xmp.fields);
    const hasIdOrDate = xmpEntries.some(([k]) => /Id$|Date$/.test(k));
    add({
      id: 'metadata-xmp',
      category: 'metadata',
      severity: 'medium',
      title: 'XMP metadata packet present',
      detail: xmpEntries.length > 0
        ? xmpEntries.map(([k, v]) => `${k}: ${show(v)}`).join('; ')
        : 'An XMP packet exists but no common fields could be read.',
    }, hasIdOrDate ? 12 : 10);
  }

  if (parts.javascript.present) {
    add({
      id: 'javascript',
      category: 'javascript',
      severity: 'high',
      title: 'JavaScript present',
      detail: `${parts.javascript.actionCount} JavaScript action(s)`
        + `${parts.javascript.nameTree ? ', document-level script name tree' : ''}. `
        + 'Scripts can run in some readers and may phone home or alter the document.',
    }, 25);
  }
  const actionDeductions = [];
  if (parts.javascript.openAction) actionDeductions.push(['open-action', 'OpenAction runs on document open', 10]);
  if (parts.javascript.additionalActions) actionDeductions.push(['additional-actions', 'Additional actions (/AA) present', 5]);
  if (parts.javascript.launch) actionDeductions.push(['launch-action', 'Launch action present (can start another application/file)', 15]);
  if (parts.javascript.submitForm) actionDeductions.push(['submit-form', 'SubmitForm action present (can send form data)', 10]);
  let actionTotal = 0;
  for (const [id, title, deduction] of actionDeductions) {
    const applied = Math.min(deduction, Math.max(0, 20 - actionTotal));
    actionTotal += applied;
    add({
      id, category: 'javascript',
      severity: id === 'launch-action' ? 'high' : 'medium',
      title, detail: 'Automatic actions deserve review before sharing this file.',
    }, applied);
  }

  if (parts.embeddedFiles.present) {
    const names = parts.embeddedFiles.files.map((f) => f.name).filter(Boolean);
    add({
      id: 'embedded-files',
      category: 'embedded-files',
      severity: 'high',
      title: `Embedded file attachment(s) present (${parts.embeddedFiles.count})`,
      detail: names.length > 0
        ? `Attachment name(s): ${names.map(show).join(', ')}`
        : 'An embedded-files name tree or file stream exists; names could not be read.',
    }, 20);
  }

  if (parts.annotations.present) {
    const breakdown = Object.entries(parts.annotations.bySubtype)
      .map(([k, v]) => `${k}×${v}`).join(', ');
    add({
      id: 'annotations',
      category: 'annotations',
      severity: parts.annotations.comments > 0 ? 'medium' : 'low',
      title: `Annotations present (${parts.annotations.count}, ${parts.annotations.comments} comment/markup)`,
      detail: breakdown || 'Pages reference /Annots but annotation subtypes could not be read.',
    }, Math.min(12, Math.max(parts.annotations.comments > 0 ? 8 : 5, 5 + parts.annotations.count)));
  }

  if (parts.hiddenText.present) {
    add({
      id: 'hidden-text',
      category: 'hidden-text',
      severity: 'high',
      title: `Hidden text (render mode 3) found (${parts.hiddenText.count} occurrence(s))`,
      detail: parts.hiddenText.snippets.length > 0
        ? `Invisible text sample: ${parts.hiddenText.snippets.map(show).join(' | ')}`
        : 'Invisible text is set in a content stream; no readable sample was extracted.',
    }, 20);
  }

  if (parts.encryption.encrypted) {
    findings.push({
      id: 'encryption',
      category: 'encryption',
      severity: 'info',
      title: 'Document is encrypted',
      detail: `Filter ${parts.encryption.filter || 'unknown'}, V=${parts.encryption.version ?? '?'}, `
        + `R=${parts.encryption.revision ?? '?'}. Encryption protects content, but this checker `
        + 'does not decrypt, so the inspection is partial and the score may be optimistic.',
    });
  }

  if (parts.acroForm) {
    findings.push({
      id: 'acroform',
      category: 'forms',
      severity: 'low',
      title: 'Interactive form (AcroForm) present',
      detail: 'Form fields may hold filled-in values. Field values are not extracted by this checker.',
    });
    score -= 5;
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const risk = score < 40 ? 'critical'
    : findings.some((f) => f.severity === 'high') ? 'high'
      : findings.some((f) => f.severity === 'medium') ? 'medium' : 'low';

  return { score, grade, risk, findings };
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Check PDF bytes for privacy-relevant features.
 *
 * @param {Buffer|Uint8Array|ArrayBuffer|string} input PDF bytes
 *   (a string is interpreted as latin1, one byte per character).
 * @param {{ redact?: boolean }} [options] redact metadata values,
 *   attachment names, and hidden-text samples in the report.
 * @returns {object} scored report (see README for the shape)
 * @throws {TypeError} on an unsupported input type
 * @throws {Error} with code 'INVALID_PDF' when no %PDF- header is found
 */
function checkPdf(input, options = {}) {
  const redact = Boolean(options.redact);
  const buffer = toBuffer(input);
  if (buffer.length === 0) {
    const err = new Error('checkPdf: empty input');
    err.code = 'INVALID_PDF';
    throw err;
  }

  const text = buffer.toString('latin1');
  const headerAt = text.slice(0, 1024).indexOf('%PDF-');
  if (headerAt === -1) {
    const err = new Error('checkPdf: no %PDF- header in the first 1024 bytes');
    err.code = 'INVALID_PDF';
    throw err;
  }
  const versionMatch = /%PDF-(\d+\.\d+)/.exec(text.slice(headerAt, headerAt + 32));

  const { streams, maskedText } = extractStreams(buffer, text);

  const info = detectInfo(maskedText);
  const xmp = detectXmp(streams, maskedText);
  const javascript = detectJavaScript(maskedText);
  const embeddedFiles = detectEmbeddedFiles(maskedText);
  const annotations = detectAnnotations(maskedText);
  const hiddenText = detectHiddenText(streams);
  const encryption = detectEncryption(maskedText);
  const acroForm = /\/AcroForm(?![A-Za-z0-9])/.test(maskedText);
  const pageCount = countMatches(maskedText, /\/Type\s*\/Page(?![A-Za-z0-9])/g);

  const parts = {
    metadata: { info, xmp },
    javascript,
    embeddedFiles,
    annotations,
    hiddenText,
    encryption,
    acroForm,
  };
  const { score, grade, risk, findings } = scoreAndFindings(parts, redact);

  const maybeRedact = (v) => (redact && v ? redactValue(v) : v);

  return {
    tool: 'pdf-clean-check',
    version: VERSION,
    isPdf: true,
    pdfVersion: versionMatch ? versionMatch[1] : null,
    fileSize: buffer.length,
    pageCount,
    hasEofMarker: text.includes('%%EOF'),
    encrypted: encryption.encrypted,
    encryption,
    inspectionComplete: !encryption.encrypted,
    score,
    grade,
    risk,
    summary: {
      metadataFields: Object.keys(info).length,
      hasXmp: xmp.present,
      javascript: javascript.present,
      openAction: javascript.openAction,
      embeddedFiles: embeddedFiles.count,
      annotations: annotations.count,
      comments: annotations.comments,
      hiddenTextOccurrences: hiddenText.count,
    },
    findings,
    metadata: {
      info: Object.fromEntries(Object.entries(info).map(([k, v]) => [k, maybeRedact(v)])),
      xmp: {
        present: xmp.present,
        fields: Object.fromEntries(Object.entries(xmp.fields).map(([k, v]) => [k, maybeRedact(v)])),
      },
    },
    javascript,
    embeddedFiles: {
      ...embeddedFiles,
      files: embeddedFiles.files.map((f) => ({
        name: maybeRedact(f.name),
        description: maybeRedact(f.description),
      })),
    },
    annotations,
    hiddenText: {
      ...hiddenText,
      snippets: hiddenText.snippets.map((s) => maybeRedact(s)),
    },
    acroForm,
  };
}

/** Render a report from checkPdf() as plain text. */
function formatTextReport(report, options = {}) {
  const name = options.fileName ? ` — ${options.fileName}` : '';
  const lines = [];
  lines.push(`pdf-clean-check${name}`);
  lines.push(`PDF ${report.pdfVersion || '?'} · ${report.fileSize} bytes · `
    + `${report.pageCount} page object(s) · encrypted: ${report.encrypted ? 'yes' : 'no'}`);
  lines.push(`Score: ${report.score}/100 (grade ${report.grade}, risk ${report.risk})`
    + `${report.inspectionComplete ? '' : ' — inspection partial (encrypted)'}`);
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('No privacy findings detected by the checks in this tool.');
    lines.push('That is not a guarantee the file is clean — see the limits in the README.');
  } else {
    for (const finding of report.findings) {
      lines.push(`[${finding.severity.toUpperCase()}] ${finding.title}`);
      if (finding.detail) lines.push(`  ${finding.detail}`);
    }
  }
  return lines.join('\n');
}

module.exports = { checkPdf, formatTextReport, VERSION };
