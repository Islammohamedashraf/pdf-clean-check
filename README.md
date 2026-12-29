# pdf-clean-check

**Zero-dependency, offline PDF privacy checker** for Node.js ≥ 18.
Before you share a PDF, see what it quietly carries with it: author
metadata, XMP packets, JavaScript that runs on open, embedded file
attachments, reviewer comments, invisible text — and whether it is
encrypted. You get a scored report (0–100) as text or JSON.

Nothing is uploaded, nothing is modified, and there are no dependencies
to audit: the parser is a small, readable subset implementation in
[`src/index.js`](src/index.js) using only `node:zlib` to inflate
FlateDecode streams.

> This is a **checker, not a cleaner**. It tells you what it found; it
> does not remove anything. And a clean score is **not a guarantee**
> the file is safe — read [Limits](#limits--honest-scope) below.

## What it detects

| Check | What is reported |
| --- | --- |
| Document Info metadata | `Title`, `Author`, `Subject`, `Keywords`, `Creator`, `Producer`, `CreationDate`, `ModDate`, `Trapped` (literal, hex, and UTF-16BE strings) |
| XMP metadata | Presence of the `/Metadata` packet plus common fields (`dc:title`, `dc:creator`, `pdf:Producer`, `xmp:CreatorTool`, dates, document/instance IDs) |
| JavaScript / actions | `/S /JavaScript` actions, document-level script name tree, `/OpenAction`, additional actions (`/AA`), `Launch`, `SubmitForm` |
| Embedded files | `/EmbeddedFiles` name tree, `/Filespec` objects, attachment names and descriptions, embedded-file streams |
| Annotations / comments | Count by subtype (`Text`, `FreeText`, `Highlight`, `Link`, `Widget`, …) and how many are comment/markup |
| Hidden text | Text render mode 3 (`3 Tr`, invisible text) in plain and FlateDecode content streams, with a short sample |
| Encryption | `/Encrypt` flag plus standard-handler `Filter`, `V`, `R`, `P`; inspection is flagged partial |
| Forms | `/AcroForm` presence (field values are not extracted) |

Words that merely appear inside page content (for example the text
“/JavaScript” printed on a page) do **not** trigger dictionary checks:
stream payloads are masked out before structural searches.

## Install

```sh
npm install pdf-clean-check        # library + CLI
# or run from a checkout, no install needed (zero dependencies):
node bin/pdf-clean-check.js --help
```

## CLI usage

```sh
pdf-clean-check report.pdf
pdf-clean-check --json report.pdf
pdf-clean-check --redact report.pdf          # hide values, keep structure
pdf-clean-check --fail-below 80 *.pdf        # CI gate: exit 1 if score < 80
pdf-clean-check --fail-on high report.pdf    # CI gate on finding severity
cat report.pdf | pdf-clean-check --json -    # stdin
```

Example output:

```text
pdf-clean-check — report.pdf
PDF 1.7 · 48213 bytes · 3 page object(s) · encrypted: no
Score: 52/100 (grade D, risk high)

[MEDIUM] Document Info metadata present (3 fields)
  Title: Draft Report; Author: Jane Doe; Producer: Acme PDF 2.0
[HIGH] JavaScript present
  1 JavaScript action(s). Scripts can run in some readers and may phone home or alter the document.
[MEDIUM] OpenAction runs on document open
  Automatic actions deserve review before sharing this file.
```

Exit codes: `0` checked (thresholds passed), `1` a `--fail-*` threshold
was not met, `2` usage error / unreadable file / not a PDF.

## Library usage

```js
const fs = require('node:fs');
const { checkPdf, formatTextReport } = require('pdf-clean-check');

const report = checkPdf(fs.readFileSync('report.pdf'));
console.log(report.score, report.grade, report.risk);
console.log(report.findings);            // [{ id, category, severity, title, detail }]
console.log(formatTextReport(report));   // human-readable text

// Safe to paste into an issue or log: values replaced by lengths.
const redacted = checkPdf(fs.readFileSync('report.pdf'), { redact: true });
```

`checkPdf` accepts a `Buffer`, `Uint8Array`, `ArrayBuffer`, or a latin1
string. It throws an `Error` with `code === 'INVALID_PDF'` when no
`%PDF-` header is found in the first 1024 bytes.

Report shape (abridged):

```jsonc
{
  "tool": "pdf-clean-check", "version": "0.1.0",
  "isPdf": true, "pdfVersion": "1.7", "fileSize": 48213, "pageCount": 3,
  "encrypted": false, "inspectionComplete": true,
  "score": 52, "grade": "D", "risk": "high",
  "summary": { "metadataFields": 3, "hasXmp": false, "javascript": true,
               "openAction": true, "embeddedFiles": 0, "annotations": 0,
               "comments": 0, "hiddenTextOccurrences": 0 },
  "findings": [ /* … */ ],
  "metadata": { "info": { "Author": "Jane Doe" }, "xmp": { "present": false, "fields": {} } },
  "javascript": { "present": true, "openAction": true, "…": "…" },
  "embeddedFiles": { "present": false, "count": 0, "files": [] },
  "annotations": { "present": false, "count": 0, "comments": 0, "bySubtype": {} },
  "hiddenText": { "present": false, "count": 0, "snippets": [] },
  "encryption": { "encrypted": false, "filter": null, "version": null, "revision": null, "permissions": null }
}
```

## Scoring

Start at 100, deduct per category (capped), floor at 0.
Grades: **A** ≥ 90, **B** ≥ 75, **C** ≥ 60, **D** ≥ 40, **F** < 40.
Risk is `critical` below 40, else `high`/`medium`/`low` from the most
severe finding.

| Finding | Deduction |
| --- | --- |
| Info metadata | 3 per non-empty field, cap 15 |
| XMP packet | 10 (12 if it carries an ID or date) |
| JavaScript | 25 |
| OpenAction / AA / Launch / SubmitForm | 10 / 5 / 15 / 10, cap 20 combined |
| Embedded files | 20 |
| Annotations | 5 + 1 each, cap 12 (at least 8 if comments present) |
| Hidden text (render mode 3) | 20 |
| AcroForm | 5 |
| Encryption | 0 — it protects content; instead `inspectionComplete` becomes `false` |

The score is a triage signal, not a safety proof. A title alone is
usually harmless; JavaScript plus an attachment is not.

## Limits — honest scope

This tool parses a **subset** of PDF. Know what it cannot see:

- **No decryption.** Encrypted files are flagged and their handler
  fields reported, but encrypted strings/streams are not decrypted, so
  other checks may under-report. The score can be optimistic.
- **No object streams / xref streams decoding.** Dictionaries packed
  into compressed object streams (common in files from modern
  producers, PDF 1.5+) are not unpacked, so metadata, actions, or
  annotations stored only there can be missed. Plain and
  FlateDecode *content* streams are read.
- **Hidden text = render mode 3 only.** White-on-white text, text
  outside the page box, clipped text, tiny fonts, optional-content
  (layer) hiding, and text drawn then covered are **not** detected.
  Samples are best-effort literal strings; encoded glyphs (custom
  encodings, `TJ` arrays, hex strings) may yield no readable sample.
- **No rendering, no redaction check.** The tool never renders pages,
  so it cannot tell whether a black box truly removed the text under
  it, or whether an image contains sensitive content. Image metadata
  (EXIF inside embedded images) is not inspected.
- **Annotation contents are counted, not read.** Comment text, author
  names on annotations, and form-field values are not extracted.
- **PDFDocEncoding** is approximated as latin1 outside UTF-16BE/LE, so
  a few accented characters in metadata may display incorrectly.
- **Incremental updates:** the last trailer `/Info` and `/Encrypt`
  win, but content superseded by an incremental update may still be
  present in the file bytes and can be flagged (or missed).
- Malformed or deliberately obfuscated files can evade a subset
  parser. For high-stakes sharing, cross-check with a full tool
  (e.g. `qpdf --check`, `pdfinfo`, `exiftool`) and consider
  re-distilling the document.

## Development

```sh
npm test          # node:test suite; fixtures are synthetic PDFs built in code
npm run example   # generate a synthetic PDF and check it
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Tests never use real documents.

## License

[MIT](LICENSE) © 2026 Islam Shaaban.

---

# pdf-clean-check — بالعربية

**أداة فحص خصوصية لملفات PDF تعمل دون اتصال وبدون أي تبعيات** (Node.js ‏≥ 18).
قبل مشاركة ملف PDF، اعرف ما يحمله بهدوء: بيانات المؤلف الوصفية، وحزمة XMP،
وجافاسكربت يعمل عند الفتح، والملفات المرفقة المضمّنة، وتعليقات المراجعين،
والنص المخفي — وما إذا كان الملف مشفّرًا. تحصل على تقرير مُقيَّم من 0 إلى 100
بصيغة نصية أو JSON.

لا يُرفع أي شيء إلى الإنترنت، ولا يُعدَّل الملف، ولا توجد تبعيات تحتاج إلى
مراجعة: المحلّل تنفيذ جزئي صغير وواضح في `src/index.js` يستخدم `node:zlib`
فقط لفكّ ضغط التدفقات (FlateDecode).

> هذه أداة **فحص وليست تنظيفًا**: تخبرك بما وجدته ولا تحذف شيئًا. والنتيجة
> النظيفة **ليست ضمانًا** أن الملف آمن — اقرأ قسم الحدود أدناه.

## ما الذي تكشفه؟

- **بيانات Info الوصفية:** العنوان، المؤلف، الموضوع، الكلمات المفتاحية،
  المنشئ، المنتج، تاريخا الإنشاء والتعديل (بما فيها النصوص UTF-16BE).
- **بيانات XMP:** وجود الحزمة وحقول شائعة مثل العنوان والمؤلف والمنتج
  وتواريخ ومعرّفات المستند.
- **جافاسكربت والإجراءات:** إجراءات JavaScript، وسكربتات على مستوى
  المستند، و`OpenAction` الذي يعمل عند الفتح، وإجراءات إضافية `/AA`،
  و`Launch` و`SubmitForm`.
- **الملفات المضمّنة:** شجرة `EmbeddedFiles` وأسماء المرفقات وأوصافها.
- **التعليقات والشروح:** العدّ حسب النوع الفرعي وعدد التعليقات/العلامات.
- **النص المخفي:** وضع العرض 3 (`3 Tr`، نص غير مرئي) في تدفقات المحتوى
  العادية والمضغوطة، مع عيّنة قصيرة.
- **التشفير:** وجود `/Encrypt` وحقول المعالج القياسي، مع تنبيه أن الفحص جزئي.
- **النماذج التفاعلية:** وجود `AcroForm` دون استخراج قيم الحقول.

الكلمات التي تظهر داخل محتوى الصفحة نفسه (مثل كلمة «/JavaScript» مطبوعة
على الصفحة) لا تُطلق التنبيهات؛ إذ تُخفى حمولات التدفقات قبل البحث البنيوي.

## الاستخدام

```sh
npm install pdf-clean-check
pdf-clean-check report.pdf
pdf-clean-check --json report.pdf
pdf-clean-check --redact report.pdf        # إخفاء القيم مع بقاء البنية
pdf-clean-check --fail-below 80 *.pdf      # بوابة CI: خروج 1 إن قلّت الدرجة عن 80
cat report.pdf | pdf-clean-check --json -  # من الإدخال القياسي
```

كمكتبة:

```js
const fs = require('node:fs');
const { checkPdf, formatTextReport } = require('pdf-clean-check');

const report = checkPdf(fs.readFileSync('report.pdf'));
console.log(report.score, report.grade, report.risk);
console.log(formatTextReport(report));
```

رموز الخروج: `0` تم الفحص، `1` لم تتحقق عتبة `--fail-*`،
`2` خطأ استخدام أو ملف غير قابل للقراءة أو ليس PDF.

## التقييم

تبدأ الدرجة من 100 وتُخصم نقاط لكل فئة (بحد أقصى لكل فئة):
بيانات Info ‏3 لكل حقل (حتى 15)، XMP ‏10–12، جافاسكربت 25،
إجراءات الفتح/الإضافية/التشغيل/الإرسال حتى 20 مجتمعة،
ملفات مضمّنة 20، تعليقات حتى 12، نص مخفي 20، نموذج تفاعلي 5.
التشفير لا يُخصم منه شيء لأنه يحمي المحتوى، لكن يصبح الفحص جزئيًا.
الدرجات: A من 90، B من 75، C من 60، D من 40، F دون ذلك.
الدرجة إشارة فرز أولي وليست إثبات أمان.

## الحدود — نطاق صادق

- **لا فكّ تشفير:** الملفات المشفّرة تُعلَّم ويُبلَّغ عن حقولها، لكن لا
  تُفكّ سلاسلها وتدفقاتها، فقد تُنقص الفحوص الأخرى من شأنها.
- **لا فكّ لتدفقات الكائنات (object streams) أو xref streams:**
  القواميس المضغوطة فيها (شائعة في ملفات المنتجين الحديثين) قد تخفي
  بيانات وصفية أو إجراءات أو تعليقات لا تراها الأداة. تدفقات المحتوى
  العادية والمضغوطة بـ FlateDecode تُقرأ.
- **النص المخفي هو وضع العرض 3 فقط:** النص الأبيض على أبيض، أو خارج
  حدود الصفحة، أو المقصوص، أو الصغير جدًا، أو المخفي بالطبقات، أو
  المغطّى لاحقًا — كلها غير مكشوفة. العيّنات النصية تقريبية.
- **لا عرض للصفحات ولا فحص تنقيح:** لا تستطيع الأداة الحكم إن كان
  المربع الأسود قد أزال النص تحته فعلًا، ولا تفحص محتوى الصور أو
  بيانات EXIF داخلها.
- **التعليقات تُعدّ ولا تُقرأ:** نص التعليق واسم صاحبه وقيم حقول
  النماذج لا تُستخرج.
- ترميز PDFDocEncoding يُقرَّب بـ latin1 خارج UTF-16، فقد تظهر بعض
  الحروف المُشكَّلة في البيانات الوصفية بشكل غير دقيق.
- الملفات المشوّهة أو المموّهة عمدًا قد تفلت من محلّل جزئي. عند
  المشاركة عالية الحساسية، قارن بأداة كاملة مثل `qpdf` أو
  `pdfinfo` أو `exiftool`، وفكّر في إعادة توليد المستند.

## التطوير والترخيص

```sh
npm test          # اختبارات node:test بملفات PDF اصطناعية تُبنى في الكود
npm run example
```

الترخيص [MIT](LICENSE) © 2026 Islam Shaaban (إسلام شعبان).
