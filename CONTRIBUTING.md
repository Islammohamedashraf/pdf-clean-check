# Contributing

Thanks for helping make PDF sharing a little less leaky.

## Ground rules

- **Zero dependencies.** The library and CLI use only the Node.js standard
  library (`node:zlib`, `node:fs`). Please do not add runtime or dev
  dependencies; tests use the built-in `node:test` runner.
- **Offline and read-only.** The tool must never upload anything, open a
  network connection, or modify the file it checks.
- **Honest limits.** If a change detects something new, say in the README
  what it still cannot see. A checker that overclaims is worse than one
  that admits a gap.
- **Synthetic fixtures.** Tests generate their PDFs in code
  (`test/fixtures.js`). Do not commit binary PDFs, and never commit a
  real document that contains someone's metadata.

## Running tests

```sh
npm test          # node --test test/
npm run example   # synthetic demo
```

Node 18 or newer is required.

## Adding a check

1. Add a detector in `src/index.js` and wire it into the report shape
   and the scoring table (document the deduction in the README).
2. Add at least one positive and, where false positives are plausible,
   one negative test with a synthetic fixture.
3. Update the README (English and Arabic sections) and this file if the
   workflow changes.

## Reporting a false positive / false negative

Open an issue with the output of `pdf-clean-check --json --redact file.pdf`
(redacted, so no metadata values leak) plus which producer created the
file, if you know it. Please do not attach the original PDF unless it is
already public.
