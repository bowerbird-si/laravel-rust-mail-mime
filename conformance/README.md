# PHP conformance fixtures

This directory holds the PHP oracle for `zbateson/mail-mime-parser` 4.0.9 (`conformance/php/`), the synthetic test cases (`conformance/cases/`), and the generated JSON fixtures (`conformance/fixtures/`).

## Fixture count rule

`[fixtures].count` in `parity.toml` equals the total number of case entries across `conformance/fixtures/headers.json`, `conformance/fixtures/messages.json`, and `conformance/fixtures/editing.json` (also recorded in `conformance/fixtures/manifest.json` as `total_cases`).

## Regeneration

```sh
scripts/kit parity regenerate
scripts/kit parity check
```

All inputs are synthetic (`example.com`, `example.test`, placeholder names). Non-UTF-8 test inputs are encoded as `raw_base64` so raw byte sequences stay lossless in JSON.
