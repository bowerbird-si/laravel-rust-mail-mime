# Troubleshooting

Diagnose and resolve common parsing, decoding, configuration, and Laravel storage errors when handling real-world emails.

## `MailMimeError::InputTooLarge` or `AdapterError::PayloadTooLarge`

- **Symptom:** Parsing a raw email from a request body, reader, or storage disk fails with `InputTooLarge { limit }` or `PayloadTooLarge { limit }`.
- **Cause:** The incoming email exceeded `ParserLimits::max_input_bytes` / `MailMimeConfig::max_input_bytes` (default `64 MiB`).
- **Fix:** Raise `MAIL_MIME_MAX_INPUT_BYTES` or `ParserLimits::with_max_input_bytes(...)` if your workload legitimately accepts larger messages, or return HTTP `413 Payload Too Large` to the caller.

## `MailMimeError::DecodedSizeExceeded`

- **Symptom:** Calling `part.binary_content()`, `part.content()`, `message.text_content(0)`, or `service.store_attachments(...)` returns `DecodedSizeExceeded { limit }`.
- **Cause:** Transfer-encoding decoding (base64, quoted-printable, uuencode), charset conversion expansion (such as single-byte encodings expanding into multi-byte UTF-8), or cumulative attachment sizes exceeded `max_decoded_part_bytes` (`32 MiB`) or `max_total_decoded_bytes` (`64 MiB`).
- **Fix:** Raise `MAIL_MIME_MAX_DECODED_PART_BYTES` / `MAIL_MIME_MAX_TOTAL_DECODED_BYTES` only if expected payloads are larger; otherwise treat the message as oversized or hostile.

## Garbled non-ASCII characters in plain text parts

- **Symptom:** Accented characters in `text/plain` or `text/html` parts appear as mojibake (`Ã©` instead of `é`).
- **Cause:** The sender omitted a `charset` parameter on `Content-Type` while sending UTF-8 bytes. Per RFC 2045 (and `zbateson/mail-mime-parser`), `fallback_charset` defaults to `ISO-8859-1`.
- **Fix:** Set `MAIL_MIME_FALLBACK_CHARSET=UTF-8` or `ParserConfig::new().with_fallback_charset("UTF-8")`, or override a single mislabelled part with `part.set_charset_override("UTF-8", false)`.

## `MailMimeError::UnsupportedCharset`

- **Symptom:** Reading part content fails with `UnsupportedCharset { charset }`.
- **Cause:** `throw_on_unsupported_charset` is enabled and the part declares an unrecognized charset label.
- **Fix:** Leave `throw_on_unsupported_charset` at its default `false` to decode unknown labels as lossy UTF-8, read raw decoded bytes with `part.binary_content()`, or override the charset on the part with `part.set_charset_override(...)`.

## `Part::filename()` returns `None` even though a header parameter exists

- **Symptom:** An attachment has a `Content-Disposition` `filename` parameter, yet `part.filename()` returns `None`.
- **Cause:** The raw filename consisted solely of control characters, path separators, `.`, or `..`, so filename sanitisation rejected it.
- **Fix:** Use a safe generated fallback name (which `MailMimeService::store_attachments` does automatically as `attachment-N.bin`), or inspect `part.raw_filename()` strictly for logging or diagnostics without passing it to any filesystem path.

## `MailMimeError::InvalidHeaderName` or `InvalidHeaderValue`

- **Symptom:** `set_raw_header` or `add_raw_header` fails when editing a message.
- **Cause:** The header name contained whitespace, `:`, or non-ASCII bytes, or the value contained NUL or a bare `\r`/`\n` not followed by space or tab folding.
- **Fix:** Strip CR/LF from untrusted header inputs before calling `set_raw_header`, or use valid RFC 5322 folding (`\r\n `).

## `AdapterError::InvalidStoragePath`

- **Symptom:** `parse_stored_file`, `store_part`, or `store_attachments` rejects the supplied storage path or directory prefix.
- **Cause:** The path contained a leading `/`, a backslash `\`, a `.` or `..` segment, or ASCII control characters.
- **Fix:** Pass a clean relative disk key such as `"inbound/2026/msg-1.eml"` or `"attachments/msg-1"`.
