# Security

Understand the trust boundaries, resource bounds, filename sanitisation, and application responsibilities when parsing untrusted email messages.

Email messages received from external senders, SMTP gateways, or inbound webhooks are completely untrusted input. For vulnerability reports and supported versions, see [SECURITY.md](../SECURITY.md); for the full design threat model, see [design/threat-model.md](../design/threat-model.md).

## What this package enforces

- **Memory safety:** Every crate enforces `#![forbid(unsafe_code)]` and denies `clippy::unwrap_used` and `clippy::expect_used` in library code.
- **Bounded parsing:** `ParserLimits` enforces configurable caps on raw input size (`64 MiB`), multipart nesting depth (`64`), part count (`1000`), per-part header count (`1000`) and header size (`1 MiB`), message-wide header count (`50_000`), header size (`8 MiB`), comment nesting depth (`32`), and header token budgets (`20_000` per header, `250_000` per message).
- **Bounded decoding and charset conversion:** Base64, quoted-printable, UUEncode, and charset decoders enforce `max_decoded_part_bytes` (`32 MiB`) incrementally while decoding, preventing expansion bombs from exhausting memory. `MailMimeService::store_attachments` also enforces `max_total_decoded_bytes` (`64 MiB`) cumulatively across attachments.
- **Attachment filename sanitisation:** `Part::filename()` removes NUL and ASCII control characters (`0x00..=0x1F`, `0x7F`), splits on both `/` and `\` to keep only the final basename segment, and rejects `.`, `..`, and empty values. `MailMimeService` validates every caller-supplied storage directory and file path against traversal and control characters before calling Laravel storage APIs.
- **No external reference fetching:** The parser never performs DNS lookups, HTTP requests, or filesystem reads for `message/external-body`, `Content-Location`, `cid:`, or URLs embedded in HTML bodies.
- **Header injection protection:** Header mutation APIs (`set_raw_header`, `add_raw_header`, `add_attachment_part`, `set_as_multipart_signed`) validate RFC 5322 header names, reject bare CR/LF and NUL bytes, and generate collision-checked CSPRNG multipart boundaries.

## What your application must still do

- **Sanitize HTML before rendering:** `message.html_content(0)` returns the raw HTML sent by the email author. Sanitize it and apply a strict Content-Security-Policy before displaying it in a browser.
- **Scan attachments for malware:** Decode and scan attachments before exposing them to users (for example with [laravel-rust-clamav](https://oss.bowerbird.si/clamav/)).
- **Verify cryptographic signatures:** `signed_message_string()` and `signature_part()` expose the canonical signed bytes and signature payload, but cryptographic verification of PGP or S/MIME signatures remains your application's responsibility.
- **Apply ingress rate limits and reverse-proxy body limits:** Enforce body size limits and rate limiting at your HTTP server or ingress layer in addition to `MAIL_MIME_MAX_INPUT_BYTES`.

## Fuzzing

Three `libFuzzer` targets with committed seed corpora live under `fuzz/`:

- `parse_message`: exercises full message parsing, header access, body decoding, attachment extraction, and re-serialization under tight limits.
- `parse_headers`: exercises all seven header kinds (`Generic`, `Subject`, `Address`, `Date`, `Id`, `Parameter`, `Received`) including RFC 2047 and RFC 2231.
- `decode_content`: exercises bounded base64, quoted-printable, UUEncode, and multi-charset decoders.
