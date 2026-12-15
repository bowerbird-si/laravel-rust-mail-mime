# Security

Understand the trust boundaries, resource bounds, filename sanitisation, and application responsibilities when parsing untrusted email messages.

Email messages received from external senders, SMTP gateways, or inbound webhooks are completely untrusted input. For vulnerability reports and supported versions, see [SECURITY.md](../SECURITY.md); for the full design threat model, see [design/threat-model.md](../design/threat-model.md).

## What this package enforces

- **Memory safety:** Every crate enforces `#![forbid(unsafe_code)]` and denies `clippy::unwrap_used` and `clippy::expect_used` in library code.
- **Bounded parsing with shared backing memory:** Raw messages are held in a single shared `Arc<[u8]>` backing buffer with zero-copy byte ranges per part so nested multiparts never duplicate ancestor subtrees. Single-lookahead boundary scanning stops immediately at `max_part_count` (`1000`). `ParserLimits` also bounds raw input size (`64 MiB`), multipart nesting depth (`64`), per-part header count (`1000`) and header size (`1 MiB`), message-wide header count (`50_000`) and size (`8 MiB`), comment nesting depth (`32`, emitting a `Warning` diagnostic when exceeded), and lexical header token budgets (`20_000` per header, `250_000` per message across folded continuations).
- **Strict inspection guarantees:** `MailMimeService` enables `strict_limits = true` by default (`MAIL_MIME_STRICT_LIMITS`), returning `MailMimeError::LimitExceeded` on truncated parses and `InvalidMimeValue` on duplicate structural headers (`Content-Type`, `Content-Transfer-Encoding`) or ambiguous duplicate `boundary` parameters. In lenient core mode, depth-truncated subtrees omit unparsed descendant bytes and `to_mime_bytes()` serializes only the inspected tree whenever `is_truncated()` is true so uninspected content is never silently forwarded; raw archival bytes require explicit `original_bytes()`.
- **Bounded decoding and charset conversion:** Base64, quoted-printable, UUEncode, charset decoders (including non-text UTF-8 replacement-character decoding), and multipart attachment export (`Part::to_mime_bytes_with_limit` / `Part::attachment_bytes_with_limit`) enforce `max_decoded_part_bytes` (`32 MiB`) incrementally while producing bytes. Core callers can track cumulative decoding across parts with `DecodeBudget` / `Message::decode_all_attachments_bounded()`, and `MailMimeService::store_attachments` stages and validates all attachments under `max_total_decoded_bytes` (`64 MiB`) before writing any file.
- **Attachment filename sanitisation and isolated storage:** `Part::filename()` removes NUL and ASCII control characters (`0x00..=0x1F`, `0x7F`), splits on `/` and `\`, strips Windows drive prefixes and leading dots iteratively (`. .htaccess` -> `htaccess`), and rejects `.`, `..`, and empty values. Both `MailMimeService::store_part` and `MailMimeService::store_attachments` isolate each call in a fresh 128-bit CSPRNG subdirectory so concurrent writes never overwrite one another, export attached multipart containers as complete bounded MIME entities, and roll back on mid-batch storage failures. `parse_stored_file` checks `Disk::size` before calling `Disk::get_with_limit` to reject stable oversized objects before fallback promotion; if your application stores *mutable* untrusted objects on a promoting read-through disk, disable promotion on that disk or read through a non-promoting disk until framework promotion enforces byte limits natively.
- **No external reference fetching:** The parser never performs DNS lookups, HTTP requests, or filesystem reads for `message/external-body`, `Content-Location`, `cid:`, or URLs embedded in HTML bodies.
- **Header injection & boundary smuggling protection:** Wire header lookup preserves punctuation so non-standard names cannot alias structural MIME headers. Header mutation APIs (`set_raw_header`, `add_raw_header`, `add_attachment_part`, `set_as_multipart_signed`), `Header::to_header_line_checked()`, and rebuilt `to_mime_bytes()` validate RFC 5322 header names, reject NUL and bare CR/LF bytes, validate RFC 2046 boundaries, and regenerate collision-free CSPRNG boundaries whenever a boundary is missing, invalid, or collides with any preamble or serialized child payload.

## What your application must still do

- **Sanitize HTML before rendering:** `message.html_content(0)` returns the raw HTML sent by the email author. Sanitize it and apply a strict Content-Security-Policy before displaying it in a browser.
- **Scan attachments for malware:** Decode and scan attachments before exposing them to users (for example with [laravel-rust-clamav](https://oss.bowerbird.si/clamav/)).
- **Verify cryptographic signatures:** `signed_message_canonical_bytes()` and `signature_part()` (with `binary_content()`) expose the exact byte-preserving canonical signed entity and signature payload, while cryptographic verification of PGP or S/MIME signatures remains your application's responsibility.
- **Apply ingress rate limits and reverse-proxy body limits:** Enforce body size limits and rate limiting at your HTTP server or ingress layer in addition to `MAIL_MIME_MAX_INPUT_BYTES`.

## Fuzzing

Three `libFuzzer` targets with committed seed corpora live under `fuzz/`:

- `parse_message`: exercises full message parsing, header access, body decoding, attachment extraction, and re-serialization under tight limits.
- `parse_headers`: exercises all seven header kinds (`Generic`, `Subject`, `Address`, `Date`, `Id`, `Parameter`, `Received`) including RFC 2047 and RFC 2231.
- `decode_content`: exercises bounded base64, quoted-printable, UUEncode, and multi-charset decoders.
