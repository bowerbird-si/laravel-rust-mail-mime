# Threat model

`laravel-rust-mail-mime` parses untrusted raw email and MIME streams received over SMTP, webhooks,
upload endpoints, or object storage, and optionally writes extracted parts to Laravel storage disks.

## Assets

- Application availability (CPU, memory, stack depth, temporary disk and storage quotas).
- Filesystem and storage key integrity when saving attachments or message parts.
- Integrity of re-serialized messages and headers (preventing header injection and boundary
  smuggling).
- Network isolation (no unintended outbound connections triggered by message content).

## Trust boundaries

1. **Raw RFC 5322 / MIME input bytes (`&[u8]`, `Read`)**: completely untrusted. May contain
   malformed headers, deeply nested multiparts, millions of parts or headers, oversized lines,
   expansion bombs, invalid byte sequences, invalid charsets, path traversal filenames, or external
   references (`message/external-body`, `Content-Location`, HTML external URLs).
2. **Header mutation and message editing API**: caller-supplied header names, header values,
   MIME types, filenames, and boundaries may incorporate untrusted input from requests or other
   messages.
3. **Laravel adapter (`laravel-rust-mail-mime`)**: parses incoming HTTP request bodies or stored
   files and hands decoded attachment/part bytes to a `laravel-rust` storage disk.

## Threats and mitigations

| Threat | Vector | Mitigation |
| --- | --- | --- |
| Stack overflow or memory amplification via nested multiparts | Deeply nested `multipart/*` boundaries or large leaves inside nested containers | Raw input is held in a single shared `Arc<[u8]>` backing buffer with zero-copy `ByteSpan` ranges per part (O(input) memory instead of O(depth * input)). Hard `max_part_depth` bound (default `64`, configurable via `ParserLimits`) stops recursion cleanly. |
| Memory or CPU exhaustion via part explosion | Thousands of tiny sibling MIME or UUEncoded parts | Single-lookahead scanning checks `max_part_count` (default `1000`) before each lookahead step so scanning stops immediately at the cap without pre-collecting boundary offsets. |
| Memory or CPU exhaustion via header flooding or dense punctuation | Oversized single header line, huge folded continuation, dense delimiter-separated parameters/addresses, or millions of headers across parts | Bounds on `max_header_count` per part (default `1000`), `max_header_size_bytes` per part (default `1 MiB`, also enforced on standalone `Header::parse*` with bounded rejected error representation), `max_message_header_count` (default `50_000`), `max_message_header_size_bytes` (default `8 MiB`), `max_comment_depth` (default `32`, emitting a `Warning` diagnostic when exceeded), and lexical token budgets (`max_header_token_count` `20_000`, `max_message_header_token_count` `250_000`) counting both words and structural punctuation across folded continuations. Overflowing headers are dropped rather than exposed. |
| Input and decoded payload exhaustion (decompression / expansion bombs) | Huge raw message, oversized base64/quoted-printable/uuencoded body, oversized attached multipart export, or multi-byte charset / replacement-character expansion | `parse_reader`, `parse_request`, and `parse_stored_file` buffer at most `max_input_bytes` (default `64 MiB`, with metadata pre-check via `Disk::size` before `Disk::get_with_limit` for stable stored objects; mutable untrusted objects should use a non-promoting disk until framework promotion enforces byte caps). `max_decoded_part_bytes` (default `32 MiB`) and cumulative `DecodeBudget` / `max_total_decoded_bytes` (default `64 MiB`) are enforced incrementally during transfer-encoding, charset decoding, and bounded multipart serialization (`to_mime_bytes_with_limit` / `attachment_bytes_with_limit`). |
| Smuggling uninspected content or aliasing structural headers | Truncated lenient parses re-serialized from raw input, depth-truncated nested multiparts, punctuation-variant header names (`Content_Type`), or duplicate `Content-Type` / `Content-Transfer-Encoding` / `boundary` parameters | `MailMimeService` enables `strict_limits = true` by default (failing truncated parses with `MailMimeError::LimitExceeded` and duplicate structural headers or duplicate `boundary` parameters with `InvalidMimeValue`). In lenient core mode, depth-truncated multiparts drop unparsed subtree bytes from `raw_body` and `to_mime_bytes()` serializes only the inspected tree when `is_truncated()` is true (archival bytes require explicit `original_bytes()`), and wire lookup uses punctuation-preserving ASCII case-insensitive equality. |
| Path traversal, hidden dotfiles, cross-message overwrites, and partial batch writes | `filename="../../etc/passwd"`, `filename=" . .htaccess"`, `filename="C:evil"`, attached multipart containers, or concurrent writes to a shared directory | `Part::filename()` strips NUL/controls, path separators (`/` and `\`), Windows drive prefixes, and leading dots/whitespace iteratively, returning `None` for `.` / `..` / empty. Both `store_part` and `store_attachments` isolate every write in a fresh 128-bit CSPRNG subdirectory, export attached multiparts as full bounded MIME entities, validate all batch items before writing, and roll back on mid-batch write error. |
| SSRF / external data exfiltration | `Content-Type: message/external-body`, `Content-Location`, HTML `<img src="http://...">`, or RFC 2392 CIDs | The parser and adapter **never** open sockets, make HTTP/DNS requests, or read local files referenced inside message content. |
| Header injection / boundary smuggling during editing | Passing `\r`, `\n`, or NUL inside header names/values, UUEncode filenames, or child payloads colliding with a multipart boundary | Header setters and rebuilt wire serialization validate RFC 5322 `ftext` names and reject NUL and bare CR/LF outside valid folding; UUEncode constructors and encoders sanitize filenames; rebuilt multiparts validate boundaries against RFC 2046 §5.1.1 and check preamble and every serialized child for `--<boundary>` collisions, regenerating a collision-free CSPRNG boundary and updating the emitted `Content-Type` header when needed. |
| Memory safety and panics on hostile input | Malformed UTF-8, non-ASCII timezones, truncated base64/QP/uuencode, invalid RFC 2047/2231 tokens | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, ASCII byte validation before slicing, linear-time parameter and encoded-word scanning, and dedicated `cargo-fuzz` targets. |

## Out of scope (application responsibilities)

- HTML sanitization of `html_content()` before rendering in a browser (use an HTML sanitizer and
  Content-Security-Policy).
- Antivirus / malware scanning of attachment payloads (pair with a scanner such as
  `laravel-rust-clamav`).
- Cryptographic verification of S/MIME or PGP signatures (`signed_message_canonical_bytes()` and
  `signature_part()` expose the exact byte-preserving CRLF-normalized signed entity and signature
  payload; signature verification remains the caller's cryptographic library).
- Rate limiting and request body limits at the HTTP reverse proxy or web server layer.

## Fuzzing

Fuzz targets live under `fuzz/` and cover:

1. `parse_message`: arbitrary bytes fed into `MailMimeParser::parse_bytes` under tight limits,
   followed by reading text/HTML content, canonical signed bytes, bounded attachment decoding,
   header mutation, boundary-checked re-serialization, and re-parse round-trips.
2. `parse_headers`: arbitrary header names and values parsed across all seven header kinds
   (`Address`, `Date`, `Id`, `Parameter`, `Received`, `Subject`, `Generic`) including RFC 2047,
   RFC 2231, `parts()` / `all_parts()`, and checked wire formatting.
3. `decode_content`: arbitrary bytes fed through base64, quoted-printable, uuencode, UTF-8
   decoding, and cross-charset conversion while asserting all outputs stay within the byte bound.
