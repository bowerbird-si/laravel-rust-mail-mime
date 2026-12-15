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
| Stack overflow or quadratic blowup via nested multiparts | Deeply nested `multipart/*` boundaries | Hard `max_part_depth` bound (default `64`, configurable via `ParserLimits`). Parsing stops cleanly with a recorded diagnostic / error instead of recursing unboundedly. |
| Memory or CPU exhaustion via part explosion | Thousands of tiny sibling MIME or UUEncoded parts | Hard `max_part_count` bound (default `1000`). |
| Memory or CPU exhaustion via header flooding | Oversized single header line, huge header block, or millions of headers across parts | Bounds on `max_header_count` per part (default `1000`), `max_header_size_bytes` per part (default `1 MiB`), `max_message_header_count` (default `50_000`), `max_message_header_size_bytes` (default `8 MiB`), `max_comment_depth` (default `32`), `max_header_token_count` (default `20_000`), `max_message_header_token_count` (default `250_000`). |
| Input and decoded payload exhaustion (decompression / expansion bombs) | Huge raw message, oversized base64/quoted-printable/uuencoded body, or multi-byte charset expansion (e.g. single-byte or ISO-2022-JP expanding to multi-byte UTF-8) | `max_input_bytes` (default `64 MiB`), `max_decoded_part_bytes` (default `32 MiB`), and `max_total_decoded_bytes` (default `64 MiB`) enforced incrementally during streaming decode and charset conversion before allocating unbounded buffers. |
| Path traversal and control-character injection via attachment filenames | `Content-Disposition: attachment; filename="../../etc/passwd"` or `filename="a\0b\r\nc"` or Windows `\` separators | `Part::filename()` returns a sanitised basename: strips NUL and ASCII control characters (`0x00..=0x1F`, `0x7F`), splits on `/` and `\`, rejects `.` / `..` / empty results (returning `None`). Callers needing the unmodified header value must explicitly opt into `Part::raw_filename()`. The Laravel adapter derives storage paths using only sanitised filenames (or safe fallback names) and rejects path traversal in target prefixes. |
| SSRF / external data exfiltration | `Content-Type: message/external-body`, `Content-Location`, HTML `<img src="http://...">`, or RFC 2392 CIDs | The parser and adapter **never** open sockets, make HTTP/DNS requests, or read local files referenced inside message content. |
| Header injection / boundary smuggling during editing | Passing `\r` or `\n` inside header names/values or MIME parameters during `set_raw_header` / `add_raw_header` / `add_attachment` | Header names are validated against RFC 5322 `ftext` (`!`..`~` excluding `:`); raw header values reject bare CR/LF that is not valid header folding (`CRLF SP`/`HTAB`); generated multipart boundaries use CSPRNG / collision-checked tokens that cannot appear inside child payloads. |
| Memory safety and panics on hostile input | Malformed UTF-8, truncated base64/QP/uuencode, invalid RFC 2047/2231 tokens, out-of-range dates | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, checked arithmetic, and dedicated `cargo-fuzz` targets over raw message parsing, header parsing, transfer-encoding decoders, and charset conversion. |

## Out of scope (application responsibilities)

- HTML sanitization of `html_content()` before rendering in a browser (use an HTML sanitizer and
  Content-Security-Policy).
- Antivirus / malware scanning of attachment payloads (pair with a scanner such as
  `laravel-rust-clamav`).
- Cryptographic verification of S/MIME or PGP signatures (`get_signed_message_as_string()` and
  `signature_part()` expose the canonical signed bytes and signature payload; signature verification
  remains the caller's cryptographic library).
- Rate limiting and request body limits at the HTTP reverse proxy or web server layer.

## Fuzzing

Fuzz targets live under `fuzz/` and cover:

1. `parse_message`: arbitrary bytes fed into `Parser::parse_bytes` with strict limits, followed by
   reading text/HTML content, attachments, headers, and round-trip re-serialization.
2. `parse_headers`: arbitrary header names and values parsed across all header types (`Address`,
   `Date`, `Id`, `Parameter`, `Received`, `Subject`, `Generic`) including RFC 2047 and RFC 2231.
3. `decode_content`: arbitrary bytes fed through base64, quoted-printable, uuencode, and charset
   conversion decoders with bounded decoded-size limits.
