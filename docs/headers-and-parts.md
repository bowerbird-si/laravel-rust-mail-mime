# Headers, parts, and editing

Inspect typed RFC 5322 headers, walk multipart and UUEncoded message trees, convert character sets, and edit messages without breaking unmodified parts.

## Typed headers

`Message::header(name, offset)` matches header names case-insensitively while ignoring non-alphanumeric characters (`Content-Type`, `content-type`, and `ContentType` are equivalent). Each header is parsed according to its standard kind:

| Header kind | Headers mapped by default | Typed accessor |
| --- | --- | --- |
| `HeaderKind::Address` | `From`, `To`, `Cc`, `Bcc`, `Sender`, `Reply-To`, `Resent-*`, `Return-Path`, `Delivered-To` | `header.as_address()`, `header.addresses()`, `header.groups()` |
| `HeaderKind::Date` | `Date`, `Resent-Date`, `Delivery-Date`, `Expires`, `Expiry-Date`, `Reply-By` | `header.date_time()` |
| `HeaderKind::Id` | `Message-ID`, `Content-ID`, `In-Reply-To`, `References` | `header.id()`, `header.ids()` |
| `HeaderKind::Parameter` | `Content-Type`, `Content-Disposition`, `Received-SPF`, `Authentication-Results`, `DKIM-Signature`, `Autocrypt` | `header.as_parameter()`, `header.has_parameter()`, `header.parameter_value()` |
| `HeaderKind::Received` | `Received` | `header.as_received()`, `header.date_time()` |
| `HeaderKind::Subject` | `Subject` | `header.value()`, `Message::subject()` |
| `HeaderKind::Generic` | All other headers | `header.value()`, `header.decoded_value()`, `header.comments()` |

Use `Message::header_as(name, HeaderKind::Address, 0)` to parse any custom header with an explicit parser kind.

RFC 2047 encoded words (`=?UTF-8?Q?...?=` and `=?UTF-8?B?...?=`) and RFC 2231 parameter continuations (`filename*0`, `filename*1`) and extended charset parameters (`filename*=UTF-8'en'...`) are decoded automatically.

## Reading bodies, attachments, and CIDs

- Inline bodies: `message.text_content(0)`, `message.text_part_count()`, `message.html_content(0)`, and `message.html_part_count()`.
- Attachments: `message.all_attachment_parts()`, `message.attachment_part(index)`, and `message.attachment_count()`. Attachments exclude inline `text/plain` and `text/html` parts, `multipart/*` containers (unless explicitly marked `Content-Disposition: attachment`), parts inside an attached multipart, and `multipart/signed` signature parts.
- Inline related resources: `message.part_by_content_id("logo-1")` locates parts referenced by `cid:` links in HTML bodies.
- UUEncoded parts: non-MIME messages containing `begin <mode> <filename>` ... `end` blocks expose each attachment as a `PartKind::UuEncoded` child with `unix_file_mode()` and decoded `binary_content()`.
- Custom tree queries: `PartFilter::from_content_type`, `PartFilter::from_inline_content_type`, `PartFilter::from_disposition`, `PartFilter::from_header_value`, and `PartFilter::from_attachment_filter`.

## Character set conversion and binary access

Text parts (`text/plain` and `text/html`) default to `ParserConfig::fallback_charset` (`ISO-8859-1` per RFC 2045) when no `charset` parameter is declared. Supported encodings include UTF-8, ISO-8859-1 through ISO-8859-16, Windows-1250 through Windows-1258, KOI8-R/U, Shift_JIS, EUC-JP, ISO-2022-JP, GBK, GB18030, Big5, EUC-KR, and UTF-16BE/LE.

- Call `part.content()` for UTF-8 text.
- Call `part.content_in_charset("ISO-8859-1")` to convert text to another target encoding.
- Call `part.binary_content()` or `part.save_content(writer)` to decode transfer encoding (`base64`, `quoted-printable`, `x-uuencode`, `7bit`, `8bit`, `binary`) without charset conversion.
- Call `part.set_charset_override("UTF-8", false)` when a sender mislabelled a part's charset.

## Editing and re-serialization

Unmodified parsed messages and parts retain their original wire bytes so calling `message.to_mime_bytes()` or `message.save(writer)` preserves signatures and exact formatting.

When you mutate headers or parts, the modified subtree re-serializes cleanly:

- Headers: `set_raw_header`, `add_raw_header`, `remove_header`, and `remove_single_header`.
- Content: `set_text_part`, `set_html_part`, `remove_text_part`, `remove_all_text_parts`, `remove_html_part`, `remove_all_html_parts`, `Part::set_content`, and `Part::detach_content`.
- Attachments and tree nodes: `add_attachment_part`, `add_attachment_part_from_file`, `remove_attachment_part`, `Part::add_child`, `Part::remove_child`, and `Part::remove_all_parts`.
- Signed mail: `signed_message_bytes()`, `signed_message_string()` (CRLF-normalized), `signature_part()`, `set_as_multipart_signed(micalg, protocol)`, and `set_signature(body)`.
