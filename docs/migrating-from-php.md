# Migrating from PHP

Map `zbateson/mail-mime-parser` v4.0.9 classes, methods, and configuration options to `laravel-rust-mail-mime`, and review every deliberate difference.

## Side-by-side example

PHP (`zbateson/mail-mime-parser` 4.0.9):

```php
<?php
use ZBateson\MailMimeParser\MailMimeParser;

$parser = new MailMimeParser();
$message = $parser->parse($rawEmail, true);

$subject = $message->getSubject();
$from = $message->getHeader('From')?->getEmail();
$text = $message->getTextContent();
foreach ($message->getAllAttachmentParts() as $att) {
    $att->saveContent('/tmp/' . basename($att->getFilename() ?? 'part.bin'));
}
```

Rust (`laravel-rust-mail-mime`):

```rust
use laravel_rust_mail_mime::{HeaderConsts, MailMimeError, MailMimeParser};

fn inspect(raw_email: &str) -> Result<(), MailMimeError> {
    let message = MailMimeParser::new().parse_str(raw_email)?;
    let _subject = message.subject();
    let _from = message
        .header(HeaderConsts::FROM, 0)
        .and_then(|h| h.as_address().and_then(|a| a.email().map(str::to_owned)));
    let _text = message.text_content(0)?;
    for att in message.all_attachment_parts() {
        let _safe_name = att.filename();
        let _bytes = att.binary_content()?;
    }
    Ok(())
}
```

## API mapping

| PHP (`zbateson/mail-mime-parser`) | Rust (`laravel-rust-mail-mime`) |
| --- | --- |
| `new MailMimeParser()` | `MailMimeParser::new()` |
| `MailMimeParser::setFallbackCharset('UTF-8')` | `ParserConfig::new().with_fallback_charset("UTF-8")` |
| `$parser->parse($str, true)` / `Message::from($str, true)` | `parser.parse_str(s)` / `Message::from_str_input(s)` |
| `$parser->parse($stream, true)` | `parser.parse_reader(reader)` / `Message::from_reader(reader)` |
| `$msg->getSubject()` / `getMessageId()` | `msg.subject()` / `msg.message_id()` |
| `$msg->getHeader($name, $offset)` | `msg.header(name, offset)` |
| `$msg->getHeaderAs($name, AddressHeader::class)` | `msg.header_as(name, HeaderKind::Address, 0)` |
| `$msg->getHeaderValue($name)` / `getHeaderParameter($h, $p)` | `msg.header_value(name)` / `msg.header_parameter(h, p)` |
| `$msg->setRawHeader` / `addRawHeader` / `removeHeader` | `msg.set_raw_header` / `add_raw_header` / `remove_header` |
| `$msg->getTextContent($i)` / `getHtmlContent($i)` | `msg.text_content(i)` / `msg.html_content(i)` |
| `$msg->setTextPart($s, $cs)` / `setHtmlPart($s, $cs)` | `msg.set_text_part(s, cs)` / `msg.set_html_part(s, cs)` |
| `$msg->removeAllTextParts($move)` / `removeAllHtmlParts($move)` | `msg.remove_all_text_parts(move_related)` / `msg.remove_all_html_parts(move_related)` |
| `$msg->getAllAttachmentParts()` / `addAttachmentPart(...)` | `msg.all_attachment_parts()` / `msg.add_attachment_part(...)` |
| `$msg->getSignedMessageAsString()` / `getSignaturePart()` | `msg.signed_message_string()` / `msg.signature_part()` |
| `$msg->setAsMultipartSigned($m, $p)` / `setSignature($b)` | `msg.set_as_multipart_signed(m, p)` / `msg.set_signature(b)` |
| `$part->getContent()` / `getBinaryContentStream()` | `part.content()` / `part.binary_content()` |
| `$part->saveContent($dest)` / `$msg->save($dest)` | `part.save_content(writer)` / `msg.save(writer)` |
| `$msg->hasAnyErrors(true, LogLevel::ERROR)` | `msg.has_any_errors(true, DiagnosticLevel::Error)` |

## Deliberate differences from PHP

1. **Sanitised attachment filenames (`message.filename_sanitization`):** `Part::filename()` removes path separators (`/` and `\`), NUL bytes, and ASCII control characters, and returns `None` for `.`, `..`, or empty names. Call `Part::raw_filename()` if you explicitly need the unmodified header parameter value.
2. **Typed configuration instead of PHP-DI (`parser.di_plugins`):** Configure limits and charsets with `ParserConfig`, `ParserLimits`, or `MailMimeConfig` rather than runtime PHP-DI definitions or Composer plugin auto-discovery.
3. **Hardened resource defaults:** `ParserLimits::default()` caps MIME nesting depth at `64` (configurable to `256` or higher to match upstream PHP's default), raw input size at `64 MiB`, decoded single-part size at `32 MiB`, and cumulative decoded storage size at `64 MiB`.
4. **Header mutation validation:** `set_raw_header()` and `add_raw_header()` reject invalid RFC 5322 header names and bare CR/LF bytes outside valid folding sequences (`\r\n ` or `\r\n\t`).
5. **Typed `Result` errors:** I/O errors, size-limit violations, invalid header mutations, and strict charset failures return `Result<_, MailMimeError>` or `Result<_, AdapterError>` rather than throwing unchecked exceptions.
