# Cookbook

End-to-end recipes for parsing incoming HTTP webhook emails, processing stored `.eml` files from Laravel storage disks, editing messages, and handling signed mail.

## 1. Parse an incoming email webhook request and save attachments

**Goal:** Accept a raw RFC 5322 email posted to a Laravel HTTP route, bound the request body size, extract the subject and text body, and persist all sanitised attachments to a Laravel storage disk.

**Setup:** Register `MailMimeServiceProvider` in your application builder and configure your filesystem disk.

```rust
use laravel::http::{Request, StatusCode};
use laravel::storage;
use laravel_rust_mail_mime::{AdapterError, MailMimeService};

pub async fn ingest_webhook(
    service: MailMimeService,
    request: Request,
    message_key: &str,
) -> Result<(String, usize), StatusCode> {
    let message = service.parse_request(request).await.map_err(|err| match err {
        AdapterError::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    })?;

    let disk = storage::default_disk().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let prefix = format!("inbound/{message_key}");
    let stored = service
        .store_attachments(&message, &disk, &prefix)
        .await
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;

    let subject = message.subject().unwrap_or_default();
    Ok((subject, stored.len()))
}
```

**How it works and pitfalls:** `parse_request` reads the body incrementally and stops immediately with `AdapterError::PayloadTooLarge` if the stream exceeds `max_input_bytes`. `store_attachments` decodes and validates every attachment against `max_decoded_part_bytes` and cumulative `max_total_decoded_bytes` before touching storage (leaving zero partial files on overflow), exports attached multipart containers as complete MIME entities, and writes each call into a fresh 128-bit random subdirectory under `prefix` so concurrent messages never overwrite one another's keys while `StoredPart::filename` preserves the sanitised display name. Use `service.store_attachments_to_configured_disk(&message, &prefix)` if you want to use `MAIL_MIME_DISK` directly.

## 2. Parse a stored email from a Laravel disk in a background job

**Goal:** Read an archived `.eml` object from a Laravel storage disk (local or S3) with a strict byte cap, extract its plain text body, and store a single attachment under a chosen directory.

```rust
use laravel::storage::Disk;
use laravel_rust_mail_mime::{AdapterError, MailMimeService, StoredPart};

pub async fn process_stored_email(
    service: &MailMimeService,
    disk: &Disk,
    raw_key: &str,
    out_dir: &str,
) -> Result<(Option<String>, Option<StoredPart>), AdapterError> {
    let message = service.parse_stored_file(disk, raw_key).await?;
    let body = message.text_content(0)?;
    let saved = if let Some(first_att) = message.attachment_part(0) {
        Some(service.store_part(first_att, disk, out_dir, None).await?)
    } else {
        None
    };
    Ok((body, saved))
}
```

**How it works and pitfalls:** `parse_stored_file` rejects empty paths, leading `/`, backslashes, and `..` segments with `AdapterError::InvalidStoragePath`, checks object metadata size via `Disk::size` before streaming (preventing fallback promotion on stable oversized objects), and enforces `max_input_bytes` via `Disk::get_with_limit`. If the stored object is larger than `max_input_bytes`, it returns `AdapterError::PayloadTooLarge`. `store_part` writes into a fresh 128-bit CSPRNG subdirectory beneath `out_dir` so concurrent callers cannot overwrite one another.

## 3. Edit an email and re-serialize it cleanly

**Goal:** Update the `Subject`, replace the plain text body, attach a generated CSV report, and write the re-serialized RFC 5322 bytes to a writer.

```rust
use laravel_rust_mail_mime::{MailMimeError, MailMimeParser};

pub fn rewrite_and_attach(raw: &str, csv_bytes: Vec<u8>) -> Result<Vec<u8>, MailMimeError> {
    let mut message = MailMimeParser::new().parse_str(raw)?;
    message.set_raw_header("Subject", Some("Monthly statement (updated)"), 0)?;
    message.set_text_part("Please find the updated statement attached.", "UTF-8")?;
    message.add_attachment_part(
        csv_bytes,
        "text/csv",
        Some("statement.csv"),
        "attachment",
        "base64",
    )?;

    let mut out = Vec::new();
    message.save(&mut out)?;
    Ok(out)
}
```

**How it works and pitfalls:** `set_raw_header` rejects bare CR or LF characters that are not valid RFC 5322 header folding (`\r\n ` or `\r\n\t`). `add_attachment_part` automatically promotes a single-part message to `multipart/mixed` with a CSPRNG boundary that avoids collisions with the payload.

## 4. Extract canonical bytes for S/MIME or PGP verification

**Goal:** Inspect a `multipart/signed` message, verify RFC 1847 §2.1 structural requirements (exactly two children and matching signature protocol), and retrieve the exact byte-preserving CRLF-normalized signed entity and raw signature payload for cryptographic verification.

```rust
use laravel_rust_mail_mime::{HeaderConsts, MailMimeError, MailMimeParser};

pub fn inspect_signed(raw: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>, MailMimeError> {
    let message = MailMimeParser::new().parse_bytes(raw)?;
    if message.content_type() != "multipart/signed" || message.child_count() != 2 {
        return Ok(None);
    }
    let Some(protocol) = message.header_parameter(HeaderConsts::CONTENT_TYPE, "protocol") else {
        return Ok(None);
    };
    let Some(sig_part) = message.signature_part() else {
        return Ok(None);
    };
    if !sig_part.content_type().eq_ignore_ascii_case(&protocol) {
        return Ok(None);
    }
    let signed_body = message
        .signed_message_canonical_bytes()?
        .unwrap_or_default();
    let signature = sig_part.binary_content()?.unwrap_or_default();
    Ok(Some((signed_body, signature)))
}
```

**How it works and pitfalls:** `signed_message_canonical_bytes()` normalizes lone `\n` and `\r` line endings to `\r\n` as required by RFC 1847 / RFC 3156 while preserving all non-line-ending octets verbatim (avoiding lossy UTF-8 replacement). Reading the signature with `sig_part.binary_content()` likewise preserves binary S/MIME PKCS#7/CMS signatures without UTF-8 corruption. Checking `child_count() == 2` and matching `sig_part.content_type()` against the `protocol` parameter rejects structurally malformed `multipart/signed` containers before handing bytes to your verifier. Unmodified, non-truncated parsed parts keep their exact original bytes, so parsing and reading never invalidates a signature.
