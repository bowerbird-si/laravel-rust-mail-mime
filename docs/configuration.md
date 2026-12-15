# Configuration

Configure fallback character sets, strict charset errors, and parser resource bounds in Laravel for Rust or in the framework-free core crate.

## Environment variables

When `MailMimeServiceProvider` is registered, `MailMimeConfig` reads the following environment variables at startup and validates them during `boot()`:

| Field | Environment variable | Default | Purpose |
| --- | --- | --- | --- |
| `fallback_charset` | `MAIL_MIME_FALLBACK_CHARSET` | `ISO-8859-1` | Charset assumed for `text/plain` and `text/html` parts that omit a `charset` parameter |
| `throw_on_unsupported_charset` | `MAIL_MIME_THROW_UNSUPPORTED_CHARSET` | `false` | Return `MailMimeError::UnsupportedCharset` instead of lossy UTF-8 fallback when reading unknown charsets |
| `strict_limits` | `MAIL_MIME_STRICT_LIMITS` | `true` | Fail parsing with `MailMimeError::LimitExceeded` (or `InvalidMimeValue` on duplicate structural headers) instead of returning a truncated message tree |
| `max_input_bytes` | `MAIL_MIME_MAX_INPUT_BYTES` | `67108864` (64 MiB) | Maximum raw message bytes accepted from HTTP requests, storage files, or readers |
| `max_part_depth` | `MAIL_MIME_MAX_PART_DEPTH` | `64` | Maximum multipart nesting depth |
| `max_part_count` | `MAIL_MIME_MAX_PART_COUNT` | `1000` | Maximum MIME and UUEncoded parts parsed per message |
| `max_header_count` | `MAIL_MIME_MAX_HEADER_COUNT` | `1000` | Maximum headers parsed per part |
| `max_header_size_bytes` | `MAIL_MIME_MAX_HEADER_SIZE_BYTES` | `1048576` (1 MiB) | Maximum header bytes parsed per part |
| `max_decoded_part_bytes` | `MAIL_MIME_MAX_DECODED_PART_BYTES` | `33554432` (32 MiB) | Maximum decoded bytes produced for a single part |
| `max_total_decoded_bytes` | `MAIL_MIME_MAX_TOTAL_DECODED_BYTES` | `67108864` (64 MiB) | Maximum cumulative decoded bytes stored across attachments of one message |
| `disk` | `MAIL_MIME_DISK` | unset (`None`) | Named Laravel filesystem disk used by `configured_disk()`, `parse_from_configured_disk()`, `store_part_to_configured_disk()`, and `store_attachments_to_configured_disk()` (falls back to the application's default disk when unset) |

## Programmatic Laravel configuration

Override any setting inside `Application::configure().with_config(...)`:

```rust
use laravel::Application;
use laravel_rust_mail_mime::{MailMimeConfig, MailMimeServiceProvider};

fn configure_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(MailMimeServiceProvider::new());
        })
        .with_config(|config, _env| {
            let mime = config.section_mut::<MailMimeConfig>();
            mime.fallback_charset = "UTF-8".to_owned();
            mime.max_input_bytes = 16 * 1024 * 1024;
            mime.max_decoded_part_bytes = 8 * 1024 * 1024;
            mime.max_total_decoded_bytes = 16 * 1024 * 1024;
        })
        .create()
}
```

## Core crate configuration

When using `laravel-rust-mail-mime-core` directly without Laravel, configure `ParserConfig` and `ParserLimits` via builders:

```rust
use laravel_rust_mail_mime_core::{MailMimeParser, ParserConfig, ParserLimits};

let config = ParserConfig::new()
    .with_fallback_charset("UTF-8")
    .with_throw_on_unsupported_charset(true)
    .with_limits(
        ParserLimits::new()
            .with_max_input_bytes(10 * 1024 * 1024)
            .with_max_part_depth(32)
            .with_max_decoded_part_bytes(5 * 1024 * 1024),
    );
let parser = MailMimeParser::with_config(config);
```

## Validation rules

`MailMimeConfig::validate()` rejects:

- unsupported `fallback_charset` names;
- zero values on any size, depth, or count limit;
- `max_total_decoded_bytes < max_decoded_part_bytes`;
- an empty or whitespace-only `disk` name when `disk` is set.

Invalid configuration causes `MailMimeServiceProvider::boot()` to fail startup immediately rather than accepting unsafe limits.
