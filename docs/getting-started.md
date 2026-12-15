# Getting started

Install `laravel-rust-mail-mime`, parse a multipart MIME message, and wire `MailMimeServiceProvider` into a Laravel for Rust application.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- `laravel-rust` 0.3 when using the Laravel adapter (`laravel-rust-mail-mime-core` has no framework dependency).

## Install

Add the Laravel adapter to your application:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-mail-mime laravel-rust-mail-mime
```

Or add the framework-free core crate directly in a CLI or worker:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-mail-mime laravel-rust-mail-mime-core
```

## Parse and edit a message

The example below parses a multipart message, reads its decoded `Subject`, plain text body, and attachment count, adds an HTML alternative, and re-serializes the message. See [`crates/laravel-rust-mail-mime/examples/quickstart.rs`](../crates/laravel-rust-mail-mime/examples/quickstart.rs) for the complete runnable example with address headers.

```rust
use laravel_rust_mail_mime::{MailMimeError, MailMimeParser};

fn main() -> Result<(), MailMimeError> {
    let raw = "Subject: =?UTF-8?Q?Caf=C3=A9_report?=\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"mix-1\"\r\n\r\n\
               --mix-1\r\n\
               Content-Type: text/plain; charset=UTF-8\r\n\r\n\
               Hello, see the attached CSV.\r\n\
               --mix-1\r\n\
               Content-Type: text/csv; name=\"report.csv\"\r\n\
               Content-Disposition: attachment; filename=\"report.csv\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\n\
               aWQsbmFtZQoxLGFscGhhCg==\r\n\
               --mix-1--\r\n";

    let mut message = MailMimeParser::new().parse_str(raw)?;
    println!("Subject: {}", message.subject().unwrap_or_default());
    println!("Text: {}", message.text_content(0)?.unwrap_or_default().trim());
    println!("Attachments: {}", message.attachment_count());

    message.set_html_part("<p>Hello, see the attached CSV.</p>", "UTF-8")?;
    let serialized = message.to_mime_string()?;
    println!("Re-serialized bytes: {}", serialized.len());
    Ok(())
}
```

## Register the Laravel service provider

Add `MailMimeServiceProvider` to your application builder to load `MAIL_MIME_*` environment variables into `MailMimeConfig` and register `MailMimeService` as a singleton:

```rust
use laravel::Application;
use laravel_rust_mail_mime::{MailMimeConfig, MailMimeServiceProvider};

fn build_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(MailMimeServiceProvider::new());
        })
        .with_config(|config, _env| {
            config.section_mut::<MailMimeConfig>().fallback_charset = "UTF-8".to_owned();
        })
        .create()
}
```

## Next

- Read [Headers, parts, and editing](headers-and-parts.md) to work with typed headers, filters, charsets, and message mutations.
- Read [Configuration](configuration.md) to tune parser resource limits and fallback charsets.
- Read [Cookbook](cookbook.md) for incoming HTTP request and Laravel storage disk recipes.
