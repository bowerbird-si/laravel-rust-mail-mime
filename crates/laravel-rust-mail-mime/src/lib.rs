//! Rust port of `zbateson/mail-mime-parser` v4.0.9 for Laravel for Rust: streaming MIME email
//! parser, message editor, and Laravel request/storage integration.
//!
//! Provenance: re-exports [`laravel_rust_mail_mime_core`] (translated from
//! `zbateson/mail-mime-parser` 4.0.9, `zbateson/mb-wrapper` 3.0.1, and
//! `zbateson/stream-decorators` 3.0.2, BSD-2-Clause) and adds the Laravel for Rust adapter.
//!
//! ```
//! use laravel_rust_mail_mime::{MailMimeParser, HeaderConsts};
//!
//! let raw = "From: Alice Example <alice@example.com>\r\n\
//!            Subject: =?UTF-8?Q?Quarterly_report?=\r\n\
//!            MIME-Version: 1.0\r\n\
//!            Content-Type: text/plain; charset=UTF-8\r\n\r\n\
//!            Hello from Laravel for Rust!\r\n";
//! let msg = MailMimeParser::new().parse_str(raw)?;
//! assert_eq!(msg.subject().as_deref(), Some("Quarterly report"));
//! assert_eq!(
//!     msg.header(HeaderConsts::FROM, 0).and_then(|h| h.as_address().and_then(|a| a.email().map(str::to_owned))).as_deref(),
//!     Some("alice@example.com")
//! );
//! # Ok::<(), laravel_rust_mail_mime::MailMimeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod config;
pub mod error;
pub mod provider;

pub use crate::adapter::{
    MailMimeService, StoredPart, parse_request, parse_stored_file, store_attachments, store_part,
};
pub use crate::config::{ConfigError, MailMimeConfig};
pub use crate::error::AdapterError;
pub use crate::provider::MailMimeServiceProvider;
pub use laravel_rust_mail_mime_core::*;
