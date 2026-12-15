//! Framework-free Rust port of `zbateson/mail-mime-parser` v4.0.9: streaming MIME email parser
//! and message editor.
//!
//! Provenance: translated from `zbateson/mail-mime-parser` 4.0.9, `zbateson/mb-wrapper` 3.0.1,
//! and `zbateson/stream-decorators` 3.0.2 (BSD-2-Clause).
//!
//! ```
//! use laravel_rust_mail_mime_core::MailMimeParser;
//!
//! let raw = "From: Alice Example <alice@example.com>\r\n\
//!            Subject: =?UTF-8?Q?Caf=C3=A9?=\r\n\
//!            Content-Type: text/plain; charset=UTF-8\r\n\
//!            \r\n\
//!            Hello from MIME!\r\n";
//! let message = MailMimeParser::new().parse_str(raw)?;
//! assert_eq!(message.subject().as_deref(), Some("Café"));
//! assert_eq!(message.text_content(0)?.as_deref(), Some("Hello from MIME!\r\n"));
//! # Ok::<(), laravel_rust_mail_mime_core::MailMimeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod charset;
pub mod encoding;
pub mod error;
pub mod filename;
pub mod header;
pub mod limits;
pub mod message;
pub mod parser;
pub mod part;

pub use crate::charset::{
    convert_bytes_bounded, decode_to_utf8_bounded, encode_from_utf8_bounded, is_supported_charset,
};
pub use crate::encoding::{
    decode_base64_bounded, decode_quoted_printable_bounded, decode_transfer_encoding_bounded,
    decode_uuencode_bounded, encode_base64_mime, encode_quoted_printable, encode_transfer_encoding,
    encode_uuencode,
};
pub use crate::error::{Diagnostic, DiagnosticLevel, ErrorBag, MailMimeError};
pub use crate::filename::{MAX_FILENAME_BYTES, sanitize_filename};
pub use crate::header::address::{Address, AddressGroup, AddressItem, ParsedAddressHeader};
pub use crate::header::date::DateTime;
pub use crate::header::parameter::{Parameter, ParsedParameterHeader};
pub use crate::header::received::ParsedReceivedHeader;
pub use crate::header::{
    Header, HeaderConsts, HeaderData, HeaderKind, HeaderPart, normalize_header_name, validate_header_name,
    validate_header_value,
};
pub use crate::limits::{
    DEFAULT_CHARSET, DEFAULT_FALLBACK_CHARSET, DecodeBudget, HeaderBudget, ParserConfig, ParserLimits,
};
pub use crate::message::Message;
pub use crate::parser::MailMimeParser;
pub use crate::part::{Part, PartFilter, PartKind};
