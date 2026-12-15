//! RFC 5322 / RFC 2822 / RFC 2047 / RFC 2231 MIME header parsing and typed header views.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`Header\*`), BSD-2-Clause.

pub mod address;
pub mod date;
pub mod encoded_word;
pub mod parameter;
pub mod received;

use std::fmt;

use crate::error::{Diagnostic, DiagnosticLevel, ErrorBag, MailMimeError};
use crate::header::address::{Address, AddressGroup, ParsedAddressHeader, parse_address_list};
use crate::header::date::{DateTime, parse_rfc5322_date};
use crate::header::encoded_word::decode_encoded_words;
use crate::header::parameter::{Parameter, ParsedParameterHeader, parse_parameter_header};
use crate::header::received::{ParsedReceivedHeader, parse_received_header, strip_comments_preserve_nested};
use crate::limits::ParserLimits;

/// Standard RFC 5322 and MIME header name constants.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\HeaderConsts`.
pub struct HeaderConsts;

impl HeaderConsts {
    /// `Return-Path`
    pub const RETURN_PATH: &'static str = "Return-Path";
    /// `Received`
    pub const RECEIVED: &'static str = "Received";
    /// `Resent-Date`
    pub const RESENT_DATE: &'static str = "Resent-Date";
    /// `Resent-From`
    pub const RESENT_FROM: &'static str = "Resent-From";
    /// `Resent-Sender`
    pub const RESENT_SENDER: &'static str = "Resent-Sender";
    /// `Resent-To`
    pub const RESENT_TO: &'static str = "Resent-To";
    /// `Resent-Cc`
    pub const RESENT_CC: &'static str = "Resent-Cc";
    /// `Resent-Bcc`
    pub const RESENT_BCC: &'static str = "Resent-Bcc";
    /// `Resent-Message-ID`
    pub const RESENT_MESSAGE_ID: &'static str = "Resent-Message-ID";
    /// `Date`
    pub const DATE: &'static str = "Date";
    /// `From`
    pub const FROM: &'static str = "From";
    /// `Sender`
    pub const SENDER: &'static str = "Sender";
    /// `Reply-To`
    pub const REPLY_TO: &'static str = "Reply-To";
    /// `To`
    pub const TO: &'static str = "To";
    /// `Cc`
    pub const CC: &'static str = "Cc";
    /// `Bcc`
    pub const BCC: &'static str = "Bcc";
    /// `Message-ID`
    pub const MESSAGE_ID: &'static str = "Message-ID";
    /// `In-Reply-To`
    pub const IN_REPLY_TO: &'static str = "In-Reply-To";
    /// `References`
    pub const REFERENCES: &'static str = "References";
    /// `Subject`
    pub const SUBJECT: &'static str = "Subject";
    /// `Comments`
    pub const COMMENTS: &'static str = "Comments";
    /// `Keywords`
    pub const KEYWORDS: &'static str = "Keywords";
    /// `MIME-Version`
    pub const MIME_VERSION: &'static str = "MIME-Version";
    /// `Content-Type`
    pub const CONTENT_TYPE: &'static str = "Content-Type";
    /// `Content-Transfer-Encoding`
    pub const CONTENT_TRANSFER_ENCODING: &'static str = "Content-Transfer-Encoding";
    /// `Content-ID`
    pub const CONTENT_ID: &'static str = "Content-ID";
    /// `Content-Description`
    pub const CONTENT_DESCRIPTION: &'static str = "Content-Description";
    /// `Content-Disposition`
    pub const CONTENT_DISPOSITION: &'static str = "Content-Disposition";
    /// `Content-Language`
    pub const CONTENT_LANGUAGE: &'static str = "Content-Language";
    /// `Content-Base`
    pub const CONTENT_BASE: &'static str = "Content-Base";
    /// `Content-Location`
    pub const CONTENT_LOCATION: &'static str = "Content-Location";
    /// `Content-features`
    pub const CONTENT_FEATURES: &'static str = "Content-features";
    /// `Content-Alternative`
    pub const CONTENT_ALTERNATIVE: &'static str = "Content-Alternative";
    /// `Content-MD5`
    pub const CONTENT_MD5: &'static str = "Content-MD5";
    /// `Content-Duration`
    pub const CONTENT_DURATION: &'static str = "Content-Duration";
    /// `Auto-Submitted`
    pub const AUTO_SUBMITTED: &'static str = "Auto-Submitted";
}

/// Concrete header parser kind mapped by header name or selected explicitly via `get_header_as`.
///
/// PHP equivalent: `HeaderFactory::$types`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderKind {
    /// Generic RFC 5322 header with comments, quoted strings, and RFC 2047 decoding.
    Generic,
    /// `Subject` header (preserves literal quotes and parentheses, decodes RFC 2047).
    Subject,
    /// Mailbox address list and group header (`From`, `To`, `Cc`, `Bcc`, `Reply-To`, ...).
    Address,
    /// RFC 5322 / 2822 date header (`Date`, `Resent-Date`, `Delivery-Date`, `Expires`, ...).
    Date,
    /// Identifier list header (`Message-ID`, `Content-ID`, `In-Reply-To`, `References`).
    Id,
    /// Parameterized header (`Content-Type`, `Content-Disposition`, `DKIM-Signature`, ...).
    Parameter,
    /// Trace `Received` header.
    Received,
}

impl HeaderKind {
    /// Returns the PHP class short name corresponding to this header kind.
    #[must_use]
    pub const fn php_class_name(self) -> &'static str {
        match self {
            Self::Generic => "GenericHeader",
            Self::Subject => "SubjectHeader",
            Self::Address => "AddressHeader",
            Self::Date => "DateHeader",
            Self::Id => "IdHeader",
            Self::Parameter => "ParameterHeader",
            Self::Received => "ReceivedHeader",
        }
    }

    /// Resolves the default [`HeaderKind`] for a header name matching `HeaderFactory`.
    ///
    /// Uses ASCII case-insensitive equality with punctuation preserved so non-standard names
    /// (such as `Content_Type`) cannot alias structural MIME headers.
    #[must_use]
    pub fn for_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "from" | "to" | "cc" | "bcc" | "sender" | "reply-to" | "resent-from" | "resent-to"
            | "resent-cc" | "resent-bcc" | "resent-reply-to" | "return-path" | "delivered-to" => {
                Self::Address
            }
            "date" | "resent-date" | "delivery-date" | "expires" | "expiry-date" | "reply-by" => Self::Date,
            "content-type"
            | "content-disposition"
            | "received-spf"
            | "authentication-results"
            | "dkim-signature"
            | "autocrypt" => Self::Parameter,
            "subject" => Self::Subject,
            "message-id" | "content-id" | "in-reply-to" | "references" => Self::Id,
            "received" => Self::Received,
            _ => Self::Generic,
        }
    }
}

/// Normalizes a header name by lowercasing ASCII letters and stripping all non-alphanumeric
/// characters.
///
/// PHP equivalent: `HeaderFactory::getNormalizedHeaderName()`.
#[must_use]
pub fn normalize_header_name(name: &str) -> String {
    name.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect()
}

/// Validates a caller-supplied RFC 5322 header name (`ftext`: printable ASCII `0x21..=0x7E`
/// excluding `:`).
pub fn validate_header_name(name: &str) -> Result<(), MailMimeError> {
    if name.is_empty() || !name.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b':') {
        return Err(MailMimeError::InvalidHeaderName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Validates a caller-supplied raw header value to block header injection.
///
/// Rejects NUL bytes and any `\r` or `\n` that is not a valid RFC 5322 folding sequence
/// (`\r\n ` or `\r\n\t`).
pub fn validate_header_value(name: &str, value: &str) -> Result<(), MailMimeError> {
    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            0 => {
                return Err(MailMimeError::InvalidHeaderValue {
                    name: name.to_owned(),
                });
            }
            b'\r' => {
                if i + 2 < bytes.len()
                    && bytes[i + 1] == b'\n'
                    && (bytes[i + 2] == b' ' || bytes[i + 2] == b'\t')
                {
                    i += 3;
                    continue;
                }
                return Err(MailMimeError::InvalidHeaderValue {
                    name: name.to_owned(),
                });
            }
            b'\n' => {
                return Err(MailMimeError::InvalidHeaderValue {
                    name: name.to_owned(),
                });
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// A single parsed element of a header returned by [`Header::parts`] and [`Header::all_parts`].
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\IHeaderPart` (`LiteralPart`, `CommentPart`,
/// `Token`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderPart {
    /// Non-comment decoded header content or token.
    Literal(String),
    /// Parenthesized RFC 5322 comment content.
    Comment(String),
}

impl HeaderPart {
    /// Returns the string value of this header part.
    #[must_use]
    pub fn value(&self) -> &str {
        match self {
            Self::Literal(v) | Self::Comment(v) => v.as_str(),
        }
    }

    /// Returns true if this part is a parenthesized comment.
    #[must_use]
    pub const fn is_comment(&self) -> bool {
        matches!(self, Self::Comment(_))
    }
}

/// Counts lexical tokens in a raw header value, charging both contiguous words and structural
/// RFC 5322 delimiters (`, ; = : < > ( ) "`) so dense delimiter-separated headers cannot bypass
/// token budgets.
pub(crate) fn count_lexical_tokens(s: &str) -> usize {
    let mut count = 0usize;
    let mut in_word = false;
    for b in s.bytes() {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                in_word = false;
            }
            b',' | b';' | b'=' | b':' | b'<' | b'>' | b'(' | b')' | b'"' => {
                count = count.saturating_add(1);
                in_word = false;
            }
            _ => {
                if !in_word {
                    count = count.saturating_add(1);
                    in_word = true;
                }
            }
        }
    }
    count
}

/// Parsed typed payload for a [`Header`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderData {
    /// Generic or Subject header decoded value.
    Generic(Option<String>),
    /// Parsed `AddressHeader`.
    Address(ParsedAddressHeader),
    /// Parsed `DateHeader` (value string + optional timestamp).
    Date {
        /// Uncommented date string.
        text: Option<String>,
        /// Parsed timestamp, if valid.
        date_time: Option<DateTime>,
    },
    /// Parsed `IdHeader` (list of angle-stripped identifiers).
    Id(Vec<String>),
    /// Parsed `ParameterHeader`.
    Parameter(ParsedParameterHeader),
    /// Parsed `ReceivedHeader`.
    Received(Box<ParsedReceivedHeader>),
}

/// A parsed MIME email header with raw, decoded, and typed accessors.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\IHeader` and its concrete subclasses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    name: String,
    raw_value: String,
    kind: HeaderKind,
    comments: Vec<String>,
    data: HeaderData,
    errors: ErrorBag,
    rejected: bool,
}

impl Header {
    /// Parses a header using the default [`HeaderKind`] mapped from `name`.
    ///
    /// PHP equivalent: `HeaderFactory::newInstance()`.
    #[must_use]
    pub fn parse(name: impl Into<String>, raw_value: impl Into<String>, limits: &ParserLimits) -> Self {
        let name = name.into();
        let kind = HeaderKind::for_name(&name);
        Self::parse_as(name, raw_value, kind, limits)
    }

    /// Parses a header using an explicit [`HeaderKind`].
    ///
    /// PHP equivalent: `HeaderFactory::newInstanceOf()` / `IMimePart::getHeaderAs()`.
    #[must_use]
    pub fn parse_as(
        name: impl Into<String>,
        raw_value: impl Into<String>,
        kind: HeaderKind,
        limits: &ParserLimits,
    ) -> Self {
        let name = name.into();
        let raw_value = raw_value.into();
        let mut errors = ErrorBag::new();
        let max_depth = limits.max_comment_depth;
        let max_tokens = limits.max_header_token_count;
        let max_bytes = limits.max_header_size_bytes;

        let raw_len = name.len().saturating_add(raw_value.len());
        if raw_len > max_bytes {
            let short_name = truncate_diagnostic_label(&name, 64);
            errors.push(Diagnostic::new(
                format!("Header {short_name:?} exceeded maximum byte size ({raw_len} > {max_bytes})"),
                DiagnosticLevel::Error,
                short_name.clone(),
            ));
            return Self {
                name: short_name,
                raw_value: String::new(),
                kind,
                comments: Vec::new(),
                data: HeaderData::Generic(None),
                errors,
                rejected: true,
            };
        }

        // Enforce lexical token budget across words and structural delimiters so hostile headers
        // (dense `;`, `,`, `=`, `(` lists without whitespace) cannot trigger excessive allocations.
        let lexical_tokens = count_lexical_tokens(&raw_value);
        if lexical_tokens > max_tokens {
            let short_name = truncate_diagnostic_label(&name, 64);
            errors.push(Diagnostic::new(
                format!(
                    "Header {short_name:?} exceeded maximum token count ({lexical_tokens} > {max_tokens})"
                ),
                DiagnosticLevel::Error,
                short_name.clone(),
            ));
            return Self {
                name: short_name,
                raw_value: String::new(),
                kind,
                comments: Vec::new(),
                data: HeaderData::Generic(None),
                errors,
                rejected: true,
            };
        }

        let (comments, data, comment_depth_exceeded) = match kind {
            HeaderKind::Subject => {
                let unfolded = unfold_header_value(&raw_value);
                let decoded = decode_encoded_words(&unfolded);
                let val = if decoded.is_empty() { None } else { Some(decoded) };
                (Vec::new(), HeaderData::Generic(val), false)
            }
            HeaderKind::Generic => {
                let (uncommented, comments, exceeded) = strip_comments_preserve_nested(&raw_value, max_depth);
                let unquoted = unquote_generic(&uncommented);
                let decoded = decode_encoded_words(&unquoted);
                let collapsed = collapse_generic_ws(&decoded);
                let val = if collapsed.is_empty() {
                    None
                } else {
                    Some(collapsed)
                };
                (comments, HeaderData::Generic(val), exceeded)
            }
            HeaderKind::Address => {
                let (uncommented, comments, exceeded) = strip_comments_preserve_nested(&raw_value, max_depth);
                let parsed = parse_address_list(&uncommented);
                (comments, HeaderData::Address(parsed), exceeded)
            }
            HeaderKind::Date => {
                let (uncommented, comments, exceeded) = strip_comments_preserve_nested(&raw_value, max_depth);
                let trimmed = collapse_generic_ws(&uncommented);
                let dt = parse_rfc5322_date(&trimmed);
                if dt.is_none() && !trimmed.is_empty() {
                    errors.push(Diagnostic::new(
                        format!("Unable to parse date from header value: {trimmed:?}"),
                        DiagnosticLevel::Notice,
                        name.clone(),
                    ));
                }
                let text = if trimmed.is_empty() { None } else { Some(trimmed) };
                (comments, HeaderData::Date { text, date_time: dt }, exceeded)
            }
            HeaderKind::Id => {
                let (uncommented, comments, exceeded) = strip_comments_preserve_nested(&raw_value, max_depth);
                let ids = parse_id_list(&uncommented);
                (comments, HeaderData::Id(ids), exceeded)
            }
            HeaderKind::Parameter => {
                let (uncommented, comments, exceeded) = strip_comments_preserve_nested(&raw_value, max_depth);
                let parsed = parse_parameter_header(&uncommented);
                (comments, HeaderData::Parameter(parsed), exceeded)
            }
            HeaderKind::Received => {
                let (parsed, comments, exceeded) = parse_received_header(&raw_value, max_depth);
                (comments, HeaderData::Received(Box::new(parsed)), exceeded)
            }
        };

        if comment_depth_exceeded {
            errors.push(Diagnostic::new(
                format!("Header {name:?} exceeded maximum comment nesting depth ({max_depth})"),
                DiagnosticLevel::Warning,
                name.clone(),
            ));
        }

        Self {
            name,
            raw_value,
            kind,
            comments,
            data,
            errors,
            rejected: false,
        }
    }

    /// Returns true if this header was rejected during standalone parsing for exceeding byte or
    /// lexical-token budgets.
    #[must_use]
    pub const fn is_rejected(&self) -> bool {
        self.rejected
    }

    /// Returns the original header name.
    ///
    /// PHP equivalent: `IHeader::getName()`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the raw (unfolded) header value.
    ///
    /// PHP equivalent: `IHeader::getRawValue()`.
    #[must_use]
    pub fn raw_value(&self) -> &str {
        &self.raw_value
    }

    /// Returns the resolved [`HeaderKind`].
    #[must_use]
    pub const fn kind(&self) -> HeaderKind {
        self.kind
    }

    /// Returns comments extracted from the header.
    ///
    /// PHP equivalent: `IHeader::getComments()`.
    #[must_use]
    pub fn comments(&self) -> &[String] {
        &self.comments
    }

    /// Returns the primary parsed value of the header, or `None` if empty.
    ///
    /// PHP equivalent: `IHeader::getValue()`.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match &self.data {
            HeaderData::Generic(v) => v.as_deref(),
            HeaderData::Address(a) => a.first_value(),
            HeaderData::Date { text, .. } => text.as_deref(),
            HeaderData::Id(ids) => ids.first().map(String::as_str),
            HeaderData::Parameter(p) => p.value.as_deref(),
            HeaderData::Received(_) => {
                if self.raw_value.is_empty() {
                    None
                } else {
                    Some(self.raw_value.as_str())
                }
            }
        }
    }

    /// Returns the full decoded value reconstructed from parsed parts (excluding comments).
    ///
    /// PHP equivalent: `IHeader::getDecodedValue()`.
    #[must_use]
    pub fn decoded_value(&self) -> String {
        match &self.data {
            HeaderData::Generic(v) => v.clone().unwrap_or_default(),
            HeaderData::Address(a) => a.decoded_value(),
            HeaderData::Date { text, .. } => text.clone().unwrap_or_default(),
            HeaderData::Id(ids) => ids.concat(),
            HeaderData::Parameter(p) => p.decoded_value(),
            HeaderData::Received(r) => r.decoded_value(&self.raw_value),
        }
    }

    /// Returns the non-comment parsed parts of this header.
    ///
    /// PHP equivalent: `IHeader::getParts()`.
    #[must_use]
    pub fn parts(&self) -> Vec<HeaderPart> {
        let mut out = Vec::new();
        match &self.data {
            HeaderData::Generic(Some(v)) => out.push(HeaderPart::Literal(v.clone())),
            HeaderData::Generic(None) => {}
            HeaderData::Date { text: Some(t), .. } => out.push(HeaderPart::Literal(t.clone())),
            HeaderData::Date { text: None, .. } => {}
            HeaderData::Id(ids) => {
                for id in ids {
                    out.push(HeaderPart::Literal(id.clone()));
                }
            }
            HeaderData::Address(addr) => {
                for a in &addr.addresses {
                    out.push(HeaderPart::Literal(a.email.clone()));
                }
            }
            HeaderData::Parameter(param) => {
                if let Some(ref v) = param.value
                    && !v.is_empty()
                {
                    out.push(HeaderPart::Literal(v.clone()));
                }
                for p in &param.parameters {
                    out.push(HeaderPart::Literal(format!("{}={}", p.name, p.value)));
                }
            }
            HeaderData::Received(rec) => {
                for (k, v) in &rec.clause_values {
                    out.push(HeaderPart::Literal(format!("{k}={v}")));
                }
            }
        }
        out
    }

    /// Returns all parsed parts of this header, including parenthesized comments.
    ///
    /// PHP equivalent: `IHeader::getAllParts()`.
    #[must_use]
    pub fn all_parts(&self) -> Vec<HeaderPart> {
        let mut out = self.parts();
        for c in &self.comments {
            out.push(HeaderPart::Comment(c.clone()));
        }
        out
    }

    /// Returns the raw archival header line `<Name>: <RawValue>` without re-validating wire
    /// syntax.
    ///
    /// Use [`Self::to_header_line_checked`] when emitting headers onto an outgoing SMTP/MIME wire
    /// stream.
    ///
    /// PHP equivalent: `IHeader::__toString()`.
    #[must_use]
    pub fn to_header_line(&self) -> String {
        format!("{}: {}", self.name, self.raw_value)
    }

    /// Validates the header name and raw value against RFC 5322 injection rules (rejecting NUL
    /// bytes, unescaped bare CR/LF, and headers rejected by resource budgets) and returns
    /// `<Name>: <RawValue>`.
    pub fn to_header_line_checked(&self) -> Result<String, MailMimeError> {
        if self.rejected {
            return Err(MailMimeError::LimitExceeded {
                detail: format!("header {:?} exceeded parser resource limits", self.name),
            });
        }
        validate_header_name(&self.name)?;
        validate_header_value(&self.name, &self.raw_value)?;
        Ok(format!("{}: {}", self.name, self.raw_value))
    }

    /// Returns typed address header data if this header was parsed as [`HeaderKind::Address`].
    #[must_use]
    pub fn as_address(&self) -> Option<&ParsedAddressHeader> {
        match &self.data {
            HeaderData::Address(a) => Some(a),
            _ => None,
        }
    }

    /// Returns all parsed addresses (empty slice if not an address header).
    ///
    /// PHP equivalent: `AddressHeader::getAddresses()`.
    #[must_use]
    pub fn addresses(&self) -> &[Address] {
        self.as_address().map_or(&[], |a| a.addresses.as_slice())
    }

    /// Returns all parsed address groups (empty slice if not an address header).
    ///
    /// PHP equivalent: `AddressHeader::getGroups()`.
    #[must_use]
    pub fn groups(&self) -> &[AddressGroup] {
        self.as_address().map_or(&[], |a| a.groups.as_slice())
    }

    /// Returns the parsed [`DateTime`] if this is a `DateHeader` or `ReceivedHeader` with a valid
    /// date.
    ///
    /// PHP equivalent: `DateHeader::getDateTime()` / `ReceivedHeader::getDateTime()`.
    #[must_use]
    pub fn date_time(&self) -> Option<DateTime> {
        match &self.data {
            HeaderData::Date { date_time, .. } => *date_time,
            HeaderData::Received(r) => r.date_time,
            _ => None,
        }
    }

    /// Returns the first ID if this header was parsed as [`HeaderKind::Id`].
    ///
    /// PHP equivalent: `IdHeader::getId()`.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        match &self.data {
            HeaderData::Id(ids) => ids.first().map(String::as_str),
            _ => None,
        }
    }

    /// Returns all IDs if this header was parsed as [`HeaderKind::Id`].
    ///
    /// PHP equivalent: `IdHeader::getIds()`.
    #[must_use]
    pub fn ids(&self) -> &[String] {
        match &self.data {
            HeaderData::Id(ids) => ids.as_slice(),
            _ => &[],
        }
    }

    /// Returns typed parameter header data if this header was parsed as [`HeaderKind::Parameter`].
    #[must_use]
    pub fn as_parameter(&self) -> Option<&ParsedParameterHeader> {
        match &self.data {
            HeaderData::Parameter(p) => Some(p),
            _ => None,
        }
    }

    /// Returns all parsed parameters (empty slice if not a parameter header).
    #[must_use]
    pub fn parameters(&self) -> &[Parameter] {
        self.as_parameter().map_or(&[], |p| p.parameters.as_slice())
    }

    /// Returns true if a parameter named `name` exists on this header.
    ///
    /// PHP equivalent: `ParameterHeader::hasParameter()`.
    #[must_use]
    pub fn has_parameter(&self, name: &str) -> bool {
        match &self.data {
            HeaderData::Parameter(p) => p.has_parameter(name),
            HeaderData::Received(r) => r.value_for(name).is_some(),
            _ => false,
        }
    }

    /// Returns true if a parameter named `name` appeared more than once on this header.
    #[must_use]
    pub fn has_duplicate_parameter(&self, name: &str) -> bool {
        match &self.data {
            HeaderData::Parameter(p) => p.has_duplicate_parameter(name),
            _ => false,
        }
    }

    /// Returns the value of parameter `name` (or `Received` clause), or `None`.
    ///
    /// PHP equivalent: `ParameterHeader::getValueFor()`.
    #[must_use]
    pub fn parameter_value(&self, name: &str) -> Option<&str> {
        match &self.data {
            HeaderData::Parameter(p) => p.value_for(name),
            HeaderData::Received(r) => r.value_for(name),
            _ => None,
        }
    }

    /// Returns typed `Received` header data if this header was parsed as [`HeaderKind::Received`].
    #[must_use]
    pub fn as_received(&self) -> Option<&ParsedReceivedHeader> {
        match &self.data {
            HeaderData::Received(r) => Some(r),
            _ => None,
        }
    }

    /// Returns the diagnostic error bag for this header.
    #[must_use]
    pub fn error_bag(&self) -> &ErrorBag {
        &self.errors
    }

    /// Returns true if this header has diagnostics at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasErrors()`.
    #[must_use]
    pub fn has_errors(&self, min_level: DiagnosticLevel) -> bool {
        self.errors.has_errors(min_level)
    }
}

impl fmt::Display for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.raw_value)
    }
}

fn truncate_diagnostic_label(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn unfold_header_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\n' {
            i += 1;
            continue;
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn unquote_generic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn collapse_generic_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.trim().chars() {
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn parse_id_list(uncommented: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut chars = uncommented.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        if c == '<' {
            let mut id = String::new();
            for next in chars.by_ref() {
                if next == '>' {
                    break;
                }
                if !next.is_whitespace() {
                    id.push(next);
                }
            }
            if !id.is_empty() {
                ids.push(id);
            }
        } else {
            let mut token = String::new();
            token.push(c);
            while let Some(&next) = chars.peek() {
                if next.is_whitespace() || next == '<' {
                    break;
                }
                token.push(next);
                chars.next();
            }
            let cleaned = token.trim_matches(['<', '>']);
            if !cleaned.is_empty() {
                ids.push(cleaned.to_owned());
            }
        }
    }
    ids
}
