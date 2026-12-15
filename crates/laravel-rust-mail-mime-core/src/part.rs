//! MIME, non-MIME, and UUEncoded message parts, tree traversal, filters, and serialization.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`MessagePart`, `MultiPart`,
//! `MimePart`, `NonMimePart`, `UUEncodedPart`, `PartFilter`), BSD-2-Clause.

use std::io::Write;

use crate::charset::{convert_bytes_bounded, decode_to_utf8_bounded, encode_from_utf8_bounded};
use crate::encoding::{decode_transfer_encoding_bounded, encode_transfer_encoding, encode_uuencode};
use crate::error::{Diagnostic, DiagnosticLevel, ErrorBag, MailMimeError};
use crate::filename::sanitize_filename;
use crate::header::{
    Header, HeaderConsts, HeaderKind, normalize_header_name, validate_header_name, validate_header_value,
};
use crate::limits::{DEFAULT_CHARSET, DEFAULT_FALLBACK_CHARSET, ParserConfig, ParserLimits};

/// Kind of a [`Part`] in the parsed message tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartKind {
    /// Standard MIME part with headers and optional content/children.
    Mime,
    /// Non-MIME root message part (plain RFC 5322 without `Content-Type` / `MIME-Version`).
    NonMime,
    /// Non-MIME UUEncoded attachment part (`begin <mode> <filename>` ... `end`).
    UuEncoded,
}

/// A single part in an email message tree (the root message or any nested MIME / UUEncoded child).
///
/// Combines the PHP interfaces `IMessagePart`, `IMimePart`, `IMultiPart`, and `IUUEncodedPart`.
#[derive(Debug, Clone)]
pub struct Part {
    pub(crate) kind: PartKind,
    pub(crate) raw_headers: Vec<(String, String)>,
    pub(crate) raw_body: Option<Vec<u8>>,
    /// Decoded content bytes stored when a part's content was mutated programmatically.
    pub(crate) edited_content: Option<Vec<u8>>,
    /// Charset of `edited_content` when set programmatically.
    pub(crate) edited_content_charset: Option<String>,
    /// Original unedited bytes of the entire part (headers + body + children) for exact
    /// round-trip serialization of unmodified parsed parts and signed messages.
    pub(crate) original_raw: Option<Vec<u8>>,
    pub(crate) modified: bool,
    pub(crate) children: Vec<Part>,
    pub(crate) is_signature_part: bool,
    pub(crate) within_attached_multipart: bool,
    pub(crate) fallback_charset: String,
    pub(crate) charset_override: Option<(String, bool)>,
    pub(crate) uu_filename: Option<String>,
    pub(crate) uu_mode: Option<u32>,
    pub(crate) errors: ErrorBag,
    pub(crate) config: ParserConfig,
}

impl Part {
    /// Creates a new empty MIME part with default configuration.
    #[must_use]
    pub fn new_mime() -> Self {
        Self::new_mime_with_config(ParserConfig::default())
    }

    /// Creates a new empty MIME part using `config`.
    #[must_use]
    pub fn new_mime_with_config(config: ParserConfig) -> Self {
        Self {
            kind: PartKind::Mime,
            raw_headers: Vec::new(),
            raw_body: None,
            edited_content: None,
            edited_content_charset: None,
            original_raw: None,
            modified: true,
            children: Vec::new(),
            is_signature_part: false,
            within_attached_multipart: false,
            fallback_charset: config.fallback_charset.clone(),
            charset_override: None,
            uu_filename: None,
            uu_mode: None,
            errors: ErrorBag::new(),
            config,
        }
    }

    /// Creates a new UUEncoded part with the given `filename` and `unix_file_mode` (decimal
    /// representation such as `644`, matching PHP's `UUEncodedPart::getUnixFileMode()`).
    #[must_use]
    pub fn new_uuencoded(
        filename: Option<String>,
        unix_file_mode: Option<u32>,
        config: ParserConfig,
    ) -> Self {
        Self {
            kind: PartKind::UuEncoded,
            raw_headers: Vec::new(),
            raw_body: None,
            edited_content: None,
            edited_content_charset: None,
            original_raw: None,
            modified: true,
            children: Vec::new(),
            is_signature_part: false,
            within_attached_multipart: false,
            fallback_charset: config.fallback_charset.clone(),
            charset_override: None,
            uu_filename: filename,
            uu_mode: unix_file_mode,
            errors: ErrorBag::new(),
            config,
        }
    }

    /// Returns the kind of this part ([`PartKind::Mime`], [`PartKind::NonMime`], or
    /// [`PartKind::UuEncoded`]).
    #[must_use]
    pub const fn kind(&self) -> PartKind {
        self.kind
    }

    /// Returns true if this part is a MIME part.
    ///
    /// PHP equivalent: `IMessagePart::isMime()`.
    #[must_use]
    pub const fn is_mime(&self) -> bool {
        matches!(self.kind, PartKind::Mime)
    }

    /// Returns true if this part's content type starts with `multipart/`.
    ///
    /// PHP equivalent: `IMimePart::isMultiPart()`.
    #[must_use]
    pub fn is_multipart(&self) -> bool {
        if !self.is_mime() {
            return false;
        }
        self.content_type().starts_with("multipart/")
    }

    /// Returns true if this part is the signature child (2nd child) of a `multipart/signed`
    /// parent.
    ///
    /// PHP equivalent: `IMimePart::isSignaturePart()`.
    #[must_use]
    pub const fn is_signature_part(&self) -> bool {
        self.is_signature_part
    }

    /// Returns true if this part has a body/content payload.
    ///
    /// PHP equivalent: `IMessagePart::hasContent()`.
    #[must_use]
    pub fn has_content(&self) -> bool {
        self.edited_content.is_some() || self.raw_body.is_some()
    }

    /// Returns true if this part is treated as text (has a resolved charset).
    ///
    /// PHP equivalent: `IMessagePart::isTextPart()`.
    #[must_use]
    pub fn is_text_part(&self) -> bool {
        if matches!(self.kind, PartKind::UuEncoded) {
            return false;
        }
        self.charset().is_some()
    }

    /// Returns the lowercased MIME content type, defaulting to `"text/plain"` (or
    /// `"application/octet-stream"` for UUEncoded parts).
    ///
    /// PHP equivalent: `IMessagePart::getContentType()`.
    #[must_use]
    pub fn content_type(&self) -> String {
        let default = match self.kind {
            PartKind::UuEncoded => "application/octet-stream",
            PartKind::Mime | PartKind::NonMime => "text/plain",
        };
        self.content_type_or(default)
    }

    /// Returns the lowercased MIME content type, or `default` if absent.
    ///
    /// PHP equivalent: `IMessagePart::getContentType($default)`.
    #[must_use]
    pub fn content_type_or(&self, default: &str) -> String {
        if matches!(self.kind, PartKind::UuEncoded) {
            return "application/octet-stream".to_owned();
        }
        self.header_value(HeaderConsts::CONTENT_TYPE)
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_else(|| default.to_ascii_lowercase())
    }

    /// Returns the uppercased charset of this part, or `None` if not applicable.
    ///
    /// Matches PHP `MimePart::getCharset()`: if no `charset` parameter is present (or it is
    /// `"binary"`) and the content type is `text/plain` or `text/html`, returns the configured
    /// fallback charset (`ISO-8859-1` by default).
    ///
    /// PHP equivalent: `IMessagePart::getCharset()`.
    #[must_use]
    pub fn charset(&self) -> Option<String> {
        if matches!(self.kind, PartKind::UuEncoded) {
            return None;
        }
        let param = self.header_parameter(HeaderConsts::CONTENT_TYPE, "charset");
        match param {
            Some(ref cs) if !cs.eq_ignore_ascii_case("binary") => Some(cs.to_ascii_uppercase()),
            _ => {
                let ct = self.content_type();
                if ct == "text/plain" || ct == "text/html" {
                    Some(self.fallback_charset.to_ascii_uppercase())
                } else {
                    None
                }
            }
        }
    }

    /// Returns the effective content disposition (`"inline"` or `"attachment"`), defaulting to
    /// `"inline"` for MIME/non-MIME parts and `"attachment"` for UUEncoded parts.
    ///
    /// PHP equivalent: `IMessagePart::getContentDisposition()`.
    #[must_use]
    pub fn content_disposition(&self) -> Option<String> {
        match self.kind {
            PartKind::UuEncoded => Some("attachment".to_owned()),
            PartKind::NonMime => Some("inline".to_owned()),
            PartKind::Mime => self.content_disposition_or(Some("inline")),
        }
    }

    /// Returns the content disposition if set to `"inline"` or `"attachment"`, otherwise `default`.
    ///
    /// PHP equivalent: `IMessagePart::getContentDisposition($default)`.
    #[must_use]
    pub fn content_disposition_or(&self, default: Option<&str>) -> Option<String> {
        if matches!(self.kind, PartKind::UuEncoded) {
            return Some("attachment".to_owned());
        }
        if let Some(val) = self.header_value(HeaderConsts::CONTENT_DISPOSITION) {
            let lower = val.to_ascii_lowercase();
            if lower == "inline" || lower == "attachment" {
                return Some(lower);
            }
        }
        default.map(str::to_owned)
    }

    /// Returns the lowercased `Content-Transfer-Encoding` value, defaulting to `"7bit"` (or
    /// `"x-uuencode"` for UUEncoded parts).
    ///
    /// PHP equivalent: `IMessagePart::getContentTransferEncoding()`.
    #[must_use]
    pub fn content_transfer_encoding(&self) -> Option<String> {
        match self.kind {
            PartKind::UuEncoded => Some("x-uuencode".to_owned()),
            PartKind::NonMime => Some("7bit".to_owned()),
            PartKind::Mime => self.content_transfer_encoding_or(Some("7bit")),
        }
    }

    /// Returns the lowercased `Content-Transfer-Encoding` value, or `default` if absent or
    /// unrecognized.
    ///
    /// PHP equivalent: `IMessagePart::getContentTransferEncoding($default)`.
    #[must_use]
    pub fn content_transfer_encoding_or(&self, default: Option<&str>) -> Option<String> {
        if matches!(self.kind, PartKind::UuEncoded) {
            return Some("x-uuencode".to_owned());
        }
        if let Some(val) = self.header_value(HeaderConsts::CONTENT_TRANSFER_ENCODING) {
            let lower = val.to_ascii_lowercase();
            let normalized = match lower.as_str() {
                "7bit" | "8bit" | "binary" | "quoted-printable" | "base64" => Some(lower),
                "x-uuencode" | "uuencode" => Some("x-uuencode".to_owned()),
                _ => None,
            };
            if normalized.is_some() {
                return normalized;
            }
        }
        default.map(str::to_owned)
    }

    /// Returns the part's `Content-ID` (angle brackets stripped), if present.
    ///
    /// PHP equivalent: `IMessagePart::getContentId()`.
    #[must_use]
    pub fn content_id(&self) -> Option<String> {
        if !self.is_mime() {
            return None;
        }
        self.header(HeaderConsts::CONTENT_ID, 0)
            .and_then(|h| h.id().map(str::to_owned))
    }

    /// Returns the **sanitised** filename for this part, or `None` if no safe filename exists.
    ///
    /// Deliberate security divergence from PHP's `IMessagePart::getFilename()`: strips NUL bytes,
    /// ASCII control characters, path separators (`/` and `\`), and rejects `.` / `..`. Use
    /// [`Self::raw_filename`] if you specifically need the unmodified header parameter value.
    #[must_use]
    pub fn filename(&self) -> Option<String> {
        self.raw_filename().and_then(|raw| sanitize_filename(&raw))
    }

    /// Returns the unmodified filename from `Content-Disposition`'s `filename` parameter, falling
    /// back to `Content-Type`'s `name` parameter (or the UUEncode `begin` line filename).
    ///
    /// Warning: this value comes directly from untrusted email headers and may contain path
    /// traversal sequences or control characters. Prefer [`Self::filename`] when deriving file or
    /// storage paths.
    #[must_use]
    pub fn raw_filename(&self) -> Option<String> {
        if matches!(self.kind, PartKind::UuEncoded) {
            return self.uu_filename.clone();
        }
        self.header_parameter(HeaderConsts::CONTENT_DISPOSITION, "filename")
            .or_else(|| self.header_parameter(HeaderConsts::CONTENT_TYPE, "name"))
    }

    /// Sets the filename of a UUEncoded part (replacing control characters with spaces matching
    /// PHP `UUEncodedPart::setFilename()`).
    ///
    /// PHP equivalent: `IUUEncodedPart::setFilename()`.
    pub fn set_uu_filename(&mut self, filename: &str) -> &mut Self {
        let cleaned: String = filename
            .chars()
            .map(|c| {
                let cp = c as u32;
                if cp < 0x20 || cp == 0x7F { ' ' } else { c }
            })
            .collect();
        self.uu_filename = Some(cleaned);
        self.mark_modified();
        self
    }

    /// Returns the Unix file mode for a UUEncoded part (decimal integer such as `644`), if set.
    ///
    /// PHP equivalent: `IUUEncodedPart::getUnixFileMode()`.
    #[must_use]
    pub const fn unix_file_mode(&self) -> Option<u32> {
        self.uu_mode
    }

    /// Sets the Unix file mode for a UUEncoded part.
    ///
    /// PHP equivalent: `IUUEncodedPart::setUnixFileMode()`.
    pub fn set_unix_file_mode(&mut self, mode: u32) -> &mut Self {
        self.uu_mode = Some(mode);
        self.mark_modified();
        self
    }

    /// Overrides the source charset used when decoding this part's content.
    ///
    /// PHP equivalent: `IMessagePart::setCharsetOverride()`.
    pub fn set_charset_override(
        &mut self,
        charset: impl Into<String>,
        only_if_no_charset: bool,
    ) -> &mut Self {
        self.charset_override = Some((charset.into(), only_if_no_charset));
        self
    }

    /// Returns the decoded binary content of this part (after Content-Transfer-Encoding decoding,
    /// without charset conversion), or `Ok(None)` if this part has no content.
    ///
    /// Enforces [`ParserLimits::max_decoded_part_bytes`].
    ///
    /// PHP equivalent: `IMessagePart::getBinaryContentStream()`.
    pub fn binary_content(&self) -> Result<Option<Vec<u8>>, MailMimeError> {
        if let Some(ref edited) = self.edited_content {
            let max = self.config.limits.max_decoded_part_bytes;
            if edited.len() > max {
                return Err(MailMimeError::DecodedSizeExceeded { limit: max });
            }
            return Ok(Some(edited.clone()));
        }
        let Some(ref raw) = self.raw_body else {
            return Ok(None);
        };
        let cte = self.content_transfer_encoding();
        let decoded =
            decode_transfer_encoding_bounded(raw, cte.as_deref(), self.config.limits.max_decoded_part_bytes)?;
        Ok(Some(decoded))
    }

    /// Returns the decoded content converted to UTF-8, or `Ok(None)` if this part has no content.
    ///
    /// PHP equivalent: `IMessagePart::getContent()`.
    pub fn content(&self) -> Result<Option<String>, MailMimeError> {
        let Some(bytes) = self.binary_content()? else {
            return Ok(None);
        };
        let source_charset = self.effective_source_charset();
        let max = self.config.limits.max_decoded_part_bytes;
        let Some(src_cs) = source_charset else {
            // Non-text part: return UTF-8 lossily (bounded).
            let s = String::from_utf8_lossy(&bytes).into_owned();
            if s.len() > max {
                return Err(MailMimeError::DecodedSizeExceeded { limit: max });
            }
            return Ok(Some(s));
        };
        let utf8 = decode_to_utf8_bounded(&bytes, &src_cs, max, self.config.throw_on_unsupported_charset)?;
        Ok(Some(utf8))
    }

    /// Returns the decoded content converted to `target_charset` bytes, or `Ok(None)` if this part
    /// has no content.
    ///
    /// PHP equivalent: `IMessagePart::getContent($charset)` / `IMessagePart::getContentStream($charset)`.
    pub fn content_in_charset(&self, target_charset: &str) -> Result<Option<Vec<u8>>, MailMimeError> {
        let Some(bytes) = self.binary_content()? else {
            return Ok(None);
        };
        let Some(src_cs) = self.effective_source_charset() else {
            return Ok(Some(bytes));
        };
        let converted = convert_bytes_bounded(
            &bytes,
            &src_cs,
            target_charset,
            self.config.limits.max_decoded_part_bytes,
            self.config.throw_on_unsupported_charset,
        )?;
        Ok(Some(converted))
    }

    fn effective_source_charset(&self) -> Option<String> {
        if let Some(ref edited_cs) = self.edited_content_charset {
            return Some(edited_cs.clone());
        }
        let header_cs = self.charset();
        if let Some((ref ov, only_if_none)) = self.charset_override
            && (!only_if_none || header_cs.is_none())
        {
            return Some(ov.clone());
        }
        header_cs
    }

    /// Writes the decoded binary content of this part to `writer`.
    ///
    /// PHP equivalent: `IMessagePart::saveContent()`.
    pub fn save_content<W: Write>(&self, mut writer: W) -> Result<(), MailMimeError> {
        if let Some(bytes) = self.binary_content()? {
            writer.write_all(&bytes)?;
        }
        Ok(())
    }

    /// Replaces this part's content with `data` (encoded in `charset`, typically `"UTF-8"`).
    ///
    /// PHP equivalent: `IMessagePart::setContent()` / `IMessagePart::attachContentStream()`.
    pub fn set_content(&mut self, data: impl Into<Vec<u8>>, charset: impl Into<String>) -> &mut Self {
        self.edited_content = Some(data.into());
        self.edited_content_charset = Some(charset.into());
        self.raw_body = None;
        self.mark_modified();
        self
    }

    /// Replaces this part's binary content without charset metadata.
    pub fn set_binary_content(&mut self, data: impl Into<Vec<u8>>) -> &mut Self {
        self.edited_content = Some(data.into());
        self.edited_content_charset = None;
        self.raw_body = None;
        self.mark_modified();
        self
    }

    /// Detaches/removes this part's content body.
    ///
    /// PHP equivalent: `IMessagePart::detachContentStream()`.
    pub fn detach_content(&mut self) -> &mut Self {
        self.edited_content = None;
        self.edited_content_charset = None;
        self.raw_body = None;
        self.mark_modified();
        self
    }

    // -----------------------------------------------------------------------
    // Header queries and mutations
    // -----------------------------------------------------------------------

    /// Returns the parsed [`Header`] with `name` at `offset` (0-based), or `None`.
    ///
    /// Header lookup is case-insensitive and ignores non-alphanumeric characters (matching PHP).
    ///
    /// PHP equivalent: `IMimePart::getHeader()`.
    #[must_use]
    pub fn header(&self, name: &str, offset: usize) -> Option<Header> {
        let norm = normalize_header_name(name);
        self.raw_headers
            .iter()
            .filter(|(k, _)| normalize_header_name(k) == norm)
            .nth(offset)
            .map(|(k, v)| Header::parse(k.clone(), v.clone(), &self.config.limits))
    }

    /// Returns the header with `name` at `offset`, explicitly parsed as `kind`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderAs()`.
    #[must_use]
    pub fn header_as(&self, name: &str, kind: HeaderKind, offset: usize) -> Option<Header> {
        let norm = normalize_header_name(name);
        self.raw_headers
            .iter()
            .filter(|(k, _)| normalize_header_name(k) == norm)
            .nth(offset)
            .map(|(k, v)| Header::parse_as(k.clone(), v.clone(), kind, &self.config.limits))
    }

    /// Returns all parsed headers on this part.
    ///
    /// PHP equivalent: `IMimePart::getAllHeaders()`.
    #[must_use]
    pub fn all_headers(&self) -> Vec<Header> {
        self.raw_headers
            .iter()
            .map(|(k, v)| Header::parse(k.clone(), v.clone(), &self.config.limits))
            .collect()
    }

    /// Returns all parsed headers matching `name`.
    ///
    /// PHP equivalent: `IMimePart::getAllHeadersByName()`.
    #[must_use]
    pub fn all_headers_by_name(&self, name: &str) -> Vec<Header> {
        let norm = normalize_header_name(name);
        self.raw_headers
            .iter()
            .filter(|(k, _)| normalize_header_name(k) == norm)
            .map(|(k, v)| Header::parse(k.clone(), v.clone(), &self.config.limits))
            .collect()
    }

    /// Returns all raw `(name, value)` header pairs in source order.
    ///
    /// PHP equivalent: `IMimePart::getRawHeaders()` / `getRawHeaderIterator()`.
    #[must_use]
    pub fn raw_headers(&self) -> &[(String, String)] {
        &self.raw_headers
    }

    /// Returns the primary parsed value of the first header matching `name`, or `None`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderValue()`.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<String> {
        self.header(name, 0).and_then(|h| h.value().map(str::to_owned))
    }

    /// Returns the decoded value of parameter `param` on header `header_name`, or `None`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderParameter()`.
    #[must_use]
    pub fn header_parameter(&self, header_name: &str, param: &str) -> Option<String> {
        self.header(header_name, 0)
            .and_then(|h| h.parameter_value(param).map(str::to_owned))
    }

    /// Sets or replaces the header with `name` at `offset` (0-based).
    ///
    /// Validates `name` and `value` to prevent RFC 5322 header injection. If `value` is `None`,
    /// removes the header at `offset` (matching PHP `setRawHeader($name, null, $offset)`).
    ///
    /// PHP equivalent: `IMimePart::setRawHeader()`.
    pub fn set_raw_header(
        &mut self,
        name: &str,
        value: Option<&str>,
        offset: usize,
    ) -> Result<&mut Self, MailMimeError> {
        validate_header_name(name)?;
        let Some(val) = value else {
            self.remove_single_header(name, offset);
            return Ok(self);
        };
        validate_header_value(name, val)?;

        let norm = normalize_header_name(name);
        let mut seen = 0usize;
        let mut replaced = false;
        for (k, v) in &mut self.raw_headers {
            if normalize_header_name(k) == norm {
                if seen == offset {
                    *k = name.to_owned();
                    *v = val.to_owned();
                    replaced = true;
                    break;
                }
                seen += 1;
            }
        }
        if !replaced {
            self.raw_headers.push((name.to_owned(), val.to_owned()));
        }
        if norm == "contenttype" || norm == "mimeversion" {
            self.kind = PartKind::Mime;
        }
        self.mark_modified();
        Ok(self)
    }

    /// Appends a new raw header without overwriting existing headers of the same name.
    ///
    /// PHP equivalent: `IMimePart::addRawHeader()`.
    pub fn add_raw_header(&mut self, name: &str, value: &str) -> Result<&mut Self, MailMimeError> {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
        let norm = normalize_header_name(name);
        self.raw_headers.push((name.to_owned(), value.to_owned()));
        if norm == "contenttype" || norm == "mimeversion" {
            self.kind = PartKind::Mime;
        }
        self.mark_modified();
        Ok(self)
    }

    /// Removes all headers matching `name`.
    ///
    /// PHP equivalent: `IMimePart::removeHeader()`.
    pub fn remove_header(&mut self, name: &str) -> &mut Self {
        let norm = normalize_header_name(name);
        let before = self.raw_headers.len();
        self.raw_headers.retain(|(k, _)| normalize_header_name(k) != norm);
        if self.raw_headers.len() != before {
            self.mark_modified();
        }
        self
    }

    /// Removes a single header matching `name` at `offset` (0-based).
    ///
    /// PHP equivalent: `IMimePart::removeSingleHeader()`.
    pub fn remove_single_header(&mut self, name: &str, offset: usize) -> &mut Self {
        let norm = normalize_header_name(name);
        let mut seen = 0usize;
        let mut remove_idx = None;
        for (idx, (k, _)) in self.raw_headers.iter().enumerate() {
            if normalize_header_name(k) == norm {
                if seen == offset {
                    remove_idx = Some(idx);
                    break;
                }
                seen += 1;
            }
        }
        if let Some(idx) = remove_idx {
            self.raw_headers.remove(idx);
            self.mark_modified();
        }
        self
    }

    // -----------------------------------------------------------------------
    // Tree traversal and filtering (IMultiPart)
    // -----------------------------------------------------------------------

    /// Returns this part and all descendant parts in depth-first pre-order, optionally filtered.
    ///
    /// PHP equivalent: `IMultiPart::getAllParts()`.
    #[must_use]
    pub fn all_parts_filtered<F>(&self, mut filter: F) -> Vec<&Part>
    where
        F: FnMut(&Part) -> bool,
    {
        let mut out = Vec::new();
        self.collect_parts(&mut filter, &mut out);
        out
    }

    fn collect_parts<'a, F>(&'a self, filter: &mut F, out: &mut Vec<&'a Part>)
    where
        F: FnMut(&Part) -> bool,
    {
        if filter(self) {
            out.push(self);
        }
        for child in &self.children {
            child.collect_parts(filter, out);
        }
    }

    /// Returns this part and all descendant parts.
    ///
    /// PHP equivalent: `IMultiPart::getAllParts(null)`.
    #[must_use]
    pub fn all_parts(&self) -> Vec<&Part> {
        self.all_parts_filtered(|_| true)
    }

    /// Returns the part at 0-based `index` in pre-order traversal matching `filter`.
    ///
    /// PHP equivalent: `IMultiPart::getPart()`.
    #[must_use]
    pub fn part_filtered<F>(&self, index: usize, filter: F) -> Option<&Part>
    where
        F: FnMut(&Part) -> bool,
    {
        self.all_parts_filtered(filter).into_iter().nth(index)
    }

    /// Returns the part at 0-based `index` in pre-order traversal (0 is `self`).
    ///
    /// PHP equivalent: `IMultiPart::getPart($index)`.
    #[must_use]
    pub fn part(&self, index: usize) -> Option<&Part> {
        self.part_filtered(index, |_| true)
    }

    /// Returns the number of parts (including `self`) matching `filter`.
    ///
    /// PHP equivalent: `IMultiPart::getPartCount($filter)`.
    #[must_use]
    pub fn part_count_filtered<F>(&self, filter: F) -> usize
    where
        F: FnMut(&Part) -> bool,
    {
        self.all_parts_filtered(filter).len()
    }

    /// Returns the total number of parts in this subtree (including `self`).
    ///
    /// PHP equivalent: `IMultiPart::getPartCount()`.
    #[must_use]
    pub fn part_count(&self) -> usize {
        1 + self.children.iter().map(Self::part_count).sum::<usize>()
    }

    /// Returns the direct child at `index`.
    ///
    /// PHP equivalent: `IMultiPart::getChild()`.
    #[must_use]
    pub fn child(&self, index: usize) -> Option<&Part> {
        self.children.get(index)
    }

    /// Returns a mutable reference to the direct child at `index`.
    pub fn child_mut(&mut self, index: usize) -> Option<&mut Part> {
        self.mark_modified();
        self.children.get_mut(index)
    }

    /// Returns all direct children.
    ///
    /// PHP equivalent: `IMultiPart::getChildParts()`.
    #[must_use]
    pub fn child_parts(&self) -> &[Part] {
        &self.children
    }

    /// Returns direct children matching `filter`.
    ///
    /// PHP equivalent: `IMultiPart::getChildParts($filter)`.
    #[must_use]
    pub fn child_parts_filtered<F>(&self, mut filter: F) -> Vec<&Part>
    where
        F: FnMut(&Part) -> bool,
    {
        self.children.iter().filter(|c| filter(c)).collect()
    }

    /// Returns the number of direct children.
    ///
    /// PHP equivalent: `IMultiPart::getChildCount()`.
    #[must_use]
    pub fn child_count(&self) -> usize {
        self.children.len()
    }

    /// Returns the part matching `mime_type` (case-insensitive) at `index`.
    ///
    /// PHP equivalent: `IMultiPart::getPartByMimeType()`.
    #[must_use]
    pub fn part_by_mime_type(&self, mime_type: &str, index: usize) -> Option<&Part> {
        self.part_filtered(index, PartFilter::from_content_type(mime_type))
    }

    /// Returns all parts matching `mime_type` (case-insensitive).
    ///
    /// PHP equivalent: `IMultiPart::getAllPartsByMimeType()`.
    #[must_use]
    pub fn all_parts_by_mime_type(&self, mime_type: &str) -> Vec<&Part> {
        self.all_parts_filtered(PartFilter::from_content_type(mime_type))
    }

    /// Returns the number of parts matching `mime_type` (case-insensitive).
    ///
    /// PHP equivalent: `IMultiPart::getCountOfPartsByMimeType()`.
    #[must_use]
    pub fn count_of_parts_by_mime_type(&self, mime_type: &str) -> usize {
        self.part_count_filtered(PartFilter::from_content_type(mime_type))
    }

    /// Returns the first part whose `Content-ID` matches `content_id`.
    ///
    /// PHP equivalent: `IMultiPart::getPartByContentId()`.
    #[must_use]
    pub fn part_by_content_id(&self, content_id: &str) -> Option<&Part> {
        let stripped = content_id.trim().trim_matches(['<', '>']);
        self.all_parts_filtered(|p| {
            p.content_id()
                .is_some_and(|cid| cid.eq_ignore_ascii_case(stripped))
        })
        .into_iter()
        .next()
    }

    /// Adds a child part at optional 0-based `position` (appends if `None` or past end).
    ///
    /// PHP equivalent: `IMultiPart::addChild()`.
    pub fn add_child(&mut self, child: Part, position: Option<usize>) -> &mut Self {
        match position {
            Some(pos) if pos <= self.children.len() => self.children.insert(pos, child),
            _ => self.children.push(child),
        }
        self.refresh_tree_flags();
        self.mark_modified();
        self
    }

    /// Removes and returns the direct child at `index`, if present.
    ///
    /// PHP equivalent: `IMultiPart::removePart()`.
    pub fn remove_child(&mut self, index: usize) -> Option<Part> {
        if index < self.children.len() {
            let removed = self.children.remove(index);
            self.refresh_tree_flags();
            self.mark_modified();
            Some(removed)
        } else {
            None
        }
    }

    /// Removes all descendant parts matching `filter` (never removes `self`) and returns the
    /// number of removed parts.
    ///
    /// PHP equivalent: `IMultiPart::removeAllParts()`.
    pub fn remove_all_parts<F>(&mut self, mut filter: F) -> usize
    where
        F: FnMut(&Part) -> bool,
    {
        let removed = self.remove_matching_descendants(&mut filter);
        if removed > 0 {
            self.refresh_tree_flags();
            self.mark_modified();
        }
        removed
    }

    fn remove_matching_descendants<F>(&mut self, filter: &mut F) -> usize
    where
        F: FnMut(&Part) -> bool,
    {
        let mut count = 0usize;
        let mut kept = Vec::with_capacity(self.children.len());
        for mut child in self.children.drain(..) {
            if filter(&child) {
                count += 1;
            } else {
                count += child.remove_matching_descendants(filter);
                kept.push(child);
            }
        }
        self.children = kept;
        count
    }

    pub(crate) fn refresh_tree_flags(&mut self) {
        self.refresh_tree_flags_inner(false, false);
    }

    fn refresh_tree_flags_inner(&mut self, is_sig: bool, in_attached_mp: bool) {
        self.is_signature_part = is_sig;
        self.within_attached_multipart = in_attached_mp;
        let self_is_signed = self.is_mime() && self.content_type() == "multipart/signed";
        let self_is_attached_mp = self.is_multipart()
            && self
                .content_disposition_or(None)
                .is_some_and(|d| d.eq_ignore_ascii_case("attachment"));
        let child_in_attached = in_attached_mp || self_is_attached_mp;
        for (idx, child) in self.children.iter_mut().enumerate() {
            let child_is_sig = self_is_signed && idx == 1;
            child.refresh_tree_flags_inner(child_is_sig, child_in_attached);
        }
    }

    pub(crate) fn mark_modified(&mut self) {
        self.modified = true;
        self.original_raw = None;
    }

    // -----------------------------------------------------------------------
    // Diagnostics (IErrorBag)
    // -----------------------------------------------------------------------

    /// Returns diagnostics recorded directly on this part.
    #[must_use]
    pub fn error_bag(&self) -> &ErrorBag {
        &self.errors
    }

    /// Returns true if this part has diagnostics at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasErrors()`.
    #[must_use]
    pub fn has_errors(&self, validate: bool, min_level: DiagnosticLevel) -> bool {
        !self.errors(validate, min_level).is_empty()
    }

    /// Returns diagnostics on this part (optionally validating headers when `validate` is true).
    ///
    /// PHP equivalent: `IErrorBag::getErrors()`.
    #[must_use]
    pub fn errors(&self, validate: bool, min_level: DiagnosticLevel) -> Vec<Diagnostic> {
        let mut out: Vec<Diagnostic> = self.errors.errors(min_level).into_iter().cloned().collect();
        if validate {
            for hdr in self.all_headers() {
                for d in hdr.error_bag().errors(min_level) {
                    out.push(d.clone());
                }
            }
        }
        out
    }

    /// Returns true if this part or any descendant has diagnostics at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasAnyErrors()`.
    #[must_use]
    pub fn has_any_errors(&self, validate: bool, min_level: DiagnosticLevel) -> bool {
        !self.all_errors(validate, min_level).is_empty()
    }

    /// Returns diagnostics across this part and all descendants.
    ///
    /// PHP equivalent: `IErrorBag::getAllErrors()`.
    #[must_use]
    pub fn all_errors(&self, validate: bool, min_level: DiagnosticLevel) -> Vec<Diagnostic> {
        let mut out = self.errors(validate, min_level);
        for child in &self.children {
            out.extend(child.all_errors(validate, min_level));
        }
        out
    }

    // -----------------------------------------------------------------------
    // Serialization
    // -----------------------------------------------------------------------

    /// Serializes this part (headers, content, and children) into raw MIME bytes.
    ///
    /// Unmodified parsed parts return their exact original bytes, preserving signatures and
    /// formatting.
    ///
    /// PHP equivalent: `IMessagePart::getStream()` / `__toString()`.
    pub fn to_mime_bytes(&self) -> Result<Vec<u8>, MailMimeError> {
        if !self.modified
            && !self.any_descendant_modified()
            && let Some(ref orig) = self.original_raw
        {
            return Ok(orig.clone());
        }

        if matches!(self.kind, PartKind::UuEncoded) {
            let data = self.binary_content()?.unwrap_or_default();
            let mode = self.uu_mode.unwrap_or(644);
            let filename = self.uu_filename.as_deref().unwrap_or("attachment.bin");
            return Ok(encode_uuencode(&data, mode, filename).into_bytes());
        }

        let mut out = Vec::new();
        for (name, val) in &self.raw_headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");

        if self.is_multipart() {
            let has_preamble = if let Some(ref edited) = self.edited_content {
                out.extend_from_slice(edited);
                true
            } else if let Some(ref raw) = self.raw_body {
                out.extend_from_slice(raw);
                true
            } else {
                false
            };
            let boundary = self
                .header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
                .unwrap_or_else(|| "----=mmp_boundary".to_owned());
            for (idx, child) in self.children.iter().enumerate() {
                if idx > 0 || has_preamble {
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"--");
                out.extend_from_slice(boundary.as_bytes());
                out.extend_from_slice(b"\r\n");
                let child_bytes = child.to_mime_bytes()?;
                out.extend_from_slice(&child_bytes);
            }
            out.extend_from_slice(b"\r\n--");
            out.extend_from_slice(boundary.as_bytes());
            out.extend_from_slice(b"--\r\n");
        } else {
            if let Some(ref edited) = self.edited_content {
                let encoded_charset_bytes = match (self.edited_content_charset.as_deref(), self.charset()) {
                    (Some(from_cs), Some(to_cs)) if !from_cs.eq_ignore_ascii_case(&to_cs) => {
                        let utf8 = decode_to_utf8_bounded(
                            edited,
                            from_cs,
                            self.config.limits.max_decoded_part_bytes,
                            false,
                        )?;
                        encode_from_utf8_bounded(
                            &utf8,
                            &to_cs,
                            self.config.limits.max_decoded_part_bytes,
                            false,
                        )?
                    }
                    _ => edited.clone(),
                };
                let cte = self.content_transfer_encoding();
                let wire = encode_transfer_encoding(&encoded_charset_bytes, cte.as_deref());
                out.extend_from_slice(&wire);
            } else if let Some(ref raw) = self.raw_body {
                out.extend_from_slice(raw);
            }

            // Non-MIME message with UUEncoded children.
            for child in &self.children {
                if !out.ends_with(b"\n") {
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(&child.to_mime_bytes()?);
            }
        }

        Ok(out)
    }

    fn any_descendant_modified(&self) -> bool {
        self.children
            .iter()
            .any(|c| c.modified || c.any_descendant_modified())
    }

    /// Writes the serialized MIME representation of this part to `writer`.
    ///
    /// PHP equivalent: `IMessagePart::save()`.
    pub fn save<W: Write>(&self, mut writer: W) -> Result<(), MailMimeError> {
        let bytes = self.to_mime_bytes()?;
        writer.write_all(&bytes)?;
        Ok(())
    }
}

/// Standard part filter predicates matching PHP's `ZBateson\MailMimeParser\Message\PartFilter`.
pub struct PartFilter;

impl PartFilter {
    /// Filter matching attachment parts (matching PHP `PartFilter::fromAttachmentFilter()`).
    ///
    /// Excludes:
    /// - any part under an attached multipart container;
    /// - `text/plain` and `text/html` parts with `inline` disposition;
    /// - `multipart/*` parts unless their own disposition is `attachment`;
    /// - signature parts of `multipart/signed` messages.
    pub fn from_attachment_filter() -> impl Fn(&Part) -> bool {
        |part: &Part| {
            if part.within_attached_multipart {
                return false;
            }
            let ct = part.content_type();
            let disp = part.content_disposition();
            if (ct == "text/plain" || ct == "text/html")
                && disp.as_deref().is_some_and(|d| d.eq_ignore_ascii_case("inline"))
            {
                return false;
            }
            if !part.is_mime() {
                return true;
            }
            if part.is_multipart() {
                return disp
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case("attachment"));
            }
            !part.is_signature_part()
        }
    }

    /// Filter matching MIME parts that have header `name` equal to `value` (case-insensitive).
    ///
    /// PHP equivalent: `PartFilter::fromHeaderValue()`.
    pub fn from_header_value(
        name: impl Into<String>,
        value: impl Into<String>,
        exclude_signed_parts: bool,
    ) -> impl Fn(&Part) -> bool {
        let name = name.into();
        let value = value.into();
        move |part: &Part| {
            if !part.is_mime() {
                return false;
            }
            if exclude_signed_parts && part.is_signature_part() {
                return false;
            }
            part.header_value(&name)
                .is_some_and(|v| v.eq_ignore_ascii_case(&value))
        }
    }

    /// Filter matching parts with content type `mime_type` (case-insensitive).
    ///
    /// PHP equivalent: `PartFilter::fromContentType()`.
    pub fn from_content_type(mime_type: impl Into<String>) -> impl Fn(&Part) -> bool {
        let mime_type = mime_type.into();
        move |part: &Part| part.content_type().eq_ignore_ascii_case(&mime_type)
    }

    /// Filter matching inline parts with content type `mime_type` (excluding `attachment`
    /// disposition and parts inside an attached multipart).
    ///
    /// PHP equivalent: `PartFilter::fromInlineContentType()`.
    pub fn from_inline_content_type(mime_type: impl Into<String>) -> impl Fn(&Part) -> bool {
        let mime_type = mime_type.into();
        move |part: &Part| {
            if part.within_attached_multipart {
                return false;
            }
            if !part.content_type().eq_ignore_ascii_case(&mime_type) {
                return false;
            }
            !part
                .content_disposition()
                .is_some_and(|d| d.eq_ignore_ascii_case("attachment"))
        }
    }

    /// Filter matching parts with `disposition` (case-insensitive).
    ///
    /// PHP equivalent: `PartFilter::fromDisposition()`.
    pub fn from_disposition(
        disposition: impl Into<String>,
        include_multipart: bool,
        include_signed_parts: bool,
    ) -> impl Fn(&Part) -> bool {
        let disposition = disposition.into();
        move |part: &Part| {
            if part.is_mime()
                && ((!include_multipart && part.is_multipart())
                    || (!include_signed_parts && part.is_signature_part()))
            {
                return false;
            }
            part.content_disposition()
                .is_some_and(|d| d.eq_ignore_ascii_case(&disposition))
        }
    }
}

/// Generates a random MIME boundary string using CSPRNG (`getrandom`).
pub(crate) fn generate_boundary(avoid_bytes: &[u8]) -> Result<String, MailMimeError> {
    for _ in 0..8 {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| MailMimeError::BoundaryGeneration {
            detail: e.to_string(),
        })?;
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let candidate = format!("----=_Part_{hex}");
        if avoid_bytes.is_empty()
            || !avoid_bytes
                .windows(candidate.len())
                .any(|w| w == candidate.as_bytes())
        {
            return Ok(candidate);
        }
    }
    Err(MailMimeError::BoundaryGeneration {
        detail: "boundary collision after retries".to_owned(),
    })
}

/// Ensures a part has a `MIME-Version: 1.0` header when promoted to MIME.
pub(crate) fn ensure_mime_version(part: &mut Part) {
    if part.header(HeaderConsts::MIME_VERSION, 0).is_none() {
        let _ = part.set_raw_header(HeaderConsts::MIME_VERSION, Some("1.0"), 0);
    }
}

/// Sanitizes a MIME type or simple token parameter for safe header construction.
pub(crate) fn validate_mime_token(value: &str, label: &str) -> Result<(), MailMimeError> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7F || b == b';' || b == b'"' || b == b'\\')
    {
        return Err(MailMimeError::InvalidMimeValue {
            detail: format!("invalid {label}: {value:?}"),
        });
    }
    Ok(())
}

/// Formats a quoted MIME header parameter value safely (escaping `\` and `"`, rejecting CR/LF/NUL).
pub(crate) fn quote_mime_param(value: &str) -> Result<String, MailMimeError> {
    if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(MailMimeError::InvalidMimeValue {
            detail: "parameter value must not contain NUL, CR, or LF".to_owned(),
        });
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

/// Ensures `part` has `DEFAULT_FALLBACK_CHARSET` / `DEFAULT_CHARSET` defaults available.
pub(crate) fn default_text_charset(cs: &str) -> &str {
    if cs.trim().is_empty() { DEFAULT_CHARSET } else { cs }
}

#[allow(dead_code)]
pub(crate) fn default_limits() -> ParserLimits {
    ParserLimits::default()
}

#[allow(dead_code)]
pub(crate) fn default_fallback() -> &'static str {
    DEFAULT_FALLBACK_CHARSET
}
