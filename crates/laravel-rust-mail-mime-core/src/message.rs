//! High-level email `Message` API for querying, editing, signing, and re-serializing MIME mail.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`Message`, `IMessage`,
//! `MultipartHelper`, `PrivacyHelper`, `GenericHelper`), BSD-2-Clause.

use std::io::{Read, Write};
use std::path::Path;

use crate::error::{Diagnostic, DiagnosticLevel, MailMimeError};
use crate::filename::sanitize_filename;
use crate::header::{Header, HeaderConsts, HeaderKind};
use crate::limits::{DEFAULT_CHARSET, DecodeBudget, ParserConfig};
use crate::part::{
    Part, PartFilter, PartKind, default_text_charset, ensure_mime_version, generate_boundary,
    quote_mime_param, validate_mime_token,
};

/// A parsed or programmatically constructed RFC 5322 / MIME email message.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Message` (`IMessage`).
#[derive(Debug, Clone)]
pub struct Message {
    root: Part,
}

impl Message {
    /// Creates a new empty MIME message.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(ParserConfig::default())
    }

    /// Creates a new empty MIME message with custom [`ParserConfig`].
    #[must_use]
    pub fn with_config(config: ParserConfig) -> Self {
        Self {
            root: Part::new_mime_with_config(config),
        }
    }

    pub(crate) fn from_root(mut root: Part) -> Self {
        root.refresh_tree_flags();
        Self { root }
    }

    /// Parses a message from raw bytes using default [`ParserConfig`].
    ///
    /// PHP equivalent: `Message::from($string, true)`.
    pub fn from_bytes(input: &[u8]) -> Result<Self, MailMimeError> {
        crate::parser::MailMimeParser::new().parse_bytes(input)
    }

    /// Parses a message from a UTF-8 string using default [`ParserConfig`].
    ///
    /// PHP equivalent: `Message::from($string, true)`.
    pub fn from_str_input(input: &str) -> Result<Self, MailMimeError> {
        Self::from_bytes(input.as_bytes())
    }

    /// Parses a message from a [`Read`] stream using default [`ParserConfig`].
    ///
    /// PHP equivalent: `Message::from($resource, true)`.
    pub fn from_reader<R: Read>(reader: R) -> Result<Self, MailMimeError> {
        crate::parser::MailMimeParser::new().parse_reader(reader)
    }

    /// Returns true if parser resource limits truncated any headers, children, or nesting depth
    /// in this message.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.root.is_truncated()
    }

    /// Returns the original raw wire bytes captured when this message was parsed, if unmodified.
    ///
    /// Unlike [`Self::to_mime_bytes`], this explicitly exposes raw archival bytes even if lenient
    /// parsing truncated part of the message tree.
    #[must_use]
    pub fn original_bytes(&self) -> Option<&[u8]> {
        self.root.original_bytes()
    }

    /// Returns the parent of `target` within this message tree, or `None` if `target` is the root
    /// or does not belong to this message.
    ///
    /// PHP equivalent: `IMessagePart::getParent()`.
    #[must_use]
    pub fn parent_of(&self, target: &Part) -> Option<&Part> {
        self.root.parent_of(target)
    }

    /// Creates a [`DecodeBudget`] initialized from this message's configured
    /// [`ParserLimits::max_total_decoded_bytes`](crate::ParserLimits::max_total_decoded_bytes).
    #[must_use]
    pub fn decode_budget(&self) -> DecodeBudget {
        DecodeBudget::from_limits(&self.root.config.limits)
    }

    /// Extracts every attachment in this message under a single cumulative [`DecodeBudget`].
    ///
    /// Leaf attachments return decoded binary bytes; attached multipart containers return their
    /// complete bounded MIME entity bytes (matching the Laravel storage adapter). Each attachment
    /// draws from `budget` (respecting both the per-part cap and the remaining cumulative
    /// allowance). Repeated calls draw again from the supplied `budget`.
    pub fn decode_all_attachments_bounded(
        &self,
        budget: &mut DecodeBudget,
    ) -> Result<Vec<(&Part, Vec<u8>)>, MailMimeError> {
        let attachments = self.all_attachment_parts();
        let mut out = Vec::with_capacity(attachments.len());
        for part in attachments {
            let bytes = part.attachment_bytes_with_budget(budget)?;
            out.push((part, bytes));
        }
        Ok(out)
    }

    /// Returns a reference to the root [`Part`].
    #[must_use]
    pub const fn root(&self) -> &Part {
        &self.root
    }

    /// Returns a mutable reference to the root [`Part`].
    pub fn root_mut(&mut self) -> &mut Part {
        &mut self.root
    }

    // -----------------------------------------------------------------------
    // Message metadata & headers
    // -----------------------------------------------------------------------

    /// Returns true if this is a MIME message (has `Content-Type`, `MIME-Version`, or MIME parts).
    ///
    /// PHP equivalent: `IMessage::isMime()`.
    #[must_use]
    pub const fn is_mime(&self) -> bool {
        self.root.is_mime()
    }

    /// Returns true if the root part has a `multipart/*` content type.
    ///
    /// PHP equivalent: `IMimePart::isMultiPart()`.
    #[must_use]
    pub fn is_multipart(&self) -> bool {
        self.root.is_multipart()
    }

    /// Returns the decoded `Subject` header value, or `None` if absent.
    ///
    /// PHP equivalent: `IMessage::getSubject()`.
    #[must_use]
    pub fn subject(&self) -> Option<String> {
        self.root.header_value(HeaderConsts::SUBJECT)
    }

    /// Returns the `Message-ID` header value (angle brackets stripped), or `None` if absent.
    ///
    /// PHP equivalent: `IMessage::getMessageId()`.
    #[must_use]
    pub fn message_id(&self) -> Option<String> {
        self.root
            .header(HeaderConsts::MESSAGE_ID, 0)
            .and_then(|h| h.id().map(str::to_owned))
    }

    /// Returns the lowercased root `Content-Type`, defaulting to `"text/plain"`.
    #[must_use]
    pub fn content_type(&self) -> String {
        self.root.content_type()
    }

    /// Returns the root part's charset, if applicable.
    #[must_use]
    pub fn charset(&self) -> Option<String> {
        self.root.charset()
    }

    /// Returns the parsed [`Header`] matching `name` at `offset` (0-based).
    ///
    /// PHP equivalent: `IMimePart::getHeader()`.
    #[must_use]
    pub fn header(&self, name: &str, offset: usize) -> Option<Header> {
        self.root.header(name, offset)
    }

    /// Returns the header matching `name` at `offset`, parsed explicitly as `kind`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderAs()`.
    #[must_use]
    pub fn header_as(&self, name: &str, kind: HeaderKind, offset: usize) -> Option<Header> {
        self.root.header_as(name, kind, offset)
    }

    /// Returns all parsed headers on the root message.
    ///
    /// PHP equivalent: `IMimePart::getAllHeaders()`.
    #[must_use]
    pub fn all_headers(&self) -> Vec<Header> {
        self.root.all_headers()
    }

    /// Returns all parsed headers matching `name`.
    ///
    /// PHP equivalent: `IMimePart::getAllHeadersByName()`.
    #[must_use]
    pub fn all_headers_by_name(&self, name: &str) -> Vec<Header> {
        self.root.all_headers_by_name(name)
    }

    /// Returns all raw `(name, value)` header pairs on the root message.
    ///
    /// PHP equivalent: `IMimePart::getRawHeaders()`.
    #[must_use]
    pub fn raw_headers(&self) -> &[(String, String)] {
        self.root.raw_headers()
    }

    /// Returns the primary parsed value of header `name`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderValue()`.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<String> {
        self.root.header_value(name)
    }

    /// Returns parameter `param` on header `header_name`.
    ///
    /// PHP equivalent: `IMimePart::getHeaderParameter()`.
    #[must_use]
    pub fn header_parameter(&self, header_name: &str, param: &str) -> Option<String> {
        self.root.header_parameter(header_name, param)
    }

    /// Sets or replaces a raw header on the root message.
    ///
    /// PHP equivalent: `IMimePart::setRawHeader()`.
    pub fn set_raw_header(
        &mut self,
        name: &str,
        value: Option<&str>,
        offset: usize,
    ) -> Result<&mut Self, MailMimeError> {
        self.root.set_raw_header(name, value, offset)?;
        Ok(self)
    }

    /// Appends a raw header on the root message.
    ///
    /// PHP equivalent: `IMimePart::addRawHeader()`.
    pub fn add_raw_header(&mut self, name: &str, value: &str) -> Result<&mut Self, MailMimeError> {
        self.root.add_raw_header(name, value)?;
        Ok(self)
    }

    /// Removes all headers matching `name` from the root message.
    ///
    /// PHP equivalent: `IMimePart::removeHeader()`.
    pub fn remove_header(&mut self, name: &str) -> &mut Self {
        self.root.remove_header(name);
        self
    }

    /// Removes a single header matching `name` at `offset` from the root message.
    ///
    /// PHP equivalent: `IMimePart::removeSingleHeader()`.
    pub fn remove_single_header(&mut self, name: &str, offset: usize) -> &mut Self {
        self.root.remove_single_header(name, offset);
        self
    }

    // -----------------------------------------------------------------------
    // Text and HTML content accessors
    // -----------------------------------------------------------------------

    /// Returns the inline `text/plain` part at `index` (0-based).
    ///
    /// PHP equivalent: `IMessage::getTextPart()`.
    #[must_use]
    pub fn text_part(&self, index: usize) -> Option<&Part> {
        self.root
            .part_filtered(index, PartFilter::from_inline_content_type("text/plain"))
    }

    /// Returns the number of inline `text/plain` parts.
    ///
    /// PHP equivalent: `IMessage::getTextPartCount()`.
    #[must_use]
    pub fn text_part_count(&self) -> usize {
        self.root
            .part_count_filtered(PartFilter::from_inline_content_type("text/plain"))
    }

    /// Returns the UTF-8 decoded content of the inline `text/plain` part at `index`.
    ///
    /// PHP equivalent: `IMessage::getTextContent()`.
    pub fn text_content(&self, index: usize) -> Result<Option<String>, MailMimeError> {
        match self.text_part(index) {
            Some(p) => p.content(),
            None => Ok(None),
        }
    }

    /// Returns the decoded content of the inline `text/plain` part at `index` converted to
    /// `charset`.
    ///
    /// PHP equivalent: `IMessage::getTextContent($index, $charset)` / `getTextStream()`.
    pub fn text_content_in_charset(
        &self,
        index: usize,
        charset: &str,
    ) -> Result<Option<Vec<u8>>, MailMimeError> {
        match self.text_part(index) {
            Some(p) => p.content_in_charset(charset),
            None => Ok(None),
        }
    }

    /// Returns the inline `text/html` part at `index` (0-based).
    ///
    /// PHP equivalent: `IMessage::getHtmlPart()`.
    #[must_use]
    pub fn html_part(&self, index: usize) -> Option<&Part> {
        self.root
            .part_filtered(index, PartFilter::from_inline_content_type("text/html"))
    }

    /// Returns the number of inline `text/html` parts.
    ///
    /// PHP equivalent: `IMessage::getHtmlPartCount()`.
    #[must_use]
    pub fn html_part_count(&self) -> usize {
        self.root
            .part_count_filtered(PartFilter::from_inline_content_type("text/html"))
    }

    /// Returns the UTF-8 decoded content of the inline `text/html` part at `index`.
    ///
    /// PHP equivalent: `IMessage::getHtmlContent()`.
    pub fn html_content(&self, index: usize) -> Result<Option<String>, MailMimeError> {
        match self.html_part(index) {
            Some(p) => p.content(),
            None => Ok(None),
        }
    }

    /// Returns the decoded content of the inline `text/html` part at `index` converted to
    /// `charset`.
    ///
    /// PHP equivalent: `IMessage::getHtmlContent($index, $charset)` / `getHtmlStream()`.
    pub fn html_content_in_charset(
        &self,
        index: usize,
        charset: &str,
    ) -> Result<Option<Vec<u8>>, MailMimeError> {
        match self.html_part(index) {
            Some(p) => p.content_in_charset(charset),
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // Attachment and tree queries
    // -----------------------------------------------------------------------

    /// Returns the attachment part at `index` (0-based).
    ///
    /// PHP equivalent: `IMessage::getAttachmentPart()`.
    #[must_use]
    pub fn attachment_part(&self, index: usize) -> Option<&Part> {
        self.root
            .part_filtered(index, PartFilter::from_attachment_filter())
    }

    /// Returns all attachment parts in this message.
    ///
    /// PHP equivalent: `IMessage::getAllAttachmentParts()`.
    #[must_use]
    pub fn all_attachment_parts(&self) -> Vec<&Part> {
        self.root.all_parts_filtered(PartFilter::from_attachment_filter())
    }

    /// Returns the number of attachments in this message.
    ///
    /// PHP equivalent: `IMessage::getAttachmentCount()`.
    #[must_use]
    pub fn attachment_count(&self) -> usize {
        self.root
            .part_count_filtered(PartFilter::from_attachment_filter())
    }

    /// Returns all parts in the message tree (including root at index 0).
    ///
    /// PHP equivalent: `IMultiPart::getAllParts()`.
    #[must_use]
    pub fn all_parts(&self) -> Vec<&Part> {
        self.root.all_parts()
    }

    /// Returns all parts matching `filter`.
    #[must_use]
    pub fn all_parts_filtered<F>(&self, filter: F) -> Vec<&Part>
    where
        F: FnMut(&Part) -> bool,
    {
        self.root.all_parts_filtered(filter)
    }

    /// Returns the total part count in the message tree (minimum 1 for root).
    #[must_use]
    pub fn part_count(&self) -> usize {
        self.root.part_count()
    }

    /// Returns the count of parts matching `filter`.
    #[must_use]
    pub fn part_count_filtered<F>(&self, filter: F) -> usize
    where
        F: FnMut(&Part) -> bool,
    {
        self.root.part_count_filtered(filter)
    }

    /// Returns the direct child count of the root message.
    #[must_use]
    pub fn child_count(&self) -> usize {
        self.root.child_count()
    }

    /// Returns the direct child at `index`.
    #[must_use]
    pub fn child(&self, index: usize) -> Option<&Part> {
        self.root.child(index)
    }

    /// Returns the part matching `mime_type` at `index`.
    #[must_use]
    pub fn part_by_mime_type(&self, mime_type: &str, index: usize) -> Option<&Part> {
        self.root.part_by_mime_type(mime_type, index)
    }

    /// Returns all parts matching `mime_type`.
    #[must_use]
    pub fn all_parts_by_mime_type(&self, mime_type: &str) -> Vec<&Part> {
        self.root.all_parts_by_mime_type(mime_type)
    }

    /// Returns the count of parts matching `mime_type`.
    #[must_use]
    pub fn count_of_parts_by_mime_type(&self, mime_type: &str) -> usize {
        self.root.count_of_parts_by_mime_type(mime_type)
    }

    /// Returns the first part matching `content_id`.
    #[must_use]
    pub fn part_by_content_id(&self, content_id: &str) -> Option<&Part> {
        self.root.part_by_content_id(content_id)
    }

    // -----------------------------------------------------------------------
    // Multipart / signed support
    // -----------------------------------------------------------------------

    /// Returns the signature part (2nd child) if this is a `multipart/signed` message.
    ///
    /// PHP equivalent: `IMessage::getSignaturePart()`.
    #[must_use]
    pub fn signature_part(&self) -> Option<&Part> {
        if self.root.is_mime() && self.root.content_type() == "multipart/signed" {
            self.root.child(1)
        } else {
            None
        }
    }

    /// Returns the raw bytes of the signed body part (1st child) without newline normalization.
    ///
    /// PHP equivalent: `IMessage::getSignedMessageStream()`.
    pub fn signed_message_bytes(&self) -> Result<Option<Vec<u8>>, MailMimeError> {
        let Some(first) = self.root.child(0) else {
            return Ok(None);
        };
        Ok(Some(first.to_mime_bytes()?))
    }

    /// Returns the signed body part (1st child) with all non-CRLF line endings normalized to CRLF
    /// as exact bytes, preserving all non-line-ending octets for cryptographic verification.
    ///
    /// Prefer this method over [`Self::signed_message_string`] when verifying PGP/MIME or S/MIME
    /// signatures.
    pub fn signed_message_canonical_bytes(&self) -> Result<Option<Vec<u8>>, MailMimeError> {
        let Some(bytes) = self.signed_message_bytes()? else {
            return Ok(None);
        };
        Ok(Some(normalize_crlf(&bytes)))
    }

    /// Returns the signed body part (1st child) with all non-CRLF line endings normalized to CRLF
    /// decoded lossily as UTF-8.
    ///
    /// Warning: non-UTF-8 octets are replaced with `U+FFFD`. Use
    /// [`Self::signed_message_canonical_bytes`] for cryptographic signature calculation or
    /// verification.
    ///
    /// PHP equivalent: `IMessage::getSignedMessageAsString()`.
    pub fn signed_message_string(&self) -> Result<Option<String>, MailMimeError> {
        let Some(normalized) = self.signed_message_canonical_bytes()? else {
            return Ok(None);
        };
        Ok(Some(String::from_utf8_lossy(&normalized).into_owned()))
    }

    /// Converts this message into a `multipart/signed` container, moving the existing content
    /// headers/body/children into the 1st child and creating an empty signature part as the 2nd
    /// child.
    ///
    /// PHP equivalent: `IMessage::setAsMultipartSigned()`.
    pub fn set_as_multipart_signed(
        &mut self,
        micalg: &str,
        protocol: &str,
    ) -> Result<&mut Self, MailMimeError> {
        validate_mime_token(micalg, "micalg")?;
        validate_mime_token(protocol, "protocol")?;

        if self.root.content_type() == "multipart/signed" && self.root.child_count() >= 2 {
            // Stage changes before mutating `self.root` so any validation error leaves the live
            // message intact.
            let mut staged_body = self.root.children[0].clone();
            normalize_signed_part_encoding(&mut staged_body)?;
            staged_body.stabilize_multipart_boundaries()?;
            let body_bytes = staged_body.to_mime_bytes()?;
            let existing_boundary = self
                .root
                .header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
                .filter(|b| {
                    crate::part::is_valid_rfc2046_boundary(b)
                        && !body_bytes
                            .windows(b.len() + 2)
                            .any(|w| w.starts_with(b"--") && &w[2..] == b.as_bytes())
                });
            let boundary = match existing_boundary {
                Some(b) => b,
                None => generate_boundary(&body_bytes)?,
            };
            let ct = format!(
                "multipart/signed; protocol={}; micalg={}; boundary={}",
                quote_mime_param(protocol)?,
                micalg,
                quote_mime_param(&boundary)?
            );
            let mut staged_sig = self.root.children[1].clone();
            staged_sig.set_raw_header(HeaderConsts::CONTENT_TYPE, Some(protocol), 0)?;

            self.root
                .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&ct), 0)?;
            self.root.children[0] = staged_body;
            self.root.children[1] = staged_sig;
            self.root.refresh_tree_flags();
            return Ok(self);
        }

        // Stage the signed body part and signature part BEFORE mutating `self.root` so any
        // fallible step (size limit, boundary generation, header validation) leaves the original
        // message completely untouched.
        let mut body_part = Part::new_mime_with_config(self.root.config.clone());
        let mut content_headers = Vec::new();
        let mut envelope_headers = Vec::new();
        for (k, v) in &self.root.raw_headers {
            let lower = k.to_ascii_lowercase();
            if lower.starts_with("content-") {
                content_headers.push((k.clone(), v.clone()));
            } else {
                envelope_headers.push((k.clone(), v.clone()));
            }
        }
        if content_headers.is_empty() {
            content_headers.push((
                HeaderConsts::CONTENT_TYPE.to_owned(),
                "text/plain; charset=UTF-8".to_owned(),
            ));
        }
        body_part.raw_headers = content_headers;
        body_part.raw_body = self.root.raw_body.clone();
        body_part.edited_content = self.root.edited_content.clone();
        body_part.edited_content_charset = self.root.edited_content_charset.clone();
        body_part.children = self.root.children.clone();
        body_part.truncated = self.root.truncated;
        normalize_signed_part_encoding(&mut body_part)?;
        body_part.stabilize_multipart_boundaries()?;
        body_part.mark_modified();

        let body_bytes = body_part.to_mime_bytes()?;
        let boundary = generate_boundary(&body_bytes)?;

        let mut sig_part = Part::new_mime_with_config(self.root.config.clone());
        sig_part.set_raw_header(HeaderConsts::CONTENT_TYPE, Some(protocol), 0)?;
        // Match PHP `PrivacyHelper::setAsMultipartSigned()` which initializes the signature part
        // placeholder to `"Empty"` until `set_signature()` supplies the real signature.
        sig_part.set_content(b"Empty".to_vec(), DEFAULT_CHARSET);

        let ct = format!(
            "multipart/signed; protocol={}; micalg={}; boundary={}",
            quote_mime_param(protocol)?,
            micalg,
            quote_mime_param(&boundary)?
        );

        // All fallible work succeeded; now commit atomically to `self.root`.
        self.root.raw_headers = envelope_headers;
        self.root.raw_body = None;
        self.root.edited_content = None;
        self.root.edited_content_charset = None;
        self.root.kind = PartKind::Mime;
        ensure_mime_version(&mut self.root);
        self.root
            .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&ct), 0)?;
        self.root.children = vec![body_part, sig_part];
        self.root.refresh_tree_flags();
        self.root.mark_modified();
        Ok(self)
    }

    /// Sets the signature payload on the 2nd child of a `multipart/signed` message.
    ///
    /// PHP equivalent: `IMessage::setSignature()`.
    pub fn set_signature(&mut self, body: &str) -> Result<&mut Self, MailMimeError> {
        if self.root.content_type() == "multipart/signed" {
            if let Some(sig) = self.root.child_mut(1) {
                sig.set_content(body.as_bytes().to_vec(), DEFAULT_CHARSET);
            }
            self.root.refresh_tree_flags();
            self.root.mark_modified();
        }
        Ok(self)
    }

    // -----------------------------------------------------------------------
    // Message editing (set/remove text, html, attachments, tree mutations)
    // -----------------------------------------------------------------------

    /// Sets or creates the inline `text/plain` content part.
    ///
    /// `content` must be UTF-8; `content_type_charset` specifies the `charset` parameter written
    /// on the `Content-Type` header (default `"UTF-8"`).
    ///
    /// PHP equivalent: `IMessage::setTextPart()`.
    pub fn set_text_part(
        &mut self,
        content: &str,
        content_type_charset: &str,
    ) -> Result<&mut Self, MailMimeError> {
        self.set_inline_part("text/plain", content, content_type_charset)
    }

    /// Sets or creates the inline `text/html` content part.
    ///
    /// PHP equivalent: `IMessage::setHtmlPart()`.
    pub fn set_html_part(
        &mut self,
        content: &str,
        content_type_charset: &str,
    ) -> Result<&mut Self, MailMimeError> {
        self.set_inline_part("text/html", content, content_type_charset)
    }

    fn set_inline_part(
        &mut self,
        mime_type: &str,
        content: &str,
        content_type_charset: &str,
    ) -> Result<&mut Self, MailMimeError> {
        let target_cs = default_text_charset(content_type_charset);
        validate_mime_token(target_cs, "charset")?;
        let ct_header = format!("{mime_type}; charset={target_cs}");

        // 1. If an inline part of this exact mime_type already exists, update it in place.
        if update_first_inline_part(&mut self.root, mime_type, content, &ct_header) {
            self.root.refresh_tree_flags();
            self.root.mark_modified();
            return Ok(self);
        }

        let mut new_part = Part::new_mime_with_config(self.root.config.clone());
        new_part.set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&ct_header), 0)?;
        new_part.set_raw_header(
            HeaderConsts::CONTENT_TRANSFER_ENCODING,
            Some("quoted-printable"),
            0,
        )?;
        new_part.set_content(content.as_bytes().to_vec(), DEFAULT_CHARSET);

        // 2. If root has no content and no children, set directly on root.
        if !self.root.has_content() && self.root.children.is_empty() && !self.root.is_multipart() {
            self.root.kind = PartKind::Mime;
            ensure_mime_version(&mut self.root);
            self.root
                .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&ct_header), 0)?;
            self.root.set_raw_header(
                HeaderConsts::CONTENT_TRANSFER_ENCODING,
                Some("quoted-printable"),
                0,
            )?;
            self.root
                .set_content(content.as_bytes().to_vec(), DEFAULT_CHARSET);
            self.root.refresh_tree_flags();
            return Ok(self);
        }

        // 3. If root is already multipart/alternative, insert text/plain first or append text/html.
        if self.root.content_type() == "multipart/alternative" {
            if mime_type == "text/plain" {
                self.root.children.insert(0, new_part);
            } else {
                self.root.children.push(new_part);
            }
            self.root.refresh_tree_flags();
            self.root.mark_modified();
            return Ok(self);
        }

        // 4. If root is a single inline text/plain or text/html part of the OTHER type,
        //    promote root to multipart/alternative.
        let root_ct = self.root.content_type();
        if !self.root.is_multipart()
            && self.root.children.is_empty()
            && (root_ct == "text/plain" || root_ct == "text/html")
        {
            let existing = extract_root_as_child(&mut self.root)?;
            let mut avoid = existing.to_mime_bytes()?;
            avoid.extend_from_slice(content.as_bytes());
            let boundary = generate_boundary(&avoid)?;
            ensure_mime_version(&mut self.root);
            let mp_ct = format!("multipart/alternative; boundary={}", quote_mime_param(&boundary)?);
            self.root
                .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&mp_ct), 0)?;
            self.root.remove_header(HeaderConsts::CONTENT_TRANSFER_ENCODING);
            if mime_type == "text/plain" {
                self.root.children = vec![new_part, existing];
            } else {
                self.root.children = vec![existing, new_part];
            }
            self.root.refresh_tree_flags();
            self.root.mark_modified();
            return Ok(self);
        }

        // 5. If root is multipart/mixed (or other multipart), check for a child multipart/alternative.
        if self.root.is_multipart() {
            if let Some(alt) = self
                .root
                .children
                .iter_mut()
                .find(|c| c.content_type() == "multipart/alternative")
            {
                if mime_type == "text/plain" {
                    alt.children.insert(0, new_part);
                } else {
                    alt.children.push(new_part);
                }
                alt.mark_modified();
            } else {
                self.root.children.insert(0, new_part);
            }
            self.root.refresh_tree_flags();
            self.root.mark_modified();
            return Ok(self);
        }

        // 6. Otherwise promote root to multipart/mixed and prepend new_part.
        let existing = extract_root_as_child(&mut self.root)?;
        let boundary = generate_boundary(content.as_bytes())?;
        ensure_mime_version(&mut self.root);
        let mp_ct = format!("multipart/mixed; boundary={}", quote_mime_param(&boundary)?);
        self.root
            .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&mp_ct), 0)?;
        self.root.remove_header(HeaderConsts::CONTENT_TRANSFER_ENCODING);
        self.root.children = vec![new_part, existing];
        self.root.refresh_tree_flags();
        self.root.mark_modified();
        Ok(self)
    }

    /// Removes the inline `text/plain` part at `index` (0-based).
    ///
    /// PHP equivalent: `IMessage::removeTextPart()`.
    pub fn remove_text_part(&mut self, index: usize) -> &mut Self {
        self.remove_inline_part_at("text/plain", index);
        self
    }

    /// Removes all inline `text/plain` parts, collapsing redundant `multipart/alternative`
    /// containers.
    ///
    /// PHP equivalent: `IMessage::removeAllTextParts()`.
    pub fn remove_all_text_parts(&mut self, move_related_parts_below_message: bool) -> &mut Self {
        self.remove_all_inline_parts("text/plain", move_related_parts_below_message);
        self
    }

    /// Removes the inline `text/html` part at `index` (0-based).
    ///
    /// PHP equivalent: `IMessage::removeHtmlPart()`.
    pub fn remove_html_part(&mut self, index: usize) -> &mut Self {
        self.remove_inline_part_at("text/html", index);
        self
    }

    /// Removes all inline `text/html` parts, collapsing redundant `multipart/alternative`
    /// containers.
    ///
    /// PHP equivalent: `IMessage::removeAllHtmlParts()`.
    pub fn remove_all_html_parts(&mut self, move_related_parts_below_message: bool) -> &mut Self {
        self.remove_all_inline_parts("text/html", move_related_parts_below_message);
        self
    }

    fn remove_inline_part_at(&mut self, mime_type: &str, target_index: usize) {
        let mut seen = 0usize;
        if remove_nth_inline_in_tree(&mut self.root, mime_type, target_index, &mut seen) {
            collapse_single_child_alternatives(&mut self.root);
            self.root.refresh_tree_flags();
            self.root.mark_modified();
        }
    }

    fn remove_all_inline_parts(&mut self, mime_type: &str, move_related: bool) {
        let mut moved_related: Vec<Part> = Vec::new();
        remove_all_inline_in_tree(&mut self.root, mime_type, move_related, &mut moved_related);
        collapse_single_child_alternatives(&mut self.root);
        if !moved_related.is_empty() {
            if !self.root.is_multipart()
                && let Ok(existing) = extract_root_as_child(&mut self.root)
                && let Ok(boundary) = generate_boundary(&[])
            {
                ensure_mime_version(&mut self.root);
                let _ = self.root.set_raw_header(
                    HeaderConsts::CONTENT_TYPE,
                    Some(&format!("multipart/mixed; boundary=\"{boundary}\"")),
                    0,
                );
                self.root.children.push(existing);
            }
            self.root.children.extend(moved_related);
        }
        self.root.refresh_tree_flags();
        self.root.mark_modified();
    }

    /// Adds an attachment part from raw bytes.
    ///
    /// `disposition` defaults to `"attachment"` if anything other than `"inline"` or
    /// `"attachment"` is supplied (matching PHP `IMessage::addAttachmentPart()`).
    ///
    /// PHP equivalent: `IMessage::addAttachmentPart()`.
    pub fn add_attachment_part(
        &mut self,
        data: impl Into<Vec<u8>>,
        mime_type: &str,
        filename: Option<&str>,
        disposition: &str,
        encoding: &str,
    ) -> Result<&mut Self, MailMimeError> {
        validate_mime_token(mime_type, "mime_type")?;
        validate_mime_token(encoding, "encoding")?;

        let disp = if disposition.eq_ignore_ascii_case("inline") {
            "inline"
        } else {
            "attachment"
        };
        let safe_filename = filename.and_then(sanitize_filename);

        let data_vec = data.into();
        let max_part = self.root.config.limits.max_decoded_part_bytes;
        if data_vec.len() > max_part {
            return Err(MailMimeError::DecodedSizeExceeded { limit: max_part });
        }
        let mut att = Part::new_mime_with_config(self.root.config.clone());
        let ct_val = match safe_filename.as_deref() {
            Some(fname) => format!("{mime_type}; name={}", quote_mime_param(fname)?),
            None => mime_type.to_owned(),
        };
        let cd_val = match safe_filename.as_deref() {
            Some(fname) => format!("{disp}; filename={}", quote_mime_param(fname)?),
            None => disp.to_owned(),
        };
        att.set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&ct_val), 0)?;
        att.set_raw_header(HeaderConsts::CONTENT_DISPOSITION, Some(&cd_val), 0)?;
        att.set_raw_header(HeaderConsts::CONTENT_TRANSFER_ENCODING, Some(encoding), 0)?;

        if self.root.content_type() == "multipart/mixed" {
            att.set_binary_content(data_vec);
            self.root.children.push(att);
        } else {
            let existing = if self.root.has_content() || !self.root.children.is_empty() {
                Some(extract_root_as_child(&mut self.root)?)
            } else {
                None
            };
            let boundary = generate_boundary(&data_vec)?;
            att.set_binary_content(data_vec);
            ensure_mime_version(&mut self.root);
            let mp_ct = format!("multipart/mixed; boundary={}", quote_mime_param(&boundary)?);
            self.root
                .set_raw_header(HeaderConsts::CONTENT_TYPE, Some(&mp_ct), 0)?;
            self.root.remove_header(HeaderConsts::CONTENT_TRANSFER_ENCODING);
            self.root.remove_header(HeaderConsts::CONTENT_DISPOSITION);
            if let Some(ex) = existing {
                self.root.children.push(ex);
            }
            self.root.children.push(att);
        }

        self.root.refresh_tree_flags();
        self.root.mark_modified();
        Ok(self)
    }

    /// Reads a file from disk (bounded by [`crate::ParserLimits::max_decoded_part_bytes`]) and
    /// attaches it to the message.
    ///
    /// PHP equivalent: `IMessage::addAttachmentPartFromFile()`.
    pub fn add_attachment_part_from_file(
        &mut self,
        path: impl AsRef<Path>,
        mime_type: &str,
        filename: Option<&str>,
        disposition: &str,
        encoding: &str,
    ) -> Result<&mut Self, MailMimeError> {
        let path_ref = path.as_ref();
        let file = std::fs::File::open(path_ref)?;
        let limit = self.root.config.limits.max_decoded_part_bytes;
        let mut buf = Vec::new();
        file.take((limit as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() > limit {
            return Err(MailMimeError::DecodedSizeExceeded { limit });
        }
        let derived_name = filename
            .map(str::to_owned)
            .or_else(|| path_ref.file_name().and_then(|n| n.to_str()).map(str::to_owned));
        self.add_attachment_part(buf, mime_type, derived_name.as_deref(), disposition, encoding)
    }

    /// Removes the attachment at 0-based `index`.
    ///
    /// PHP equivalent: `IMessage::removeAttachmentPart()`.
    pub fn remove_attachment_part(&mut self, index: usize) -> &mut Self {
        let filter = PartFilter::from_attachment_filter();
        let mut seen = 0usize;
        if remove_nth_matching_in_tree(&mut self.root, &filter, index, &mut seen) {
            self.root.refresh_tree_flags();
            self.root.mark_modified();
        }
        self
    }

    // -----------------------------------------------------------------------
    // Diagnostics & serialization
    // -----------------------------------------------------------------------

    /// Returns true if the root part has diagnostics at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasErrors()`.
    #[must_use]
    pub fn has_errors(&self, validate: bool, min_level: DiagnosticLevel) -> bool {
        self.root.has_errors(validate, min_level)
    }

    /// Returns true if any part in the message has diagnostics at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::hasAnyErrors()`.
    #[must_use]
    pub fn has_any_errors(&self, validate: bool, min_level: DiagnosticLevel) -> bool {
        self.root.has_any_errors(validate, min_level)
    }

    /// Returns all diagnostics across the message tree at or above `min_level`.
    ///
    /// PHP equivalent: `IErrorBag::getAllErrors()`.
    #[must_use]
    pub fn all_errors(&self, validate: bool, min_level: DiagnosticLevel) -> Vec<Diagnostic> {
        self.root.all_errors(validate, min_level)
    }

    /// Serializes the entire message to raw MIME bytes.
    ///
    /// PHP equivalent: `IMessagePart::getStream()` / `__toString()`.
    pub fn to_mime_bytes(&self) -> Result<Vec<u8>, MailMimeError> {
        self.root.to_mime_bytes()
    }

    /// Serializes the entire message to a UTF-8 string (lossy if non-UTF-8 raw bytes remain).
    ///
    /// PHP equivalent: `IMessagePart::__toString()`.
    pub fn to_mime_string(&self) -> Result<String, MailMimeError> {
        let bytes = self.to_mime_bytes()?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Writes the serialized MIME message to `writer`.
    ///
    /// PHP equivalent: `IMessagePart::save()`.
    pub fn save<W: Write>(&self, writer: W) -> Result<(), MailMimeError> {
        self.root.save(writer)
    }
}

impl Default for Message {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    let mut i = 0usize;
    while i < input.len() {
        match input[i] {
            b'\r' if i + 1 < input.len() && input[i + 1] == b'\n' => {
                out.extend_from_slice(b"\r\n");
                i += 2;
            }
            b'\r' | b'\n' => {
                out.extend_from_slice(b"\r\n");
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Converts any `8bit` transfer encoding inside a signed entity to a 7-bit-safe encoding
/// (`quoted-printable` for text parts, `base64` for binary parts), decoding with the existing
/// transfer encoding BEFORE switching the header and preserving any edited source charset so
/// non-ASCII text is converted accurately.
///
/// Matches PHP `PrivacyHelper::setAsMultipartSigned()` and RFC 3156 / RFC 8551 recommendations.
fn normalize_signed_part_encoding(part: &mut Part) -> Result<(), MailMimeError> {
    if !part.is_multipart()
        && part
            .content_transfer_encoding()
            .as_deref()
            .is_some_and(|cte| cte.eq_ignore_ascii_case("8bit"))
        && let Some(decoded) = part.binary_content()?
    {
        let source_charset = part.effective_source_charset();
        let target_cte = if part.is_text_part() {
            "quoted-printable"
        } else {
            "base64"
        };
        part.set_raw_header(HeaderConsts::CONTENT_TRANSFER_ENCODING, Some(target_cte), 0)?;
        if let Some(cs) = source_charset {
            part.set_content(decoded, cs);
        } else {
            part.set_binary_content(decoded);
        }
    }
    for child in &mut part.children {
        normalize_signed_part_encoding(child)?;
    }
    Ok(())
}

fn extract_root_as_child(root: &mut Part) -> Result<Part, MailMimeError> {
    let mut child = Part::new_mime_with_config(root.config.clone());
    let mut content_headers = Vec::new();
    let mut envelope_headers = Vec::new();
    for (k, v) in root.raw_headers.drain(..) {
        if k.to_ascii_lowercase().starts_with("content-") {
            content_headers.push((k, v));
        } else {
            envelope_headers.push((k, v));
        }
    }
    if content_headers.is_empty() {
        validate_mime_token(&root.fallback_charset, "charset")?;
        content_headers.push((
            HeaderConsts::CONTENT_TYPE.to_owned(),
            format!("text/plain; charset={}", root.fallback_charset),
        ));
    }
    root.raw_headers = envelope_headers;
    child.raw_headers = content_headers;
    child.raw_body = root.raw_body.take();
    child.edited_content = root.edited_content.take();
    child.edited_content_charset = root.edited_content_charset.take();
    child.children = std::mem::take(&mut root.children);
    child.mark_modified();
    Ok(child)
}

fn update_first_inline_part(part: &mut Part, mime_type: &str, content: &str, ct_header: &str) -> bool {
    if !part.within_attached_multipart
        && part.content_type().eq_ignore_ascii_case(mime_type)
        && !part
            .content_disposition()
            .is_some_and(|d| d.eq_ignore_ascii_case("attachment"))
    {
        let _ = part.set_raw_header(HeaderConsts::CONTENT_TYPE, Some(ct_header), 0);
        part.set_content(content.as_bytes().to_vec(), DEFAULT_CHARSET);
        return true;
    }
    for child in &mut part.children {
        if update_first_inline_part(child, mime_type, content, ct_header) {
            part.mark_modified();
            return true;
        }
    }
    false
}

fn remove_nth_inline_in_tree(part: &mut Part, mime_type: &str, target: usize, seen: &mut usize) -> bool {
    let filter = PartFilter::from_inline_content_type(mime_type);
    if filter(part) {
        if *seen == target {
            part.detach_content();
            return true;
        }
        *seen += 1;
    }
    remove_nth_matching_in_tree(part, &filter, target, seen)
}

fn remove_nth_matching_in_tree<F>(parent: &mut Part, filter: &F, target: usize, seen: &mut usize) -> bool
where
    F: Fn(&Part) -> bool,
{
    let mut remove_idx = None;
    for (idx, child) in parent.children.iter_mut().enumerate() {
        if filter(child) {
            if *seen == target {
                remove_idx = Some(idx);
                break;
            }
            *seen += 1;
        }
        if remove_nth_matching_in_tree(child, filter, target, seen) {
            parent.mark_modified();
            return true;
        }
    }
    if let Some(idx) = remove_idx {
        parent.children.remove(idx);
        parent.mark_modified();
        return true;
    }
    false
}

fn remove_all_inline_in_tree(
    part: &mut Part,
    mime_type: &str,
    move_related: bool,
    moved_related: &mut Vec<Part>,
) {
    let filter = PartFilter::from_inline_content_type(mime_type);
    if part.children.is_empty() && filter(part) {
        part.detach_content();
        return;
    }
    let is_related = part.content_type() == "multipart/related";
    let mut kept = Vec::with_capacity(part.children.len());
    let mut removed_any = false;
    for mut child in part.children.drain(..) {
        if filter(&child) {
            removed_any = true;
            continue;
        }
        remove_all_inline_in_tree(&mut child, mime_type, move_related, moved_related);
        kept.push(child);
    }
    if is_related && removed_any && move_related {
        moved_related.extend(kept);
        part.children = Vec::new();
    } else {
        part.children = kept;
    }
    if removed_any {
        part.mark_modified();
    }
}

fn collapse_single_child_alternatives(part: &mut Part) {
    for child in &mut part.children {
        collapse_single_child_alternatives(child);
    }

    // If a multipart/alternative has exactly one child left, promote that child up.
    if part.content_type() == "multipart/alternative" && part.children.len() == 1 {
        let mut only = part.children.remove(0);
        // Preserve non-content envelope headers on `part` (such as From/To/Subject on root).
        let mut envelope = Vec::new();
        for (k, v) in part.raw_headers.drain(..) {
            if !k.to_ascii_lowercase().starts_with("content-") {
                envelope.push((k, v));
            }
        }
        for (k, v) in only.raw_headers.drain(..) {
            envelope.push((k, v));
        }
        part.raw_headers = envelope;
        part.raw_body = only.raw_body;
        part.edited_content = only.edited_content;
        part.edited_content_charset = only.edited_content_charset;
        part.children = only.children;
        part.mark_modified();
    }
}
