//! Bounded RFC 5322 & MIME message parser (`MailMimeParser`).
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`MailMimeParser`,
//! `MessageParserService`, `HeaderParserService`, `MimeParserService`, `NonMimeParserService`),
//! BSD-2-Clause.

use std::io::Read;
use std::sync::Arc;

use crate::error::{Diagnostic, DiagnosticLevel, ErrorBag, MailMimeError};
use crate::header::{HeaderConsts, count_lexical_tokens};
use crate::limits::{HeaderBudget, ParserConfig};
use crate::message::Message;
use crate::part::{ByteSpan, Part, PartKind};

/// Bounded MIME email parser with configurable resource budgets and fallback charset.
///
/// Parses into a single shared backing buffer (`Arc<[u8]>`) so nested multipart trees do not
/// duplicate raw wire bytes across nesting levels.
///
/// PHP equivalent: `ZBateson\MailMimeParser\MailMimeParser`.
#[derive(Debug, Clone, Default)]
pub struct MailMimeParser {
    config: ParserConfig,
}

impl MailMimeParser {
    /// Creates a parser with default RFC 2045 settings and hardened resource limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a parser with custom [`ParserConfig`].
    #[must_use]
    pub const fn with_config(config: ParserConfig) -> Self {
        Self { config }
    }

    /// Returns the parser's [`ParserConfig`].
    #[must_use]
    pub const fn config(&self) -> &ParserConfig {
        &self.config
    }

    /// Parses a raw email message from a UTF-8 string.
    ///
    /// PHP equivalent: `MailMimeParser::parse($string, true)`.
    pub fn parse_str(&self, input: &str) -> Result<Message, MailMimeError> {
        self.parse_bytes(input.as_bytes())
    }

    /// Parses a raw email message from a byte slice.
    ///
    /// Returns [`MailMimeError::InputTooLarge`] if `input.len() > limits.max_input_bytes`.
    /// When [`ParserConfig::strict_limits`] is enabled, returns [`MailMimeError::LimitExceeded`]
    /// (or [`MailMimeError::InvalidMimeValue`] on ambiguous duplicate structural headers) instead
    /// of returning a truncated tree.
    pub fn parse_bytes(&self, input: &[u8]) -> Result<Message, MailMimeError> {
        let limit = self.config.limits.max_input_bytes;
        if input.len() > limit {
            return Err(MailMimeError::InputTooLarge { limit });
        }
        let shared: Arc<[u8]> = Arc::from(input);
        self.parse_arc(shared)
    }

    /// Parses a raw email message from any [`Read`] stream (seekable or non-seekable).
    ///
    /// Reads at most `limits.max_input_bytes + 1` bytes into a single backing buffer so oversized
    /// streams fail fast with [`MailMimeError::InputTooLarge`] without copying the input a second
    /// time.
    ///
    /// PHP equivalent: `MailMimeParser::parse($stream, true)`.
    pub fn parse_reader<R: Read>(&self, reader: R) -> Result<Message, MailMimeError> {
        let limit = self.config.limits.max_input_bytes;
        let mut buf = Vec::new();
        reader
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() > limit {
            return Err(MailMimeError::InputTooLarge { limit });
        }
        let shared: Arc<[u8]> = Arc::from(buf);
        self.parse_arc(shared)
    }

    fn parse_arc(&self, shared: Arc<[u8]>) -> Result<Message, MailMimeError> {
        let len = shared.len();
        let root_span = ByteSpan::from_arc(shared, 0..len);
        let mut state = ParseState {
            config: &self.config,
            header_budget: HeaderBudget::from_limits(&self.config.limits),
            part_count: 0,
            abort_error: None,
        };

        let root = parse_root_part(&root_span, &mut state);
        if self.config.strict_limits
            && let Some(err) = state.abort_error.take()
        {
            return Err(err);
        }
        Ok(Message::from_root(root))
    }
}

struct ParseState<'a> {
    config: &'a ParserConfig,
    header_budget: HeaderBudget,
    /// Counts non-root parts (children) parsed so far, matching upstream `maxMessagePartCount`.
    part_count: usize,
    /// First fatal error recorded when `config.strict_limits` is enabled.
    abort_error: Option<MailMimeError>,
}

impl ParseState<'_> {
    fn record_limit_error(&mut self, kind: &'static str, limit: usize) {
        if self.config.strict_limits && self.abort_error.is_none() {
            self.abort_error = Some(MailMimeError::LimitExceeded {
                detail: format!("{kind} exceeded maximum limit ({limit})"),
            });
        }
    }

    fn record_structural_error(&mut self, detail: String) {
        if self.config.strict_limits && self.abort_error.is_none() {
            self.abort_error = Some(MailMimeError::InvalidMimeValue { detail });
        }
    }

    const fn should_abort(&self) -> bool {
        self.config.strict_limits && self.abort_error.is_some()
    }
}

fn parse_root_part(span: &ByteSpan, state: &mut ParseState<'_>) -> Part {
    let (raw_headers, body_offset, mut errors, mut truncated) = parse_headers_block(span.as_slice(), state);
    let body_span = span.subslice(body_offset..span.as_slice().len());

    let has_mime_header = raw_headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case(HeaderConsts::CONTENT_TYPE)
            || k.eq_ignore_ascii_case(HeaderConsts::MIME_VERSION)
    });

    let kind = if has_mime_header {
        PartKind::Mime
    } else {
        PartKind::NonMime
    };

    let mut part = Part {
        kind,
        raw_headers,
        raw_body: None,
        edited_content: None,
        edited_content_charset: None,
        original_raw: Some(span.clone()),
        modified: false,
        truncated,
        children: Vec::new(),
        is_signature_part: false,
        within_attached_multipart: false,
        fallback_charset: state.config.fallback_charset.clone(),
        charset_override: None,
        uu_filename: None,
        uu_mode: None,
        errors: ErrorBag::new(),
        config: state.config.clone(),
    };

    if state.should_abort() {
        part.errors = errors;
        return part;
    }

    if has_mime_header && part.is_multipart() {
        if part
            .header(HeaderConsts::CONTENT_TYPE, 0)
            .is_some_and(|h| h.has_duplicate_parameter("boundary"))
        {
            let msg = "Ambiguous duplicate boundary parameter in Content-Type".to_owned();
            errors.push(Diagnostic::new(
                msg.clone(),
                DiagnosticLevel::Warning,
                HeaderConsts::CONTENT_TYPE,
            ));
            state.record_structural_error(msg);
            if state.should_abort() {
                part.errors = errors;
                return part;
            }
        }
        if let Some(boundary) = part.header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
            && !boundary.is_empty()
        {
            let mut children = Vec::new();
            let (preamble, mp_truncated) =
                parse_multipart_body(&body_span, &boundary, 1, state, &mut children, &mut errors);
            truncated |= mp_truncated;
            part.raw_body = preamble;
            part.children = children;
            part.truncated = truncated;
            part.errors = errors;
            return part;
        }
    }

    if !has_mime_header {
        // Non-MIME message: scan for inline UUEncoded attachments (`begin <mode> <filename>`).
        let (main_body, uu_parts, uu_truncated) = split_non_mime_uuencoded(&body_span, state, &mut errors);
        truncated |= uu_truncated;
        if !main_body.is_empty() {
            part.raw_body = Some(ByteSpan::from_vec(main_body));
        }
        part.children = uu_parts;
        part.truncated = truncated;
        part.errors = errors;
        return part;
    }

    // Single-part MIME message.
    if !body_span.is_empty() {
        part.raw_body = Some(body_span);
    }
    part.truncated = truncated;
    part.errors = errors;
    part
}

fn parse_mime_child_part(span: &ByteSpan, depth: usize, state: &mut ParseState<'_>) -> Part {
    let (raw_headers, body_offset, mut errors, mut truncated) = parse_headers_block(span.as_slice(), state);
    let body_span = span.subslice(body_offset..span.as_slice().len());

    let mut part = Part {
        kind: PartKind::Mime,
        raw_headers,
        raw_body: None,
        edited_content: None,
        edited_content_charset: None,
        original_raw: Some(span.clone()),
        modified: false,
        truncated,
        children: Vec::new(),
        is_signature_part: false,
        within_attached_multipart: false,
        fallback_charset: state.config.fallback_charset.clone(),
        charset_override: None,
        uu_filename: None,
        uu_mode: None,
        errors: ErrorBag::new(),
        config: state.config.clone(),
    };

    if state.should_abort() {
        part.errors = errors;
        return part;
    }

    if part.is_multipart() {
        if part
            .header(HeaderConsts::CONTENT_TYPE, 0)
            .is_some_and(|h| h.has_duplicate_parameter("boundary"))
        {
            let msg = "Ambiguous duplicate boundary parameter in Content-Type".to_owned();
            errors.push(Diagnostic::new(
                msg.clone(),
                DiagnosticLevel::Warning,
                HeaderConsts::CONTENT_TYPE,
            ));
            state.record_structural_error(msg);
            if state.should_abort() {
                part.errors = errors;
                return part;
            }
        }
        if let Some(boundary) = part.header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
            && !boundary.is_empty()
        {
            if depth >= state.config.limits.max_part_depth {
                let max_depth = state.config.limits.max_part_depth;
                errors.push(Diagnostic::new(
                    format!("Maximum MIME part nesting depth ({max_depth}) exceeded"),
                    DiagnosticLevel::Error,
                    "MimeParser",
                ));
                state.record_limit_error("part_depth", max_depth);
                part.truncated = true;
                // Do not copy uninspected nested subtree bytes into `raw_body`; callers wanting
                // archival wire bytes can explicitly read `original_bytes()`.
                part.errors = errors;
                return part;
            }
            let mut children = Vec::new();
            let (preamble, mp_truncated) = parse_multipart_body(
                &body_span,
                &boundary,
                depth + 1,
                state,
                &mut children,
                &mut errors,
            );
            truncated |= mp_truncated;
            part.raw_body = preamble;
            part.children = children;
            part.truncated = truncated;
            part.errors = errors;
            return part;
        }
    }

    if !body_span.is_empty() {
        part.raw_body = Some(body_span);
    }
    part.truncated = truncated;
    part.errors = errors;
    part
}

/// Splits a raw part slice into `(headers, body_offset, errors, truncated)`, respecting per-part
/// and message-wide [`HeaderBudget`] limits across both initial lines and folded continuations.
fn parse_headers_block(
    input: &[u8],
    state: &mut ParseState<'_>,
) -> (Vec<(String, String)>, usize, ErrorBag, bool) {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut errors = ErrorBag::new();
    let max_part_headers = state.config.limits.max_header_count;
    let max_part_bytes = state.config.limits.max_header_size_bytes;
    let max_header_tokens = state.config.limits.max_header_token_count;

    let mut pos = 0usize;
    let mut part_bytes = 0usize;
    let mut current: Option<(String, String, usize)> = None;
    let mut header_limit_hit = false;

    while pos < input.len() {
        let line_start = pos;
        let line_end = find_line_end(input, pos);
        let raw_line = &input[line_start..line_end];
        let next_pos = advance_past_eol(input, line_end);

        // Blank line terminates the header block.
        if raw_line.is_empty() {
            pos = next_pos;
            break;
        }

        let line_len = next_pos - line_start;
        part_bytes = part_bytes.saturating_add(line_len);

        // Folded continuation line (leading SP or HTAB).
        if (raw_line[0] == b' ' || raw_line[0] == b'\t') && current.is_some() {
            if !header_limit_hit {
                if part_bytes > max_part_bytes || state.header_budget.remaining_bytes() < line_len {
                    header_limit_hit = true;
                    let limit = if part_bytes > max_part_bytes {
                        max_part_bytes
                    } else {
                        state.header_budget.max_size_bytes()
                    };
                    errors.push(Diagnostic::new(
                        "Maximum header size budget exceeded",
                        DiagnosticLevel::Error,
                        "HeaderParser",
                    ));
                    state.record_limit_error("header_size_bytes", limit);
                    // Drop the overflowing in-progress header so unbudgeted bytes are not exposed.
                    current = None;
                } else {
                    let cont = String::from_utf8_lossy(raw_line);
                    let cont_tokens = count_lexical_tokens(&cont);
                    let current_tokens = current.as_ref().map_or(0, |(_, _, t)| *t);
                    let new_header_tokens = current_tokens.saturating_add(cont_tokens);
                    if new_header_tokens > max_header_tokens
                        || cont_tokens > state.header_budget.remaining_tokens()
                    {
                        header_limit_hit = true;
                        let limit = if new_header_tokens > max_header_tokens {
                            max_header_tokens
                        } else {
                            state.header_budget.max_token_count()
                        };
                        errors.push(Diagnostic::new(
                            "Maximum header token budget exceeded",
                            DiagnosticLevel::Error,
                            "HeaderParser",
                        ));
                        state.record_limit_error("header_token_count", limit);
                        current = None;
                    } else {
                        state.header_budget.consume_bytes(line_len);
                        state.header_budget.consume_tokens(cont_tokens);
                        if let Some((_, ref mut val, ref mut tok_total)) = current {
                            val.push_str("\r\n");
                            val.push_str(&cont);
                            *tok_total = new_header_tokens;
                        }
                    }
                }
            }
            pos = next_pos;
            continue;
        }

        // Flush previous header before starting a new one.
        if let Some((k, v, _)) = current.take() {
            headers.push((k, v));
        }

        // Check for a `:` separator.
        let Some(colon) = raw_line.iter().position(|&b| b == b':') else {
            // If we haven't seen any headers yet and this line has no colon, treat the entire
            // remaining input as body (or skip a leading mbox `From ` line).
            if headers.is_empty() && raw_line.starts_with(b"From ") {
                pos = next_pos;
                continue;
            }
            if headers.is_empty() {
                pos = line_start;
                break;
            }
            // Stray non-header line inside header block: skip.
            pos = next_pos;
            continue;
        };

        let name_bytes = &raw_line[..colon];
        if name_bytes.is_empty() || name_bytes.iter().any(|&b| b <= 0x20 || b >= 0x7F) {
            if headers.is_empty() {
                pos = line_start;
                break;
            }
            pos = next_pos;
            continue;
        }

        if header_limit_hit {
            pos = next_pos;
            continue;
        }

        if headers.len() >= max_part_headers || state.header_budget.remaining_headers() == 0 {
            header_limit_hit = true;
            let limit = if headers.len() >= max_part_headers {
                max_part_headers
            } else {
                state.header_budget.max_header_count()
            };
            errors.push(Diagnostic::new(
                format!("Maximum header count ({limit}) exceeded"),
                DiagnosticLevel::Error,
                "HeaderParser",
            ));
            state.record_limit_error("header_count", limit);
            pos = next_pos;
            continue;
        }

        if part_bytes > max_part_bytes || state.header_budget.remaining_bytes() < line_len {
            header_limit_hit = true;
            let limit = if part_bytes > max_part_bytes {
                max_part_bytes
            } else {
                state.header_budget.max_size_bytes()
            };
            errors.push(Diagnostic::new(
                format!("Maximum header size ({limit} bytes) exceeded"),
                DiagnosticLevel::Error,
                "HeaderParser",
            ));
            state.record_limit_error("header_size_bytes", limit);
            pos = next_pos;
            continue;
        }

        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let val_bytes = &raw_line[colon + 1..];
        let val_str = String::from_utf8_lossy(val_bytes);
        let val = val_str.trim_start_matches([' ', '\t']).to_owned();

        // Charge actual lexical tokens (words + structural punctuation) before accepting header.
        let tok_count = count_lexical_tokens(&val).max(1);
        if tok_count > max_header_tokens || tok_count > state.header_budget.remaining_tokens() {
            header_limit_hit = true;
            let limit = if tok_count > max_header_tokens {
                max_header_tokens
            } else {
                state.header_budget.max_token_count()
            };
            errors.push(Diagnostic::new(
                format!("Maximum header token budget ({limit}) exceeded"),
                DiagnosticLevel::Error,
                name,
            ));
            state.record_limit_error("header_token_count", limit);
            pos = next_pos;
            continue;
        }

        state.header_budget.consume_headers(1);
        state.header_budget.consume_bytes(line_len);
        state.header_budget.consume_tokens(tok_count);

        current = Some((name, val, tok_count));
        pos = next_pos;
    }

    if let Some((k, v, _)) = current.take() {
        headers.push((k, v));
    }

    // Detect ambiguous duplicate structural MIME headers (`Content-Type`,
    // `Content-Transfer-Encoding`). Record a warning diagnostic in lenient mode and reject in
    // strict mode to prevent parser/recipient disagreement.
    let mut ct_count = 0usize;
    let mut cte_count = 0usize;
    for (k, _) in &headers {
        if k.eq_ignore_ascii_case(HeaderConsts::CONTENT_TYPE) {
            ct_count += 1;
        } else if k.eq_ignore_ascii_case(HeaderConsts::CONTENT_TRANSFER_ENCODING) {
            cte_count += 1;
        }
    }
    if ct_count > 1 {
        let msg = "Duplicate structural header Content-Type detected".to_owned();
        errors.push(Diagnostic::new(
            msg.clone(),
            DiagnosticLevel::Warning,
            HeaderConsts::CONTENT_TYPE,
        ));
        state.record_structural_error(msg);
    }
    if cte_count > 1 {
        let msg = "Duplicate structural header Content-Transfer-Encoding detected".to_owned();
        errors.push(Diagnostic::new(
            msg.clone(),
            DiagnosticLevel::Warning,
            HeaderConsts::CONTENT_TRANSFER_ENCODING,
        ));
        state.record_structural_error(msg);
    }

    (headers, pos, errors, header_limit_hit)
}

/// Scans a `multipart/*` body iteratively using single-delimiter lookahead so memory stays O(1)
/// per nesting level and scanning stops immediately when `max_part_count` is reached.
fn parse_multipart_body(
    body_span: &ByteSpan,
    boundary: &str,
    depth: usize,
    state: &mut ParseState<'_>,
    children: &mut Vec<Part>,
    errors: &mut ErrorBag,
) -> (Option<ByteSpan>, bool) {
    let body = body_span.as_slice();
    let mut marker = Vec::with_capacity(boundary.len() + 2);
    marker.extend_from_slice(b"--");
    marker.extend_from_slice(boundary.as_bytes());

    let Some((first_line_start, mut part_start, mut is_closing)) = find_next_boundary(body, 0, &marker)
    else {
        return (
            if body.is_empty() {
                None
            } else {
                Some(body_span.clone())
            },
            false,
        );
    };

    let preamble_end = strip_preceding_eol(body, first_line_start);
    let preamble = if preamble_end > 0 {
        Some(body_span.subslice(0..preamble_end))
    } else {
        None
    };

    let mut truncated = false;
    while !is_closing {
        // Enforce `max_part_count` BEFORE scanning ahead for the next delimiter so scanning stops
        // immediately at the cap.
        if state.part_count >= state.config.limits.max_part_count {
            let max_parts = state.config.limits.max_part_count;
            errors.push(Diagnostic::new(
                format!("Maximum message part count ({max_parts}) exceeded"),
                DiagnosticLevel::Error,
                "MimeParser",
            ));
            state.record_limit_error("part_count", max_parts);
            truncated = true;
            break;
        }
        state.part_count += 1;

        let next_hit = find_next_boundary(body, part_start, &marker);
        let raw_end = match next_hit {
            Some((next_line_start, _, _)) => strip_preceding_eol(body, next_line_start),
            None => body.len(),
        };

        let child_span = if part_start <= raw_end {
            body_span.subslice(part_start..raw_end)
        } else {
            body_span.subslice(0..0)
        };

        let child = parse_mime_child_part(&child_span, depth, state);
        children.push(child);

        if state.should_abort() {
            truncated = true;
            break;
        }

        match next_hit {
            Some((_, next_part_start, next_is_closing)) => {
                part_start = next_part_start;
                is_closing = next_is_closing;
            }
            None => break,
        }
    }

    (preamble, truncated)
}

/// Scans forward from `start` for the next line matching `--<boundary>` or `--<boundary>--`.
fn find_next_boundary(body: &[u8], start: usize, marker: &[u8]) -> Option<(usize, usize, bool)> {
    let mut pos = start;
    while pos < body.len() {
        let line_start = pos;
        let line_end = find_line_end(body, pos);
        let next_pos = advance_past_eol(body, line_end);
        let line = &body[line_start..line_end];

        if let Some(after_marker) = line.strip_prefix(marker) {
            let trimmed_tail = trim_trailing_lwsp(after_marker);
            if trimmed_tail.is_empty() {
                return Some((line_start, next_pos, false));
            }
            if let Some(after_close) = after_marker.strip_prefix(b"--")
                && trim_trailing_lwsp(after_close).is_empty()
            {
                return Some((line_start, next_pos, true));
            }
        }
        pos = next_pos;
    }
    None
}

/// Splits a non-MIME body into leading plain text and zero or more UUEncoded parts
/// (`begin <mode> <filename>` ... `end`).
fn split_non_mime_uuencoded(
    body_span: &ByteSpan,
    state: &mut ParseState<'_>,
    errors: &mut ErrorBag,
) -> (Vec<u8>, Vec<Part>, bool) {
    let body = body_span.as_slice();
    let mut main_text = Vec::new();
    let mut uu_parts = Vec::new();
    let mut truncated = false;
    let mut pos = 0usize;

    while pos < body.len() {
        let line_start = pos;
        let line_end = find_line_end(body, pos);
        let next_pos = advance_past_eol(body, line_end);
        let line = &body[line_start..line_end];

        if let Some((mode, filename)) = parse_uu_begin_line(line) {
            // Collect lines until `end` line or EOF.
            let payload_start = next_pos;
            let mut scan = next_pos;
            let mut payload_end = body.len();
            let mut after_end = body.len();
            while scan < body.len() {
                let s_end = find_line_end(body, scan);
                let s_next = advance_past_eol(body, s_end);
                let s_line = trim_trailing_lwsp(&body[scan..s_end]);
                if s_line.eq_ignore_ascii_case(b"end") {
                    payload_end = scan;
                    after_end = s_next;
                    break;
                }
                scan = s_next;
            }

            if state.part_count >= state.config.limits.max_part_count {
                let max_parts = state.config.limits.max_part_count;
                errors.push(Diagnostic::new(
                    format!("Maximum message part count ({max_parts}) exceeded"),
                    DiagnosticLevel::Error,
                    "NonMimeParser",
                ));
                state.record_limit_error("part_count", max_parts);
                truncated = true;
                break;
            }
            state.part_count += 1;

            let mut part = Part::new_uuencoded(Some(filename), Some(mode), state.config.clone());
            part.raw_body = Some(body_span.subslice(payload_start..payload_end));
            part.original_raw = Some(body_span.subslice(line_start..after_end));
            part.modified = false;
            uu_parts.push(part);

            pos = after_end;
            continue;
        }

        main_text.extend_from_slice(&body[line_start..next_pos]);
        pos = next_pos;
    }

    (main_text, uu_parts, truncated)
}

fn parse_uu_begin_line(line: &[u8]) -> Option<(u32, String)> {
    let text = std::str::from_utf8(line).ok()?;
    let rest = text.strip_prefix("begin ")?;
    let mut parts = rest.splitn(2, ' ');
    let mode_str = parts.next()?.trim();
    let filename = parts.next()?.trim();
    if mode_str.len() < 3 || mode_str.len() > 4 || !mode_str.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    if filename.is_empty() {
        return None;
    }
    // Match PHP `UUEncodedPart::getUnixFileMode()` which stores `intval($mode)` (decimal 644/600).
    let mode: u32 = mode_str.parse().ok()?;
    Some((mode, filename.to_owned()))
}

fn find_line_end(data: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < data.len() {
        if data[i] == b'\n' {
            return if i > start && data[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
        }
        i += 1;
    }
    data.len()
}

fn advance_past_eol(data: &[u8], line_end: usize) -> usize {
    if line_end < data.len() && data[line_end] == b'\r' {
        if line_end + 1 < data.len() && data[line_end + 1] == b'\n' {
            return line_end + 2;
        }
        return line_end + 1;
    }
    if line_end < data.len() && data[line_end] == b'\n' {
        return line_end + 1;
    }
    line_end
}

fn strip_preceding_eol(data: &[u8], pos: usize) -> usize {
    if pos >= 2 && data[pos - 2] == b'\r' && data[pos - 1] == b'\n' {
        pos - 2
    } else if pos >= 1 && (data[pos - 1] == b'\n' || data[pos - 1] == b'\r') {
        pos - 1
    } else {
        pos
    }
}

fn trim_trailing_lwsp(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && (s[end - 1] == b' ' || s[end - 1] == b'\t') {
        end -= 1;
    }
    &s[..end]
}
