//! Streaming/bounded RFC 5322 & MIME message parser (`MailMimeParser`).
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`MailMimeParser`,
//! `MessageParserService`, `HeaderParserService`, `MimeParserService`, `NonMimeParserService`),
//! BSD-2-Clause.

use std::io::Read;

use crate::error::{Diagnostic, DiagnosticLevel, ErrorBag, MailMimeError};
use crate::header::{HeaderConsts, normalize_header_name};
use crate::limits::{HeaderBudget, ParserConfig};
use crate::message::Message;
use crate::part::{Part, PartKind};

/// Streaming MIME email parser with configurable resource budgets and fallback charset.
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
    pub fn parse_bytes(&self, input: &[u8]) -> Result<Message, MailMimeError> {
        let limit = self.config.limits.max_input_bytes;
        if input.len() > limit {
            return Err(MailMimeError::InputTooLarge { limit });
        }

        let mut state = ParseState {
            config: &self.config,
            header_budget: HeaderBudget::from_limits(&self.config.limits),
            part_count: 0,
        };

        let root = parse_root_part(input, &mut state);
        Ok(Message::from_root(root))
    }

    /// Parses a raw email message from any [`Read`] stream (seekable or non-seekable).
    ///
    /// Reads at most `limits.max_input_bytes + 1` bytes so oversized streams fail fast with
    /// [`MailMimeError::InputTooLarge`] instead of exhausting memory.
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
        self.parse_bytes(&buf)
    }
}

struct ParseState<'a> {
    config: &'a ParserConfig,
    header_budget: HeaderBudget,
    /// Counts non-root parts (children) parsed so far, matching upstream `maxMessagePartCount`.
    part_count: usize,
}

fn parse_root_part(input: &[u8], state: &mut ParseState<'_>) -> Part {
    let (raw_headers, body_slice, mut errors) = parse_headers_block(input, state);

    let has_mime_header = raw_headers.iter().any(|(k, _)| {
        let norm = normalize_header_name(k);
        norm == "contenttype" || norm == "mimeversion"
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
        original_raw: Some(input.to_vec()),
        modified: false,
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

    if has_mime_header
        && part.is_multipart()
        && let Some(boundary) = part.header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
        && !boundary.is_empty()
    {
        let mut children = Vec::new();
        let preamble = parse_multipart_body(body_slice, &boundary, 1, state, &mut children, &mut errors);
        part.raw_body = preamble;
        part.children = children;
        part.errors = errors;
        return part;
    }

    if !has_mime_header {
        // Non-MIME message: scan for inline UUEncoded attachments (`begin <mode> <filename>`).
        let (main_body, uu_parts) = split_non_mime_uuencoded(body_slice, state, &mut errors);
        if !main_body.is_empty() {
            part.raw_body = Some(main_body);
        }
        part.children = uu_parts;
        part.errors = errors;
        return part;
    }

    // Single-part MIME message.
    if !body_slice.is_empty() {
        part.raw_body = Some(body_slice.to_vec());
    }
    part.errors = errors;
    part
}

fn parse_mime_child_part(input: &[u8], depth: usize, state: &mut ParseState<'_>) -> Part {
    let (raw_headers, body_slice, mut errors) = parse_headers_block(input, state);

    let mut part = Part {
        kind: PartKind::Mime,
        raw_headers,
        raw_body: None,
        edited_content: None,
        edited_content_charset: None,
        original_raw: Some(input.to_vec()),
        modified: false,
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

    if part.is_multipart()
        && let Some(boundary) = part.header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
        && !boundary.is_empty()
    {
        if depth >= state.config.limits.max_part_depth {
            errors.push(Diagnostic::new(
                format!(
                    "Maximum MIME part nesting depth ({}) exceeded",
                    state.config.limits.max_part_depth
                ),
                DiagnosticLevel::Error,
                "MimeParser",
            ));
            if !body_slice.is_empty() {
                part.raw_body = Some(body_slice.to_vec());
            }
            part.errors = errors;
            return part;
        }
        let mut children = Vec::new();
        let preamble = parse_multipart_body(
            body_slice,
            &boundary,
            depth + 1,
            state,
            &mut children,
            &mut errors,
        );
        part.raw_body = preamble;
        part.children = children;
        part.errors = errors;
        return part;
    }

    if !body_slice.is_empty() {
        part.raw_body = Some(body_slice.to_vec());
    }
    part.errors = errors;
    part
}

/// Splits a raw part slice into `(headers, body_slice, errors)`, respecting per-part and
/// message-wide [`HeaderBudget`] limits.
fn parse_headers_block<'a>(
    input: &'a [u8],
    state: &mut ParseState<'_>,
) -> (Vec<(String, String)>, &'a [u8], ErrorBag) {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut errors = ErrorBag::new();
    let max_part_headers = state.config.limits.max_header_count;
    let max_part_bytes = state.config.limits.max_header_size_bytes;

    let mut pos = 0usize;
    let mut part_bytes = 0usize;
    let mut current: Option<(String, String)> = None;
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
                    errors.push(Diagnostic::new(
                        "Maximum header size budget exceeded",
                        DiagnosticLevel::Error,
                        "HeaderParser",
                    ));
                } else {
                    state.header_budget.consume_bytes(line_len);
                    if let Some((_, ref mut val)) = current {
                        val.push_str("\r\n");
                        let cont = String::from_utf8_lossy(raw_line);
                        val.push_str(&cont);
                    }
                }
            }
            pos = next_pos;
            continue;
        }

        // Flush previous header before starting a new one.
        if let Some(prev) = current.take() {
            headers.push(prev);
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
            errors.push(Diagnostic::new(
                format!("Maximum header count ({max_part_headers}) exceeded"),
                DiagnosticLevel::Error,
                "HeaderParser",
            ));
            pos = next_pos;
            continue;
        }

        if part_bytes > max_part_bytes || state.header_budget.remaining_bytes() < line_len {
            header_limit_hit = true;
            errors.push(Diagnostic::new(
                format!("Maximum header size ({max_part_bytes} bytes) exceeded"),
                DiagnosticLevel::Error,
                "HeaderParser",
            ));
            pos = next_pos;
            continue;
        }

        state.header_budget.consume_headers(1);
        state.header_budget.consume_bytes(line_len);

        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let val_bytes = &raw_line[colon + 1..];
        let val_str = String::from_utf8_lossy(val_bytes);
        let val = val_str.trim_start_matches([' ', '\t']).to_owned();

        // Track approximate token budget across message headers.
        let tok_count = val.split_whitespace().count().max(1);
        if state.header_budget.remaining_tokens() == 0 {
            errors.push(Diagnostic::new(
                "Maximum message header token budget exceeded",
                DiagnosticLevel::Error,
                name.clone(),
            ));
        } else {
            state.header_budget.consume_tokens(tok_count);
        }

        current = Some((name, val));
        pos = next_pos;
    }

    if let Some(last) = current.take() {
        headers.push(last);
    }

    (headers, &input[pos..], errors)
}

/// Scans a `multipart/*` body for `--<boundary>` and `--<boundary>--` lines and parses child
/// parts iteratively.
fn parse_multipart_body(
    body: &[u8],
    boundary: &str,
    depth: usize,
    state: &mut ParseState<'_>,
    children: &mut Vec<Part>,
    errors: &mut ErrorBag,
) -> Option<Vec<u8>> {
    let mut marker = Vec::with_capacity(boundary.len() + 2);
    marker.extend_from_slice(b"--");
    marker.extend_from_slice(boundary.as_bytes());

    // Locate all boundary line positions `(line_start, next_line_start, is_closing)`.
    let mut hits: Vec<(usize, usize, bool)> = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let line_start = pos;
        let line_end = find_line_end(body, pos);
        let next_pos = advance_past_eol(body, line_end);
        let line = &body[line_start..line_end];

        if let Some(after_marker) = line.strip_prefix(marker.as_slice()) {
            let trimmed_tail = trim_trailing_lwsp(after_marker);
            if trimmed_tail.is_empty() {
                hits.push((line_start, next_pos, false));
            } else if let Some(after_close) = after_marker.strip_prefix(b"--")
                && trim_trailing_lwsp(after_close).is_empty()
            {
                hits.push((line_start, next_pos, true));
                break;
            }
        }
        pos = next_pos;
    }

    if hits.is_empty() {
        return if body.is_empty() {
            None
        } else {
            Some(body.to_vec())
        };
    }

    let preamble_end = strip_preceding_eol(body, hits[0].0);
    let preamble = if preamble_end > 0 {
        Some(body[..preamble_end].to_vec())
    } else {
        None
    };

    for idx in 0..hits.len() {
        let (_, part_start, is_closing) = hits[idx];
        if is_closing {
            break;
        }
        let raw_end = if idx + 1 < hits.len() {
            strip_preceding_eol(body, hits[idx + 1].0)
        } else {
            // Missing closing boundary: take remaining bytes up to EOF.
            body.len()
        };
        let child_slice = if part_start <= raw_end {
            &body[part_start..raw_end]
        } else {
            &[]
        };

        if state.part_count >= state.config.limits.max_part_count {
            errors.push(Diagnostic::new(
                format!(
                    "Maximum message part count ({}) exceeded",
                    state.config.limits.max_part_count
                ),
                DiagnosticLevel::Error,
                "MimeParser",
            ));
            break;
        }
        state.part_count += 1;

        let child = parse_mime_child_part(child_slice, depth, state);
        children.push(child);
    }

    preamble
}

/// Splits a non-MIME body into leading plain text and zero or more UUEncoded parts
/// (`begin <mode> <filename>` ... `end`).
fn split_non_mime_uuencoded(
    body: &[u8],
    state: &mut ParseState<'_>,
    errors: &mut ErrorBag,
) -> (Vec<u8>, Vec<Part>) {
    let mut main_text = Vec::new();
    let mut uu_parts = Vec::new();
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
                errors.push(Diagnostic::new(
                    format!(
                        "Maximum message part count ({}) exceeded",
                        state.config.limits.max_part_count
                    ),
                    DiagnosticLevel::Error,
                    "NonMimeParser",
                ));
                break;
            }
            state.part_count += 1;

            let mut part = Part::new_uuencoded(Some(filename), Some(mode), state.config.clone());
            part.raw_body = Some(body[payload_start..payload_end].to_vec());
            part.original_raw = Some(body[line_start..after_end].to_vec());
            part.modified = false;
            uu_parts.push(part);

            pos = after_end;
            continue;
        }

        main_text.extend_from_slice(&body[line_start..next_pos]);
        pos = next_pos;
    }

    (main_text, uu_parts)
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
