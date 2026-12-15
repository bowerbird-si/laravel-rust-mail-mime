//! RFC 5322 `Received` header parsing (`ReceivedHeader`).
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`ReceivedHeader`,
//! `ReceivedDomainPart`, `ReceivedConsumerService`), BSD-2-Clause.

use crate::header::date::{DateTime, parse_rfc5322_date};

/// Parsed representation of a `Received` header.
///
/// PHP equivalent: `ZBateson\MailMimeParser\Header\ReceivedHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReceivedHeader {
    /// EHLO/HELO name from the `from` clause.
    pub from_name: Option<String>,
    /// Hostname extracted from the `from` clause's parenthesized comment.
    pub from_hostname: Option<String>,
    /// IP address extracted from the `from` clause's parenthesized comment.
    pub from_address: Option<String>,
    /// Server name from the `by` clause.
    pub by_name: Option<String>,
    /// Hostname extracted from the `by` clause's parenthesized comment.
    pub by_hostname: Option<String>,
    /// IP address extracted from the `by` clause's parenthesized comment.
    pub by_address: Option<String>,
    /// `via` clause value.
    pub via: Option<String>,
    /// `with` clause value.
    pub with: Option<String>,
    /// `id` clause value.
    pub id: Option<String>,
    /// `for` clause value.
    pub for_addr: Option<String>,
    /// Parsed timestamp after the `;` delimiter.
    pub date_time: Option<DateTime>,
    /// Ordered `(clause_name, rendered_value)` pairs for `decoded_value()`.
    pub clause_values: Vec<(String, String)>,
}

impl ParsedReceivedHeader {
    /// Looks up a `Received` clause value (`from`, `by`, `via`, `with`, `id`, `for`)
    /// case-insensitively.
    #[must_use]
    pub fn value_for(&self, clause: &str) -> Option<&str> {
        self.clause_values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(clause))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the `decoded_value` matching `ReceivedHeader::getDecodedValue()`.
    #[must_use]
    pub fn decoded_value(&self, raw_value: &str) -> String {
        let mut parts = vec![raw_value.to_owned()];
        for (k, v) in &self.clause_values {
            parts.push(format!("{k}={v}"));
        }
        parts.join("; ")
    }
}

/// Parses a `Received` header value, returning `(parsed, comments, comment_depth_exceeded)`.
#[must_use]
pub fn parse_received_header(
    raw: &str,
    max_comment_depth: usize,
) -> (ParsedReceivedHeader, Vec<String>, bool) {
    // Split on top-level `;` (outside parens/quotes) into clauses + date.
    let (clauses_part, date_part) = split_received_date(raw);
    let mut depth_exceeded = false;
    let date_time = date_part.and_then(|d| {
        let (clean_date, _, exceeded) = strip_comments_preserve_nested(d, max_comment_depth);
        depth_exceeded |= exceeded;
        parse_rfc5322_date(&clean_date)
    });

    // Tokenize `clauses_part` into words and top-level parenthesized comments.
    let mut all_comments = Vec::new();
    let (tokens, tok_exceeded) = tokenize_received(clauses_part, max_comment_depth, &mut all_comments);
    depth_exceeded |= tok_exceeded;

    let mut from_name = None;
    let mut from_hostname = None;
    let mut from_address = None;
    let mut by_name = None;
    let mut by_hostname = None;
    let mut by_address = None;
    let mut via = None;
    let mut with = None;
    let mut id = None;
    let mut for_addr = None;
    let mut clause_values = Vec::new();

    let mut idx = 0usize;
    while idx < tokens.len() {
        let key_lower = match &tokens[idx] {
            RecToken::Word(w) if is_received_keyword(w) => w.to_ascii_lowercase(),
            _ => {
                idx += 1;
                continue;
            }
        };
        idx += 1;

        let mut words: Vec<String> = Vec::new();
        let mut comment: Option<String> = None;
        while idx < tokens.len() {
            match &tokens[idx] {
                RecToken::Word(w) if is_received_keyword(w) => break,
                RecToken::Word(w) => words.push(w.clone()),
                RecToken::Comment(c) => {
                    if comment.is_none() {
                        comment = Some(c.clone());
                    }
                }
            }
            idx += 1;
        }

        let joined = words.join(" ");
        match key_lower.as_str() {
            "from" => {
                let ehlo = if joined.is_empty() {
                    None
                } else {
                    Some(joined.clone())
                };
                let (h, a, rendered) = parse_domain_comment(&joined, comment.as_deref());
                from_name = ehlo;
                from_hostname = h;
                from_address = a;
                clause_values.push(("from".to_owned(), rendered));
            }
            "by" => {
                let ehlo = if joined.is_empty() {
                    None
                } else {
                    Some(joined.clone())
                };
                let (h, a, rendered) = parse_domain_comment(&joined, comment.as_deref());
                by_name = ehlo;
                by_hostname = h;
                by_address = a;
                clause_values.push(("by".to_owned(), rendered));
            }
            "via" if !joined.is_empty() => {
                via = Some(joined.clone());
                clause_values.push(("via".to_owned(), joined));
            }
            "with" if !joined.is_empty() => {
                with = Some(joined.clone());
                clause_values.push(("with".to_owned(), joined));
            }
            "id" if !joined.is_empty() => {
                id = Some(joined.clone());
                clause_values.push(("id".to_owned(), joined));
            }
            "for" if !joined.is_empty() => {
                for_addr = Some(joined.clone());
                clause_values.push(("for".to_owned(), joined));
            }
            _ => {}
        }
    }

    (
        ParsedReceivedHeader {
            from_name,
            from_hostname,
            from_address,
            by_name,
            by_hostname,
            by_address,
            via,
            with,
            id,
            for_addr,
            date_time,
            clause_values,
        },
        all_comments,
        depth_exceeded,
    )
}

fn is_received_keyword(w: &str) -> bool {
    matches!(
        w.to_ascii_lowercase().as_str(),
        "from" | "by" | "via" | "with" | "id" | "for"
    )
}

enum RecToken {
    Word(String),
    Comment(String),
}

fn split_received_date(raw: &str) -> (&str, Option<&str>) {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && (in_quotes || depth > 0) {
            escaped = true;
            continue;
        }
        if !in_quotes {
            if b == b'(' {
                depth += 1;
                continue;
            }
            if b == b')' && depth > 0 {
                depth -= 1;
                continue;
            }
        }
        if depth == 0 {
            if b == b'"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && b == b';' {
                return (&raw[..i], Some(&raw[i + 1..]));
            }
        }
    }
    (raw, None)
}

fn tokenize_received(
    s: &str,
    max_comment_depth: usize,
    all_comments: &mut Vec<String>,
) -> (Vec<RecToken>, bool) {
    let mut tokens = Vec::new();
    let mut depth_exceeded = false;
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        if chars[i] == '(' {
            let mut depth = 1usize;
            if depth > max_comment_depth {
                depth_exceeded = true;
            }
            i += 1;
            let mut buf = String::new();
            while i < len && depth > 0 {
                let c = chars[i];
                if c == '\\' && i + 1 < len {
                    i += 1;
                    if depth <= max_comment_depth {
                        buf.push(chars[i]);
                    }
                    i += 1;
                    continue;
                }
                if c == '(' {
                    depth += 1;
                    if depth > max_comment_depth {
                        depth_exceeded = true;
                    } else {
                        buf.push(c);
                    }
                } else if c == ')' {
                    depth -= 1;
                    if depth > 0 && depth <= max_comment_depth {
                        buf.push(c);
                    }
                } else if depth <= max_comment_depth {
                    buf.push(c);
                }
                i += 1;
            }
            let comment = buf.trim().to_owned();
            all_comments.push(comment.clone());
            tokens.push(RecToken::Comment(comment));
            continue;
        }
        let mut word = String::new();
        while i < len && !chars[i].is_whitespace() && chars[i] != '(' {
            word.push(chars[i]);
            i += 1;
        }
        if !word.is_empty() {
            tokens.push(RecToken::Word(word));
        }
    }
    (tokens, depth_exceeded)
}

/// Parses a `ReceivedDomainPart` comment matching PHP's regex:
/// `^(\[(IPv[64])?(?P<addr1>[a-f\d\.\:]+)\])?\s*(helo=)?(?P<name>[a-z0-9\-]+[a-z0-9\-\.]+)?\s*(\[(IPv[64])?(?P<addr2>[a-f\d\.\:]+)\])?$`
fn parse_domain_comment(ehlo: &str, comment: Option<&str>) -> (Option<String>, Option<String>, String) {
    let Some(c) = comment else {
        return (None, None, ehlo.to_owned());
    };
    let trimmed = c.trim();
    if let Some((hostname, address)) = match_received_domain_comment(trimmed) {
        let rendered = if ehlo.is_empty() {
            format!("({trimmed})")
        } else {
            format!("{ehlo} ({trimmed})")
        };
        (hostname, address, rendered)
    } else {
        (None, None, ehlo.to_owned())
    }
}

fn match_received_domain_comment(s: &str) -> Option<(Option<String>, Option<String>)> {
    let mut rest = s.trim();
    let mut addr1: Option<String> = None;
    let mut name: Option<String> = None;
    let mut addr2: Option<String> = None;

    if rest.starts_with('[') {
        let (addr, after) = parse_bracket_addr(rest)?;
        addr1 = Some(addr);
        rest = after.trim_start();
    }

    if !rest.is_empty() && !rest.starts_with('[') {
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with("helo=") {
            rest = &rest[5..];
        }
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '[')
            .unwrap_or(rest.len());
        let candidate = &rest[..end];
        if candidate.len() >= 2
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            && !candidate.starts_with('.')
        {
            name = Some(candidate.to_owned());
            rest = rest[end..].trim_start();
        } else {
            return None;
        }
    }

    if rest.starts_with('[') {
        let (addr, after) = parse_bracket_addr(rest)?;
        addr2 = Some(addr);
        rest = after.trim_start();
    }

    if !rest.is_empty() {
        return None;
    }

    Some((name, addr1.or(addr2)))
}

fn parse_bracket_addr(s: &str) -> Option<(String, &str)> {
    let inner_start = s.strip_prefix('[')?;
    let close = inner_start.find(']')?;
    let raw_inside = &inner_start[..close];
    let after = &inner_start[close + 1..];

    // Match PHP's `(IPv[64])?(?P<addr>[a-f\d\.\:]+)` case-insensitively.
    let lower = raw_inside.to_ascii_lowercase();
    let addr_slice = if lower.starts_with("ipv6") || lower.starts_with("ipv4") {
        &raw_inside[4..]
    } else {
        raw_inside
    };
    if addr_slice.is_empty()
        || !addr_slice
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return None;
    }
    Some((addr_slice.to_owned(), after))
}

pub(crate) fn strip_comments_preserve_nested(
    input: &str,
    max_comment_depth: usize,
) -> (String, Vec<String>, bool) {
    let mut out = String::with_capacity(input.len());
    let mut comments = Vec::new();
    let mut depth_exceeded = false;
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut in_quotes = false;

    while i < len {
        let c = chars[i];
        if in_quotes {
            out.push(c);
            if c == '\\' && i + 1 < len {
                i += 1;
                out.push(chars[i]);
            } else if c == '"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_quotes = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '(' {
            let mut depth = 1usize;
            if depth > max_comment_depth {
                depth_exceeded = true;
            }
            i += 1;
            let mut comment_buf = String::new();
            while i < len && depth > 0 {
                let cc = chars[i];
                if cc == '\\' && i + 1 < len {
                    i += 1;
                    if depth <= max_comment_depth {
                        comment_buf.push(chars[i]);
                    }
                    i += 1;
                    continue;
                }
                if cc == '(' {
                    depth += 1;
                    if depth > max_comment_depth {
                        depth_exceeded = true;
                    } else {
                        comment_buf.push(cc);
                    }
                } else if cc == ')' {
                    depth -= 1;
                    if depth > 0 && depth <= max_comment_depth {
                        comment_buf.push(cc);
                    }
                } else if depth <= max_comment_depth {
                    comment_buf.push(cc);
                }
                i += 1;
            }
            comments.push(comment_buf.trim().to_owned());
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
        i += 1;
    }

    (out, comments, depth_exceeded)
}
