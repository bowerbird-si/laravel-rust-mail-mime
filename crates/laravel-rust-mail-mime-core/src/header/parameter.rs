//! Parameterized MIME header parsing with RFC 2231 continuations and charset decoding.
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`ParameterHeader`,
//! `ParameterPart`, `SplitParameterPart`, `ParameterConsumerService`), BSD-2-Clause.

use std::collections::{BTreeMap, HashSet};

use crate::charset::decode_to_utf8_bounded;
use crate::encoding::decode_hex;
use crate::header::encoded_word::decode_encoded_words;

const MAX_PARAM_BYTES: usize = 262_144;

/// A single decoded parameter entry `(name, value)` preserving original casing of `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    /// Parameter name (original case).
    pub name: String,
    /// Decoded parameter value.
    pub value: String,
}

/// Parsed representation of a [`ParameterHeader`](crate::Header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedParameterHeader {
    /// Primary header value (before the first `;`, or the value of the first `key=value` pair
    /// when the header starts with a parameter like `DKIM-Signature`).
    pub value: Option<String>,
    /// Ordered list of decoded parameters (continuations merged).
    pub parameters: Vec<Parameter>,
    /// Lowercased names of ordinary parameters that appeared more than once on the wire.
    duplicate_parameters: Vec<String>,
}

impl ParsedParameterHeader {
    /// Returns true if a parameter named `name` (case-insensitive) exists.
    ///
    /// PHP equivalent: `ParameterHeader::hasParameter()`.
    #[must_use]
    pub fn has_parameter(&self, name: &str) -> bool {
        self.parameters.iter().any(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Returns true if parameter `name` (case-insensitive) appeared more than once on the wire
    /// (for example, ambiguous repeated `boundary=` parameters).
    #[must_use]
    pub fn has_duplicate_parameter(&self, name: &str) -> bool {
        self.duplicate_parameters
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name))
    }

    /// Returns the decoded value for parameter `name` (case-insensitive), or `None`.
    ///
    /// PHP equivalent: `ParameterHeader::getValueFor()`.
    #[must_use]
    pub fn value_for(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .map(|p| p.value.as_str())
    }

    /// Reconstructs the decoded header value matching `ParameterHeader::getDecodedValue()`.
    #[must_use]
    pub fn decoded_value(&self) -> String {
        let mut segments = Vec::new();
        if let Some(ref v) = self.value
            && !v.is_empty()
        {
            segments.push(v.clone());
        }
        for p in &self.parameters {
            segments.push(format!("{}={}", p.name, p.value));
        }
        segments.join("; ")
    }
}

#[derive(Debug, Clone)]
struct ContinuationChunk {
    index: usize,
    raw_value: String,
    percent_encoded: bool,
}

/// Parses a semicolon-delimited parameter header (comments already stripped).
#[must_use]
pub fn parse_parameter_header(uncommented: &str) -> ParsedParameterHeader {
    let raw_segments = split_semicolons(uncommented);
    let mut value: Option<String> = None;
    let mut ordered_keys: Vec<String> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut duplicate_set: HashSet<String> = HashSet::new();
    let mut duplicate_parameters: Vec<String> = Vec::new();
    let mut simple_params: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut continuations: BTreeMap<String, (String, Vec<ContinuationChunk>)> = BTreeMap::new();

    for (idx, seg) in raw_segments.iter().enumerate() {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some((raw_name, raw_val)) = split_name_value(trimmed) {
            let name_trim = raw_name.trim();
            if name_trim.is_empty() {
                continue;
            }
            let val_trim = raw_val.trim();

            // Check RFC 2231 suffix: `name*`, `name*0`, `name*0*`.
            if let Some((base_name, cont_idx, is_extended)) = parse_rfc2231_key(name_trim) {
                let lower = base_name.to_ascii_lowercase();
                if seen_keys.insert(lower.clone()) {
                    ordered_keys.push(lower.clone());
                }
                let unquoted = unquote_param_value(val_trim);
                let entry = continuations
                    .entry(lower)
                    .or_insert_with(|| (base_name.to_owned(), Vec::new()));
                entry.1.push(ContinuationChunk {
                    index: cont_idx.unwrap_or(0),
                    raw_value: unquoted,
                    percent_encoded: is_extended,
                });
            } else {
                let unquoted = unquote_param_value(val_trim);
                let decoded = decode_encoded_words(&unquoted);
                let lower = name_trim.to_ascii_lowercase();
                if idx == 0 && value.is_none() {
                    // Matches PHP `ParameterHeader` on DKIM-Signature (`v=1; ...` -> value = "1").
                    value = Some(decoded.clone());
                }
                if seen_keys.insert(lower.clone()) {
                    ordered_keys.push(lower.clone());
                }
                if simple_params.contains_key(&lower) && duplicate_set.insert(lower.clone()) {
                    duplicate_parameters.push(lower.clone());
                }
                simple_params.insert(lower, (name_trim.to_owned(), decoded));
            }
        } else if idx == 0 && value.is_none() {
            let unquoted = unquote_param_value(trimmed);
            value = Some(decode_encoded_words(&unquoted));
        }
    }

    // Also flag when both a continuation (`boundary*`) and an ordinary (`boundary`) parameter
    // exist for the same key.
    for key in continuations.keys() {
        if simple_params.contains_key(key) && duplicate_set.insert(key.clone()) {
            duplicate_parameters.push(key.clone());
        }
    }

    let mut parameters = Vec::with_capacity(ordered_keys.len());
    for lower_key in ordered_keys {
        if let Some((orig_name, mut chunks)) = continuations.remove(&lower_key) {
            chunks.sort_by_key(|c| c.index);
            let combined = assemble_rfc2231_chunks(&chunks);
            parameters.push(Parameter {
                name: orig_name,
                value: combined,
            });
        } else if let Some((orig_name, val)) = simple_params.remove(&lower_key) {
            parameters.push(Parameter {
                name: orig_name,
                value: val,
            });
        }
    }

    ParsedParameterHeader {
        value,
        parameters,
        duplicate_parameters,
    }
}

fn parse_rfc2231_key(name: &str) -> Option<(&str, Option<usize>, bool)> {
    let star = name.find('*')?;
    let base = &name[..star];
    if base.is_empty() {
        return None;
    }
    let suffix = &name[star + 1..];
    if suffix.is_empty() {
        // `filename*`
        return Some((base, None, true));
    }
    if let Some(digits) = suffix.strip_suffix('*') {
        // `filename*0*`
        let idx: usize = digits.parse().ok()?;
        return Some((base, Some(idx), true));
    }
    // `filename*0`
    let idx: usize = suffix.parse().ok()?;
    Some((base, Some(idx), false))
}

fn assemble_rfc2231_chunks(chunks: &[ContinuationChunk]) -> String {
    let mut charset: Option<String> = None;
    let mut raw_bytes: Vec<u8> = Vec::new();

    for (pos, chunk) in chunks.iter().enumerate() {
        let mut piece = chunk.raw_value.as_str();
        if pos == 0
            && chunk.percent_encoded
            && let Some((cs, rest)) = strip_charset_and_lang(piece)
        {
            if !cs.is_empty() {
                charset = Some(cs.to_owned());
            }
            piece = rest;
        }
        if chunk.percent_encoded {
            percent_decode_into(piece.as_bytes(), &mut raw_bytes);
        } else {
            let decoded = decode_encoded_words(piece);
            raw_bytes.extend_from_slice(decoded.as_bytes());
        }
    }

    if let Some(cs) = charset {
        decode_to_utf8_bounded(&raw_bytes, &cs, MAX_PARAM_BYTES, false)
            .or_else(|_| {
                let cap = raw_bytes.len().min(MAX_PARAM_BYTES / 3);
                decode_to_utf8_bounded(&raw_bytes[..cap], "UTF-8", MAX_PARAM_BYTES, false)
            })
            .unwrap_or_default()
    } else {
        decode_to_utf8_bounded(&raw_bytes, "UTF-8", MAX_PARAM_BYTES, false)
            .or_else(|_| {
                let cap = raw_bytes.len().min(MAX_PARAM_BYTES / 3);
                decode_to_utf8_bounded(&raw_bytes[..cap], "UTF-8", MAX_PARAM_BYTES, false)
            })
            .unwrap_or_default()
    }
}

fn strip_charset_and_lang(s: &str) -> Option<(&str, &str)> {
    let q1 = s.find('\'')?;
    let after_q1 = &s[q1 + 1..];
    let q2 = after_q1.find('\'')?;
    Some((&s[..q1], &after_q1[q2 + 1..]))
}

fn percent_decode_into(input: &[u8], out: &mut Vec<u8>) {
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (decode_hex(input[i + 1]), decode_hex(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
}

fn split_semicolons(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b';' => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn split_name_value(segment: &str) -> Option<(&str, &str)> {
    let bytes = segment.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == b'=' {
            return Some((&segment[..i], &segment[i + 1..]));
        }
    }
    None
}

fn unquote_param_value(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}
