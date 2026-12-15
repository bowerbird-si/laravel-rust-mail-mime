//! RFC 2047 encoded-word decoding (`=?charset?B|Q?text?=`).
//!
//! Provenance: ported from `zbateson/mail-mime-parser` 4.0.9 (`MimeToken`, `SubjectToken`,
//! `QuotedStringMimeLiteralPartTokenSplitPatternTrait`), BSD-2-Clause.

use crate::charset::decode_to_utf8_bounded;
use crate::encoding::{decode_base64_bounded, decode_hex};

/// Maximum decoded bytes produced by a single RFC 2047 header value.
const MAX_DECODED_HEADER_BYTES: usize = 1_048_576;

/// Maximum lookahead window (in bytes) scanned for a single RFC 2047 encoded word.
///
/// RFC 2047 §2 specifies a 75-character maximum per encoded word; capping lookahead at 256 bytes
/// accepts slightly overlong real-world words while guaranteeing strictly O(n) total work even on
/// dense unspaced sequences of malformed `=?` prefixes.
const MAX_ENCODED_WORD_SCAN_BYTES: usize = 256;

/// Decodes RFC 2047 encoded words in `input`, folding ASCII whitespace that appears strictly
/// between two valid adjacent encoded words.
#[must_use]
pub fn decode_encoded_words(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut prev_was_encoded = false;

    while i < len {
        // Look ahead past ASCII whitespace to see if an encoded word follows directly after a
        // previous encoded word.
        if prev_was_encoded && bytes[i].is_ascii_whitespace() {
            let ws_start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some((decoded, next_idx)) = try_decode_one(input, i) {
                out.push_str(&decoded);
                i = next_idx;
                prev_was_encoded = true;
                continue;
            }
            // Not followed by an encoded word; emit the preserved whitespace.
            out.push_str(&input[ws_start..i]);
            prev_was_encoded = false;
            continue;
        }

        if bytes[i] == b'='
            && i + 1 < len
            && bytes[i + 1] == b'?'
            && let Some((decoded, next_idx)) = try_decode_one(input, i)
        {
            out.push_str(&decoded);
            i = next_idx;
            prev_was_encoded = true;
            continue;
        }

        // Advance one UTF-8 character literally.
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
        prev_was_encoded = false;
    }

    out
}

/// Attempts to parse a single RFC 2047 encoded word starting at byte index `start`.
///
/// Scans strictly until the first ASCII whitespace or `?=` terminator so malformed `=?`
/// sequences never trigger quadratic scans across the rest of the header.
///
/// Returns `Some((decoded_utf8, next_byte_index))` if valid.
fn try_decode_one(input: &str, start: usize) -> Option<(String, usize)> {
    let rest = input.get(start..)?;
    let after_prefix = rest.strip_prefix("=?")?;
    let bytes = after_prefix.as_bytes();

    // Limit scan to at most `MAX_ENCODED_WORD_SCAN_BYTES` within the current non-whitespace token
    // so repeated malformed `=?` prefixes in one long token remain strictly O(n).
    let mut max_end = bytes.len().min(MAX_ENCODED_WORD_SCAN_BYTES);
    while max_end > 0 && !after_prefix.is_char_boundary(max_end) {
        max_end -= 1;
    }
    let window = &bytes[..max_end];
    let token_end = window
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(window.len());
    let token = &after_prefix[..token_end];

    let q1 = token.find('?')?;
    let charset_raw = &token[..q1];
    if charset_raw.is_empty() {
        return None;
    }
    // Strip optional RFC 2231 language tag (`charset*lang`).
    let charset = charset_raw.split('*').next().unwrap_or(charset_raw);
    if charset.is_empty() {
        return None;
    }

    let after_q1 = token.get(q1 + 1..)?;
    let q2 = after_q1.find('?')?;
    let enc_str = &after_q1[..q2];
    if enc_str.len() != 1 {
        return None;
    }
    let encoding = enc_str.as_bytes()[0].to_ascii_uppercase();
    if encoding != b'B' && encoding != b'Q' {
        return None;
    }

    let after_q2 = after_q1.get(q2 + 1..)?;
    let end_rel = after_q2.find("?=")?;
    let payload = &after_q2[..end_rel];

    let raw_bytes = match encoding {
        b'B' => decode_base64_bounded(payload.as_bytes(), MAX_DECODED_HEADER_BYTES).ok()?,
        b'Q' => decode_q_encoding(payload.as_bytes()),
        _ => return None,
    };

    let decoded = decode_header_bytes(&raw_bytes, charset);
    let consumed = 2 + q1 + 1 + q2 + 1 + end_rel + 2;
    Some((decoded, start + consumed))
}

fn decode_q_encoding(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        match input[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < input.len() => {
                if let (Some(hi), Some(lo)) = (decode_hex(input[i + 1]), decode_hex(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Converts decoded RFC 2047 bytes from `charset` to UTF-8.
///
/// Matches `zbateson/mail-mime-parser` (`MimeToken`): if `charset` is UTF-8 and the byte slice
/// contains invalid UTF-8 sequences (such as a multibyte character split across two encoded
/// words), falls back to ISO-8859-1 byte-to-codepoint conversion.
fn decode_header_bytes(bytes: &[u8], charset: &str) -> String {
    let norm: String = charset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if norm == "UTF8" {
        if let Ok(valid) = std::str::from_utf8(bytes) {
            return valid.to_owned();
        }
        return bytes.iter().map(|&b| char::from(b)).collect();
    }

    decode_to_utf8_bounded(bytes, charset, MAX_DECODED_HEADER_BYTES, false)
        .or_else(|_| {
            let cap = bytes.len().min(MAX_DECODED_HEADER_BYTES / 3);
            decode_to_utf8_bounded(&bytes[..cap], "UTF-8", MAX_DECODED_HEADER_BYTES, false)
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_q_b_and_adjacent_folding() {
        assert_eq!(
            decode_encoded_words("=?UTF-8?Q?Caf=C3=A9_au_lait?="),
            "Café au lait"
        );
        assert_eq!(decode_encoded_words("=?UTF-8?B?SGVsbG8g5LiW55WM?="), "Hello 世界");
        assert_eq!(
            decode_encoded_words("=?UTF-8?Q?Part_One?=   =?UTF-8?Q?_Part_Two?= literal"),
            "Part One Part Two literal"
        );
    }

    #[test]
    fn matches_php_split_multibyte_and_malformed() {
        assert_eq!(decode_encoded_words("=?UTF-8?Q?A=C3?= =?UTF-8?Q?=A9B?="), "AÃ©B");
        assert_eq!(
            decode_encoded_words("Prefix =?UTF-8?X?notvalid?= suffix"),
            "Prefix =?UTF-8?X?notvalid?= suffix"
        );
    }
}
