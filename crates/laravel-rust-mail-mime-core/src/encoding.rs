//! Bounded MIME Content-Transfer-Encoding decoders and encoders.
//!
//! Provenance: reproduces the decoding and encoding semantics of `zbateson/stream-decorators`
//! 3.0.2 (`Base64Stream`, `QuotedPrintableStream`, `UUStream`), BSD-2-Clause.

use crate::error::MailMimeError;

const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decodes MIME content according to `encoding` (`base64`, `quoted-printable`, `x-uuencode`,
/// `uuencode`, `7bit`, `8bit`, `binary`), enforcing `max_bytes` incrementally.
pub fn decode_transfer_encoding_bounded(
    input: &[u8],
    encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, MailMimeError> {
    let normalized = encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match normalized.as_str() {
        "base64" => decode_base64_bounded(input, max_bytes),
        "quoted-printable" => decode_quoted_printable_bounded(input, max_bytes),
        "x-uuencode" | "uuencode" => decode_uuencode_bounded(input, max_bytes),
        _ => {
            if input.len() > max_bytes {
                return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
            }
            Ok(input.to_vec())
        }
    }
}

/// Encodes MIME content according to `encoding` for serialization.
#[must_use]
pub fn encode_transfer_encoding(input: &[u8], encoding: Option<&str>) -> Vec<u8> {
    let normalized = encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match normalized.as_str() {
        "base64" => encode_base64_mime(input).into_bytes(),
        "quoted-printable" => encode_quoted_printable(input).into_bytes(),
        _ => input.to_vec(),
    }
}

/// Decodes base64 leniently (ignoring whitespace, line breaks, and non-base64 characters,
/// tolerating missing trailing `=` padding) while enforcing `max_bytes`.
///
/// PHP equivalent: `ZBateson\StreamDecorators\Base64Stream`.
pub fn decode_base64_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, MailMimeError> {
    let mut out = Vec::with_capacity(((input.len() / 4) * 3).min(max_bytes));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;

    for &b in input {
        if b == b'=' {
            break;
        }
        let Some(val) = decode_b64_digit(b) else {
            continue;
        };
        quad[qlen] = val;
        qlen += 1;
        if qlen == 4 {
            if out.len().saturating_add(3) > max_bytes {
                return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            qlen = 0;
        }
    }

    if qlen == 2 {
        if out.len().saturating_add(1) > max_bytes {
            return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
        }
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if qlen == 3 {
        if out.len().saturating_add(2) > max_bytes {
            return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
        }
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }

    Ok(out)
}

#[inline]
const fn decode_b64_digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encodes bytes as MIME base64 wrapped at 76 characters per CRLF line (RFC 2045).
#[must_use]
pub fn encode_base64_mime(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let raw = encode_base64_single_line(input);
    let mut out = String::with_capacity(raw.len() + (raw.len() / 76) * 2);
    for (idx, chunk) in raw.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

/// Encodes bytes as single-line standard base64 with `=` padding.
#[must_use]
pub fn encode_base64_single_line(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(char::from(BASE64_ALPHABET[(b0 >> 2) as usize]));
        out.push(char::from(
            BASE64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                BASE64_ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(b2 & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes RFC 2045 quoted-printable bytes while enforcing `max_bytes`.
///
/// Handles soft line breaks (`=\r\n`, `=\n`, `=[ \t]*\r?\n`) and `=XX` hex escapes, and passes
/// malformed `=` sequences through literally matching PHP's `QuotedPrintableStream`.
pub fn decode_quoted_printable_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, MailMimeError> {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut i = 0usize;

    while i < input.len() {
        let b = input[i];
        if b == b'=' {
            // Soft line break: `=` followed by optional spaces/tabs and `\r\n` or `\n`.
            let mut j = i + 1;
            while j < input.len() && (input[j] == b' ' || input[j] == b'\t') {
                j += 1;
            }
            if j < input.len() && input[j] == b'\r' {
                if j + 1 < input.len() && input[j + 1] == b'\n' {
                    i = j + 2;
                    continue;
                }
                i = j + 1;
                continue;
            }
            if j < input.len() && input[j] == b'\n' {
                i = j + 1;
                continue;
            }

            // Hex escape `=XX`.
            if i + 2 < input.len()
                && let (Some(hi), Some(lo)) = (decode_hex(input[i + 1]), decode_hex(input[i + 2]))
            {
                if out.len() >= max_bytes {
                    return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
                }
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }

        if out.len() >= max_bytes {
            return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
        }
        out.push(b);
        i += 1;
    }

    Ok(out)
}

/// Encodes bytes using RFC 2045 quoted-printable with 76-character soft line wraps.
#[must_use]
pub fn encode_quoted_printable(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    let mut line_len = 0usize;
    let mut i = 0usize;

    while i < input.len() {
        let b = input[i];
        if b == b'\r' && i + 1 < input.len() && input[i + 1] == b'\n' {
            out.push_str("\r\n");
            line_len = 0;
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.push_str("\r\n");
            line_len = 0;
            i += 1;
            continue;
        }

        let is_line_end = i + 1 >= input.len() || input[i + 1] == b'\r' || input[i + 1] == b'\n';
        let literal_ok = match b {
            b' ' | b'\t' => !is_line_end,
            0x21..=0x3C | 0x3E..=0x7E => true,
            _ => false,
        };

        if literal_ok {
            if line_len >= 75 {
                out.push_str("=\r\n");
                line_len = 0;
            }
            out.push(char::from(b));
            line_len += 1;
        } else {
            if line_len + 3 > 75 {
                out.push_str("=\r\n");
                line_len = 0;
            }
            out.push('=');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
            line_len += 3;
        }
        i += 1;
    }

    if !out.is_empty() && !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }

    out
}

/// Decodes UUEncoded payload lines (without the `begin`/`end` wrapper lines) while enforcing
/// `max_bytes`.
///
/// PHP equivalent: `ZBateson\StreamDecorators\UUStream`.
pub fn decode_uuencode_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, MailMimeError> {
    let mut out = Vec::new();

    for raw_line in input.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line == b"`" || line == b" " || line.eq_ignore_ascii_case(b"end") {
            break;
        }
        let first = line[0];
        if !(0x20..=0x60).contains(&first) {
            continue;
        }
        let expected_len = usize::from((first.wrapping_sub(0x20)) & 0x3F);
        if expected_len == 0 {
            break;
        }
        if out.len().saturating_add(expected_len) > max_bytes {
            return Err(MailMimeError::DecodedSizeExceeded { limit: max_bytes });
        }

        let data = &line[1..];
        let mut produced = 0usize;
        let mut idx = 0usize;
        while produced < expected_len {
            let c0 = uu_char(data.get(idx).copied().unwrap_or(0x20));
            let c1 = uu_char(data.get(idx + 1).copied().unwrap_or(0x20));
            let c2 = uu_char(data.get(idx + 2).copied().unwrap_or(0x20));
            let c3 = uu_char(data.get(idx + 3).copied().unwrap_or(0x20));
            idx += 4;

            let b0 = (c0 << 2) | (c1 >> 4);
            let b1 = (c1 << 4) | (c2 >> 2);
            let b2 = (c2 << 6) | c3;

            out.push(b0);
            produced += 1;
            if produced < expected_len {
                out.push(b1);
                produced += 1;
            }
            if produced < expected_len {
                out.push(b2);
                produced += 1;
            }
        }
    }

    Ok(out)
}

#[inline]
const fn uu_char(b: u8) -> u8 {
    b.wrapping_sub(0x20) & 0x3F
}

/// Encodes bytes into a UUEncoded block including `begin <mode> <filename>` and `end`.
///
/// Replaces any NUL or ASCII control characters (including CR/LF) in `filename` with spaces so
/// the `begin` line cannot inject additional lines.
#[must_use]
pub fn encode_uuencode(input: &[u8], mode: u32, filename: &str) -> String {
    let safe_name: String = filename
        .chars()
        .map(|c| {
            let cp = c as u32;
            if cp < 0x20 || cp == 0x7F { ' ' } else { c }
        })
        .collect();
    let trimmed = safe_name.trim();
    let wire_name = if trimmed.is_empty() {
        "attachment.bin"
    } else {
        trimmed
    };
    let mut out = format!("begin {mode:03} {wire_name}\r\n");
    for chunk in input.chunks(45) {
        out.push(char::from(uu_encode_byte(chunk.len() as u8)));
        for group in chunk.chunks(3) {
            let b0 = group[0];
            let b1 = if group.len() > 1 { group[1] } else { 0 };
            let b2 = if group.len() > 2 { group[2] } else { 0 };
            out.push(char::from(uu_encode_byte(b0 >> 2)));
            out.push(char::from(uu_encode_byte(((b0 & 0x03) << 4) | (b1 >> 4))));
            out.push(char::from(uu_encode_byte(((b1 & 0x0F) << 2) | (b2 >> 6))));
            out.push(char::from(uu_encode_byte(b2 & 0x3F)));
        }
        out.push_str("\r\n");
    }
    out.push_str("`\r\nend\r\n");
    out
}

#[inline]
const fn uu_encode_byte(val: u8) -> u8 {
    let v = val & 0x3F;
    if v == 0 { b'`' } else { v + 0x20 }
}

/// Decodes an ASCII hex nibble.
#[inline]
pub(crate) const fn decode_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_ignores_whitespace_and_enforces_limit() {
        let decoded = decode_base64_bounded(b"SGVs\r\nbG8g\r\nV29y\r\nbGQh", 1024).ok();
        assert_eq!(decoded.as_deref(), Some(b"Hello World!".as_slice()));

        let err = decode_base64_bounded(b"SGVsbG8gV29ybGQh", 4);
        assert!(matches!(
            err,
            Err(MailMimeError::DecodedSizeExceeded { limit: 4 })
        ));
    }

    #[test]
    fn quoted_printable_soft_break_and_hex() {
        let decoded = decode_quoted_printable_bounded(b"Caf=C3=A9 =\r\n100=25", 1024).ok();
        assert_eq!(decoded.as_deref(), Some("Café 100%".as_bytes()));
    }

    #[test]
    fn uuencode_roundtrip() {
        let encoded = encode_uuencode(b"hello world\n", 644, "hello.txt");
        assert!(encoded.starts_with("begin 644 hello.txt\r\n"));
        let body: String = encoded
            .lines()
            .skip(1)
            .take_while(|l| *l != "end")
            .collect::<Vec<_>>()
            .join("\r\n");
        let decoded = decode_uuencode_bounded(body.as_bytes(), 1024).ok();
        assert_eq!(decoded.as_deref(), Some(b"hello world\n".as_slice()));
    }
}
