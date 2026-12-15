//! Bounded character set resolution and conversion.
//!
//! Provenance: reproduces the charset alias table and conversion semantics of
//! `zbateson/mb-wrapper` 3.0.1, BSD-2-Clause, backed by `encoding_rs`.

use encoding_rs::Encoding;

use crate::error::MailMimeError;

/// Resolves a MIME or `mb-wrapper` charset label to an [`Encoding`].
///
/// Handles standard IANA labels and legacy aliases recognised by `zbateson/mb-wrapper`
/// (such as `UTF8`, `LATIN1`, `CP1252`, `KS_C_5601-1987`, `ISO-8859-1`, `US-ASCII`, `SJIS`,
/// `EUCJP`, `ISO2022JP`, `GB2312`, `BIG-5`, `KOI8R`, `UTF16BE`, `UTF16LE`).
#[must_use]
pub fn resolve_encoding(label: &str) -> Option<&'static Encoding> {
    let trimmed = label.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return None;
    }

    // Standard WHATWG lookup handles most IANA names and aliases.
    if let Some(enc) = Encoding::for_label(trimmed.as_bytes()) {
        return Some(enc);
    }

    // Normalize by stripping non-alphanumerics and uppercasing for legacy aliases.
    let norm: String = trimmed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();

    match norm.as_str() {
        "UTF8" | "UTF8MB4" | "UNICODE11UTF8" => Some(encoding_rs::UTF_8),
        "USASCII" | "ASCII" | "ANSIX341968" | "ISO646US" | "CP367" | "IBM367" => {
            Some(encoding_rs::WINDOWS_1252)
        }
        "ISO88591" | "LATIN1" | "L1" | "CP819" | "IBM819" | "CSISOLATIN1" => Some(encoding_rs::WINDOWS_1252),
        "ISO88592" | "LATIN2" | "L2" => Some(encoding_rs::ISO_8859_2),
        "ISO88593" | "LATIN3" | "L3" => Some(encoding_rs::ISO_8859_3),
        "ISO88594" | "LATIN4" | "L4" => Some(encoding_rs::ISO_8859_4),
        "ISO88595" | "CYRILLIC" => Some(encoding_rs::ISO_8859_5),
        "ISO88596" | "ARABIC" => Some(encoding_rs::ISO_8859_6),
        "ISO88597" | "GREEK" | "GREEK8" => Some(encoding_rs::ISO_8859_7),
        "ISO88598" | "HEBREW" => Some(encoding_rs::ISO_8859_8),
        "ISO88598I" => Some(encoding_rs::ISO_8859_8_I),
        "ISO88599" | "LATIN5" | "L5" => Some(encoding_rs::WINDOWS_1254),
        "ISO885910" | "LATIN6" | "L6" => Some(encoding_rs::ISO_8859_10),
        "ISO885911" | "TIS620" | "WINDOWS874" | "CP874" => Some(encoding_rs::WINDOWS_874),
        "ISO885913" | "LATIN7" => Some(encoding_rs::ISO_8859_13),
        "ISO885914" | "LATIN8" => Some(encoding_rs::ISO_8859_14),
        "ISO885915" | "LATIN9" | "L9" => Some(encoding_rs::ISO_8859_15),
        "ISO885916" | "LATIN10" => Some(encoding_rs::ISO_8859_16),
        "WINDOWS1250" | "CP1250" | "XCP1250" => Some(encoding_rs::WINDOWS_1250),
        "WINDOWS1251" | "CP1251" | "XCP1251" => Some(encoding_rs::WINDOWS_1251),
        "WINDOWS1252" | "CP1252" | "XCP1252" | "ANSI1252" => Some(encoding_rs::WINDOWS_1252),
        "WINDOWS1253" | "CP1253" => Some(encoding_rs::WINDOWS_1253),
        "WINDOWS1254" | "CP1254" => Some(encoding_rs::WINDOWS_1254),
        "WINDOWS1255" | "CP1255" => Some(encoding_rs::WINDOWS_1255),
        "WINDOWS1256" | "CP1256" => Some(encoding_rs::WINDOWS_1256),
        "WINDOWS1257" | "CP1257" => Some(encoding_rs::WINDOWS_1257),
        "WINDOWS1258" | "CP1258" => Some(encoding_rs::WINDOWS_1258),
        "KOI8R" | "CSKOI8R" => Some(encoding_rs::KOI8_R),
        "KOI8U" | "KOI8RU" => Some(encoding_rs::KOI8_U),
        "SHIFTJIS" | "SJIS" | "MSKANJI" | "CSSHIFTJIS" | "CP932" | "WINDOWS31J" => {
            Some(encoding_rs::SHIFT_JIS)
        }
        "EUCJP" | "CSEUCPKDFMTJAPANESE" | "XEUCJP" => Some(encoding_rs::EUC_JP),
        "ISO2022JP" | "CSISO2022JP" => Some(encoding_rs::ISO_2022_JP),
        "GBK" | "CP936" | "MS936" | "WINDOWS936" | "GB2312" | "CHINESE" => Some(encoding_rs::GBK),
        "GB18030" => Some(encoding_rs::GB18030),
        "BIG5" | "BIG5HKSCS" | "CNBIG5" | "CSBIG5" | "CP950" => Some(encoding_rs::BIG5),
        "EUCKR" | "CSEUCKR" | "KSC5601" | "KSC56011987" | "CP949" | "WINDOWS949" => Some(encoding_rs::EUC_KR),
        "UTF16BE" | "UCS2BE" => Some(encoding_rs::UTF_16BE),
        "UTF16LE" | "UCS2LE" | "UTF16" | "UCS2" => Some(encoding_rs::UTF_16LE),
        "MACINTOSH" | "MAC" | "MACROMAN" => Some(encoding_rs::MACINTOSH),
        "XMACUKRAINIAN" | "MACCYRILLIC" => Some(encoding_rs::X_MAC_CYRILLIC),
        "IBM866" | "CP866" | "866" => Some(encoding_rs::IBM866),
        _ => None,
    }
}

/// Returns true if `charset` is recognised and supported.
///
/// PHP equivalent: `MbWrapper::checkEncoding()`.
#[must_use]
pub fn is_supported_charset(charset: &str) -> bool {
    is_latin1_strict(charset) || resolve_encoding(charset).is_some()
}

fn is_latin1_strict(label: &str) -> bool {
    let norm: String = label
        .trim()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    matches!(norm.as_str(), "ISO88591" | "LATIN1" | "L1" | "CP819" | "IBM819")
}

/// Decodes `bytes` from `from_charset` into a UTF-8 `String`, enforcing `max_output_bytes`
/// incrementally so charset expansion cannot exhaust memory.
///
/// Note: true ISO-8859-1 maps bytes `0x00..=0xFF` directly to Unicode code points `U+0000..=U+00FF`
/// (matching PHP's `mb_convert_encoding(..., 'UTF-8', 'ISO-8859-1')`), whereas WHATWG maps
/// `ISO-8859-1` to `windows-1252`. This function preserves exact ISO-8859-1 mapping when
/// `ISO-8859-1`/`LATIN1` is requested and uses `encoding_rs` for `windows-1252` and all other
/// encodings.
pub fn decode_to_utf8_bounded(
    bytes: &[u8],
    from_charset: &str,
    max_output_bytes: usize,
    strict: bool,
) -> Result<String, MailMimeError> {
    // True ISO-8859-1 direct mapping (0x80..=0x9F stay U+0080..=U+009F as in PHP mbstring).
    if is_latin1_strict(from_charset) {
        let mut out = String::with_capacity(bytes.len().min(max_output_bytes));
        for &b in bytes {
            let ch = char::from(b);
            if out.len().saturating_add(ch.len_utf8()) > max_output_bytes {
                return Err(MailMimeError::DecodedSizeExceeded {
                    limit: max_output_bytes,
                });
            }
            out.push(ch);
        }
        return Ok(out);
    }

    let Some(encoding) = resolve_encoding(from_charset) else {
        if strict {
            return Err(MailMimeError::UnsupportedCharset {
                charset: from_charset.to_owned(),
            });
        }
        // Fallback: interpret as UTF-8 lossily, bounded by max_output_bytes.
        return decode_with_encoding_bounded(bytes, encoding_rs::UTF_8, max_output_bytes);
    };

    if encoding == encoding_rs::UTF_8
        && let Ok(s) = std::str::from_utf8(bytes)
    {
        if s.len() > max_output_bytes {
            return Err(MailMimeError::DecodedSizeExceeded {
                limit: max_output_bytes,
            });
        }
        return Ok(s.to_owned());
    }

    decode_with_encoding_bounded(bytes, encoding, max_output_bytes)
}

fn decode_with_encoding_bounded(
    bytes: &[u8],
    encoding: &'static Encoding,
    max_output_bytes: usize,
) -> Result<String, MailMimeError> {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut out = String::new();
    let mut buf = [0u8; 4096];
    let mut offset = 0usize;

    loop {
        let input = &bytes[offset..];
        let last = true;
        let (result, read, written, _had_errors) = decoder.decode_to_utf8(input, &mut buf, last);
        offset += read;

        if out.len().saturating_add(written) > max_output_bytes {
            return Err(MailMimeError::DecodedSizeExceeded {
                limit: max_output_bytes,
            });
        }
        if written > 0 {
            let chunk =
                std::str::from_utf8(&buf[..written]).map_err(|_| MailMimeError::UnsupportedCharset {
                    charset: encoding.name().to_owned(),
                })?;
            out.push_str(chunk);
        }

        match result {
            encoding_rs::CoderResult::InputEmpty => break,
            encoding_rs::CoderResult::OutputFull => continue,
        }
    }

    Ok(out)
}

/// Converts `bytes` from `from_charset` to `to_charset`, enforcing `max_output_bytes`.
///
/// PHP equivalent: `MbWrapper::convert()`.
pub fn convert_bytes_bounded(
    bytes: &[u8],
    from_charset: &str,
    to_charset: &str,
    max_output_bytes: usize,
    strict: bool,
) -> Result<Vec<u8>, MailMimeError> {
    let utf8 = decode_to_utf8_bounded(bytes, from_charset, max_output_bytes, strict)?;
    encode_from_utf8_bounded(&utf8, to_charset, max_output_bytes, strict)
}

/// Encodes UTF-8 `text` into `to_charset`, enforcing `max_output_bytes`.
pub fn encode_from_utf8_bounded(
    text: &str,
    to_charset: &str,
    max_output_bytes: usize,
    strict: bool,
) -> Result<Vec<u8>, MailMimeError> {
    if is_latin1_strict(to_charset) {
        let mut out = Vec::with_capacity(text.chars().count().min(max_output_bytes));
        for ch in text.chars() {
            if out.len() >= max_output_bytes {
                return Err(MailMimeError::DecodedSizeExceeded {
                    limit: max_output_bytes,
                });
            }
            let cp = ch as u32;
            out.push(if cp <= 0xFF { cp as u8 } else { b'?' });
        }
        return Ok(out);
    }

    let Some(encoding) = resolve_encoding(to_charset) else {
        if strict {
            return Err(MailMimeError::UnsupportedCharset {
                charset: to_charset.to_owned(),
            });
        }
        if text.len() > max_output_bytes {
            return Err(MailMimeError::DecodedSizeExceeded {
                limit: max_output_bytes,
            });
        }
        return Ok(text.as_bytes().to_vec());
    };

    if encoding == encoding_rs::UTF_8 {
        if text.len() > max_output_bytes {
            return Err(MailMimeError::DecodedSizeExceeded {
                limit: max_output_bytes,
            });
        }
        return Ok(text.as_bytes().to_vec());
    }

    if encoding == encoding_rs::UTF_16BE {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            if out.len().saturating_add(2) > max_output_bytes {
                return Err(MailMimeError::DecodedSizeExceeded {
                    limit: max_output_bytes,
                });
            }
            out.extend_from_slice(&unit.to_be_bytes());
        }
        return Ok(out);
    }

    if encoding == encoding_rs::UTF_16LE {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            if out.len().saturating_add(2) > max_output_bytes {
                return Err(MailMimeError::DecodedSizeExceeded {
                    limit: max_output_bytes,
                });
            }
            out.extend_from_slice(&unit.to_le_bytes());
        }
        return Ok(out);
    }

    let mut encoder = encoding.new_encoder();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut offset = 0usize;

    loop {
        let (result, read, written, _had_unmappable) =
            encoder.encode_from_utf8(&text[offset..], &mut buf, true);
        offset += read;

        if out.len().saturating_add(written) > max_output_bytes {
            return Err(MailMimeError::DecodedSizeExceeded {
                limit: max_output_bytes,
            });
        }
        out.extend_from_slice(&buf[..written]);

        match result {
            encoding_rs::CoderResult::InputEmpty => break,
            encoding_rs::CoderResult::OutputFull => continue,
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_windows_1252_and_latin1() {
        let cp1252 = b"Price: \x80100";
        assert_eq!(
            decode_to_utf8_bounded(cp1252, "windows-1252", 1024, true)
                .ok()
                .as_deref(),
            Some("Price: €100")
        );
        let latin1 = b"Caf\xe9";
        assert_eq!(
            decode_to_utf8_bounded(latin1, "ISO-8859-1", 1024, true)
                .ok()
                .as_deref(),
            Some("Café")
        );
    }

    #[test]
    fn enforces_max_output_bytes_during_expansion() {
        // 100 bytes of 0xE9 in ISO-8859-1 expand to 200 UTF-8 bytes.
        let latin1 = vec![0xE9u8; 100];
        let err = decode_to_utf8_bounded(&latin1, "ISO-8859-1", 150, true);
        assert!(matches!(
            err,
            Err(MailMimeError::DecodedSizeExceeded { limit: 150 })
        ));
    }
}
