#![no_main]

use laravel_rust_mail_mime_core::{
    convert_bytes_bounded, decode_base64_bounded, decode_quoted_printable_bounded,
    decode_to_utf8_bounded, decode_uuencode_bounded,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limit = 16 * 1024;
    if let Ok(out) = decode_base64_bounded(data, limit) {
        assert!(out.len() <= limit);
    }
    if let Ok(out) = decode_quoted_printable_bounded(data, limit) {
        assert!(out.len() <= limit);
    }
    if let Ok(out) = decode_uuencode_bounded(data, limit) {
        assert!(out.len() <= limit);
    }
    for cs in [
        "UTF-8",
        "ISO-8859-1",
        "windows-1252",
        "Shift_JIS",
        "ISO-2022-JP",
        "UTF-16BE",
    ] {
        if let Ok(out) = decode_to_utf8_bounded(data, cs, limit, false) {
            assert!(out.len() <= limit);
        }
        if let Ok(out) = convert_bytes_bounded(data, cs, "ISO-8859-1", limit, false) {
            assert!(out.len() <= limit);
        }
    }
});
