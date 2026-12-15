#![no_main]

use laravel_rust_mail_mime_core::{
    decode_base64_bounded, decode_quoted_printable_bounded, decode_to_utf8_bounded,
    decode_uuencode_bounded,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limit = 16 * 1024;
    let _ = decode_base64_bounded(data, limit);
    let _ = decode_quoted_printable_bounded(data, limit);
    let _ = decode_uuencode_bounded(data, limit);
    for cs in ["UTF-8", "ISO-8859-1", "windows-1252", "Shift_JIS", "ISO-2022-JP", "UTF-16BE"] {
        let _ = decode_to_utf8_bounded(data, cs, limit, false);
    }
});
