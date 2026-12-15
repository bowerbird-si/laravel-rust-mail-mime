#![no_main]

use laravel_rust_mail_mime_core::{Header, HeaderKind, ParserLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (name, value) = match text.split_once(':') {
        Some((n, v)) if !n.is_empty() => (n.trim(), v),
        _ => ("X-Fuzz", text),
    };
    let limits = ParserLimits::new()
        .with_max_comment_depth(16)
        .with_max_header_token_count(512)
        .with_max_header_size_bytes(16 * 1024);

    let auto = Header::parse(name, value, &limits);
    let _ = auto.value();
    let _ = auto.decoded_value();
    let _ = auto.parts();
    let _ = auto.all_parts();
    let _ = auto.to_header_line_checked();

    for kind in [
        HeaderKind::Generic,
        HeaderKind::Subject,
        HeaderKind::Address,
        HeaderKind::Date,
        HeaderKind::Id,
        HeaderKind::Parameter,
        HeaderKind::Received,
    ] {
        let hdr = Header::parse_as(name, value, kind, &limits);
        let _ = hdr.value();
        let _ = hdr.decoded_value();
        let _ = hdr.comments();
    }
});
