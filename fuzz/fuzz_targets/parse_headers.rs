#![no_main]

use laravel_rust_mail_mime_core::{Header, HeaderKind, ParserLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let limits = ParserLimits::new()
        .with_max_comment_depth(16)
        .with_max_header_token_count(512);
    for kind in [
        HeaderKind::Generic,
        HeaderKind::Subject,
        HeaderKind::Address,
        HeaderKind::Date,
        HeaderKind::Id,
        HeaderKind::Parameter,
        HeaderKind::Received,
    ] {
        let hdr = Header::parse_as("X-Fuzz", text, kind, &limits);
        let _ = hdr.value();
        let _ = hdr.decoded_value();
        let _ = hdr.comments();
    }
});
