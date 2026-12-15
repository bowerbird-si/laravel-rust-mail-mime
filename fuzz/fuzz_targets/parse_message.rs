#![no_main]

use laravel_rust_mail_mime_core::{MailMimeParser, ParserConfig, ParserLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let config = ParserConfig::new().with_limits(
        ParserLimits::new()
            .with_max_input_bytes(64 * 1024)
            .with_max_part_depth(16)
            .with_max_part_count(64)
            .with_max_header_count(128)
            .with_max_header_size_bytes(32 * 1024)
            .with_max_decoded_part_bytes(64 * 1024),
    );
    let parser = MailMimeParser::with_config(config);
    if let Ok(msg) = parser.parse_bytes(data) {
        let _ = msg.subject();
        let _ = msg.message_id();
        let _ = msg.text_content(0);
        let _ = msg.html_content(0);
        for att in msg.all_attachment_parts() {
            let _ = att.filename();
            let _ = att.binary_content();
        }
        let _ = msg.to_mime_bytes();
    }
});
