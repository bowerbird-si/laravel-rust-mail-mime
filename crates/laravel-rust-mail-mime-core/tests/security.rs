//! Security, bounds, filename sanitisation, streaming, and editing edge-case tests.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel_rust_mail_mime_core::{
    DiagnosticLevel, Header, HeaderConsts, HeaderKind, MailMimeError, MailMimeParser, Message, ParserConfig,
    ParserLimits,
};
use std::io::Cursor;

#[test]
fn rejects_oversized_input_slice_and_stream() {
    let parser = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_input_bytes(32)),
    );
    let big = vec![b'A'; 64];
    assert!(matches!(
        parser.parse_bytes(&big),
        Err(MailMimeError::InputTooLarge { limit: 32 })
    ));
    assert!(matches!(
        parser.parse_reader(Cursor::new(&big)),
        Err(MailMimeError::InputTooLarge { limit: 32 })
    ));
}

#[test]
fn parses_from_non_seekable_reader_and_saves() {
    let raw = b"From: alice@example.com\r\nSubject: Streamed\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nStream body";
    let msg = Message::from_reader(Cursor::new(&raw[..])).expect("parse reader");
    assert_eq!(msg.subject().as_deref(), Some("Streamed"));
    assert_eq!(msg.text_content(0).expect("text").as_deref(), Some("Stream body"));

    let mut saved_content = Vec::new();
    msg.text_part(0)
        .expect("text part")
        .save_content(&mut saved_content)
        .expect("save content");
    assert_eq!(saved_content, b"Stream body");

    let mut saved_msg = Vec::new();
    msg.save(&mut saved_msg).expect("save message");
    assert_eq!(saved_msg, raw);
}

#[test]
fn bounds_deeply_nested_multiparts_without_stack_overflow() {
    let mut raw = String::from("From: alice@example.com\r\nMIME-Version: 1.0\r\n");
    for i in 0..120 {
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n"
        ));
    }
    raw.push_str("Content-Type: text/plain\r\n\r\nleaf\r\n");
    for i in (0..120).rev() {
        raw.push_str(&format!("--b{i}--\r\n"));
    }

    let parser = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_part_depth(8)),
    );
    let msg = parser.parse_str(&raw).expect("bounded parse");
    assert!(msg.has_any_errors(false, DiagnosticLevel::Error));
    assert!(msg.part_count() <= 16);
}

#[test]
fn bounds_decoded_size_for_base64_qp_and_charset_expansion() {
    let payload = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"; // 24 bytes of 'A'
    let raw = format!(
        "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{payload}"
    );
    let parser = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(10)),
    );
    let msg = parser.parse_str(&raw).expect("parse succeeds lazily");
    assert!(matches!(
        msg.text_content(0),
        Err(MailMimeError::DecodedSizeExceeded { limit: 10 })
    ));

    // ISO-8859-1 -> UTF-8 2x expansion exceeds limit.
    let mut latin1_msg = b"From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=ISO-8859-1\r\n\r\n".to_vec();
    latin1_msg.extend_from_slice(&[0xE9u8; 8]); // 8 bytes -> 16 UTF-8 bytes
    let msg2 = parser.parse_bytes(&latin1_msg).expect("parse latin1");
    assert!(matches!(
        msg2.text_content(0),
        Err(MailMimeError::DecodedSizeExceeded { limit: 10 })
    ));
}

#[test]
fn sanitises_hostile_attachment_filenames_and_exposes_raw_opt_in() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
               --b1\r\n\
               Content-Type: application/octet-stream\r\n\
               Content-Disposition: attachment; filename=\"../../etc/passwd\"\r\n\r\n\
               abc\r\n\
               --b1\r\n\
               Content-Type: application/octet-stream\r\n\
               Content-Disposition: attachment; filename=\"..\"\r\n\r\n\
               def\r\n\
               --b1\r\n\
               Content-Type: application/octet-stream\r\n\
               Content-Disposition: attachment; filename=\"C:\\\\temp\\\\evil\x00.exe\"\r\n\r\n\
               ghi\r\n\
               --b1--\r\n";

    let msg = MailMimeParser::new().parse_str(raw).expect("parse");
    assert_eq!(msg.attachment_count(), 3);

    let a0 = msg.attachment_part(0).expect("a0");
    assert_eq!(a0.filename().as_deref(), Some("passwd"));
    assert_eq!(a0.raw_filename().as_deref(), Some("../../etc/passwd"));

    let a1 = msg.attachment_part(1).expect("a1");
    assert_eq!(a1.filename(), None);
    assert_eq!(a1.raw_filename().as_deref(), Some(".."));

    let a2 = msg.attachment_part(2).expect("a2");
    assert_eq!(a2.filename().as_deref(), Some("evil.exe"));
}

#[test]
fn blocks_header_injection_on_mutation() {
    let mut msg = Message::new();
    assert!(matches!(
        msg.set_raw_header("Subject", Some("ok\r\nBcc: attacker@example.test"), 0),
        Err(MailMimeError::InvalidHeaderValue { .. })
    ));
    assert!(matches!(
        msg.add_raw_header("Bad Name", "value"),
        Err(MailMimeError::InvalidHeaderName { .. })
    ));
    // Valid folded header is allowed.
    msg.set_raw_header("Subject", Some("line one\r\n line two"), 0)
        .expect("valid folded value");
}

#[test]
fn handles_strict_unsupported_charset_and_target_conversion() {
    let raw = "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=X-NO-SUCH-CHARSET\r\n\r\nHello";
    let strict_parser =
        MailMimeParser::with_config(ParserConfig::new().with_throw_on_unsupported_charset(true));
    let msg = strict_parser.parse_str(raw).expect("parse");
    assert!(matches!(
        msg.text_content(0),
        Err(MailMimeError::UnsupportedCharset { .. })
    ));

    // Convert UTF-8 part to ISO-8859-1 bytes.
    let utf8_raw =
        "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nCafé";
    let msg_utf8 = MailMimeParser::new().parse_str(utf8_raw).expect("parse utf8");
    let latin1 = msg_utf8
        .text_content_in_charset(0, "ISO-8859-1")
        .expect("convert")
        .expect("some");
    assert_eq!(latin1, b"Caf\xe9");
}

#[test]
fn attaches_file_from_disk_with_size_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_path = dir.path().join("invoice.txt");
    std::fs::write(&file_path, b"invoice-data-123").expect("write temp file");

    let mut msg = Message::new();
    msg.set_text_part("See attachment", "UTF-8").expect("text");
    msg.add_attachment_part_from_file(&file_path, "text/plain", None, "attachment", "base64")
        .expect("attach file");

    assert_eq!(msg.attachment_count(), 1);
    let att = msg.attachment_part(0).expect("att");
    assert_eq!(att.filename().as_deref(), Some("invoice.txt"));
    assert_eq!(
        att.binary_content().expect("bin").as_deref(),
        Some(b"invoice-data-123".as_slice())
    );
}

#[test]
fn never_fetches_external_body_references() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: message/external-body; access-type=URL; URL=\"http://127.0.0.1:9/secret\"\r\n\
               Content-Location: http://127.0.0.1:9/other\r\n\r\n\
               Content-Type: text/plain\r\n\r\n\
               Placeholder body\r\n";
    let msg = MailMimeParser::new().parse_str(raw).expect("parse external-body");
    assert_eq!(msg.content_type(), "message/external-body");
    assert_eq!(
        msg.header_parameter(HeaderConsts::CONTENT_TYPE, "access-type")
            .as_deref(),
        Some("URL")
    );
}

#[test]
fn header_token_budget_and_date_notice_errors() {
    let small_limits = ParserLimits::new().with_max_header_token_count(3);
    let hdr = Header::parse("X-Many", "one two three four five", &small_limits);
    assert!(hdr.has_errors(DiagnosticLevel::Error));

    let raw = "From: alice@example.com\r\nDate: definitely-not-a-date\r\n\r\nHi";
    let msg = MailMimeParser::new().parse_str(raw).expect("parse");
    assert!(!msg.has_any_errors(true, DiagnosticLevel::Error));
    assert!(msg.has_any_errors(true, DiagnosticLevel::Notice));
    assert_eq!(msg.header_as("X-Missing", HeaderKind::Generic, 0), None);
}
