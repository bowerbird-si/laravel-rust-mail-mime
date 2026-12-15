//! Security, bounds, filename sanitisation, streaming, and editing edge-case tests.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel_rust_mail_mime_core::{
    DiagnosticLevel, Header, HeaderConsts, HeaderKind, HeaderPart, MailMimeError, MailMimeParser, Message,
    ParserConfig, ParserLimits, Part, PartFilter, encode_uuencode, sanitize_filename,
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

#[test]
fn non_ascii_timezone_does_not_panic_in_date_or_received() {
    // "+éa" is 4 bytes; "+éab" is 5 bytes with a multi-byte UTF-8 char spanning byte 1..3.
    let date_hdr = Header::parse("Date", "Tue, 15 Dec 2026 10:00:00 +éab", &ParserLimits::default());
    assert_eq!(date_hdr.date_time(), None);
    assert!(date_hdr.has_errors(DiagnosticLevel::Notice));

    let rec_hdr = Header::parse(
        "Received",
        "from a.example.test by b.example.test; Tue, 15 Dec 2026 10:00:00 +éab",
        &ParserLimits::default(),
    );
    assert_eq!(rec_hdr.date_time(), None);
}

#[test]
fn strict_limits_reject_truncated_messages_and_lenient_never_forwards_uninspected_parts() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
               --b1\r\n\
               Content-Type: text/plain\r\n\r\n\
               visible-part\r\n\
               --b1\r\n\
               Content-Type: application/octet-stream\r\n\
               Content-Disposition: attachment; filename=\"hidden.bin\"\r\n\r\n\
               UNINSPECTED-SECRET-PAYLOAD\r\n\
               --b1--\r\n";

    let tight_limits = ParserLimits::new().with_max_part_count(1);

    // Strict mode rejects incomplete inspection.
    let strict = MailMimeParser::with_config(ParserConfig::strict().with_limits(tight_limits.clone()));
    assert!(matches!(
        strict.parse_str(raw),
        Err(MailMimeError::LimitExceeded { .. })
    ));

    // Lenient mode marks truncated and serializes ONLY the inspected tree (never forwarding the
    // uninspected second part), while archival original_bytes() remains explicit.
    let lenient = MailMimeParser::with_config(ParserConfig::new().with_limits(tight_limits));
    let msg = lenient.parse_str(raw).expect("lenient parse");
    assert!(msg.is_truncated());
    assert_eq!(msg.child_count(), 1);
    let serialized = msg.to_mime_string().expect("serialize inspected tree");
    assert!(serialized.contains("visible-part"));
    assert!(!serialized.contains("UNINSPECTED-SECRET-PAYLOAD"));
    assert!(msg.original_bytes().is_some_and(|b| b == raw.as_bytes()));
}

#[test]
fn header_token_size_continuation_and_comment_depth_budgets() {
    // Dense delimiter-separated parameters without spaces still consume lexical tokens.
    let dense = (0..30)
        .map(|i| format!("k{i}=v{i}"))
        .collect::<Vec<_>>()
        .join(";");
    let tight = ParserLimits::new().with_max_header_token_count(20);
    let hdr = Header::parse_as(
        "Content-Type",
        format!("text/plain;{dense}"),
        HeaderKind::Parameter,
        &tight,
    );
    assert!(hdr.has_errors(DiagnosticLevel::Error));

    // Standalone Header::parse_as enforces max_header_size_bytes and keeps rejected values out of
    // parsed-value and checked wire APIs.
    let byte_capped = ParserLimits::new().with_max_header_size_bytes(32);
    let big_hdr = Header::parse("X-".to_owned() + &"H".repeat(200), "a".repeat(128), &byte_capped);
    assert!(big_hdr.has_errors(DiagnosticLevel::Error));
    assert!(big_hdr.is_rejected());
    assert_eq!(big_hdr.value(), None);
    assert!(big_hdr.decoded_value().is_empty());
    assert!(big_hdr.to_header_line_checked().is_err());
    assert!(big_hdr.name().len() <= 64);

    // Folded continuation lines count against header token budget and do not expose unbudgeted
    // trailing headers.
    let folded_msg =
        format!("From: alice@example.com\r\nX-Fold: a=1\r\n ;{dense}\r\nX-After: should-drop\r\n\r\nBody");
    let strict = MailMimeParser::with_config(ParserConfig::strict().with_limits(tight.clone()));
    assert!(matches!(
        strict.parse_str(&folded_msg),
        Err(MailMimeError::LimitExceeded { .. })
    ));
    let lenient = MailMimeParser::with_config(ParserConfig::new().with_limits(tight));
    let msg = lenient.parse_str(&folded_msg).expect("lenient folded");
    assert!(msg.is_truncated());
    assert_eq!(msg.header("X-After", 0), None);

    // Excessive comment nesting emits a Warning diagnostic.
    let deep_comments = format!("{}{}{}", "(".repeat(10), "deep", ")".repeat(10));
    let comment_limits = ParserLimits::new().with_max_comment_depth(4);
    let chdr = Header::parse("X-Comment", deep_comments, &comment_limits);
    assert!(chdr.has_errors(DiagnosticLevel::Warning));
}

#[test]
fn parameter_and_encoded_word_parsers_scale_linearly() {
    // 1,500 distinct parameters should parse quickly without O(n^2) key scanning.
    let many_params = (0..1500)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let hdr = Header::parse(
        "Content-Type",
        format!("text/plain; {many_params}"),
        &ParserLimits::default(),
    );
    assert_eq!(hdr.parameters().len(), 1500);

    // Many unmatched `=?UTF-8?Q?` prefixes without closing `?=` — both spaced AND dense unspaced —
    // must remain strictly linear.
    let hostile_ew = "=?UTF-8?Q?abc ".repeat(2000);
    let subj = Header::parse("Subject", hostile_ew, &ParserLimits::default());
    assert!(subj.value().is_some());

    let unspaced_ew = "=?UTF-8?Q?abc".repeat(5000);
    let subj_unspaced = Header::parse("Subject", unspaced_ew, &ParserLimits::default());
    assert!(subj_unspaced.value().is_some());
}

#[test]
fn edited_multipart_validates_boundary_and_avoids_payload_collision() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"mix-1\"\r\n\r\n\
               --mix-1\r\n\
               Content-Type: text/plain; charset=UTF-8\r\n\r\n\
               Original text\r\n\
               --mix-1--\r\n";

    let mut msg = MailMimeParser::new().parse_str(raw).expect("parse");
    // Attach a payload that literally contains the existing `--mix-1` boundary marker!
    msg.add_attachment_part(
        b"sneaky\r\n--mix-1\r\nContent-Type: text/html\r\n\r\n<h1>injected</h1>\r\n--mix-1--".to_vec(),
        "text/plain",
        Some("tricky.txt"),
        "attachment",
        "7bit",
    )
    .expect("add attachment");

    let serialized = msg.to_mime_bytes().expect("serialize");
    let reparsed = MailMimeParser::new().parse_bytes(&serialized).expect("reparse");
    assert_eq!(reparsed.child_count(), 2);
    assert_eq!(reparsed.attachment_count(), 1);
    let att_bytes = reparsed
        .attachment_part(0)
        .expect("att")
        .binary_content()
        .expect("decode")
        .expect("some");
    assert!(att_bytes.starts_with(b"sneaky\r\n--mix-1\r\n"));
    // Boundary must have been regenerated away from `mix-1`.
    assert_ne!(
        reparsed
            .header_parameter(HeaderConsts::CONTENT_TYPE, "boundary")
            .as_deref(),
        Some("mix-1")
    );
}

#[test]
fn punctuation_variants_cannot_alias_structural_headers_and_duplicates_are_detected() {
    let raw_alias = "From: alice@example.com\r\n\
                     MIME-Version: 1.0\r\n\
                     Content_Type: text/html\r\n\
                     Content--Transfer-Encoding: base64\r\n\r\n\
                     SGVsbG8=\r\n";
    let msg = MailMimeParser::new().parse_str(raw_alias).expect("parse alias");
    // Must NOT treat `Content_Type` as `Content-Type` or `Content--Transfer-Encoding` as CTE.
    assert_eq!(msg.content_type(), "text/plain");
    assert_eq!(msg.root().content_transfer_encoding().as_deref(), Some("7bit"));
    assert_eq!(
        msg.text_content(0).expect("text").as_deref(),
        Some("SGVsbG8=\r\n")
    );

    let raw_dup = "From: alice@example.com\r\n\
                   MIME-Version: 1.0\r\n\
                   Content-Type: text/plain\r\n\
                   Content-Type: text/html\r\n\r\n\
                   Hello\r\n";
    let lenient = MailMimeParser::new().parse_str(raw_dup).expect("lenient dup");
    assert!(lenient.has_any_errors(false, DiagnosticLevel::Warning));

    let strict = MailMimeParser::with_config(ParserConfig::strict());
    assert!(matches!(
        strict.parse_str(raw_dup),
        Err(MailMimeError::InvalidMimeValue { .. })
    ));
}

#[test]
fn decoded_byte_limits_non_text_utf8_expansion_and_cumulative_budget() {
    // 8 invalid UTF-8 bytes expand to 24 bytes of U+FFFD (3x); limit of 10 must fail without
    // allocating the full expansion.
    let mut raw =
        b"From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n\r\n"
            .to_vec();
    raw.extend_from_slice(&[0xFFu8; 8]);
    let parser = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(10)),
    );
    let msg = parser.parse_bytes(&raw).expect("parse");
    assert!(matches!(
        msg.root().content(),
        Err(MailMimeError::DecodedSizeExceeded { limit: 10 })
    ));

    // Cumulative DecodeBudget across multiple attachments.
    let multi = "From: alice@example.com\r\n\
                 MIME-Version: 1.0\r\n\
                 Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                 --b\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment; filename=\"a.bin\"\r\n\r\n\
                 123456\r\n\
                 --b\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment; filename=\"b.bin\"\r\n\r\n\
                 789012\r\n\
                 --b--\r\n";
    let msg_multi = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_total_decoded_bytes(10)),
    )
    .parse_str(multi)
    .expect("parse multi");
    let mut budget = msg_multi.decode_budget();
    assert!(matches!(
        msg_multi.decode_all_attachments_bounded(&mut budget),
        Err(MailMimeError::DecodedSizeExceeded { limit: 10 })
    ));
}

#[test]
fn signed_message_canonical_bytes_and_set_as_multipart_signed_parity() {
    // Non-UTF-8 bytes in a signed entity must survive canonical CRLF normalization intact.
    let mut raw = b"From: alice@example.com\r\n\
                    MIME-Version: 1.0\r\n\
                    Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"sig\"\r\n\n\
                    --sig\n\
                    Content-Type: text/plain; charset=ISO-8859-1\n\n\
                    Caf\xe9\x80\xff\n\
                    --sig\n\
                    Content-Type: application/pgp-signature\n\n\
                    SIGDATA\n\
                    --sig--\n"
        .to_vec();
    let msg = MailMimeParser::new().parse_bytes(&raw).expect("parse signed");
    let canonical = msg
        .signed_message_canonical_bytes()
        .expect("canonical")
        .expect("some");
    assert_eq!(
        canonical,
        b"Content-Type: text/plain; charset=ISO-8859-1\r\n\r\nCaf\xe9\x80\xff"
    );
    raw.clear();

    // set_as_multipart_signed on an 8bit text message initializes `"Empty"` signature and converts
    // 8bit text to quoted-printable without losing bytes.
    let raw_8bit = "From: alice@example.com\r\n\
                    MIME-Version: 1.0\r\n\
                    Content-Type: text/plain; charset=UTF-8\r\n\
                    Content-Transfer-Encoding: 8bit\r\n\r\n\
                    Café 8bit body";
    let mut msg_8bit = MailMimeParser::new().parse_str(raw_8bit).expect("parse 8bit");
    msg_8bit
        .set_as_multipart_signed("pgp-sha256", "application/pgp-signature")
        .expect("sign");
    let sig_placeholder = msg_8bit
        .signature_part()
        .expect("sig part")
        .content()
        .expect("sig content");
    assert_eq!(sig_placeholder.as_deref(), Some("Empty"));
    let signed_child = msg_8bit.child(0).expect("signed child");
    assert_eq!(
        signed_child.content_transfer_encoding().as_deref(),
        Some("quoted-printable")
    );
    let reparsed = MailMimeParser::new()
        .parse_bytes(&msg_8bit.to_mime_bytes().expect("ser"))
        .expect("reparse signed");
    assert_eq!(
        reparsed.text_content(0).expect("text").as_deref().map(str::trim),
        Some("Café 8bit body")
    );
}

#[test]
fn wire_output_validation_and_dotfile_filename_sanitisation() {
    let bad_hdr = Header::parse("X-Test", "ok\r\nBcc: evil@example.test", &ParserLimits::default());
    assert!(bad_hdr.to_header_line_checked().is_err());

    let uu = Part::new_uuencoded(
        Some("a.bin\r\nend\r\nbegin 644 evil.sh".to_owned()),
        Some(644),
        ParserConfig::default(),
    );
    let wire = String::from_utf8(uu.to_mime_bytes().expect("uu wire")).expect("utf8");
    let begin_line = wire.lines().next().expect("begin line");
    assert!(begin_line.starts_with("begin 644 "));
    assert!(!begin_line.contains('\r'));
    assert_eq!(wire.lines().filter(|l| l.starts_with("begin ")).count(), 1);
    assert_eq!(wire.lines().filter(|l| l.trim() == "end").count(), 1);

    let encoded_uu = encode_uuencode(b"hi", 644, "x\0\r\ny");
    assert_eq!(encoded_uu.lines().next(), Some("begin 644 x   y"));

    assert_eq!(sanitize_filename(".htaccess").as_deref(), Some("htaccess"));
    assert_eq!(sanitize_filename(" . .htaccess").as_deref(), Some("htaccess"));
    assert_eq!(sanitize_filename(".. . .env").as_deref(), Some("env"));
    assert_eq!(sanitize_filename("..."), None);
    assert_eq!(sanitize_filename("C:secret.txt").as_deref(), Some("secret.txt"));
    assert_eq!(sanitize_filename("C:"), None);
}

#[test]
fn depth_truncation_omits_uninspected_grandchild_from_wire_output() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
               --outer\r\n\
               Content-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n\
               --inner\r\n\
               Content-Type: text/plain\r\n\r\n\
               OMITTED-GRANDCHILD-SECRET\r\n\
               --inner--\r\n\
               --outer--\r\n";

    let parser = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_part_depth(1)),
    );
    let msg = parser.parse_str(raw).expect("lenient depth parse");
    assert!(msg.is_truncated());
    let serialized = msg.to_mime_string().expect("serialize depth-truncated");
    assert!(
        !serialized.contains("OMITTED-GRANDCHILD-SECRET"),
        "depth-truncated wire output must not leak uninspected grandchild"
    );
    assert_eq!(msg.original_bytes(), Some(raw.as_bytes()));
}

#[test]
fn ambiguous_duplicate_boundaries_are_rejected_and_deduplicated_on_rebuild() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"b1\"; boundary=\"b2\"\r\n\r\n\
               --b2\r\n\
               Content-Type: text/plain\r\n\r\n\
               hello\r\n\
               --b2--\r\n";

    // Strict mode rejects ambiguous duplicate boundaries.
    let strict = MailMimeParser::with_config(ParserConfig::strict());
    assert!(matches!(
        strict.parse_str(raw),
        Err(MailMimeError::InvalidMimeValue { .. })
    ));

    // Lenient mode flags a warning, and rebuilding emits exactly one boundary parameter.
    let mut msg = MailMimeParser::new()
        .parse_str(raw)
        .expect("lenient dup boundary");
    assert!(msg.has_any_errors(false, DiagnosticLevel::Warning));
    msg.set_raw_header("Subject", Some("Rebuilt"), 0).expect("edit");
    let rebuilt = msg.to_mime_bytes().expect("rebuild");
    let reparsed = MailMimeParser::with_config(ParserConfig::strict())
        .parse_bytes(&rebuilt)
        .expect("rebuilt message must be unambiguous under strict parser");
    let ct = reparsed.header(HeaderConsts::CONTENT_TYPE, 0).expect("ct");
    assert!(!ct.has_duplicate_parameter("boundary"));
}

#[test]
fn signing_is_deterministic_non_destructive_and_preserves_edited_charset() {
    // 1. Inner multipart whose boundary collides with payload -> boundary repaired cleanly before
    //    signing so canonical bytes BEFORE serialize match canonical bytes AFTER serialize+reparse.
    let raw_mp = "From: alice@example.com\r\n\
                  MIME-Version: 1.0\r\n\
                  Content-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n\
                  --inner\r\n\
                  Content-Type: text/plain; charset=UTF-8\r\n\r\n\
                  Body one\r\n\
                  --inner--\r\n";
    let mut msg_mp = MailMimeParser::new().parse_str(raw_mp).expect("parse mp");
    msg_mp
        .add_attachment_part(
            b"contains --inner marker".to_vec(),
            "text/plain",
            Some("a.txt"),
            "attachment",
            "7bit",
        )
        .expect("attach");
    msg_mp
        .set_as_multipart_signed("pgp-sha256", "application/pgp-signature")
        .expect("sign mp");
    let canonical_before = msg_mp
        .signed_message_canonical_bytes()
        .expect("before")
        .expect("some");
    let wire = msg_mp.to_mime_bytes().expect("wire");
    let reparsed = MailMimeParser::new().parse_bytes(&wire).expect("reparse");
    let canonical_after = reparsed
        .signed_message_canonical_bytes()
        .expect("after")
        .expect("some");
    assert_eq!(canonical_before, canonical_after);

    // 2. Non-destructive error: hitting decoded-size cap during signing must leave the original
    //    headers and body intact.
    let raw_big = "From: alice@example.com\r\n\
                   Subject: Keep Me\r\n\
                   MIME-Version: 1.0\r\n\
                   Content-Type: text/plain; charset=UTF-8\r\n\
                   Content-Transfer-Encoding: 8bit\r\n\r\n\
                   0123456789abcdef";
    let mut msg_big = MailMimeParser::with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(8)),
    )
    .parse_str(raw_big)
    .expect("parse big");
    assert!(matches!(
        msg_big.set_as_multipart_signed("pgp-sha256", "application/pgp-signature"),
        Err(MailMimeError::DecodedSizeExceeded { limit: 8 })
    ));
    assert_eq!(msg_big.subject().as_deref(), Some("Keep Me"));
    assert_eq!(msg_big.content_type(), "text/plain");
    assert!(msg_big.root().has_content());

    // 3. Edited UTF-8 `é` on a part declared as windows-1252 + 8bit must convert cleanly (no `Ã©`).
    let raw_1252 = "From: alice@example.com\r\n\
                    MIME-Version: 1.0\r\n\
                    Content-Type: text/plain; charset=windows-1252\r\n\
                    Content-Transfer-Encoding: 8bit\r\n\r\n\
                    old";
    let mut msg_1252 = MailMimeParser::new().parse_str(raw_1252).expect("parse 1252");
    msg_1252
        .root_mut()
        .set_content("Café".as_bytes().to_vec(), "UTF-8");
    msg_1252
        .set_as_multipart_signed("pgp-sha256", "application/pgp-signature")
        .expect("sign 1252");
    let wire_1252 = msg_1252.to_mime_bytes().expect("wire 1252");
    let reparsed_1252 = MailMimeParser::new()
        .parse_bytes(&wire_1252)
        .expect("reparse 1252");
    assert_eq!(
        reparsed_1252
            .text_content(0)
            .expect("text 1252")
            .as_deref()
            .map(str::trim),
        Some("Café")
    );
}

#[test]
fn core_bulk_attachment_export_covers_attached_multipart_and_bounds_serialization() {
    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
               --outer\r\n\
               Content-Type: multipart/mixed; boundary=\"inner\"\r\n\
               Content-Disposition: attachment; filename=\"bundle.eml\"\r\n\r\n\
               --inner\r\n\
               Content-Type: text/plain\r\n\r\n\
               Inner bundle body\r\n\
               --inner--\r\n\
               --outer--\r\n";

    let msg = MailMimeParser::new().parse_str(raw).expect("parse bundle");
    let mut budget = msg.decode_budget();
    let exported = msg
        .decode_all_attachments_bounded(&mut budget)
        .expect("bulk export");
    assert_eq!(exported.len(), 1);
    let (part, bytes) = &exported[0];
    assert!(
        bytes
            .windows(b"Inner bundle body".len())
            .any(|w| w == b"Inner bundle body")
    );

    // Bounded serialization fails immediately when cap is too small.
    assert!(matches!(
        part.to_mime_bytes_with_limit(16),
        Err(MailMimeError::DecodedSizeExceeded { limit: 16 })
    ));

    // Edited multipart preamble enforces max_decoded_part_bytes.
    let mut tight_mp = Part::new_mime_with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(8)),
    );
    tight_mp
        .set_raw_header("Content-Type", Some("multipart/mixed; boundary=\"b\""), 0)
        .expect("ct");
    tight_mp.set_binary_content(vec![b'P'; 32]);
    assert!(matches!(
        tight_mp.to_mime_bytes(),
        Err(MailMimeError::DecodedSizeExceeded { limit: 8 })
    ));
}

#[test]
fn header_parts_parent_lookup_stream_attach_and_descendant_remove() {
    let hdr = Header::parse("X-Note", "Hello (comment one) world", &ParserLimits::default());
    assert_eq!(hdr.parts(), vec![HeaderPart::Literal("Hello world".to_owned())]);
    assert_eq!(
        hdr.all_parts(),
        vec![
            HeaderPart::Literal("Hello world".to_owned()),
            HeaderPart::Comment("comment one".to_owned()),
        ]
    );

    let raw = "From: alice@example.com\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
               --outer\r\n\
               Content-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n\
               --inner\r\n\
               Content-Type: text/plain\r\n\r\n\
               Plain\r\n\
               --inner\r\n\
               Content-Type: text/html\r\n\r\n\
               <p>Html</p>\r\n\
               --inner--\r\n\
               --outer--\r\n";
    let mut msg = MailMimeParser::new().parse_str(raw).expect("parse");
    let html = msg.html_part(0).expect("html");
    let parent = msg.parent_of(html).expect("parent of html");
    assert_eq!(parent.content_type(), "multipart/alternative");
    assert!(msg.parent_of(msg.root()).is_none());

    // Bounded reader attachment.
    let mut leaf = Part::new_mime_with_config(
        ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(8)),
    );
    leaf.attach_content_reader(Cursor::new(b"12345"), "UTF-8")
        .expect("attach 5 bytes");
    assert_eq!(leaf.content().expect("content").as_deref(), Some("12345"));
    assert!(matches!(
        leaf.attach_content_reader(Cursor::new(b"1234567890"), "UTF-8"),
        Err(MailMimeError::DecodedSizeExceeded { limit: 8 })
    ));

    // Descendant removal via remove_first_part.
    let removed = msg
        .root_mut()
        .remove_first_part(PartFilter::from_content_type("text/html"));
    assert!(removed.is_some());
    assert_eq!(msg.html_part_count(), 0);
}
