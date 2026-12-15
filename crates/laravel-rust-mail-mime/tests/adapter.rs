//! Integration tests for the Laravel for Rust adapter (`MailMimeServiceProvider`,
//! `MailMimeService`, bounded HTTP request parsing, and Laravel storage disk integration).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel::Application;
use laravel::axum::body::Body;
use laravel::http::Request;
use laravel::storage;
use laravel_rust_mail_mime::{
    AdapterError, MailMimeConfig, MailMimeError, MailMimeParser, MailMimeService, MailMimeServiceProvider,
    ParserConfig, ParserLimits,
};

const SAMPLE_MULTIPART: &str = "From: Alice Example <alice@example.com>\r\n\
To: Bob Example <bob@example.test>\r\n\
Subject: =?UTF-8?Q?Inbound_mail?=\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"inb-1\"\r\n\r\n\
--inb-1\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\r\n\
Hello from inbound email.\r\n\
--inb-1\r\n\
Content-Type: text/csv\r\n\
Content-Disposition: attachment; filename=\"../../nested/report.csv\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
YSxiCjEsMgo=\r\n\
--inb-1\r\n\
Content-Type: text/csv\r\n\
Content-Disposition: attachment; filename=\"report.csv\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
eCx5CjMsNAo=\r\n\
--inb-1--\r\n";

const ATTACHED_MULTIPART_EMAIL: &str = "From: Alice Example <alice@example.com>\r\n\
To: Bob Example <bob@example.test>\r\n\
Subject: Forwarded bundle\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
--outer\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\r\n\
Outer body.\r\n\
--outer\r\n\
Content-Type: multipart/mixed; boundary=\"inner\"\r\n\
Content-Disposition: attachment; filename=\".bundle.eml\"\r\n\r\n\
--inner\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\r\n\
Nested attachment payload inside bundle.\r\n\
--inner--\r\n\
--outer--\r\n";

fn test_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(MailMimeServiceProvider::new());
        })
        .with_config(|config, _env| {
            config.section_mut::<MailMimeConfig>().fallback_charset = "UTF-8".to_owned();
        })
        .create()
}

#[tokio::test]
async fn service_provider_boots_and_resolves_singleton() {
    let app = test_app();
    app.boot().await.expect("boot app");
    let service = app.resolve::<MailMimeService>().await;
    assert_eq!(service.config().fallback_charset, "UTF-8");
    assert!(service.config().strict_limits);
}

#[tokio::test]
async fn parses_incoming_http_request_body_and_enforces_limit() {
    let service = MailMimeService::new(MailMimeConfig::default()).expect("service");
    let http_req = laravel::axum::http::Request::builder()
        .method("POST")
        .uri("/inbound")
        .body(Body::from(SAMPLE_MULTIPART))
        .expect("build http request");

    let msg = service
        .parse_request(Request::from_http(http_req))
        .await
        .expect("parse request");
    assert_eq!(msg.subject().as_deref(), Some("Inbound mail"));
    assert_eq!(msg.attachment_count(), 2);

    // Tight limit rejects oversized request bodies cleanly.
    let mut tight_cfg = MailMimeConfig::default();
    tight_cfg.max_input_bytes = 32;
    let tight_service = MailMimeService::new(tight_cfg).expect("tight service");
    let big_req = laravel::axum::http::Request::builder()
        .method("POST")
        .uri("/inbound")
        .body(Body::from(SAMPLE_MULTIPART))
        .expect("build big request");
    let err = tight_service.parse_request(Request::from_http(big_req)).await;
    assert!(matches!(err, Err(AdapterError::PayloadTooLarge { limit: 32 })));
}

#[tokio::test]
async fn parses_stored_file_and_stores_sanitised_attachments_to_disk() {
    let app = test_app();
    app.boot().await.expect("boot app");

    app.scope(|| async {
        let disk = storage::fake("local").expect("fake local disk");
        disk.put("incoming/msg-1.eml", SAMPLE_MULTIPART)
            .await
            .expect("seed stored eml");

        let service = MailMimeService::new(MailMimeConfig::default()).expect("service");
        let msg = service
            .parse_stored_file(&disk, "incoming/msg-1.eml")
            .await
            .expect("parse stored file");
        assert_eq!(msg.subject().as_deref(), Some("Inbound mail"));

        let stored = service
            .store_attachments(&msg, &disk, "attachments/msg-1")
            .await
            .expect("store attachments");
        assert_eq!(stored.len(), 2);
        // First filename was `../../nested/report.csv` -> sanitised to `report.csv` inside fresh
        // per-message batch namespace.
        assert_eq!(stored[0].filename, "report.csv");
        assert!(stored[0].path.starts_with("attachments/msg-1/"));
        assert!(stored[0].path.ends_with("/report.csv"));
        // Second filename collided with `report.csv` -> deduplicated to `report-2.csv`.
        assert_eq!(stored[1].filename, "report-2.csv");
        assert!(stored[1].path.starts_with("attachments/msg-1/"));
        assert!(stored[1].path.ends_with("/report-2.csv"));

        let first_bytes = disk.get(&stored[0].path).await.expect("read stored 0");
        assert_eq!(first_bytes.as_ref(), b"a,b\n1,2\n");
        let second_bytes = disk.get(&stored[1].path).await.expect("read stored 1");
        assert_eq!(second_bytes.as_ref(), b"x,y\n3,4\n");

        // Single part helper with custom filename override + concurrent race-free namespace.
        let (one_res, two_res) = tokio::join!(
            service.store_part(msg.text_part(0).expect("text"), &disk, "bodies", Some("body.txt")),
            service.store_part(msg.text_part(0).expect("text"), &disk, "bodies", Some("body.txt")),
        );
        let one = one_res.expect("store part 1");
        let two = two_res.expect("store part 2");
        assert_eq!(one.filename, "body.txt");
        assert_eq!(two.filename, "body.txt");
        assert!(one.path.starts_with("bodies/") && one.path.ends_with("/body.txt"));
        assert!(two.path.starts_with("bodies/") && two.path.ends_with("/body.txt"));
        assert_ne!(one.path, two.path);
        assert_eq!(
            disk.get(&one.path).await.expect("read body").as_ref(),
            b"Hello from inbound email."
        );
    })
    .await;
}

#[tokio::test]
async fn rejects_traversal_paths_and_leaves_no_partial_writes_on_budget_overflow() {
    let app = test_app();
    app.boot().await.expect("boot app");

    app.scope(|| async {
        let disk = storage::fake("local").expect("fake local disk");
        let service = MailMimeService::new(MailMimeConfig::default()).expect("service");
        let msg = service.parse_str(SAMPLE_MULTIPART).expect("parse");

        assert!(matches!(
            service.parse_stored_file(&disk, "../secret.eml").await,
            Err(AdapterError::InvalidStoragePath { .. })
        ));
        assert!(matches!(
            service.store_attachments(&msg, &disk, "/etc/evil").await,
            Err(AdapterError::InvalidStoragePath { .. })
        ));

        // Cumulative decoded size cap across multiple attachments (each is 8 bytes, total 16 > 10):
        // must reject AND leave zero partial files on disk.
        let mut capped_cfg = MailMimeConfig::default();
        capped_cfg.max_decoded_part_bytes = 10;
        capped_cfg.max_total_decoded_bytes = 10;
        let capped = MailMimeService::new(capped_cfg).expect("capped");
        let msg_capped = capped.parse_str(SAMPLE_MULTIPART).expect("parse");
        let err = capped.store_attachments(&msg_capped, &disk, "out").await;
        assert!(matches!(
            err,
            Err(AdapterError::Core(MailMimeError::DecodedSizeExceeded {
                limit: 10
            }))
        ));
        assert!(!disk.directory_exists("out").await.expect("dir check"));

        // `store_part` also enforces the service's tighter part limit even on a part parsed with
        // looser core limits.
        let loose_msg = MailMimeParser::with_config(
            ParserConfig::new().with_limits(ParserLimits::new().with_max_decoded_part_bytes(1024)),
        )
        .parse_str(SAMPLE_MULTIPART)
        .expect("loose parse");
        let err_part = capped
            .store_part(loose_msg.text_part(0).expect("text"), &disk, "parts", None)
            .await;
        assert!(matches!(
            err_part,
            Err(AdapterError::Core(MailMimeError::DecodedSizeExceeded {
                limit: 10
            }))
        ));
    })
    .await;
}

#[tokio::test]
async fn stores_attached_multipart_entity_and_isolates_concurrent_messages() {
    let app = test_app();
    app.boot().await.expect("boot app");

    app.scope(|| async {
        let disk = storage::fake("local").expect("fake local disk");
        let service = MailMimeService::new(MailMimeConfig::default()).expect("service");

        // Attached multipart container (`.bundle.eml`) must strip leading dot and store full
        // serialized MIME entity (never zero bytes).
        let bundle_msg = service.parse_str(ATTACHED_MULTIPART_EMAIL).expect("parse bundle");
        assert_eq!(bundle_msg.attachment_count(), 1);
        let stored_bundle = service
            .store_attachments(&bundle_msg, &disk, "bundles")
            .await
            .expect("store bundle");
        assert_eq!(stored_bundle.len(), 1);
        assert_eq!(stored_bundle[0].filename, "bundle.eml");
        assert!(stored_bundle[0].size_bytes > 0);
        let stored_bytes = disk.get(&stored_bundle[0].path).await.expect("read bundle");
        let reparsed_bundle = service
            .parse_bytes(stored_bytes.as_ref())
            .expect("reparse stored bundle");
        assert_eq!(reparsed_bundle.child_count(), 1);
        assert_eq!(
            reparsed_bundle
                .child(0)
                .expect("inner child")
                .content()
                .expect("inner text")
                .as_deref(),
            Some("Nested attachment payload inside bundle.")
        );

        // Concurrent messages with identical attachment names stored into the same shared
        // directory must never overwrite one another.
        let msg_a = service.parse_str(SAMPLE_MULTIPART).expect("msg a");
        let msg_b = service.parse_str(SAMPLE_MULTIPART).expect("msg b");
        let (res_a, res_b) = tokio::join!(
            service.store_attachments(&msg_a, &disk, "shared"),
            service.store_attachments(&msg_b, &disk, "shared"),
        );
        let stored_a = res_a.expect("store a");
        let stored_b = res_b.expect("store b");
        assert_ne!(stored_a[0].path, stored_b[0].path);
        assert_ne!(stored_a[1].path, stored_b[1].path);
        assert!(disk.exists(&stored_a[0].path).await.expect("exists a0"));
        assert!(disk.exists(&stored_b[0].path).await.expect("exists b0"));
    })
    .await;
}

#[tokio::test]
async fn uses_configured_disk_and_enforces_strict_limits_by_default() {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(MailMimeServiceProvider::new());
        })
        .with_config(|config, _env| {
            let mime = config.section_mut::<MailMimeConfig>();
            mime.disk = Some("local".to_owned());
            mime.max_part_count = 1;
        })
        .create();
    app.boot().await.expect("boot app");

    app.scope(|| async {
        let fake_local = storage::fake("local").expect("fake local");
        let service = app.resolve::<MailMimeService>().await;

        // Strict limits reject truncated multipart (2 parts > max_part_count 1).
        assert!(matches!(
            service.parse_str(SAMPLE_MULTIPART),
            Err(AdapterError::Core(MailMimeError::LimitExceeded { .. }))
        ));

        // Single-part message parses via configured disk helper and stores part via configured disk.
        let single =
            "From: alice@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello disk";
        fake_local.put("inbox/one.eml", single).await.expect("seed");
        let parsed = service
            .parse_from_configured_disk("inbox/one.eml")
            .await
            .expect("parse from configured disk");
        assert_eq!(
            parsed.text_content(0).expect("text").as_deref(),
            Some("Hello disk")
        );

        let saved = service
            .store_part_to_configured_disk(parsed.root(), "archive", Some("note.txt"))
            .await
            .expect("store on configured disk");
        assert_eq!(saved.filename, "note.txt");
        assert!(saved.path.starts_with("archive/") && saved.path.ends_with("/note.txt"));
        assert_eq!(
            fake_local.get(&saved.path).await.expect("get").as_ref(),
            b"Hello disk"
        );
    })
    .await;
}
