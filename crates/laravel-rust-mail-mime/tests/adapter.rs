//! Integration tests for the Laravel for Rust adapter (`MailMimeServiceProvider`,
//! `MailMimeService`, bounded HTTP request parsing, and Laravel storage disk integration).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel::Application;
use laravel::axum::body::Body;
use laravel::http::Request;
use laravel::storage;
use laravel_rust_mail_mime::{
    AdapterError, MailMimeConfig, MailMimeError, MailMimeService, MailMimeServiceProvider,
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
        // First filename was `../../nested/report.csv` -> sanitised to `report.csv`.
        assert_eq!(stored[0].filename, "report.csv");
        assert_eq!(stored[0].path, "attachments/msg-1/report.csv");
        // Second filename collided with `report.csv` -> deduplicated to `report-2.csv`.
        assert_eq!(stored[1].filename, "report-2.csv");
        assert_eq!(stored[1].path, "attachments/msg-1/report-2.csv");

        let first_bytes = disk.get(&stored[0].path).await.expect("read stored 0");
        assert_eq!(first_bytes.as_ref(), b"a,b\n1,2\n");
        let second_bytes = disk.get(&stored[1].path).await.expect("read stored 1");
        assert_eq!(second_bytes.as_ref(), b"x,y\n3,4\n");

        // Single part helper with custom filename override.
        let one = service
            .store_part(msg.text_part(0).expect("text"), &disk, "bodies", Some("body.txt"))
            .await
            .expect("store part");
        assert_eq!(one.path, "bodies/body.txt");
        assert_eq!(
            disk.get("bodies/body.txt").await.expect("read body").as_ref(),
            b"Hello from inbound email."
        );
    })
    .await;
}

#[tokio::test]
async fn rejects_traversal_paths_and_cumulative_decoded_overflow() {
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

        // Cumulative decoded size cap across multiple attachments.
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
    })
    .await;
}
