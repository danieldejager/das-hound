use std::time::Duration;

use das_hound::collect::fetch_once;
use das_hound::config::Config;
use das_hound::http::build_client;
use das_hound::secrets::{MemorySecretStore, SecretStore};
use das_hound_store::{Store, SOURCE_BULLETINS, SOURCE_MSINS};
use tempfile::tempdir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_config(dir: &std::path::Path, rss_url: String, msin_base: String) -> Config {
    Config {
        interval: Duration::from_secs(3600),
        rss_url,
        msin_api_base: msin_base,
        msin_age_filter_days: 7,
        msin_page_size: 100,
        database_path: dir.join("das-hound.db"),
        config_path: dir.join("config.toml"),
    }
}

#[tokio::test]
async fn fetches_bulletins_and_skips_msins_without_a_key() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rss/bulletins/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/auscert-rss-sample.xml"),
            "application/rss+xml",
        ))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let config = test_config(
        dir.path(),
        format!("{}/rss/bulletins/", server.uri()),
        format!("{}/api/msins/v1", server.uri()),
    );
    let store = Store::open(&config.database_path).unwrap();
    let secrets = MemorySecretStore::new();
    let client = build_client().unwrap();

    let report = fetch_once(&config, &store, &secrets, &client)
        .await
        .unwrap();
    assert!(report.bulletins.success);
    assert_eq!(report.bulletins.items_upserted, 3);
    assert!(report.msins.skipped);
    assert!(report.ok());
    assert_eq!(store.bulletin_count().unwrap(), 3);

    let latest = store.latest_fetch(SOURCE_MSINS).unwrap().unwrap();
    assert!(latest.skipped);
    assert!(latest
        .error_summary
        .unwrap()
        .contains("no AusCert API key is configured"));

    // A later fetch of a shorter feed must keep earlier bulletins.
    Mock::given(method("GET"))
        .and(path("/rss/bulletins/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            r#"<?xml version='1.0'?><rss version="2.0"><channel></channel></rss>"#,
            "application/rss+xml",
        ))
        .mount(&server)
        .await;
    let report = fetch_once(&config, &store, &secrets, &client)
        .await
        .unwrap();
    assert!(report.bulletins.success);
    assert_eq!(store.bulletin_count().unwrap(), 3);
}

#[tokio::test]
async fn fetches_msin_details_when_search_rows_only_contain_ids() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rss/bulletins/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/auscert-rss-sample.xml"),
            "application/rss+xml",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/search"))
        .and(header("API-Key", "fixture-key-not-real"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/msin-search-ids.json"),
            "application/json",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/get"))
        .and(query_param("msin_id", "msin-id-example-0001"))
        .and(header("API-Key", "fixture-key-not-real"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(include_str!("fixtures/msin-get.json"), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/get"))
        .and(query_param("msin_id", "msin-id-example-0002"))
        .and(header("API-Key", "fixture-key-not-real"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(include_str!("fixtures/msin-get-2.json"), "application/json"),
        )
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let config = test_config(
        dir.path(),
        format!("{}/rss/bulletins/", server.uri()),
        format!("{}/api/msins/v1", server.uri()),
    );
    let store = Store::open(&config.database_path).unwrap();
    let secrets = MemorySecretStore::with_key("fixture-key-not-real");
    let client = build_client().unwrap();

    let report = fetch_once(&config, &store, &secrets, &client)
        .await
        .unwrap();
    assert!(report.ok());
    assert_eq!(report.msins.items_upserted, 2);
    let first = store.get_msin("msin-id-example-0001").unwrap().unwrap();
    assert_eq!(
        first.endpoint_hostname.as_deref(),
        Some("example-host1.network.org")
    );
    let second = store.get_msin("msin-id-example-0002").unwrap().unwrap();
    assert_eq!(second.cves, vec!["CVE-2026-0001".to_string()]);
}

#[tokio::test]
async fn retries_msin_requests_after_http_429() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rss/bulletins/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/auscert-rss-sample.xml"),
            "application/rss+xml",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/search"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "1")
                .set_body_string("slow down"),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/msin-search-ids.json"),
            "application/json",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/get"))
        .and(query_param("msin_id", "msin-id-example-0001"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(include_str!("fixtures/msin-get.json"), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/get"))
        .and(query_param("msin_id", "msin-id-example-0002"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(include_str!("fixtures/msin-get-2.json"), "application/json"),
        )
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let config = test_config(
        dir.path(),
        format!("{}/rss/bulletins/", server.uri()),
        format!("{}/api/msins/v1", server.uri()),
    );
    let store = Store::open(&config.database_path).unwrap();
    let secrets = MemorySecretStore::with_key("fixture-key-not-real");
    let client = build_client().unwrap();

    let report = fetch_once(&config, &store, &secrets, &client)
        .await
        .unwrap();
    assert!(report.msins.success);
    assert_eq!(report.msins.items_upserted, 2);
}

#[tokio::test]
async fn empty_search_objects_without_ids_fail_the_msin_fetch() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rss/bulletins/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            include_str!("fixtures/auscert-rss-sample.xml"),
            "application/rss+xml",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/msins/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            r#"{"msins":[{}],"page":1,"next_page":null,"total_pages":1}"#,
            "application/json",
        ))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let config = test_config(
        dir.path(),
        format!("{}/rss/bulletins/", server.uri()),
        format!("{}/api/msins/v1", server.uri()),
    );
    let store = Store::open(&config.database_path).unwrap();
    let secrets = MemorySecretStore::with_key("fixture-key-not-real");
    let client = build_client().unwrap();

    let report = fetch_once(&config, &store, &secrets, &client)
        .await
        .unwrap();
    assert!(report.bulletins.success);
    assert!(!report.msins.success);
    assert!(report
        .msins
        .error_summary
        .unwrap()
        .contains("without an id"));
    let latest = store.latest_fetch(SOURCE_BULLETINS).unwrap().unwrap();
    assert!(latest.success);
}

#[test]
fn memory_store_round_trip_does_not_need_the_os_keychain() {
    let store = MemorySecretStore::new();
    assert!(store.get_api_key().unwrap().is_none());
    store.set_api_key("fixture-key-not-real").unwrap();
    let key = store.get_api_key().unwrap().unwrap();
    assert_eq!(key.as_str(), "fixture-key-not-real");
}
