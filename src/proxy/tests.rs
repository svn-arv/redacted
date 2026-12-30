//! Unit tests for proxy routing, header filtering, decompression, and body scrubbing.

use std::io::Write;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use hyper::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use hyper::{HeaderMap, StatusCode, Uri};

use super::ProxyMode;
use super::headers::{forward_request_headers, forward_response_headers};
use super::routing::{resolve_upstream, validate_upstream_origin};
use super::scrub_body::{ScrubOutcome, inspect_and_scrub};
use super::vault::TokenVault;
use crate::config::{Config, EngineConfig};
use redacted_core::scrub::Scrubber;

fn default_scrubber() -> Scrubber {
    Scrubber::new(&Config::default(), &EngineConfig::default()).unwrap()
}

fn fake_aws_key() -> String {
    format!("AKIA{}", "Q7".repeat(8))
}

fn gzip_bytes(data: &[u8]) -> Bytes {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    Bytes::from(encoder.finish().unwrap())
}

#[test]
fn routing_resolves_all_providers_and_preserves_query() {
    let cases = [
        (
            "/anthropic/v1/messages",
            "anthropic",
            "https://api.anthropic.com/v1/messages",
        ),
        (
            "/openai/v1/chat/completions",
            "openai",
            "https://api.openai.com/v1/chat/completions",
        ),
        (
            "/gemini/v1beta/models/x:generateContent?key=abc123",
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent?key=abc123",
        ),
        (
            "/openrouter/api/v1/chat/completions",
            "openrouter",
            "https://openrouter.ai/api/v1/chat/completions",
        ),
    ];
    for (input, provider, expected_url) in cases {
        let uri: Uri = input.parse().unwrap();
        let resolved = resolve_upstream(&uri, None).unwrap();
        assert_eq!(resolved.provider, provider);
        assert_eq!(resolved.url, expected_url);
    }
}

#[test]
fn routing_supports_custom_upstream_and_rejects_bad_paths() {
    let origin = validate_upstream_origin("http://127.0.0.1:9999/").unwrap();
    assert_eq!(origin, "http://127.0.0.1:9999");

    let uri: Uri = "/v1/messages?beta=true".parse().unwrap();
    let resolved = resolve_upstream(&uri, Some(&origin)).unwrap();
    assert_eq!(resolved.provider, "custom");
    assert_eq!(resolved.url, "http://127.0.0.1:9999/v1/messages?beta=true");

    let unknown: Uri = "/unknown/v1/messages".parse().unwrap();
    assert_eq!(
        resolve_upstream(&unknown, None).err().unwrap().0,
        StatusCode::NOT_FOUND
    );

    let ssrf: Uri = "/anthropic//evil.com/path".parse().unwrap();
    assert_eq!(
        resolve_upstream(&ssrf, None).err().unwrap().0,
        StatusCode::BAD_REQUEST
    );

    assert!(validate_upstream_origin("ftp://example.com").is_err());
    assert!(validate_upstream_origin("https://example.com?a=1").is_err());
}

#[test]
fn request_headers_preserve_auth_and_strip_hop_by_hop() {
    let mut incoming = HeaderMap::new();
    incoming.insert("host", HeaderValue::from_static("127.0.0.1:8787"));
    incoming.insert("authorization", HeaderValue::from_static("Bearer tok"));
    incoming.insert("x-api-key", HeaderValue::from_static("sk-ant-test"));
    incoming.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    incoming.insert("content-length", HeaderValue::from_static("42"));
    incoming.insert("content-encoding", HeaderValue::from_static("gzip"));
    incoming.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
    incoming.insert("connection", HeaderValue::from_static("x-custom-hop"));
    incoming.insert("x-custom-hop", HeaderValue::from_static("drop-me"));

    let out = forward_request_headers(&incoming, true, true);
    assert_eq!(out.get("authorization").unwrap(), "Bearer tok");
    assert_eq!(out.get("x-api-key").unwrap(), "sk-ant-test");
    assert_eq!(out.get("anthropic-version").unwrap(), "2023-06-01");
    assert!(out.get("host").is_none());
    assert!(out.get("content-length").is_none());
    assert!(out.get("content-encoding").is_none());
    assert!(out.get("accept-encoding").is_none());
    assert!(out.get("connection").is_none());
    assert!(out.get("x-custom-hop").is_none());

    let keep_ae = forward_request_headers(&incoming, false, false);
    assert_eq!(keep_ae.get("accept-encoding").unwrap(), "gzip, br");
    assert_eq!(keep_ae.get("content-encoding").unwrap(), "gzip");
}

#[test]
fn response_headers_drop_hop_by_hop_and_optional_content_length() {
    let mut upstream = reqwest::header::HeaderMap::new();
    upstream.insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("text/event-stream"),
    );
    upstream.insert(
        reqwest::header::CONTENT_LENGTH,
        reqwest::header::HeaderValue::from_static("99"),
    );
    upstream.insert(
        reqwest::header::CONNECTION,
        reqwest::header::HeaderValue::from_static("keep-alive"),
    );
    upstream.insert(
        reqwest::header::TRANSFER_ENCODING,
        reqwest::header::HeaderValue::from_static("chunked"),
    );

    let out = forward_response_headers(&upstream, true);
    assert_eq!(out.get(CONTENT_TYPE).unwrap(), "text/event-stream");
    assert!(out.get("content-length").is_none());
    assert!(out.get("connection").is_none());
    assert!(out.get("transfer-encoding").is_none());

    let kept = forward_response_headers(&upstream, false);
    assert_eq!(kept.get("content-length").unwrap(), "99");
}

#[test]
fn json_body_is_scrubbed_in_redact_mode_and_blocked_in_block_mode() {
    let scrubber = default_scrubber();
    let key = fake_aws_key();
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    let body = Bytes::from(format!(r#"{{"msg":"key={key}"}}"#));

    match inspect_and_scrub(&scrubber, &headers, body.clone(), ProxyMode::Redact, None) {
        ScrubOutcome::Scrubbed { bytes, counts, .. } => {
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.contains(&key));
            assert!(text.contains("[REDACTED:aws_access_key"));
            assert_eq!(counts.get("aws_access_key"), Some(&1));
        }
        _ => panic!("expected Scrubbed outcome"),
    }

    match inspect_and_scrub(&scrubber, &headers, body, ProxyMode::Block, None) {
        ScrubOutcome::Blocked(counts) => assert_eq!(counts.get("aws_access_key"), Some(&1)),
        _ => panic!("expected Blocked outcome"),
    }
}

#[test]
fn json_and_text_bodies_are_tokenized_and_reversible() {
    let scrubber = default_scrubber();
    let vault = TokenVault::new();
    let key = fake_aws_key();
    let mut json_headers = HeaderMap::new();
    json_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let body = Bytes::from(format!(r#"{{"msg":"key={key}"}}"#));

    let ScrubOutcome::Scrubbed { bytes, counts, .. } = inspect_and_scrub(
        &scrubber,
        &json_headers,
        body,
        ProxyMode::Tokenize,
        Some(&vault),
    ) else {
        panic!("expected Scrubbed outcome");
    };
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(text, r#"{"msg":"key=__REDACTED_AWS_ACCESS_KEY_1__"}"#);
    assert_eq!(counts.get("aws_access_key"), Some(&1));
    assert_eq!(
        vault.rehydrate_text(&text),
        format!(r#"{{"msg":"key={key}"}}"#)
    );

    let mut text_headers = HeaderMap::new();
    text_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let raw = Bytes::from(format!("again {key}"));
    let ScrubOutcome::Scrubbed { bytes, counts, .. } = inspect_and_scrub(
        &scrubber,
        &text_headers,
        raw,
        ProxyMode::Tokenize,
        Some(&vault),
    ) else {
        panic!("expected Scrubbed outcome");
    };
    assert_eq!(
        String::from_utf8(bytes.to_vec()).unwrap(),
        "again __REDACTED_AWS_ACCESS_KEY_1__"
    );
    assert_eq!(counts.get("aws_access_key"), Some(&1));
}

#[test]
fn gzip_json_body_is_decoded_and_scrubbed() {
    let scrubber = default_scrubber();
    let key = fake_aws_key();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let compressed = gzip_bytes(format!(r#"{{"msg":"{key}"}}"#).as_bytes());

    match inspect_and_scrub(&scrubber, &headers, compressed, ProxyMode::Redact, None) {
        ScrubOutcome::Scrubbed {
            bytes,
            strip_content_encoding,
            ..
        } => {
            assert!(strip_content_encoding);
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.contains(&key));
            assert!(text.contains("[REDACTED:aws_access_key"));
        }
        _ => panic!("expected Scrubbed outcome"),
    }
}

#[test]
fn text_body_is_scrubbed_and_empty_body_passes_through() {
    let scrubber = default_scrubber();
    let empty_headers = HeaderMap::new();
    match inspect_and_scrub(
        &scrubber,
        &empty_headers,
        Bytes::new(),
        ProxyMode::Redact,
        None,
    ) {
        ScrubOutcome::PassThrough { bytes, .. } => assert!(bytes.is_empty()),
        _ => panic!("expected PassThrough for empty body"),
    }

    let key = fake_aws_key();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    match inspect_and_scrub(
        &scrubber,
        &headers,
        Bytes::from(format!("secret {key}")),
        ProxyMode::Redact,
        None,
    ) {
        ScrubOutcome::Scrubbed { bytes, counts, .. } => {
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.contains(&key));
            assert_eq!(counts.get("aws_access_key"), Some(&1));
        }
        _ => panic!("expected Scrubbed outcome"),
    }
}

#[test]
fn malformed_json_and_bad_gzip_fail_closed() {
    let scrubber = default_scrubber();
    let mut json_headers = HeaderMap::new();
    json_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    assert!(matches!(
        inspect_and_scrub(
            &scrubber,
            &json_headers,
            Bytes::from_static(b"{not-json"),
            ProxyMode::Redact,
            None,
        ),
        ScrubOutcome::Rejected(StatusCode::BAD_REQUEST, _)
    ));

    let mut bad_gz_headers = json_headers;
    bad_gz_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert!(matches!(
        inspect_and_scrub(
            &scrubber,
            &bad_gz_headers,
            Bytes::from_static(b"not-gzip"),
            ProxyMode::Redact,
            None,
        ),
        ScrubOutcome::Rejected(StatusCode::BAD_REQUEST, _)
    ));
}

#[test]
fn unsupported_encoding_and_binary_type_fail_closed() {
    let scrubber = default_scrubber();
    let mut br_headers = HeaderMap::new();
    br_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    br_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
    assert!(matches!(
        inspect_and_scrub(
            &scrubber,
            &br_headers,
            Bytes::from_static(b"compressed"),
            ProxyMode::Redact,
            None,
        ),
        ScrubOutcome::Rejected(StatusCode::UNSUPPORTED_MEDIA_TYPE, _)
    ));

    let mut bin_headers = HeaderMap::new();
    bin_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    assert!(matches!(
        inspect_and_scrub(
            &scrubber,
            &bin_headers,
            Bytes::from_static(b"\x00\x01\x02"),
            ProxyMode::Redact,
            None,
        ),
        ScrubOutcome::Rejected(StatusCode::UNSUPPORTED_MEDIA_TYPE, _)
    ));
}
