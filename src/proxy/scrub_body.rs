//! Decompression, fail-closed media-type handling, and body scrubbing.

use std::collections::BTreeMap;
use std::io::Read;
use std::panic::{self, AssertUnwindSafe};

use bytes::Bytes;
use flate2::read::GzDecoder;
use hyper::header::{CONTENT_ENCODING, CONTENT_TYPE};
use hyper::{HeaderMap, StatusCode};
use serde_json::Value;

use redacted_core::scrub::Scrubber;

use super::ProxyMode;
use super::vault::TokenVault;
use crate::hook;

pub(super) const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

pub(super) enum ScrubOutcome {
    PassThrough {
        bytes: Bytes,
        strip_content_encoding: bool,
    },
    Scrubbed {
        bytes: Bytes,
        counts: BTreeMap<String, usize>,
        strip_content_encoding: bool,
    },
    Blocked(BTreeMap<String, usize>),
    Rejected(StatusCode, String),
}

/// Decodes and scrubs an outgoing request body, failing closed on any unknown
/// encoding, unsupported media type, malformed payload, or scrubber panic.
pub(super) fn inspect_and_scrub(
    scrubber: &Scrubber,
    headers: &HeaderMap,
    body: Bytes,
    mode: ProxyMode,
    vault: Option<&TokenVault>,
) -> ScrubOutcome {
    if body.is_empty() {
        return ScrubOutcome::PassThrough {
            bytes: body,
            strip_content_encoding: false,
        };
    }
    let (decoded, strip_encoding) = match decode_body(headers, body) {
        Ok(result) => result,
        Err((status, msg)) => return ScrubOutcome::Rejected(status, msg),
    };
    let Some(mime) = media_type(headers) else {
        return ScrubOutcome::Rejected(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "missing Content-Type for non-empty request body".to_string(),
        );
    };
    if is_json_mime(&mime) {
        return scrub_json_body(scrubber, decoded, mode, vault, strip_encoding);
    }
    if is_text_mime(&mime) {
        return scrub_text_body(scrubber, decoded, mode, vault, strip_encoding);
    }
    ScrubOutcome::Rejected(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        format!("unsupported Content-Type for scrubbing: {mime}"),
    )
}

fn decode_body(headers: &HeaderMap, body: Bytes) -> Result<(Bytes, bool), (StatusCode, String)> {
    let encoding = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    match encoding.as_deref() {
        None | Some("") | Some("identity") => Ok((body, false)),
        Some("gzip") => Ok((decompress_gzip(&body)?, true)),
        Some(other) => Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("unsupported Content-Encoding: {other}"),
        )),
    }
}

fn decompress_gzip(body: &[u8]) -> Result<Bytes, (StatusCode, String)> {
    let mut decoder = GzDecoder::new(body).take((MAX_BODY_BYTES + 1) as u64);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid gzip body: {e}")))?;
    if out.len() > MAX_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "decompressed request body exceeds limit".to_string(),
        ));
    }
    Ok(Bytes::from(out))
}

fn media_type(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let mime = raw.split(';').next()?.trim().to_ascii_lowercase();
    (!mime.is_empty()).then_some(mime)
}

fn is_json_mime(mime: &str) -> bool {
    mime == "application/json" || mime.ends_with("+json")
}

fn is_text_mime(mime: &str) -> bool {
    mime.starts_with("text/") || mime == "application/x-www-form-urlencoded"
}

fn scrub_json_body(
    scrubber: &Scrubber,
    bytes: Bytes,
    mode: ProxyMode,
    vault: Option<&TokenVault>,
    strip_encoding: bool,
) -> ScrubOutcome {
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(e) => {
            return ScrubOutcome::Rejected(
                StatusCode::BAD_REQUEST,
                format!("malformed JSON request body: {e}"),
            );
        }
    };
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        process_json(&value, scrubber, mode, vault)
    }));
    let Ok(Ok((rewritten, counts))) = result else {
        return match result {
            Ok(Err((status, msg))) => ScrubOutcome::Rejected(status, msg),
            _ => ScrubOutcome::Rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                "scrubber panicked while inspecting JSON body".to_string(),
            ),
        };
    };
    finalize_json_outcome(bytes, rewritten, counts, mode, strip_encoding)
}

fn process_json(
    value: &Value,
    scrubber: &Scrubber,
    mode: ProxyMode,
    vault: Option<&TokenVault>,
) -> Result<(Value, BTreeMap<String, usize>), (StatusCode, String)> {
    if mode != ProxyMode::Tokenize {
        return Ok(hook::scrub_json_with_counts(value, &|text| {
            scrubber.scrub(text)
        }));
    }
    let Some(vault) = vault else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "tokenize mode requires a session vault".to_string(),
        ));
    };
    let mut counts = BTreeMap::new();
    let rewritten = tokenize_json(value, scrubber, vault, &mut counts);
    Ok((rewritten, counts))
}

fn finalize_json_outcome(
    original: Bytes,
    rewritten: Value,
    counts: BTreeMap<String, usize>,
    mode: ProxyMode,
    strip_encoding: bool,
) -> ScrubOutcome {
    if counts.is_empty() {
        return ScrubOutcome::PassThrough {
            bytes: original,
            strip_content_encoding: strip_encoding,
        };
    }
    if mode == ProxyMode::Block {
        return ScrubOutcome::Blocked(counts);
    }
    match serde_json::to_vec(&rewritten) {
        Ok(out) => ScrubOutcome::Scrubbed {
            bytes: Bytes::from(out),
            counts,
            strip_content_encoding: strip_encoding,
        },
        Err(e) => ScrubOutcome::Rejected(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to encode scrubbed JSON: {e}"),
        ),
    }
}

fn tokenize_json(
    value: &Value,
    scrubber: &Scrubber,
    vault: &TokenVault,
    counts: &mut BTreeMap<String, usize>,
) -> Value {
    match value {
        Value::String(text) => Value::String(tokenize_one(text, scrubber, vault, counts)),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, child)| {
                    (
                        tokenize_one(key, scrubber, vault, counts),
                        tokenize_json(child, scrubber, vault, counts),
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| tokenize_json(item, scrubber, vault, counts))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn tokenize_one(
    text: &str,
    scrubber: &Scrubber,
    vault: &TokenVault,
    counts: &mut BTreeMap<String, usize>,
) -> String {
    let findings = scrubber.find(text);
    if findings.is_empty() {
        return text.to_string();
    }
    let (tokenized, hits) = vault.tokenize_text(text, &findings);
    for (name, count) in hits {
        *counts.entry(name).or_insert(0) += count;
    }
    tokenized
}

fn scrub_text_body(
    scrubber: &Scrubber,
    bytes: Bytes,
    mode: ProxyMode,
    vault: Option<&TokenVault>,
    strip_encoding: bool,
) -> ScrubOutcome {
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return ScrubOutcome::Rejected(
            StatusCode::BAD_REQUEST,
            "request body is not valid UTF-8".to_string(),
        );
    };
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        process_text(text, scrubber, mode, vault)
    }));
    let Ok(Ok((rewritten, counts))) = result else {
        return match result {
            Ok(Err((status, msg))) => ScrubOutcome::Rejected(status, msg),
            _ => ScrubOutcome::Rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                "scrubber panicked while inspecting text body".to_string(),
            ),
        };
    };
    if counts.is_empty() {
        return ScrubOutcome::PassThrough {
            bytes,
            strip_content_encoding: strip_encoding,
        };
    }
    if mode == ProxyMode::Block {
        return ScrubOutcome::Blocked(counts);
    }
    ScrubOutcome::Scrubbed {
        bytes: Bytes::from(rewritten),
        counts,
        strip_content_encoding: strip_encoding,
    }
}

fn process_text(
    text: &str,
    scrubber: &Scrubber,
    mode: ProxyMode,
    vault: Option<&TokenVault>,
) -> Result<(String, BTreeMap<String, usize>), (StatusCode, String)> {
    if mode != ProxyMode::Tokenize {
        let result = scrubber.scrub(text);
        return Ok((result.text, result.counts_by_pattern));
    }
    let Some(vault) = vault else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "tokenize mode requires a session vault".to_string(),
        ));
    };
    let findings = scrubber.find(text);
    if findings.is_empty() {
        return Ok((text.to_string(), BTreeMap::new()));
    }
    Ok(vault.tokenize_text(text, &findings))
}
