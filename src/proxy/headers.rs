//! Header filtering for forwarding HTTP requests and responses through the proxy.

use hyper::HeaderMap;
use hyper::header::{HeaderName, HeaderValue};

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Copies incoming request headers for the upstream request while dropping
/// hop-by-hop headers, `host`, `content-length`, and (when requested)
/// `content-encoding` and `accept-encoding`.
pub(super) fn forward_request_headers(
    incoming: &HeaderMap,
    strip_content_encoding: bool,
    strip_accept_encoding: bool,
) -> reqwest::header::HeaderMap {
    let conn_tokens = connection_tokens(incoming);
    let mut out = reqwest::header::HeaderMap::new();
    for (name, value) in incoming {
        let lower = name.as_str().to_ascii_lowercase();
        if should_drop_request_header(
            &lower,
            &conn_tokens,
            strip_content_encoding,
            strip_accept_encoding,
        ) {
            continue;
        }
        if let (Ok(out_name), Ok(out_value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.append(out_name, out_value);
        }
    }
    out
}

/// Copies upstream response headers back to the client while dropping hop-by-hop
/// headers and (when rehydrating) `content-length`.
pub(super) fn forward_response_headers(
    upstream: &reqwest::header::HeaderMap,
    strip_content_length: bool,
) -> HeaderMap {
    let conn_tokens = upstream
        .get_all(reqwest::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let mut out = HeaderMap::new();
    for (name, value) in upstream {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower, &conn_tokens)
            || (strip_content_length && lower == "content-length")
        {
            continue;
        }
        if let (Ok(out_name), Ok(out_value)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.append(out_name, out_value);
        }
    }
    out
}

fn should_drop_request_header(
    lower_name: &str,
    conn_tokens: &[String],
    strip_content_encoding: bool,
    strip_accept_encoding: bool,
) -> bool {
    lower_name == "host"
        || lower_name == "content-length"
        || (strip_content_encoding && lower_name == "content-encoding")
        || (strip_accept_encoding && lower_name == "accept-encoding")
        || is_hop_by_hop(lower_name, conn_tokens)
}

fn is_hop_by_hop(lower_name: &str, conn_tokens: &[String]) -> bool {
    HOP_BY_HOP.contains(&lower_name) || conn_tokens.iter().any(|token| token == lower_name)
}

fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}
