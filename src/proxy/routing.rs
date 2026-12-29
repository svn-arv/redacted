//! Provider route resolution and upstream origin validation for `redacted proxy`.

use hyper::StatusCode;
use hyper::Uri;
use reqwest::Url;

const PROVIDERS: &[(&str, &str)] = &[
    ("anthropic", "https://api.anthropic.com"),
    ("openai", "https://api.openai.com"),
    ("gemini", "https://generativelanguage.googleapis.com"),
    ("openrouter", "https://openrouter.ai"),
];

pub(super) struct ResolvedUpstream {
    pub provider: String,
    pub url: String,
}

/// Validates a `--upstream` origin: must be `http://` or `https://` with no query/fragment.
pub(super) fn validate_upstream_origin(origin: &str) -> Result<String, String> {
    let parsed =
        Url::parse(origin).map_err(|e| format!("invalid --upstream URL {origin:?}: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid --upstream URL {origin:?}: scheme must be http or https"
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid --upstream URL {origin:?}: missing host"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "invalid --upstream URL {origin:?}: must not include query or fragment"
        ));
    }
    Ok(origin.trim_end_matches('/').to_string())
}

/// Maps an incoming proxy URI to its upstream provider label and full target URL.
pub(super) fn resolve_upstream(
    uri: &Uri,
    custom_upstream: Option<&str>,
) -> Result<ResolvedUpstream, (StatusCode, String)> {
    let path = uri.path();
    let (provider, base, rest_path) = match custom_upstream {
        Some(origin) => ("custom", origin, path),
        None => split_provider_path(path).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "unknown proxy route; expected /anthropic, /openai, /gemini, or /openrouter"
                    .to_string(),
            )
        })?,
    };
    if !is_safe_path(rest_path) {
        return Err((StatusCode::BAD_REQUEST, "invalid upstream path".to_string()));
    }
    let query = uri.query().map_or_else(String::new, |q| format!("?{q}"));
    Ok(ResolvedUpstream {
        provider: provider.to_string(),
        url: format!("{base}{rest_path}{query}"),
    })
}

fn split_provider_path(path: &str) -> Option<(&'static str, &'static str, &str)> {
    let stripped = path.strip_prefix('/')?;
    let (segment, rest) = match stripped.find('/') {
        Some(index) => (&stripped[..index], &stripped[index..]),
        None => (stripped, ""),
    };
    let &(provider, base) = PROVIDERS.iter().find(|(name, _)| *name == segment)?;
    Some((provider, base, rest))
}

fn is_safe_path(path: &str) -> bool {
    !path.starts_with("//") && !path.contains('\\') && !path.bytes().any(|b| b < 0x20 || b == 0x7f)
}
