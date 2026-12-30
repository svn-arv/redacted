//! In-memory bidirectional session token vault for `--mode tokenize`.
//! Secrets stay in process memory only and are discarded when the proxy exits.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use serde_json::Value;

use redacted_core::scrub::Finding;

pub(super) const TOKEN_PREFIX: &str = "__REDACTED_";
const TOKEN_SUFFIX: &str = "__";

#[derive(Default)]
struct VaultInner {
    original_to_token: HashMap<String, String>,
    token_to_original: HashMap<String, String>,
    counters: HashMap<String, usize>,
    max_token_len: usize,
}

impl VaultInner {
    fn get_or_insert(&mut self, pattern_name: &str, raw: &str) -> String {
        if let Some(existing) = self.original_to_token.get(raw) {
            return existing.clone();
        }
        let label = normalize_pattern_name(pattern_name);
        let counter = self.counters.entry(label.clone()).or_insert(0);
        *counter += 1;
        let token = format!("{TOKEN_PREFIX}{label}_{counter}{TOKEN_SUFFIX}");
        self.max_token_len = self.max_token_len.max(token.len());
        self.original_to_token
            .insert(raw.to_string(), token.clone());
        self.token_to_original
            .insert(token.clone(), raw.to_string());
        token
    }
}

pub(super) struct TokenVault {
    inner: Mutex<VaultInner>,
}

impl TokenVault {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(VaultInner::default()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.lock().token_to_original.is_empty()
    }

    pub(super) fn snapshot(&self) -> (HashMap<String, String>, usize) {
        let guard = self.lock();
        (guard.token_to_original.clone(), guard.max_token_len)
    }

    /// Replaces sorted, non-overlapping finding spans with session tokens.
    /// Existing vault tokens echoed back in later turns stay untouched.
    pub(super) fn tokenize_text(
        &self,
        text: &str,
        findings: &[Finding],
    ) -> (String, BTreeMap<String, usize>) {
        let mut inner = self.lock();
        let mut out = String::with_capacity(text.len());
        let mut counts = BTreeMap::new();
        let mut cursor = 0;
        for finding in findings {
            out.push_str(&text[cursor..finding.start]);
            let raw = &text[finding.start..finding.end];
            if inner.token_to_original.contains_key(raw) {
                out.push_str(raw);
            } else {
                let token = inner.get_or_insert(&finding.name, raw);
                out.push_str(&token);
                *counts.entry(finding.name.clone()).or_insert(0) += 1;
            }
            cursor = finding.end;
        }
        out.push_str(&text[cursor..]);
        (out, counts)
    }

    #[cfg(test)]
    pub(super) fn rehydrate_text(&self, text: &str) -> String {
        let (tokens, _) = self.snapshot();
        rehydrate_with_map(text, &tokens)
    }

    #[cfg(test)]
    pub(super) fn rehydrate_json(&self, value: &Value) -> Value {
        let (tokens, _) = self.snapshot();
        rehydrate_json_with_map(value, &tokens)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VaultInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Uppercases ASCII alphanumeric characters and collapses separator runs to `_`.
fn normalize_pattern_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_was_underscore = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            last_was_underscore = false;
        } else if !last_was_underscore && !out.is_empty() {
            out.push('_');
            last_was_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "SECRET".to_string()
    } else {
        out
    }
}

/// Single-pass replacement of known `__REDACTED_...__` tokens; unknown lookalikes stay verbatim.
pub(super) fn rehydrate_with_map(text: &str, tokens: &HashMap<String, String>) -> String {
    if tokens.is_empty() || !text.contains(TOKEN_PREFIX) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(prefix_at) = rest.find(TOKEN_PREFIX) {
        out.push_str(&rest[..prefix_at]);
        let candidate_start = &rest[prefix_at..];
        let after_prefix = &candidate_start[TOKEN_PREFIX.len()..];
        if let Some(end_rel) = after_prefix.find(TOKEN_SUFFIX) {
            let total_len = TOKEN_PREFIX.len() + end_rel + TOKEN_SUFFIX.len();
            let token = &candidate_start[..total_len];
            if let Some(original) = tokens.get(token) {
                out.push_str(original);
                rest = &candidate_start[total_len..];
                continue;
            }
        }
        out.push_str(TOKEN_PREFIX);
        rest = after_prefix;
    }
    out.push_str(rest);
    out
}

pub(super) fn rehydrate_json_with_map(value: &Value, tokens: &HashMap<String, String>) -> Value {
    match value {
        Value::String(text) => Value::String(rehydrate_with_map(text, tokens)),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, child)| {
                    (
                        rehydrate_with_map(key, tokens),
                        rehydrate_json_with_map(child, tokens),
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| rehydrate_json_with_map(item, tokens))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests;
