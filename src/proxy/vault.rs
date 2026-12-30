//! In-memory bidirectional session token vault for `--mode tokenize`.
//! Secrets stay in process memory only and are discarded when the proxy exits.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use serde_json::Value;

use redacted_core::scrub::Finding;
#[cfg(test)]
pub(super) use redacted_core::tokenize::TOKEN_PREFIX;
use redacted_core::tokenize::{TokenVault as CoreTokenVault, rehydrate_with_map};

pub(super) struct TokenVault {
    inner: Mutex<CoreTokenVault>,
}

impl TokenVault {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(CoreTokenVault::new()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    pub(super) fn snapshot(&self) -> (HashMap<String, String>, usize) {
        let guard = self.lock();
        (guard.tokens().clone(), guard.max_token_len())
    }

    /// Replaces sorted, non-overlapping finding spans with session tokens.
    /// Existing vault tokens echoed back in later turns stay untouched.
    pub(super) fn tokenize_text(
        &self,
        text: &str,
        findings: &[Finding],
    ) -> (String, BTreeMap<String, usize>) {
        self.lock().tokenize_text(text, findings)
    }

    #[cfg(test)]
    pub(super) fn rehydrate_text(&self, text: &str) -> String {
        self.lock().rehydrate(text)
    }

    #[cfg(test)]
    pub(super) fn rehydrate_json(&self, value: &Value) -> Value {
        let (tokens, _) = self.snapshot();
        rehydrate_json_with_map(value, &tokens)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CoreTokenVault> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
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
