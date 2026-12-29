//! Unit tests for the in-memory session token vault.

use serde_json::json;

use super::{TOKEN_PREFIX, TokenVault};
use redacted_core::scrub::Finding;

fn finding(name: &str, text: &str, needle: &str) -> Finding {
    let start = text.find(needle).unwrap();
    Finding {
        name: name.to_string(),
        start,
        end: start + needle.len(),
    }
}

#[test]
fn assigns_deterministic_tokens_per_secret_and_increments_per_value() {
    let vault = TokenVault::new();
    let text = "a=secret_one b=secret_two c=secret_one";
    let findings = vec![
        Finding {
            name: "aws_access_key".into(),
            start: 2,
            end: 12,
        },
        Finding {
            name: "aws_access_key".into(),
            start: 15,
            end: 25,
        },
        Finding {
            name: "aws_access_key".into(),
            start: 28,
            end: 38,
        },
    ];
    let (tokenized, counts) = vault.tokenize_text(text, &findings);
    assert_eq!(
        tokenized,
        "a=__REDACTED_AWS_ACCESS_KEY_1__ b=__REDACTED_AWS_ACCESS_KEY_2__ c=__REDACTED_AWS_ACCESS_KEY_1__"
    );
    assert_eq!(counts.get("aws_access_key"), Some(&3));
    assert!(!vault.is_empty());
}

#[test]
fn normalizes_pattern_names_without_embedded_double_underscores() {
    let vault = TokenVault::new();
    let text = "val=my-secret";
    let findings = vec![finding("custom--key.v1", text, "my-secret")];
    let (tokenized, _) = vault.tokenize_text(text, &findings);
    assert_eq!(tokenized, format!("val={TOKEN_PREFIX}CUSTOM_KEY_V1_1__"));
}

#[test]
fn existing_vault_token_is_not_double_tokenized_or_recounted() {
    let vault = TokenVault::new();
    let turn1 = "k=real_secret";
    let (tok1, counts1) =
        vault.tokenize_text(turn1, &[finding("custom_token", turn1, "real_secret")]);
    assert_eq!(tok1, "k=__REDACTED_CUSTOM_TOKEN_1__");
    assert_eq!(counts1.get("custom_token"), Some(&1));

    let (tok2, counts2) = vault.tokenize_text(
        &tok1,
        &[finding(
            "custom_token",
            &tok1,
            "__REDACTED_CUSTOM_TOKEN_1__",
        )],
    );
    assert_eq!(tok2, tok1);
    assert!(counts2.is_empty());
}

#[test]
fn rehydrate_text_and_json_restore_special_chars_and_keep_unknown_tokens() {
    let vault = TokenVault::new();
    let secret = "line1\"quoted\\slash\nline2";
    let (tokenized, _) = vault.tokenize_text(secret, &[finding("custom_token", secret, secret)]);

    let mixed = format!("got {tokenized} and __REDACTED_OTHER_9__");
    assert_eq!(
        vault.rehydrate_text(&mixed),
        format!("got {secret} and __REDACTED_OTHER_9__")
    );

    let payload = json!({
        "reply": mixed,
        "list": [tokenized],
        "nested": { tokenized.clone(): "value" }
    });
    let restored = vault.rehydrate_json(&payload);
    assert_eq!(
        restored["reply"],
        format!("got {secret} and __REDACTED_OTHER_9__")
    );
    assert_eq!(restored["list"][0], secret);
    assert_eq!(restored["nested"][secret], "value");
}
