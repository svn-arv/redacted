//! Unit tests for streaming text and SSE rehydration.

use std::collections::HashMap;

use serde_json::Value;

use super::{SseRehydrator, StreamRehydrator};

fn sample_map() -> (HashMap<String, String>, usize) {
    let mut map = HashMap::new();
    let tok1 = "__REDACTED_AWS_ACCESS_KEY_1__".to_string();
    let tok2 = "__REDACTED_CUSTOM_SECRET_1__".to_string();
    let max_len = tok1.len().max(tok2.len());
    map.insert(tok1, "AKIA_FAKE_KEY".to_string());
    map.insert(tok2, "has \"quotes\"\nand\\slash".to_string());
    (map, max_len)
}

#[test]
fn stream_rehydrator_handles_single_and_split_chunks() {
    let (map, max_len) = sample_map();
    let mut r = StreamRehydrator::new(map.clone(), max_len);
    assert_eq!(
        format!(
            "{}{}",
            r.push("ok __REDACTED_AWS_ACCESS_KEY_1__!"),
            r.flush()
        ),
        "ok AKIA_FAKE_KEY!"
    );

    let mut split = StreamRehydrator::new(map, max_len);
    let mut out = String::new();
    out.push_str(&split.push("halo 🔑 __RED"));
    assert_eq!(out, "halo 🔑 ");
    out.push_str(&split.push("ACTED_AWS_"));
    assert_eq!(out, "halo 🔑 ");
    out.push_str(&split.push("ACCESS_KEY_1__ é"));
    out.push_str(&split.flush());
    assert_eq!(out, "halo 🔑 AKIA_FAKE_KEY é");
}

#[test]
fn stream_rehydrator_flushes_false_alarm_prefix_and_keeps_unknown_token() {
    let (map, max_len) = sample_map();
    let mut r = StreamRehydrator::new(map, max_len);
    let mut out = r.push("prefix __RED");
    assert_eq!(out, "prefix ");
    out.push_str(&r.flush());
    assert_eq!(out, "prefix __RED");

    let mut out2 = r.push("unknown __REDACTED_OTHER_9__ done");
    out2.push_str(&r.flush());
    assert_eq!(out2, "unknown __REDACTED_OTHER_9__ done");
}

fn parse_sse_deltas(bytes: &[u8]) -> Vec<Value> {
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    text.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|payload| *payload != "[DONE]")
        .map(|payload| serde_json::from_str::<Value>(payload).unwrap())
        .collect()
}

#[test]
fn sse_rehydrator_restores_split_anthropic_delta_with_valid_json_escaping() {
    let (map, max_len) = sample_map();
    let mut sse = SseRehydrator::new(map, max_len);

    let part1 = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"val: __REDACTED_CUSTOM_\"}}\n\n",
    );
    let part2 = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"SECRET_1__!\"}}\n\n",
    );

    let mut out = sse.push_bytes(part1.as_bytes());
    let first_text: String = parse_sse_deltas(&out)
        .iter()
        .filter_map(|v| v["delta"]["text"].as_str())
        .collect();
    assert_eq!(first_text, "val: ");

    out.extend_from_slice(&sse.push_bytes(part2.as_bytes()));
    out.extend_from_slice(&sse.finish());
    let combined: String = parse_sse_deltas(&out)
        .iter()
        .filter_map(|v| v["delta"]["text"].as_str())
        .collect();
    assert_eq!(combined, "val: has \"quotes\"\nand\\slash!");
}

#[test]
fn sse_rehydrator_supports_openai_and_gemini_deltas() {
    let (map, max_len) = sample_map();
    let mut openai = SseRehydrator::new(map.clone(), max_len);
    let mut out = openai
        .push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"__REDACTED_AWS_\"}}]}\n\n");
    out.extend_from_slice(
        &openai
            .push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"ACCESS_KEY_1__\"}}]}\n\n"),
    );
    out.extend_from_slice(&openai.push_bytes(b"data: [DONE]\n\n"));
    out.extend_from_slice(&openai.finish());
    let text: String = parse_sse_deltas(&out)
        .iter()
        .filter_map(|v| v["choices"][0]["delta"]["content"].as_str())
        .collect();
    assert_eq!(text, "AKIA_FAKE_KEY");
    assert!(String::from_utf8_lossy(&out).contains("data: [DONE]\n"));

    let mut gemini = SseRehydrator::new(map, max_len);
    let mut g_out = gemini.push_bytes(
        b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"k=__REDACTED_AWS_ACCESS_KEY_1__\"}]}}]}\n\n",
    );
    g_out.extend_from_slice(&gemini.finish());
    let g_text: String = parse_sse_deltas(&g_out)
        .iter()
        .filter_map(|v| v["candidates"][0]["content"]["parts"][0]["text"].as_str())
        .collect();
    assert_eq!(g_text, "k=AKIA_FAKE_KEY");
}

#[test]
fn sse_rehydrator_flushes_pending_prefix_before_block_stop_and_handles_plain_data() {
    let (map, max_len) = sample_map();
    let mut sse = SseRehydrator::new(map.clone(), max_len);
    let mut out = sse.push_bytes(
        concat!(
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"end __RED\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(&sse.finish());
    let deltas = parse_sse_deltas(&out);
    let combined: String = deltas
        .iter()
        .filter_map(|v| v["delta"]["text"].as_str())
        .collect();
    assert_eq!(combined, "end __RED");
    let raw = String::from_utf8(out).unwrap();
    let delta_pos = raw.find("__RED").unwrap();
    let stop_pos = raw.find("content_block_stop").unwrap();
    assert!(
        delta_pos < stop_pos,
        "pending delta must flush before block stop"
    );

    let mut plain = SseRehydrator::new(map, max_len);
    let mut p_out = plain.push_bytes(b"data: __REDACTED_AWS_ACCESS_KEY_1__\n\n");
    p_out.extend_from_slice(&plain.finish());
    assert!(
        String::from_utf8(p_out)
            .unwrap()
            .contains("data: AKIA_FAKE_KEY\n")
    );
}
