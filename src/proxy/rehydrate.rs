//! Streaming text, JSON, and SSE response rehydration for `--mode tokenize`.

use std::collections::HashMap;
use std::io;

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::Frame;
use hyper::{Response, StatusCode};
use serde_json::Value;

use super::scrub_body::MAX_BODY_BYTES;
use super::vault::{TOKEN_PREFIX, TokenVault, rehydrate_json_with_map, rehydrate_with_map};
use super::{ProxyBody, build_streaming_response, headers, json_error};

pub(super) struct StreamRehydrator {
    tokens: HashMap<String, String>,
    max_token_len: usize,
    pending: String,
}

impl StreamRehydrator {
    pub(super) fn new(tokens: HashMap<String, String>, max_token_len: usize) -> Self {
        Self {
            tokens,
            max_token_len,
            pending: String::new(),
        }
    }

    pub(super) fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let replaced = rehydrate_with_map(&self.pending, &self.tokens);
        let emit_until = safe_emit_len(&replaced, self.max_token_len);
        let emitted = replaced[..emit_until].to_string();
        self.pending = replaced[emit_until..].to_string();
        emitted
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(super) fn flush(&mut self) -> String {
        let remaining = std::mem::take(&mut self.pending);
        rehydrate_with_map(&remaining, &self.tokens)
    }
}

/// Returns the byte index up to which `text` cannot contain a split vault token.
fn safe_emit_len(text: &str, max_token_len: usize) -> usize {
    if max_token_len == 0 || text.is_empty() {
        return text.len();
    }
    let mut window_start = text.len().saturating_sub(max_token_len);
    while !text.is_char_boundary(window_start) {
        window_start += 1;
    }
    for (rel, _) in text[window_start..].match_indices(TOKEN_PREFIX) {
        let pos = window_start + rel;
        if is_partial_token(&text[pos..], max_token_len) {
            return pos;
        }
    }
    trailing_prefix_start(text)
}

fn is_partial_token(slice: &str, max_token_len: usize) -> bool {
    if slice.len() >= max_token_len {
        return false;
    }
    let after = &slice[TOKEN_PREFIX.len()..];
    if after.ends_with("__") {
        return false;
    }
    after
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn trailing_prefix_start(text: &str) -> usize {
    let bytes = text.as_bytes();
    let max_prefix = (TOKEN_PREFIX.len() - 1).min(bytes.len());
    for len in (1..=max_prefix).rev() {
        if bytes.ends_with(&TOKEN_PREFIX.as_bytes()[..len]) {
            return text.len() - len;
        }
    }
    text.len()
}

pub(super) struct SseRehydrator {
    inner: StreamRehydrator,
    line_buf: Vec<u8>,
    last_delta_template: Option<Value>,
}

impl SseRehydrator {
    pub(super) fn new(tokens: HashMap<String, String>, max_token_len: usize) -> Self {
        Self {
            inner: StreamRehydrator::new(tokens, max_token_len),
            line_buf: Vec::new(),
            last_delta_template: None,
        }
    }

    pub(super) fn push_bytes(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.line_buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(newline_at) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.line_buf.drain(..=newline_at).collect();
            self.process_line(&line, &mut out);
        }
        out
    }

    pub(super) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let remaining = std::mem::take(&mut self.line_buf);
            self.process_line(&remaining, &mut out);
        }
        self.flush_pending_event(&mut out, "\n");
        out
    }

    fn process_line(&mut self, raw_line: &[u8], out: &mut Vec<u8>) {
        let (body, ending) = split_line_ending(raw_line);
        let Ok(line) = std::str::from_utf8(body) else {
            out.extend_from_slice(raw_line);
            return;
        };
        if let Some(event_name) = line.strip_prefix("event:") {
            if event_name.trim() != "content_block_delta" {
                self.flush_pending_event(out, ending);
            }
            out.extend_from_slice(raw_line);
            return;
        }
        let Some((prefix, payload)) = split_data_line(line) else {
            out.extend_from_slice(raw_line);
            return;
        };
        if payload == "[DONE]" {
            self.flush_pending_event(out, ending);
            out.extend_from_slice(raw_line);
            return;
        }
        if let Ok(value) = serde_json::from_str::<Value>(payload) {
            self.process_json_data(prefix, value, ending, out);
            return;
        }
        let emitted = self.inner.push(payload);
        write_sse_line(out, prefix, &emitted, ending);
    }

    fn process_json_data(
        &mut self,
        prefix: &str,
        mut value: Value,
        ending: &str,
        out: &mut Vec<u8>,
    ) {
        if let Some(delta_text) = text_delta_mut(&mut value) {
            let emitted = self.inner.push(delta_text);
            *delta_text = emitted;
            let mut template = value.clone();
            if let Some(slot) = text_delta_mut(&mut template) {
                slot.clear();
            }
            self.last_delta_template = Some(template);
            if let Ok(encoded) = serde_json::to_string(&value) {
                write_sse_line(out, prefix, &encoded, ending);
            }
            return;
        }
        self.flush_pending_event(out, ending);
        let restored = rehydrate_json_with_map(&value, &self.inner.tokens);
        if let Ok(encoded) = serde_json::to_string(&restored) {
            write_sse_line(out, prefix, &encoded, ending);
        }
    }

    fn flush_pending_event(&mut self, out: &mut Vec<u8>, ending: &str) {
        if !self.inner.has_pending() {
            return;
        }
        let flushed = self.inner.flush();
        if flushed.is_empty() {
            return;
        }
        if let Some(mut template) = self.last_delta_template.clone() {
            if let Some(slot) = text_delta_mut(&mut template) {
                *slot = flushed;
            }
            if let Ok(encoded) = serde_json::to_string(&template) {
                write_sse_line(out, "data: ", &encoded, ending);
                out.extend_from_slice(ending.as_bytes());
            }
            return;
        }
        write_sse_line(out, "data: ", &flushed, ending);
        out.extend_from_slice(ending.as_bytes());
    }
}

fn split_line_ending(raw_line: &[u8]) -> (&[u8], &str) {
    if let Some(body) = raw_line.strip_suffix(b"\r\n") {
        (body, "\r\n")
    } else if let Some(body) = raw_line.strip_suffix(b"\n") {
        (body, "\n")
    } else {
        (raw_line, "")
    }
}

fn split_data_line(line: &str) -> Option<(&str, &str)> {
    if let Some(payload) = line.strip_prefix("data: ") {
        Some(("data: ", payload))
    } else {
        line.strip_prefix("data:").map(|payload| ("data:", payload))
    }
}

fn write_sse_line(out: &mut Vec<u8>, prefix: &str, payload: &str, ending: &str) {
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload.as_bytes());
    out.extend_from_slice(ending.as_bytes());
}

/// Locates the plain-text delta field for Anthropic, OpenAI Chat/Responses, and Gemini SSE.
/// Tool-call `partial_json` and `function.arguments` fragments are intentionally excluded.
fn text_delta_mut(value: &mut Value) -> Option<&mut String> {
    if value.pointer("/delta/text").is_some_and(Value::is_string) {
        return value.pointer_mut("/delta/text").and_then(value_string_mut);
    }
    if value
        .pointer("/choices/0/delta/content")
        .is_some_and(Value::is_string)
    {
        return value
            .pointer_mut("/choices/0/delta/content")
            .and_then(value_string_mut);
    }
    if value.pointer("/delta").is_some_and(Value::is_string) {
        return value.pointer_mut("/delta").and_then(value_string_mut);
    }
    if value
        .pointer("/candidates/0/content/parts/0/text")
        .is_some_and(Value::is_string)
    {
        return value
            .pointer_mut("/candidates/0/content/parts/0/text")
            .and_then(value_string_mut);
    }
    None
}

fn value_string_mut(value: &mut Value) -> Option<&mut String> {
    match value {
        Value::String(text) => Some(text),
        _ => None,
    }
}

/// Rehydrates an upstream HTTP response in `--mode tokenize`.
/// Compressed responses pass through untouched with a stderr warning.
pub(super) async fn rehydrate_response(
    upstream_resp: reqwest::Response,
    vault: &TokenVault,
) -> Response<ProxyBody> {
    if let Some(encoding) = unsupported_response_encoding(upstream_resp.headers()) {
        eprintln!(
            "[redacted proxy] warning: cannot rehydrate compressed response (Content-Encoding: {encoding})"
        );
        return build_streaming_response(upstream_resp);
    }
    let Some(mime) = response_media_type(upstream_resp.headers()) else {
        return build_streaming_response(upstream_resp);
    };
    let (tokens, max_token_len) = vault.snapshot();
    if mime == "text/event-stream" {
        return rehydrate_sse_response(upstream_resp, tokens, max_token_len);
    }
    if mime == "application/json" || mime.ends_with("+json") {
        return rehydrate_json_response(upstream_resp, &tokens).await;
    }
    if mime.starts_with("text/") {
        return rehydrate_text_response(upstream_resp, tokens, max_token_len);
    }
    build_streaming_response(upstream_resp)
}

fn unsupported_response_encoding(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let raw = headers
        .get(reqwest::header::CONTENT_ENCODING)?
        .to_str()
        .ok()?;
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "identity" {
        None
    } else {
        Some(trimmed)
    }
}

fn response_media_type(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let raw = headers.get(reqwest::header::CONTENT_TYPE)?.to_str().ok()?;
    let mime = raw.split(';').next()?.trim().to_ascii_lowercase();
    (!mime.is_empty()).then_some(mime)
}

fn rehydrate_sse_response(
    upstream_resp: reqwest::Response,
    tokens: HashMap<String, String>,
    max_token_len: usize,
) -> Response<ProxyBody> {
    let status = upstream_resp.status();
    let resp_headers = headers::forward_response_headers(upstream_resp.headers(), true);
    let state = (
        upstream_resp.bytes_stream(),
        SseRehydrator::new(tokens, max_token_len),
        false,
    );
    let stream = futures_util::stream::unfold(state, next_sse_frame);
    let mut response = Response::new(BodyExt::boxed(StreamBody::new(stream)));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    response
}

type SseStreamState<S> = (S, SseRehydrator, bool);

async fn next_sse_frame<S>(
    (mut inner_stream, mut rehydrator, done): SseStreamState<S>,
) -> Option<(Result<Frame<Bytes>, io::Error>, SseStreamState<S>)>
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    if done {
        return None;
    }
    loop {
        match inner_stream.next().await {
            Some(Ok(chunk)) => {
                let out = rehydrator.push_bytes(&chunk);
                if !out.is_empty() {
                    return Some((
                        Ok(Frame::data(Bytes::from(out))),
                        (inner_stream, rehydrator, false),
                    ));
                }
            }
            Some(Err(e)) => {
                return Some((Err(io::Error::other(e)), (inner_stream, rehydrator, true)));
            }
            None => {
                let tail = rehydrator.finish();
                if tail.is_empty() {
                    return None;
                }
                return Some((
                    Ok(Frame::data(Bytes::from(tail))),
                    (inner_stream, rehydrator, true),
                ));
            }
        }
    }
}

async fn rehydrate_json_response(
    upstream_resp: reqwest::Response,
    tokens: &HashMap<String, String>,
) -> Response<ProxyBody> {
    let status = upstream_resp.status();
    let resp_headers = headers::forward_response_headers(upstream_resp.headers(), true);
    let body_stream = upstream_resp
        .bytes_stream()
        .map(|chunk| chunk.map(Frame::data).map_err(io::Error::other));
    let limited = Limited::new(StreamBody::new(body_stream), MAX_BODY_BYTES);
    let bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "upstream JSON response exceeded limit or failed to read",
            );
        }
    };
    let out_bytes = match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => serde_json::to_vec(&rehydrate_json_with_map(&value, tokens))
            .map(Bytes::from)
            .unwrap_or(bytes),
        Err(_) => bytes,
    };
    let mut response = Response::new(BodyExt::boxed(
        Full::new(out_bytes).map_err(|never| match never {}),
    ));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    response
}

fn rehydrate_text_response(
    upstream_resp: reqwest::Response,
    tokens: HashMap<String, String>,
    max_token_len: usize,
) -> Response<ProxyBody> {
    let status = upstream_resp.status();
    let resp_headers = headers::forward_response_headers(upstream_resp.headers(), true);
    let state = (
        upstream_resp.bytes_stream(),
        StreamRehydrator::new(tokens, max_token_len),
        Vec::<u8>::new(),
        false,
    );
    let stream = futures_util::stream::unfold(state, next_text_frame);
    let mut response = Response::new(BodyExt::boxed(StreamBody::new(stream)));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    response
}

type TextStreamState<S> = (S, StreamRehydrator, Vec<u8>, bool);

async fn next_text_frame<S>(
    (mut inner_stream, mut rehydrator, mut utf8_tail, done): TextStreamState<S>,
) -> Option<(Result<Frame<Bytes>, io::Error>, TextStreamState<S>)>
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    if done {
        return None;
    }
    loop {
        match inner_stream.next().await {
            Some(Ok(chunk)) => {
                let emitted = push_utf8_chunk(&mut utf8_tail, &chunk, &mut rehydrator);
                if !emitted.is_empty() {
                    return Some((
                        Ok(Frame::data(Bytes::from(emitted))),
                        (inner_stream, rehydrator, utf8_tail, false),
                    ));
                }
            }
            Some(Err(e)) => {
                return Some((
                    Err(io::Error::other(e)),
                    (inner_stream, rehydrator, utf8_tail, true),
                ));
            }
            None => {
                let mut tail = String::from_utf8_lossy(&utf8_tail).into_owned();
                utf8_tail.clear();
                let mut out = rehydrator.push(&tail);
                tail.clear();
                out.push_str(&rehydrator.flush());
                if out.is_empty() {
                    return None;
                }
                return Some((
                    Ok(Frame::data(Bytes::from(out))),
                    (inner_stream, rehydrator, utf8_tail, true),
                ));
            }
        }
    }
}

fn push_utf8_chunk(
    utf8_tail: &mut Vec<u8>,
    chunk: &[u8],
    rehydrator: &mut StreamRehydrator,
) -> String {
    utf8_tail.extend_from_slice(chunk);
    match std::str::from_utf8(utf8_tail) {
        Ok(valid) => {
            let out = rehydrator.push(valid);
            utf8_tail.clear();
            out
        }
        Err(err) if err.error_len().is_none() => {
            let valid_up_to = err.valid_up_to();
            let valid = std::str::from_utf8(&utf8_tail[..valid_up_to]).unwrap_or("");
            let out = rehydrator.push(valid);
            utf8_tail.drain(..valid_up_to);
            out
        }
        Err(_) => {
            let lossy = String::from_utf8_lossy(utf8_tail).into_owned();
            utf8_tail.clear();
            rehydrator.push(&lossy)
        }
    }
}

#[cfg(test)]
mod tests;
