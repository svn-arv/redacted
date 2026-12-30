//! End-to-end integration tests for `redacted proxy` and `redacted wrap`.

use std::convert::Infallible;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};

#[derive(Clone, Debug)]
struct RecordedRequest {
    uri: String,
    authorization: Option<String>,
    x_api_key: Option<String>,
    content_encoding: Option<String>,
    accept_encoding: Option<String>,
    body: String,
}

fn fake_aws_key() -> String {
    format!("AKIA{}", "Q7".repeat(8))
}

fn fake_learned_secret() -> String {
    format!("tok_{}_{}", "custom", "9x8y7z6w5v4u")
}

fn sandbox(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("redacted-proxy-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("home/.config/redacted")).unwrap();
    fs::create_dir_all(dir.join("proj")).unwrap();
    dir
}

fn write_learned_config(dir: &Path, name: &str, value: &str) {
    let entry = redacted_core::scrub::learn(name, value).unwrap();
    let yaml = format!(
        "version: 2\nlearned:\n  - name: {}\n    sha256: {}\n    len: {}\n",
        entry.name, entry.sha256, entry.byte_len
    );
    fs::write(dir.join("home/.config/redacted/config.yaml"), yaml).unwrap();
}

async fn record_mock_request(
    req: Request<Incoming>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> Response<Full<Bytes>> {
    let uri = req.uri().to_string();
    let authorization = header_str(&req, "authorization");
    let x_api_key = header_str(&req, "x-api-key");
    let content_encoding = header_str(&req, "content-encoding");
    let accept_encoding = header_str(&req, "accept-encoding");
    let bytes = req.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    recorded.lock().unwrap().push(RecordedRequest {
        uri,
        authorization,
        x_api_key,
        content_encoding,
        accept_encoding,
        body,
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
        .unwrap()
}

async fn start_mock_upstream(
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                Ok((stream, _)) = listener.accept() => {
                    let recorded = Arc::clone(&recorded);
                    let service = service_fn(move |req| {
                        let recorded = Arc::clone(&recorded);
                        async move { Ok::<_, Infallible>(record_mock_request(req, recorded).await) }
                    });
                    tokio::spawn(async move {
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

fn sse_mock_response(release: Arc<Notify>) -> Response<BoxBody<Bytes, std::io::Error>> {
    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        let _ = chunk_tx
            .send(Ok(Frame::data(Bytes::from_static(b"data: one\n\n"))))
            .await;
        release.notified().await;
        let _ = chunk_tx
            .send(Ok(Frame::data(Bytes::from_static(b"data: two\n\n"))))
            .await;
    });
    let stream = futures_util::stream::unfold(chunk_rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap()
}

async fn start_mock_sse_upstream(release_second: Arc<Notify>) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                Ok((stream, _)) = listener.accept() => {
                    let release = Arc::clone(&release_second);
                    let service = service_fn(move |_req: Request<Incoming>| {
                        let release = Arc::clone(&release);
                        async move { Ok::<_, Infallible>(sse_mock_response(release)) }
                    });
                    tokio::spawn(async move {
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

fn header_str(req: &Request<Incoming>, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

struct RunningProxy {
    child: Child,
    base_url: String,
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_proxy(dir: &Path, upstream: SocketAddr, mode: &str) -> RunningProxy {
    let mut child = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args([
            "proxy",
            "--listen",
            "127.0.0.1:0",
            "--mode",
            mode,
            "--upstream",
            &format!("http://{upstream}"),
        ])
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .env("REDACTED_STATS_FILE", dir.join("stats.jsonl"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let url = line
        .strip_prefix("[redacted proxy] listening on ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("unexpected proxy banner: {line:?}"))
        .to_string();
    // Drain stderr on a background thread so the child never blocks on a full pipe.
    std::thread::spawn(move || for _ in reader.lines() {});
    RunningProxy {
        child,
        base_url: url,
    }
}

#[tokio::test]
async fn clean_json_forwards_with_auth_headers_intact() {
    let dir = sandbox("clean");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "redact");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/messages?beta=true", proxy.base_url))
        .header("content-type", "application/json")
        .header("x-api-key", "sk-ant-header")
        .header("authorization", "Bearer header-tok")
        .body(r#"{"model":"claude","content":"hello world"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].uri, "/v1/messages?beta=true");
    assert_eq!(reqs[0].x_api_key.as_deref(), Some("sk-ant-header"));
    assert_eq!(reqs[0].authorization.as_deref(), Some("Bearer header-tok"));
    assert_eq!(
        reqs[0].body,
        r#"{"model":"claude","content":"hello world"}"#
    );
    assert!(!dir.join("stats.jsonl").exists());
    let _ = shutdown.send(());
}

#[tokio::test]
async fn redact_mode_scrubs_vendor_and_learned_secrets_and_records_stats() {
    let dir = sandbox("redact");
    let aws_key = fake_aws_key();
    let learned = fake_learned_secret();
    write_learned_config(&dir, "CUSTOM_TOKEN", &learned);

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "redact");

    let client = reqwest::Client::new();
    let payload = format!(r#"{{"prompt":"aws={aws_key} custom={learned}"}}"#);
    let resp = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(!reqs[0].body.contains(&aws_key));
    assert!(!reqs[0].body.contains(&learned));
    assert!(reqs[0].body.contains("[REDACTED:aws_access_key"));
    assert!(reqs[0].body.contains("[REDACTED:custom_token"));

    let stats = fs::read_to_string(dir.join("stats.jsonl")).unwrap();
    assert!(stats.contains(r#""tool":"proxy:custom""#));
    assert!(stats.contains(r#""aws_access_key":1"#));
    assert!(stats.contains(r#""custom_token":1"#));
    let _ = shutdown.send(());
}

#[tokio::test]
async fn block_mode_rejects_secret_without_calling_upstream() {
    let dir = sandbox("block");
    let aws_key = fake_aws_key();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "block");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .body(format!(r#"{{"prompt":"{aws_key}"}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(text.contains("aws_access_key"));
    assert!(!text.contains(&aws_key));
    assert!(recorded.lock().unwrap().is_empty());
    let _ = shutdown.send(());
}

#[tokio::test]
async fn gzip_json_body_is_scrubbed_and_forwarded_decoded() {
    let dir = sandbox("gzip");
    let aws_key = fake_aws_key();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "redact");

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(format!(r#"{{"prompt":"{aws_key}"}}"#).as_bytes())
        .unwrap();
    let gz = encoder.finish().unwrap();

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gz)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].content_encoding.is_none());
    assert!(!reqs[0].body.contains(&aws_key));
    assert!(reqs[0].body.contains("[REDACTED:aws_access_key"));
    let _ = shutdown.send(());
}

#[tokio::test]
async fn sse_response_streams_before_upstream_finishes() {
    let dir = sandbox("sse");
    let release_second = Arc::new(Notify::new());
    let (upstream_addr, shutdown) = start_mock_sse_upstream(Arc::clone(&release_second)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "redact");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .body(r#"{"stream":true}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE chunk must arrive before second is released")
        .unwrap()
        .unwrap();
    assert_eq!(first, Bytes::from_static(b"data: one\n\n"));

    release_second.notify_one();
    let second = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("second SSE chunk must arrive after notify")
        .unwrap()
        .unwrap();
    assert_eq!(second, Bytes::from_static(b"data: two\n\n"));
    let _ = shutdown.send(());
}

#[tokio::test]
async fn fail_closed_rejects_bad_json_brotli_and_binary_bodies() {
    let dir = sandbox("fail-closed");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "redact");
    let client = reqwest::Client::new();

    let bad_json = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

    let brotli = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/json")
        .header("content-encoding", "br")
        .body("compressed")
        .send()
        .await
        .unwrap();
    assert_eq!(brotli.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let binary = client
        .post(format!("{}/v1/messages", proxy.base_url))
        .header("content-type", "application/octet-stream")
        .body(vec![0u8, 1, 2, 3])
        .send()
        .await
        .unwrap();
    assert_eq!(binary.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    assert!(recorded.lock().unwrap().is_empty());
    let _ = shutdown.send(());
}

#[cfg(unix)]
#[test]
fn wrap_injects_provider_base_urls_and_propagates_exit_code() {
    let dir = sandbox("wrap");
    let out = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args([
            "wrap",
            "--",
            "sh",
            "-c",
            r#"printf "%s\n%s\n" "$ANTHROPIC_BASE_URL" "$OPENAI_BASE_URL""#,
        ])
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("http://127.0.0.1:"));
    assert!(lines[0].ends_with("/anthropic"));
    assert!(lines[1].starts_with("http://127.0.0.1:"));
    assert!(lines[1].ends_with("/openai/v1"));

    let exit_out = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args(["wrap", "--", "sh", "-c", "exit 42"])
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .output()
        .unwrap();
    assert_eq!(exit_out.status.code(), Some(42));
    assert!(exit_out.stderr.is_empty());
}

async fn echo_mock_request(
    req: Request<Incoming>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> Response<Full<Bytes>> {
    let uri = req.uri().to_string();
    let authorization = header_str(&req, "authorization");
    let x_api_key = header_str(&req, "x-api-key");
    let content_encoding = header_str(&req, "content-encoding");
    let accept_encoding = header_str(&req, "accept-encoding");
    let bytes = req.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    recorded.lock().unwrap().push(RecordedRequest {
        uri,
        authorization,
        x_api_key,
        content_encoding,
        accept_encoding,
        body: body.clone(),
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

async fn start_mock_echo_upstream(
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                Ok((stream, _)) = listener.accept() => {
                    let recorded = Arc::clone(&recorded);
                    let service = service_fn(move |req| {
                        let recorded = Arc::clone(&recorded);
                        async move { Ok::<_, Infallible>(echo_mock_request(req, recorded).await) }
                    });
                    tokio::spawn(async move {
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

async fn start_mock_split_sse_upstream(
    first_event: &'static [u8],
    second_event: &'static [u8],
    release_second: Arc<Notify>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                Ok((stream, _)) = listener.accept() => {
                    let release = Arc::clone(&release_second);
                    let service = service_fn(move |_req: Request<Incoming>| {
                        let release = Arc::clone(&release);
                        async move { Ok::<_, Infallible>(split_sse_response(first_event, second_event, release)) }
                    });
                    tokio::spawn(async move {
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

fn split_sse_response(
    first_event: &'static [u8],
    second_event: &'static [u8],
    release: Arc<Notify>,
) -> Response<BoxBody<Bytes, std::io::Error>> {
    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        let _ = chunk_tx
            .send(Ok(Frame::data(Bytes::from_static(first_event))))
            .await;
        release.notified().await;
        let _ = chunk_tx
            .send(Ok(Frame::data(Bytes::from_static(second_event))))
            .await;
    });
    let stream = futures_util::stream::unfold(chunk_rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap()
}

fn sse_delta_text(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str::<serde_json::Value>(data).ok())
        .filter_map(|v| v["delta"]["text"].as_str().map(ToOwned::to_owned))
        .collect()
}

async fn post_json(client: &reqwest::Client, base_url: &str, body: String) -> reqwest::Response {
    client
        .post(format!("{base_url}/v1/messages"))
        .header("content-type", "application/json")
        .header("accept-encoding", "gzip, br")
        .body(body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn tokenize_mode_round_trips_json_and_reuses_tokens_across_turns() {
    let dir = sandbox("tok-json");
    let aws_key = fake_aws_key();
    let learned = fake_learned_secret();
    write_learned_config(&dir, "CUSTOM_TOKEN", &learned);

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, shutdown) = start_mock_echo_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "tokenize");
    let client = reqwest::Client::new();

    let body1 = post_json(
        &client,
        &proxy.base_url,
        format!(r#"{{"prompt":"aws={aws_key} custom={learned}"}}"#),
    )
    .await
    .text()
    .await
    .unwrap();
    assert_eq!(
        body1,
        format!(r#"{{"prompt":"aws={aws_key} custom={learned}"}}"#)
    );

    let body2 = post_json(
        &client,
        &proxy.base_url,
        format!(r#"{{"prev":"__REDACTED_CUSTOM_TOKEN_1__","prompt":"aws={aws_key}"}}"#),
    )
    .await
    .text()
    .await
    .unwrap();
    assert_eq!(
        body2,
        format!(r#"{{"prev":"{learned}","prompt":"aws={aws_key}"}}"#)
    );

    assert_round_trip_requests(&recorded.lock().unwrap(), &aws_key, &learned);
    let stats = fs::read_to_string(dir.join("stats.jsonl")).unwrap();
    assert!(stats.contains(r#""tool":"proxy:custom""#));
    assert!(stats.contains(r#""aws_access_key":1"#));
    assert!(stats.contains(r#""custom_token":1"#));
    let _ = shutdown.send(());
}

fn assert_round_trip_requests(reqs: &[RecordedRequest], aws_key: &str, learned: &str) {
    assert!(reqs[0].accept_encoding.is_none());
    assert!(!reqs[0].body.contains(aws_key));
    assert!(!reqs[0].body.contains(learned));
    assert!(reqs[0].body.contains("__REDACTED_AWS_ACCESS_KEY_1__"));
    assert!(reqs[0].body.contains("__REDACTED_CUSTOM_TOKEN_1__"));
    assert!(reqs[1].body.contains("__REDACTED_CUSTOM_TOKEN_1__"));
    assert!(reqs[1].body.contains("__REDACTED_AWS_ACCESS_KEY_1__"));
    assert!(!reqs[1].body.contains("_2__"));
}

#[tokio::test]
async fn tokenize_mode_rehydrates_split_sse_chunks_live() {
    let dir = sandbox("tok-sse");
    let aws_key = fake_aws_key();
    let release = Arc::new(Notify::new());
    let first = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello __REDACTED_AWS_\"}}\n\n";
    let second = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ACCESS_KEY_1__!\"}}\n\n";
    let (upstream_addr, shutdown) =
        start_mock_split_sse_upstream(first, second, Arc::clone(&release)).await;
    let proxy = spawn_proxy(&dir, upstream_addr, "tokenize");
    let client = reqwest::Client::new();

    let resp = post_json(
        &client,
        &proxy.base_url,
        format!(r#"{{"prompt":"{aws_key}"}}"#),
    )
    .await;
    let mut stream = resp.bytes_stream();
    let chunk1 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE chunk must arrive before notify")
        .unwrap()
        .unwrap();
    assert_eq!(sse_delta_text(&chunk1), "hello ");

    release.notify_one();
    let mut all = chunk1.to_vec();
    while let Some(chunk) = stream.next().await {
        all.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(sse_delta_text(&all), format!("hello {aws_key}!"));
    let _ = shutdown.send(());
}

fn write_special_pattern_engine(dir: &Path) {
    let engine_yaml = "patterns:\n  - name: decoy_special\n    regex: 'DECOYSEC\\[[^\\]]+\\]'\n";
    fs::write(dir.join("home/.config/redacted/engine.yml"), engine_yaml).unwrap();
}

#[tokio::test]
async fn tokenize_mode_preserves_valid_json_when_restoring_quotes_and_newlines() {
    let dir = sandbox("tok-special-json");
    write_special_pattern_engine(&dir);
    let secret = "DECOYSEC[a\"b\\c\nd]";
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (echo_addr, echo_stop) = start_mock_echo_upstream(Arc::clone(&recorded)).await;
    let proxy = spawn_proxy(&dir, echo_addr, "tokenize");
    let client = reqwest::Client::new();

    let resp = post_json(
        &client,
        &proxy.base_url,
        serde_json::json!({ "prompt": secret }).to_string(),
    )
    .await;
    let restored: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(restored["prompt"], secret);
    assert!(
        recorded.lock().unwrap()[0]
            .body
            .contains("__REDACTED_DECOY_SPECIAL_1__")
    );
    let _ = echo_stop.send(());
}

#[tokio::test]
async fn tokenize_mode_preserves_valid_sse_json_when_restoring_quotes_and_newlines() {
    let dir = sandbox("tok-special-sse");
    write_special_pattern_engine(&dir);
    let secret = "DECOYSEC[a\"b\\c\nd]";
    let release = Arc::new(Notify::new());
    let first = b"data: {\"delta\":{\"text\":\"__REDACTED_DECOY_\"}}\n\n";
    let second = b"data: {\"delta\":{\"text\":\"SPECIAL_1__\"}}\n\n";
    let (sse_addr, sse_stop) =
        start_mock_split_sse_upstream(first, second, Arc::clone(&release)).await;
    let proxy = spawn_proxy(&dir, sse_addr, "tokenize");
    let client = reqwest::Client::new();

    let sse_resp = post_json(
        &client,
        &proxy.base_url,
        serde_json::json!({ "prompt": secret }).to_string(),
    )
    .await;
    release.notify_one();
    let sse_body = sse_resp.bytes().await.unwrap();
    assert_eq!(sse_delta_text(&sse_body), secret);
    let _ = sse_stop.send(());
}
