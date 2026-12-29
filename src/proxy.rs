//! Local HTTP reverse proxy (`redacted proxy`) and command wrapper (`redacted wrap`).
//! Scrubs or blocks secrets in outgoing LLM API request bodies before bytes leave the
//! machine, while streaming upstream responses (including SSE) straight back.

mod headers;
mod rehydrate;
mod routing;
mod scrub_body;
mod vault;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, ExitCode, ExitStatus};
use std::sync::Arc;

use bytes::Bytes;
use clap::{Args, ValueEnum};
use futures_util::StreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::cli;
use crate::config;
use redacted_core::scrub::Scrubber;
use scrub_body::{MAX_BODY_BYTES, ScrubOutcome};
use vault::TokenVault;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ProxyMode {
    /// Replace matching secrets in outbound request bodies before forwarding
    Redact,
    /// Reject outbound requests that contain matching secrets with HTTP 400
    Block,
    /// Replace secrets with reversible session tokens and restore them in responses
    Tokenize,
}

#[derive(Args)]
pub struct ProxyArgs {
    /// Address and port to listen on
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub listen: String,
    /// Project directory to load .redacted.yaml and .redacted.engine.yml from
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,
    /// What to do when an outbound request contains a matching secret
    #[arg(long, value_enum, default_value_t = ProxyMode::Redact)]
    pub mode: ProxyMode,
    /// Forward all routes to a single custom upstream origin (http:// or https://)
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,
}

#[derive(Args)]
pub struct WrapArgs {
    /// Project directory to load .redacted.yaml and .redacted.engine.yml from
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,
    /// What to do when an outbound request contains a matching secret
    #[arg(long, value_enum, default_value_t = ProxyMode::Redact)]
    pub mode: ProxyMode,
    /// Forward all routes to a single custom upstream origin (http:// or https://)
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,
    /// Command and arguments to run with proxy base URLs injected
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

pub(crate) type ProxyBody = BoxBody<Bytes, io::Error>;

pub(crate) struct ProxyState {
    scrubber: Arc<Scrubber>,
    client: reqwest::Client,
    mode: ProxyMode,
    custom_upstream: Option<String>,
    vault: Arc<TokenVault>,
}

pub(crate) fn build_state(
    scrubber: Scrubber,
    mode: ProxyMode,
    custom_upstream: Option<String>,
) -> Result<Arc<ProxyState>, String> {
    let client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("proxy: build HTTP client: {e}"))?;
    Ok(Arc::new(ProxyState {
        scrubber: Arc::new(scrubber),
        client,
        mode,
        custom_upstream,
        vault: Arc::new(TokenVault::new()),
    }))
}

pub fn run_proxy(args: ProxyArgs) -> Result<(), String> {
    let custom_upstream = args.upstream.is_some();
    let state = prepare_state(args.cwd, args.mode, args.upstream)?;
    let runtime = build_runtime()?;
    runtime.block_on(async move {
        let (addr, shutdown) = bind_and_spawn(&args.listen, state).await?;
        print_banner(addr, args.mode, custom_upstream);
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown.send(());
        Ok(())
    })
}

pub fn run_wrap(args: WrapArgs) -> Result<ExitCode, String> {
    let state = prepare_state(args.cwd, args.mode, args.upstream.clone())?;
    let runtime = build_runtime()?;
    let custom_upstream = args.upstream.is_some();
    runtime.block_on(async move {
        let (addr, shutdown) = bind_and_spawn("127.0.0.1:0", state).await?;
        let status = run_wrapped_child(&args.command, addr, custom_upstream).await?;
        let _ = shutdown.send(());
        Ok(exit_code_from_status(status))
    })
}

fn prepare_state(
    cwd: Option<PathBuf>,
    mode: ProxyMode,
    upstream: Option<String>,
) -> Result<Arc<ProxyState>, String> {
    let validated_upstream = upstream
        .as_deref()
        .map(routing::validate_upstream_origin)
        .transpose()?;
    let home = config::home_dir();
    let effective_cwd = cwd.or_else(|| std::env::current_dir().ok());
    let cfg = config::load(home.as_deref(), effective_cwd.as_deref())
        .map_err(|e| format!("proxy: {e}"))?;
    let engine_cfg = config::load_engine(home.as_deref(), effective_cwd.as_deref())
        .map_err(|e| format!("proxy: {e}"))?;
    let scrubber = Scrubber::new(&cfg, &engine_cfg).map_err(|e| format!("proxy: {e}"))?;
    build_state(scrubber, mode, validated_upstream)
}

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("proxy: start runtime: {e}"))
}

pub(crate) async fn bind_and_spawn(
    listen: &str,
    state: Arc<ProxyState>,
) -> Result<(SocketAddr, oneshot::Sender<()>), String> {
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("proxy: bind {listen}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("proxy: read local addr: {e}"))?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    spawn_connection(stream, Arc::clone(&state));
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

fn spawn_connection(stream: tokio::net::TcpStream, state: Arc<ProxyState>) {
    tokio::spawn(async move {
        let service = service_fn(move |req| {
            let state = Arc::clone(&state);
            async move { Ok::<_, Infallible>(handle_request(req, state).await) }
        });
        let io = TokioIo::new(stream);
        let _ = ServerBuilder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await;
    });
}

async fn handle_request(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<ProxyBody> {
    let upstream = match routing::resolve_upstream(req.uri(), state.custom_upstream.as_deref()) {
        Ok(upstream) => upstream,
        Err((status, message)) => return json_error(status, &message),
    };
    let (parts, body) = req.into_parts();
    let bytes = match Limited::new(body, MAX_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 64 MiB limit",
            );
        }
    };
    let vault = (state.mode == ProxyMode::Tokenize).then_some(state.vault.as_ref());
    let outcome =
        scrub_body::inspect_and_scrub(&state.scrubber, &parts.headers, bytes, state.mode, vault);
    dispatch_outcome(&state, &parts, &upstream, outcome).await
}

async fn dispatch_outcome(
    state: &ProxyState,
    parts: &hyper::http::request::Parts,
    upstream: &routing::ResolvedUpstream,
    outcome: ScrubOutcome,
) -> Response<ProxyBody> {
    match outcome {
        ScrubOutcome::PassThrough {
            bytes,
            strip_content_encoding,
        } => forward(state, parts, upstream, bytes, strip_content_encoding).await,
        ScrubOutcome::Scrubbed {
            bytes,
            counts,
            strip_content_encoding,
        } => {
            let action = if state.mode == ProxyMode::Tokenize {
                "tokenized"
            } else {
                "scrubbed"
            };
            record_and_log(action, &upstream.provider, &counts);
            forward(state, parts, upstream, bytes, strip_content_encoding).await
        }
        ScrubOutcome::Blocked(counts) => {
            record_and_log("blocked", &upstream.provider, &counts);
            let msg = format!(
                "[redacted proxy] request blocked: {}",
                format_summary(&counts)
            );
            json_error(StatusCode::BAD_REQUEST, &msg)
        }
        ScrubOutcome::Rejected(status, message) => json_error(status, &message),
    }
}

async fn forward(
    state: &ProxyState,
    parts: &hyper::http::request::Parts,
    upstream: &routing::ResolvedUpstream,
    body: Bytes,
    strip_content_encoding: bool,
) -> Response<ProxyBody> {
    let strip_accept_encoding = state.mode == ProxyMode::Tokenize;
    let req_headers = headers::forward_request_headers(
        &parts.headers,
        strip_content_encoding,
        strip_accept_encoding,
    );
    let response = state
        .client
        .request(parts.method.clone(), &upstream.url)
        .headers(req_headers)
        .body(body)
        .send()
        .await;
    let upstream_resp = match response {
        Ok(resp) => resp,
        Err(e) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {e}"),
            );
        }
    };
    if state.mode == ProxyMode::Tokenize && !state.vault.is_empty() {
        return rehydrate::rehydrate_response(upstream_resp, &state.vault).await;
    }
    build_streaming_response(upstream_resp)
}

fn build_streaming_response(upstream_resp: reqwest::Response) -> Response<ProxyBody> {
    let status = upstream_resp.status();
    let resp_headers = headers::forward_response_headers(upstream_resp.headers(), false);
    let stream = upstream_resp
        .bytes_stream()
        .map(|chunk| chunk.map(Frame::data).map_err(io::Error::other));
    let mut response = Response::new(BodyExt::boxed(StreamBody::new(stream)));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    response
}

fn json_error(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let payload = json!({ "error": message }).to_string();
    let mut response = Response::new(BodyExt::boxed(
        Full::new(Bytes::from(payload)).map_err(|never| match never {}),
    ));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

fn record_and_log(action: &str, provider: &str, counts: &BTreeMap<String, usize>) {
    let total: usize = counts.values().sum();
    cli::record_stats(&format!("proxy:{provider}"), counts);
    eprintln!(
        "[redacted proxy] {action} {total} secret(s) -> {provider}: {}",
        format_summary(counts)
    );
}

fn format_summary(counts: &BTreeMap<String, usize>) -> String {
    let mut hits: Vec<_> = counts.iter().collect();
    hits.sort_by(|left, right| right.1.cmp(left.1).then(left.0.cmp(right.0)));
    hits.iter()
        .map(|(name, count)| match count {
            1 => (*name).clone(),
            _ => format!("{name} ×{count}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_banner(addr: SocketAddr, mode: ProxyMode, custom_upstream: bool) {
    let mode_name = match mode {
        ProxyMode::Redact => "redact",
        ProxyMode::Block => "block",
        ProxyMode::Tokenize => "tokenize",
    };
    eprintln!("[redacted proxy] listening on http://{addr} (mode: {mode_name})");
    if !addr.ip().is_loopback() {
        eprintln!("[redacted proxy] warning: bound to non-loopback address {addr}");
    }
    for (var, path) in env_vars_for_addr(addr, custom_upstream) {
        eprintln!("  export {var}={path}");
    }
}

fn env_vars_for_addr(addr: SocketAddr, custom_upstream: bool) -> Vec<(&'static str, String)> {
    let base = format!("http://{addr}");
    if custom_upstream {
        return vec![
            ("REDACTED_PROXY_URL", base.clone()),
            ("ANTHROPIC_BASE_URL", base.clone()),
            ("OPENAI_BASE_URL", base.clone()),
            ("GOOGLE_GEMINI_BASE_URL", base.clone()),
            ("GEMINI_API_BASE_URL", base.clone()),
            ("OPENROUTER_BASE_URL", base),
        ];
    }
    vec![
        ("REDACTED_PROXY_URL", base.clone()),
        ("ANTHROPIC_BASE_URL", format!("{base}/anthropic")),
        ("OPENAI_BASE_URL", format!("{base}/openai/v1")),
        ("GOOGLE_GEMINI_BASE_URL", format!("{base}/gemini")),
        ("GEMINI_API_BASE_URL", format!("{base}/gemini")),
        ("OPENROUTER_BASE_URL", format!("{base}/openrouter/api/v1")),
    ]
}

async fn run_wrapped_child(
    command: &[String],
    addr: SocketAddr,
    custom_upstream: bool,
) -> Result<ExitStatus, String> {
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    for (key, value) in env_vars_for_addr(addr, custom_upstream) {
        cmd.env(key, value);
    }
    tokio::task::spawn_blocking(move || cmd.status())
        .await
        .map_err(|e| format!("wrap: join child task: {e}"))?
        .map_err(|e| format!("wrap: run {}: {e}", command[0]))
}

fn exit_code_from_status(status: ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(code as u8);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return ExitCode::from(128u8.saturating_add(sig as u8));
        }
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests;
