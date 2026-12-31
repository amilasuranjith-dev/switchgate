use crate::config::{ConfigStore, KeyProfile, RoutingMode};
use crate::proxy::headers::{build_upstream_headers, filter_response_headers};
use crate::proxy::router::{
    KeyHealth, KeyRouter, RetryScope, classify_http_status, classify_transport_error,
    compute_usage_level,
};
use crate::proxy::sse::{SseObserver, TokenUsage, parse_non_streaming_usage};
use crate::proxy::transport::build_upstream_client;
use crate::security::{constant_time_eq, is_valid_loopback_host, normalize_upstream_url};
use crate::storage::db::{Ledger, UsageRecord, current_period_key};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::{Semaphore, broadcast};

#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub kind: String,
    pub key_id: Option<String>,
    pub message: String,
    pub ts_epoch: i64,
}

pub struct ProxyState {
    pub config_store: Arc<ConfigStore>,
    pub router: Arc<KeyRouter>,
    pub ledger: Ledger,
    pub local_token: SecretString,
    pub body_budget: Arc<Semaphore>,
    /// Fixed at startup; a request must never ask for more permits than exist.
    pub body_budget_permits: u32,
    pub events_tx: broadcast::Sender<LiveEvent>,
    pub client: std::sync::RwLock<reqwest::Client>,
}

impl ProxyState {
    pub fn new(
        config_store: Arc<ConfigStore>,
        router: Arc<KeyRouter>,
        ledger: Ledger,
        local_token: SecretString,
    ) -> Result<Self, crate::proxy::transport::TransportError> {
        let cfg = config_store.current();
        let client = build_upstream_client(cfg.upstream_proxy.as_deref())?;
        // Track global in-flight body memory in 1 MB permits
        let budget_mb = (cfg.global_body_budget_bytes / (1024 * 1024)).max(1);
        let (events_tx, _) = broadcast::channel(64);
        Ok(Self {
            config_store,
            router,
            ledger,
            local_token,
            body_budget: Arc::new(Semaphore::new(budget_mb)),
            body_budget_permits: budget_mb as u32,
            events_tx,
            client: std::sync::RwLock::new(client),
        })
    }

    pub fn emit_event(&self, kind: &str, key_id: Option<String>, message: impl Into<String>) {
        let _ = self.events_tx.send(LiveEvent {
            kind: kind.to_string(),
            key_id,
            message: message.into(),
            ts_epoch: Utc::now().timestamp(),
        });
    }

    pub fn rebuild_client(&self) -> Result<(), crate::proxy::transport::TransportError> {
        let cfg = self.config_store.current();
        let next = build_upstream_client(cfg.upstream_proxy.as_deref())?;
        *self.client.write().expect("client lock") = next;
        Ok(())
    }
}

/// Verify constant-time local proxy token from `x-api-key` or `Authorization: Bearer`.
fn verify_proxy_token(headers: &HeaderMap, expected: &SecretString) -> bool {
    let target = expected.expose_secret();
    if let Some(val) = headers.get("x-api-key").and_then(|v| v.to_str().ok())
        && constant_time_eq(val.trim(), target)
    {
        return true;
    }
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(bearer) = auth.strip_prefix("Bearer ")
        && constant_time_eq(bearer.trim(), target)
    {
        return true;
    }
    false
}

fn detect_client_name(headers: &HeaderMap) -> String {
    let ua = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ua.contains("claude") {
        "claude-code".into()
    } else if ua.contains("opencode") || ua.contains("ai-sdk") {
        "opencode".into()
    } else {
        "client".into()
    }
}

pub async fn handle_hello_probe() -> impl IntoResponse {
    StatusCode::OK
}

pub async fn handle_proxy_request(State(state): State<Arc<ProxyState>>, req: Request) -> Response {
    let cfg = state.config_store.current();

    // Block DNS rebinding on proxy routes too (skip only when Host is absent in HTTP/2 tests)
    if let Some(host) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        && !is_valid_loopback_host(host, cfg.port)
        && !host.starts_with("127.0.0.1:")
    {
        return StatusCode::FORBIDDEN.into_response();
    }

    if !verify_proxy_token(req.headers(), &state.local_token) {
        return (
            StatusCode::UNAUTHORIZED,
            r#"{"type":"error","error":{"type":"authentication_error","message":"invalid switchgate local token"}}"#,
        )
            .into_response();
    }

    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/v1/messages".into());
    let inbound_headers = req.headers().clone();
    let client_name = detect_client_name(&inbound_headers);
    let is_count_tokens = path_and_query.contains("/count_tokens");

    // Pre-check Content-Length and acquire memory budget BEFORE buffering the request body
    let declared_len = inbound_headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        // Chunked bodies declare no length: reserve the worst case.
        .unwrap_or(match method {
            Method::GET | Method::HEAD => 0,
            _ => cfg.max_body_bytes,
        });
    if declared_len > cfg.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"request body exceeds SWITCHGATE_MAX_BODY_MB"}}"#,
        )
            .into_response();
    }
    let pre_permits = (declared_len.div_ceil(1024 * 1024).max(1)) as u32;
    let _budget_permit = match state
        .body_budget
        .clone()
        .acquire_many_owned(pre_permits.min(state.body_budget_permits))
        .await
    {
        Ok(p) => p,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    let body_bytes = match axum::body::to_bytes(req.into_body(), cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"request body exceeds SWITCHGATE_MAX_BODY_MB"}}"#,
            )
                .into_response();
        }
    };

    // The upload may have taken a while: route with the config as it is now.
    let cfg = state.config_store.current();
    let period_key = current_period_key(cfg.monthly_reset_day);
    // Only Auto mode uses totals. Keep SQLite off the two async worker threads.
    let totals = if state.router.routing_mode() == RoutingMode::Auto {
        let (ledger, period) = (state.ledger.clone(), period_key.clone());
        tokio::task::spawn_blocking(move || ledger.monthly_totals(&period).unwrap_or_default())
            .await
            .unwrap_or_default()
    } else {
        Default::default()
    };
    let mut last_failure: Option<Response> = None;
    let mut tried = HashSet::new();
    let mut diff_gateway: Option<String> = None;

    loop {
        let key: &KeyProfile = match state.router.select_key(
            &cfg,
            &totals,
            &tried,
            diff_gateway.as_deref(),
        ) {
            Some(k) => k,
            None => {
                if let Some(real) = last_failure.take() {
                    return real;
                }
                let retry_after = state
                    .router
                    .min_retry_after_secs(&cfg, Utc::now().timestamp());
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"no healthy keys available in switchgate pool"}}"#,
                )
                    .into_response();
                if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
                    resp.headers_mut().insert("retry-after", hv);
                }
                return resp;
            }
        };
        tried.insert(key.id.clone());

        let upstream_url = match normalize_upstream_url(&key.base_url, &path_and_query) {
            Ok(u) => u,
            Err(_) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    r#"{"type":"error","error":{"type":"api_error","message":"invalid upstream URL configuration"}}"#,
                )
                    .into_response();
            }
        };

        let out_headers = build_upstream_headers(&inbound_headers, key);
        let http_client = state.client.read().expect("client lock").clone();
        let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .unwrap_or(reqwest::Method::POST);

        let mut req_builder = http_client
            .request(reqwest_method, &upstream_url)
            .headers(out_headers);
        if method != Method::GET && method != Method::HEAD {
            req_builder = req_builder.body(body_bytes.clone());
        }

        let upstream_resp = match req_builder.send().await {
            Ok(r) => r,
            Err(e) => {
                let dec = classify_transport_error();
                if let Some(msg) = dec.alert_message {
                    state.ledger.record_alert("warn", &key.id, &msg);
                    state.emit_event("alert", Some(key.id.clone()), msg);
                }
                let failure = (
                    StatusCode::BAD_GATEWAY,
                    r#"{"type":"error","error":{"type":"api_error","message":"upstream connection failed (check tunnel or base URL)"}}"#,
                )
                    .into_response();
                // Once connected, the upstream may already be processing (and billing) the request.
                if e.is_connect()
                    && state.router.routing_mode() == RoutingMode::Auto
                    && dec.retry_scope == RetryScope::DifferentGatewayOnly
                {
                    diff_gateway = Some(key.base_url.clone());
                    last_failure = Some(failure);
                    continue;
                }
                return failure;
            }
        };

        let status = upstream_resp.status();

        // Treat any 3xx redirect as an upstream error (redirects disabled to prevent key leaks)
        if status.is_redirection() {
            return (
                StatusCode::BAD_GATEWAY,
                r#"{"type":"error","error":{"type":"api_error","message":"upstream returned redirect; refused for credential safety"}}"#,
            )
                .into_response();
        }

        // count_tokens 404 is passed through without penalizing the key or writing to ledger
        if is_count_tokens && status == StatusCode::NOT_FOUND {
            let resp_headers = filter_response_headers(upstream_resp.headers());
            let err_bytes = upstream_resp.bytes().await.unwrap_or_default();
            let mut resp = (status, err_bytes).into_response();
            *resp.headers_mut() = resp_headers;
            return resp;
        }

        // Non-success status: classify, update health, optionally retry in Auto mode
        if !status.is_success() {
            let retry_after = upstream_resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let resp_headers = filter_response_headers(upstream_resp.headers());
            let err_bytes = upstream_resp.bytes().await.unwrap_or_default();
            let hint = String::from_utf8_lossy(&err_bytes);
            let now = Utc::now().timestamp();
            let dec = classify_http_status(status.as_u16(), retry_after, &hint, now);

            // count_tokens has its own rate limit; only a bad credential says anything about the key.
            if let Some(new_health) = dec.new_health
                && (!is_count_tokens || status == StatusCode::UNAUTHORIZED)
            {
                state.router.set_key_health(&key.id, new_health);
            }
            if let Some(msg) = dec.alert_message {
                state.ledger.record_alert("warn", &key.id, &msg);
                state.emit_event("alert", Some(key.id.clone()), msg);
            }

            let mut failure = (status, err_bytes).into_response();
            *failure.headers_mut() = resp_headers;

            if state.router.routing_mode() == RoutingMode::Auto {
                match dec.retry_scope {
                    RetryScope::AnyHealthyKey => {
                        diff_gateway = None;
                        last_failure = Some(failure);
                        continue;
                    }
                    RetryScope::DifferentGatewayOnly => {
                        diff_gateway = Some(key.base_url.clone());
                        last_failure = Some(failure);
                        continue;
                    }
                    RetryScope::None => {}
                }
            }

            return failure;
        }

        // Success response: stream SSE zero-copy or parse non-streaming JSON
        let resp_headers = filter_response_headers(upstream_resp.headers());
        let is_sse = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/event-stream"));

        if is_sse {
            let key_id = key.id.clone();
            let state_clone = state.clone();
            let period_clone = period_key.clone();
            let client_clone = client_name.clone();
            let upstream_stream = upstream_resp.bytes_stream();

            let body_stream = async_stream_tee(
                state_clone,
                key_id,
                period_clone,
                client_clone,
                status.as_u16(),
                is_count_tokens,
                upstream_stream,
            );

            let mut resp = Response::builder()
                .status(status)
                .body(Body::from_stream(body_stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            *resp.headers_mut() = resp_headers;
            return resp;
        } else {
            let full_bytes = match upstream_resp.bytes().await {
                Ok(b) => b,
                Err(_) => {
                    state
                        .ledger
                        .record_alert("warn", &key.id, "Upstream response was cut off");
                    return (
                        StatusCode::BAD_GATEWAY,
                        r#"{"type":"error","error":{"type":"api_error","message":"upstream response was cut off"}}"#,
                    )
                        .into_response();
                }
            };
            if !is_count_tokens {
                let (usage, model) = parse_non_streaming_usage(&full_bytes);
                record_and_check_thresholds(
                    &state,
                    &key.id,
                    &period_key,
                    &client_name,
                    model.unwrap_or_else(|| "unknown".into()),
                    usage,
                    status.as_u16(),
                    false,
                );
            }
            let mut resp = (status, full_bytes).into_response();
            *resp.headers_mut() = resp_headers;
            return resp;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_and_check_thresholds(
    state: &ProxyState,
    key_id: &str,
    period_key: &str,
    client: &str,
    model: String,
    usage: TokenUsage,
    status_code: u16,
    partial: bool,
) {
    if usage.is_zero() && !partial {
        return;
    }
    state.ledger.record_usage(UsageRecord {
        period_key: period_key.to_string(),
        key_id: key_id.to_string(),
        client: client.to_string(),
        model,
        usage: usage.clone(),
        status_code,
        partial,
    });

    let cfg = state.config_store.current();
    if let Some(profile) = cfg.find_key(key_id) {
        let mut totals = state.ledger.monthly_totals(period_key).unwrap_or_default();
        let entry = totals.entry(key_id.to_string()).or_default();
        entry.input_tokens = entry.input_tokens.saturating_add(usage.input_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(usage.output_tokens);
        entry.cache_creation_input_tokens = entry
            .cache_creation_input_tokens
            .saturating_add(usage.cache_creation_input_tokens);
        entry.cache_read_input_tokens = entry
            .cache_read_input_tokens
            .saturating_add(usage.cache_read_input_tokens);

        let (lvl, pct, _) = compute_usage_level(entry, profile, cfg.cache_read_weight);
        if lvl != crate::proxy::router::UsageLevel::Normal {
            let msg = format!(
                "Key '{}' reached {:.1}% of monthly token limit",
                profile.label, pct
            );
            state.emit_event("usage_warning", Some(key_id.to_string()), msg);
        } else {
            state.emit_event("usage_update", Some(key_id.to_string()), "usage recorded");
        }
    }
}

/// Forward SSE chunks immediately while observing token usage, handling client disconnects cleanly.
#[allow(clippy::too_many_arguments)]
fn async_stream_tee<S>(
    state: Arc<ProxyState>,
    key_id: String,
    period_key: String,
    client_name: String,
    status_code: u16,
    is_count_tokens: bool,
    mut upstream: S,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);

    tokio::spawn(async move {
        let mut observer = SseObserver::new();
        let mut partial = false;

        loop {
            tokio::select! {
                _ = tx.closed() => {
                    // Downstream client disconnected while upstream was silent: cancel upstream immediately
                    partial = true;
                    break;
                }
                maybe_item = upstream.next() => {
                    match maybe_item {
                        Some(Ok(chunk)) => {
                            observer.feed(&chunk);
                            if tx.send(Ok(chunk)).await.is_err() {
                                partial = true;
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            partial = true;
                            let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                            break;
                        }
                        None => break,
                    }
                }
            }
        }

        observer.finish();

        if let Some(err_type) = observer.stream_error {
            let now = Utc::now().timestamp();
            state.router.set_key_health(
                &key_id,
                KeyHealth::Cooling {
                    until_epoch: now + 30,
                    reason: format!("stream_{err_type}"),
                },
            );
            state
                .ledger
                .record_alert("warn", &key_id, &format!("Mid-stream error: {err_type}"));
            state.emit_event(
                "alert",
                Some(key_id.clone()),
                format!("Mid-stream error: {err_type}"),
            );
        }

        if !is_count_tokens {
            record_and_check_thresholds(
                &state,
                &key_id,
                &period_key,
                &client_name,
                observer.model.unwrap_or_else(|| "unknown".into()),
                observer.usage,
                status_code,
                partial,
            );
        }
    });

    tokio_stream::wrappers::ReceiverStream::new(rx)
}
