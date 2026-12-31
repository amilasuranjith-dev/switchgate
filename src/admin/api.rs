use crate::clients::autostart::{install_autostart, is_autostart_enabled, uninstall_autostart};
use crate::clients::claude::{
    ClaudeMode, claude_status, default_claude_settings_path, enable_claude_switchgate,
    revert_claude_switchgate,
};
use crate::clients::opencode::{
    default_opencode_config_path, disable_opencode_switchgate, enable_opencode_switchgate,
    is_opencode_enabled,
};
use crate::config::{AuthHeaderMode, KeyProfile, RoutingMode, is_valid_key_id};
use crate::proxy::handler::ProxyState;
use crate::proxy::router::{KeyHealth, UsageLevel, compute_usage_level};
use crate::proxy::sse::TokenUsage;
use crate::security::{
    apply_security_headers, constant_time_eq, generate_token, is_valid_loopback_host,
    is_valid_loopback_origin, mask_secret, validate_upstream_base_url,
};
use crate::storage::db::{AlertRow, current_period_key};
use axum::{
    Json,
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use chrono::Utc;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use tokio_stream::{StreamExt, wrappers::BroadcastStream};
use url::Url;

const INDEX_HTML: &str = include_str!("../../ui/index.html");
const STYLES_CSS: &str = include_str!("../../ui/styles.css");
const APP_JS: &str = include_str!("../../ui/app.js");
const FAVICON_PNG: &[u8] = include_bytes!("../../assets/logo.png");

pub struct AdminState {
    pub proxy: Arc<ProxyState>,
    /// Single-use 30-second login codes (`code -> expires_epoch`)
    codes: Mutex<HashMap<String, i64>>,
    /// Active browser session tokens (`session_token -> expires_epoch`)
    sessions: Mutex<HashMap<String, i64>>,
    /// Failed auth timestamps in the last 60 seconds (brute-force protection)
    auth_failures: Mutex<Vec<i64>>,
}

impl AdminState {
    pub fn new(proxy: Arc<ProxyState>) -> Self {
        Self {
            proxy,
            codes: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            auth_failures: Mutex::new(Vec::new()),
        }
    }

    fn is_auth_rate_limited(&self) -> bool {
        let now = Utc::now().timestamp();
        let mut fails = self.auth_failures.lock().expect("auth_failures lock");
        fails.retain(|ts| now - *ts < 60);
        fails.len() >= 10
    }

    fn record_auth_failure(&self) {
        let now = Utc::now().timestamp();
        let mut fails = self.auth_failures.lock().expect("auth_failures lock");
        fails.retain(|ts| now - *ts < 60);
        fails.push(now);
    }

    pub fn issue_one_time_code(&self) -> String {
        let now = Utc::now().timestamp();
        let code = generate_token("sg_code_");
        let mut map = self.codes.lock().expect("codes lock");
        map.retain(|_, exp| *exp > now);
        map.insert(code.clone(), now + 30);
        code
    }

    fn consume_code(&self, candidate: &str) -> bool {
        let now = Utc::now().timestamp();
        let mut map = self.codes.lock().expect("codes lock");
        map.retain(|_, exp| *exp > now);
        let found_key = map.keys().find(|k| constant_time_eq(k, candidate)).cloned();
        if let Some(k) = found_key {
            map.remove(&k);
            true
        } else {
            false
        }
    }

    fn issue_session(&self) -> String {
        let tok = generate_token("sg_sess_");
        let now = Utc::now().timestamp();
        let mut map = self.sessions.lock().expect("sessions lock");
        map.retain(|_, exp| *exp > now);
        if map.len() > 16 {
            map.clear();
        }
        // Expire browser sessions after 24 hours
        map.insert(tok.clone(), now + 86_400);
        tok
    }

    fn verify_session(&self, headers: &HeaderMap) -> bool {
        let Some(provided) = headers
            .get("x-switchgate-token")
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let now = Utc::now().timestamp();
        let mut map = self.sessions.lock().expect("sessions lock");
        map.retain(|_, exp| *exp > now);
        map.keys().any(|k| constant_time_eq(k, provided.trim()))
    }
}

/// Middleware enforcing exact Host+Port, exact Origin+Port on mutations, and strict CSP/nosniff/no-store.
pub async fn security_middleware(
    State(state): State<Arc<AdminState>>,
    req: Request,
    next: Next,
) -> Response {
    let port = state.proxy.config_store.current().port;
    let host_ok = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_valid_loopback_host(h, port));
    if !host_ok {
        return StatusCode::FORBIDDEN.into_response();
    }

    if req.method() == Method::POST {
        if let Some(origin) = req
            .headers()
            .get(http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            && !is_valid_loopback_origin(origin, port)
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        if let Some(fetch_site) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            && fetch_site.eq_ignore_ascii_case("cross-site")
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut());
    resp
}

pub async fn serve_index() -> impl IntoResponse {
    (
        [(http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

pub async fn serve_styles() -> impl IntoResponse {
    (
        [(http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
}

pub async fn serve_app_js() -> impl IntoResponse {
    (
        [(
            http::header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

pub async fn serve_favicon() -> impl IntoResponse {
    ([(http::header::CONTENT_TYPE, "image/png")], FAVICON_PNG)
}

#[derive(Serialize)]
struct CodeResponse {
    code: String,
    expires_in_secs: u64,
}

/// Issue a 30-second single-use code for `switchgate ui` CLI bootstrap.
pub async fn api_issue_code(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    let expected = state.proxy.local_token.expose_secret();
    let ok = headers
        .get("x-switchgate-local")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| constant_time_eq(v.trim(), expected));
    if !ok {
        if state.is_auth_rate_limited() {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        state.record_auth_failure();
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(CodeResponse {
        code: state.issue_one_time_code(),
        expires_in_secs: 30,
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct ExchangeRequest {
    code: Option<String>,
    local_token: Option<String>,
}

#[derive(Serialize)]
struct ExchangeResponse {
    session_token: String,
}

pub async fn api_exchange(
    State(state): State<Arc<AdminState>>,
    Json(body): Json<ExchangeRequest>,
) -> Response {
    let authed = if let Some(ref c) = body.code {
        state.consume_code(c.trim())
    } else if let Some(ref t) = body.local_token {
        constant_time_eq(t.trim(), state.proxy.local_token.expose_secret())
    } else {
        false
    };

    if !authed {
        if state.is_auth_rate_limited() {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        state.record_auth_failure();
        return StatusCode::UNAUTHORIZED.into_response();
    }

    Json(ExchangeResponse {
        session_token: state.issue_session(),
    })
    .into_response()
}

#[derive(Serialize)]
struct KeyView {
    id: String,
    label: String,
    masked_key: String,
    base_url: String,
    base_url_host: String,
    auth_header: AuthHeaderMode,
    warn_pct: u8,
    auto_switch_pct: u8,
    configured: bool,
    health: KeyHealth,
    usage_level: UsageLevel,
    usage_pct: f64,
    effective_tokens: u64,
    monthly_limit: u64,
    usage: TokenUsage,
}

#[derive(Serialize)]
struct DashboardState {
    port: u16,
    routing_mode: RoutingMode,
    period_key: String,
    upstream_proxy_mode: String,
    claude_mode: ClaudeMode,
    opencode_enabled: bool,
    autostart_enabled: bool,
    active_key_id: Option<String>,
    keys: Vec<KeyView>,
    recent_alerts: Vec<AlertRow>,
}

pub async fn api_state(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let cfg = state.proxy.config_store.current();
    let period_key = current_period_key(cfg.monthly_reset_day);
    let totals = state
        .proxy
        .ledger
        .monthly_totals(&period_key)
        .unwrap_or_default();
    let alerts = state.proxy.ledger.recent_alerts(20).unwrap_or_default();
    let now = Utc::now().timestamp();

    let keys = cfg
        .keys
        .iter()
        .map(|k| {
            let usage = totals.get(&k.id).cloned().unwrap_or_default();
            let (usage_level, usage_pct, effective_tokens) =
                compute_usage_level(&usage, k, cfg.cache_read_weight);
            let configured = !k.base_url.is_empty() && !k.api_key.expose_secret().is_empty();
            let base_url_host = Url::parse(&k.base_url)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_default();

            KeyView {
                id: k.id.clone(),
                label: k.label.clone(),
                masked_key: k.masked_key.clone(),
                base_url: k.base_url.clone(),
                base_url_host,
                auth_header: k.auth_header,
                warn_pct: k.warn_pct,
                auto_switch_pct: k.auto_switch_pct,
                configured,
                health: state.proxy.router.get_health(&k.id, now),
                usage_level,
                usage_pct,
                effective_tokens,
                monthly_limit: k.monthly_limit,
                usage,
            }
        })
        .collect();

    let upstream_proxy_mode = match &cfg.upstream_proxy {
        Some(p) => {
            let scheme = p.split("://").next().unwrap_or("proxy");
            format!("Custom ({scheme})")
        }
        None => "Direct / TUN".into(),
    };

    let claude_mode = claude_status(&default_claude_settings_path(), cfg.port);
    let opencode_enabled = is_opencode_enabled(&default_opencode_config_path());
    let autostart_enabled = is_autostart_enabled(&cfg.data_dir);

    Json(DashboardState {
        port: cfg.port,
        routing_mode: state.proxy.router.routing_mode(),
        period_key,
        upstream_proxy_mode,
        claude_mode,
        opencode_enabled,
        autostart_enabled,
        active_key_id: state.proxy.router.active_key_id(),
        keys,
        recent_alerts: alerts,
    })
    .into_response()
}

pub async fn api_activate_key(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfg = state.proxy.config_store.current();
    if cfg.find_key(&id).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Err(e) = state
        .proxy
        .config_store
        .update(|c| c.active_key = Some(id.clone()))
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response();
    }
    state.proxy.router.pin_key(&id);
    state.proxy.router.clear_key_health(&id);
    state.proxy.emit_event(
        "key_switched",
        Some(id.clone()),
        "Switched active key manually",
    );
    Json(serde_json::json!({ "ok": true, "active_key_id": id })).into_response()
}

pub async fn api_reset_key(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfg = state.proxy.config_store.current();
    let period = current_period_key(cfg.monthly_reset_day);
    state.proxy.ledger.reset_key_period(&id, &period);
    state.proxy.router.clear_key_health(&id);
    state
        .proxy
        .emit_event("key_reset", Some(id.clone()), "Monthly usage counter reset");
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct ModeRequest {
    mode: RoutingMode,
}

pub async fn api_set_mode(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<ModeRequest>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let saved = state
        .proxy
        .config_store
        .update(|cfg| cfg.routing_mode = body.mode);
    if let Err(e) = saved {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response();
    }
    state.proxy.router.set_routing_mode(body.mode);
    state.proxy.emit_event(
        "mode_changed",
        None,
        format!("Routing mode set to {:?}", body.mode),
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn api_reload(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.proxy.config_store.reload() {
        Ok(cfg) => {
            let _ = state.proxy.rebuild_client(); // already validated by reload()
            state.proxy.router.set_routing_mode(cfg.routing_mode);
            state.proxy.router.clear_all_health();
            state
                .proxy
                .emit_event("reloaded", None, "Reloaded external .env configuration");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct ToggleRequest {
    enable: bool,
}

pub async fn api_toggle_claude(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<ToggleRequest>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfg = state.proxy.config_store.current();
    let path = default_claude_settings_path();
    let res = if body.enable {
        enable_claude_switchgate(
            &path,
            &cfg.data_dir,
            cfg.port,
            state.proxy.local_token.expose_secret(),
        )
    } else {
        revert_claude_switchgate(&path, &cfg.data_dir)
    };
    match res {
        Ok(()) => {
            state.proxy.emit_event(
                "client_switched",
                None,
                if body.enable {
                    "Claude Code CLI switched to SwitchGate Proxy"
                } else {
                    "Claude Code CLI reverted to Primary OAuth"
                },
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_toggle_opencode(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<ToggleRequest>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfg = state.proxy.config_store.current();
    let path = default_opencode_config_path();
    let res = if body.enable {
        enable_opencode_switchgate(&path, cfg.port, state.proxy.local_token.expose_secret())
    } else {
        disable_opencode_switchgate(&path)
    };
    match res {
        Ok(()) => {
            state.proxy.emit_event(
                "client_switched",
                None,
                if body.enable {
                    "OpenCode provider enabled"
                } else {
                    "OpenCode provider disabled"
                },
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_events(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let rx = state.proxy.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|json| Ok::<Event, Infallible>(Event::default().data(json))),
        Err(_) => None,
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[derive(Deserialize)]
pub struct UpsertKeyRequest {
    id: String,
    label: String,
    base_url: String,
    api_key: Option<String>,
    auth_header: AuthHeaderMode,
    monthly_limit: u64,
    warn_pct: u8,
    auto_switch_pct: u8,
}

/// Add or update a key profile safely through the dashboard UI.
/// Persists atomically to external `%APPDATA%\switchgate\.env` with owner-only ACL.
/// Never echoes the raw API key back to the browser.
pub async fn api_upsert_key(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<UpsertKeyRequest>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let id = body.id.trim();
    if !is_valid_key_id(id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Invalid key ID (use letters, numbers, _ or -)" })),
        )
            .into_response();
    }

    let cfg = state.proxy.config_store.current();
    let clean_url = match validate_upstream_base_url(&body.base_url, cfg.allow_private_ips, false) {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };

    // Never send a stored key to a new host unless the caller proves they know the key.
    let host_of = |u: &str| Url::parse(u).ok().map(|u| u.origin().ascii_serialization());
    let host_changed = cfg
        .find_key(id)
        .is_some_and(|k| !k.base_url.is_empty() && host_of(&k.base_url) != host_of(&clean_url));
    if host_changed && body.api_key.as_deref().is_none_or(|k| k.trim().is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Re-enter the API key when changing the upstream host" })),
        )
            .into_response();
    }

    let existing_secret = cfg
        .find_key(id)
        .map(|k| k.api_key.expose_secret().to_string())
        .unwrap_or_default();
    let new_raw_key = body
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or(existing_secret);

    if new_raw_key.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "API key is required for a new key profile" })),
        )
            .into_response();
    }

    let label = if body.label.trim().is_empty() {
        id.to_string()
    } else {
        body.label.trim().to_string()
    };

    let profile = KeyProfile {
        id: id.to_string(),
        label,
        base_url: clean_url,
        masked_key: mask_secret(&new_raw_key),
        api_key: secrecy::SecretString::from(new_raw_key),
        auth_header: body.auth_header,
        monthly_limit: body.monthly_limit.max(1),
        warn_pct: body.warn_pct.clamp(1, 100),
        auto_switch_pct: body.auto_switch_pct.clamp(1, 100),
    };

    let saved = state.proxy.config_store.update(|cfg| {
        if let Some(slot) = cfg.keys.iter_mut().find(|k| k.id == id) {
            *slot = profile;
        } else {
            cfg.keys.push(profile);
        }
    });
    match saved {
        Ok(_) => {
            state.proxy.router.clear_key_health(id);
            state.proxy.emit_event(
                "key_saved",
                Some(id.to_string()),
                "Saved key profile to external .env",
            );
            Json(serde_json::json!({ "ok": true, "id": id })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_delete_key(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.proxy.config_store.current().find_key(&id).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match state
        .proxy
        .config_store
        .update(|cfg| cfg.keys.retain(|k| k.id != id))
    {
        Ok(_) => {
            state.proxy.emit_event(
                "key_deleted",
                Some(id),
                "Removed key profile from external .env",
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn api_toggle_autostart(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<ToggleRequest>,
) -> Response {
    if !state.verify_session(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let data_dir = state.proxy.config_store.current().data_dir.clone();
    let res = if body.enable {
        install_autostart(&data_dir).map(|_| ())
    } else {
        uninstall_autostart(&data_dir)
    };
    match res {
        Ok(()) => {
            state.proxy.emit_event(
                "autostart_changed",
                None,
                if body.enable {
                    "Windows logon autostart enabled"
                } else {
                    "Windows logon autostart disabled"
                },
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}
