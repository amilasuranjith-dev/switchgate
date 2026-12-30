use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{any, post},
};
use secrecy::SecretString;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use switchgate::config::{ConfigStore, load_config_from_path};
use switchgate::proxy::handler::{ProxyState, handle_proxy_request};
use switchgate::proxy::router::KeyRouter;
use switchgate::storage::db::{Ledger, current_period_key};
use tempfile::TempDir;
use tokio::net::TcpListener;

#[tokio::test]
async fn end_to_end_proxy_strips_inbound_auth_and_counts_sse_tokens() {
    let saw_inbound_oauth = Arc::new(AtomicBool::new(false));
    let saw_flag = saw_inbound_oauth.clone();

    let upstream_app = Router::new()
        .route(
            "/v1/messages",
            post(move |State(flag): State<Arc<AtomicBool>>, headers: HeaderMap| async move {
                if headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.contains("oauth-inbound"))
                {
                    flag.store(true, Ordering::SeqCst);
                }
                let api_key = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if api_key == "sk-key-1-rate-limited" {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "10")],
                        r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                    )
                        .into_response();
                }
                let sse_body = concat!(
                    "event: message_start\n",
                    "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-5-5\",\"usage\":{\"input_tokens\":50,\"cache_read_input_tokens\":200,\"output_tokens\":1}}}\n\n",
                    "event: message_delta\n",
                    "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":30}}\n\n",
                    "event: message_stop\n",
                    "data: {\"type\":\"message_stop\"}\n\n"
                );
                (
                    StatusCode::OK,
                    [(http::header::CONTENT_TYPE, "text/event-stream")],
                    sse_body,
                )
                    .into_response()
            }),
        )
        .with_state(saw_flag);

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(up_listener, upstream_app).await.unwrap();
    });

    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join(".env");
    std::fs::write(
        &env_path,
        format!(
            "SWITCHGATE_ROUTING_MODE=auto\n\
             SWITCHGATE_ALLOW_PRIVATE_IPS=true\n\
             SWITCHGATE_KEYS=k1,k2\n\
             SWITCHGATE_KEY_k1_LABEL=Key1\n\
             SWITCHGATE_KEY_k1_BASE_URL=http://{up_addr}/v1\n\
             SWITCHGATE_KEY_k1_API_KEY=sk-key-1-rate-limited\n\
             SWITCHGATE_KEY_k2_LABEL=Key2\n\
             SWITCHGATE_KEY_k2_BASE_URL=http://{up_addr}/v1\n\
             SWITCHGATE_KEY_k2_API_KEY=sk-key-2-healthy\n"
        ),
    )
    .unwrap();

    let cfg = load_config_from_path(&env_path, tmp.path(), true).unwrap();
    let period = current_period_key(cfg.monthly_reset_day);
    let ledger = Ledger::open(&tmp.path().join("usage.db")).unwrap();
    let router = Arc::new(KeyRouter::new(&cfg));
    let store = Arc::new(ConfigStore::new(cfg, true));
    let local_token = SecretString::from("sg_local_test_token".to_string());
    let state =
        Arc::new(ProxyState::new(store, router.clone(), ledger.clone(), local_token).unwrap());

    let proxy_app = Router::new()
        .route("/v1/{*rest}", any(handle_proxy_request))
        .with_state(state);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_app).await.unwrap();
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Missing local token must be rejected
    let unauth = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Valid local token + inbound OAuth header: k1 returns 429, auto-failover succeeds on k2
    let resp = client
        .post(format!("http://{proxy_addr}/v1/messages?beta=true"))
        .header("x-api-key", "sg_local_test_token")
        .header("authorization", "Bearer oauth-inbound-must-never-leak")
        .body(r#"{"model":"claude-haiku-5-5","stream":true}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body_text = resp.text().await.unwrap();
    assert!(body_text.contains("message_stop"));
    assert!(
        !saw_inbound_oauth.load(Ordering::SeqCst),
        "Inbound OAuth token must NEVER reach upstream"
    );

    // Wait briefly for async SSE observer task to send usage to SQLite writer thread
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    ledger.flush();

    let totals = ledger.monthly_totals(&period).unwrap();
    let k2 = totals.get("k2").expect("k2 usage should be recorded");
    assert_eq!(k2.input_tokens, 50);
    assert_eq!(k2.output_tokens, 30);
    assert_eq!(k2.cache_read_input_tokens, 200);
    assert_eq!(router.active_key_id().as_deref(), Some("k2"));
}
