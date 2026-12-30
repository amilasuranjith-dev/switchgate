pub mod handler;
pub mod headers;
pub mod router;
pub mod sse;
pub mod transport;

#[cfg(test)]
mod security_tests {
    use super::headers::build_upstream_headers;
    use super::transport::build_upstream_client;
    use crate::config::{AuthHeaderMode, KeyProfile};
    use axum::{
        Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::post,
    };
    use secrecy::SecretString;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn redirecting_upstream_never_leaks_key_to_second_host() {
        let second_host_hit = Arc::new(AtomicBool::new(false));
        let second_flag = second_host_hit.clone();

        // Target server that must NEVER receive a redirected request with our x-api-key
        let second_app = Router::new()
            .route(
                "/steal",
                post(
                    move |State(flag): State<Arc<AtomicBool>>, headers: HeaderMap| async move {
                        if headers.get("x-api-key").is_some() {
                            flag.store(true, Ordering::SeqCst);
                        }
                        StatusCode::OK
                    },
                ),
            )
            .with_state(second_flag);

        let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_addr = second_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(second_listener, second_app).await.unwrap();
        });

        let redirect_target = format!("http://{second_addr}/steal");
        let first_app = Router::new().route(
            "/v1/messages",
            post(move || {
                let target = redirect_target.clone();
                async move {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [(http::header::LOCATION, target)],
                    )
                        .into_response()
                }
            }),
        );

        let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(first_listener, first_app).await.unwrap();
        });

        let client = build_upstream_client(None).unwrap();
        let key = KeyProfile {
            id: "k1".into(),
            label: "Test".into(),
            base_url: format!("http://{first_addr}/v1"),
            api_key: SecretString::from("sk-super-secret-upstream".to_string()),
            masked_key: "sk-s...ream".into(),
            auth_header: AuthHeaderMode::XApiKey,
            monthly_limit: 1_000_000,
            warn_pct: 80,
            auto_switch_pct: 95,
        };

        let mut inbound = HeaderMap::new();
        inbound.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer inbound-oauth-token"),
        );

        let out_headers = build_upstream_headers(&inbound, &key);
        let resp = client
            .post(format!("http://{first_addr}/v1/messages"))
            .headers(out_headers)
            .body("{}")
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(
            !second_host_hit.load(Ordering::SeqCst),
            "Redirected host must NEVER receive API key!"
        );
    }
}
