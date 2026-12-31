use crate::config::{AuthHeaderMode, KeyProfile};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderMap,
    HeaderName, HeaderValue, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use secrecy::ExposeSecret;

const STRIP_INBOUND: &[HeaderName] = &[
    AUTHORIZATION,
    COOKIE,
    HOST,
    CONTENT_LENGTH,
    CONNECTION,
    TRANSFER_ENCODING,
    TE,
    TRAILER,
    UPGRADE,
    ACCEPT_ENCODING,
];

/// Build sanitized upstream request headers:
/// - Always strips inbound `authorization`, `x-api-key`, `cookie`, hop-by-hop, and `proxy-*` headers.
/// - Forces `accept-encoding: identity` so the SSE observer can read UTF-8 directly.
/// - Forwards all `anthropic-*` headers unchanged.
/// - Injects only the selected upstream key marked as sensitive.
pub fn build_upstream_headers(inbound: &HeaderMap, key: &KeyProfile) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(inbound.len() + 2);

    for (name, value) in inbound {
        let lower = name.as_str();
        if STRIP_INBOUND.contains(name)
            || lower == "x-api-key"
            || lower == "keep-alive"
            || lower.starts_with("proxy-")
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    // Force identity encoding so the zero-copy SSE observer sees raw text without gzip overhead.
    out.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    // Attach selected upstream credential marked sensitive.
    let secret = key.api_key.expose_secret();
    match key.auth_header {
        AuthHeaderMode::XApiKey => {
            if let Ok(mut hv) = HeaderValue::from_str(secret) {
                hv.set_sensitive(true);
                out.insert(HeaderName::from_static("x-api-key"), hv);
            }
        }
        AuthHeaderMode::Bearer => {
            if let Ok(mut hv) = HeaderValue::from_str(&format!("Bearer {secret}")) {
                hv.set_sensitive(true);
                out.insert(AUTHORIZATION, hv);
            }
        }
    }

    out
}

/// Filter upstream response headers before returning to the local client:
/// - Always removes `set-cookie` and hop-by-hop headers.
/// - Preserves `retry-after`, `x-should-retry`, `anthropic-ratelimit-*`, `request-id`, `content-type`.
pub fn filter_response_headers(upstream: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(upstream.len());
    for (name, value) in upstream {
        let lower = name.as_str();
        if *name == SET_COOKIE
            || *name == CONNECTION
            || *name == TRANSFER_ENCODING
            || *name == CONTENT_LENGTH
            || *name == UPGRADE
            || lower == "keep-alive"
            || lower.starts_with("access-control-")
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    fn sample_key(mode: AuthHeaderMode) -> KeyProfile {
        KeyProfile {
            id: "k1".into(),
            label: "Test".into(),
            base_url: "https://api.example.com/v1".into(),
            api_key: SecretString::from("sk-upstream-real-key".to_string()),
            masked_key: "sk-u...-key".into(),
            auth_header: mode,
            monthly_limit: 1_000_000,
            warn_pct: 80,
            auto_switch_pct: 95,
        }
    }

    #[test]
    fn strips_all_inbound_credentials_and_forwards_anthropic_headers() {
        let mut inbound = HeaderMap::new();
        inbound.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer oauth-claude-token"),
        );
        inbound.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("sg_local_123"),
        );
        inbound.insert(COOKIE, HeaderValue::from_static("session=leaked"));
        inbound.insert(
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static("2023-06-01"),
        );
        inbound.insert(
            HeaderName::from_static("anthropic-beta"),
            HeaderValue::from_static("prompt-caching-2024-07-31"),
        );
        inbound.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
        inbound.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_static("Basic secret"),
        );

        let out = build_upstream_headers(&inbound, &sample_key(AuthHeaderMode::XApiKey));

        assert!(out.get(AUTHORIZATION).is_none());
        assert!(out.get(COOKIE).is_none());
        assert!(out.get("proxy-authorization").is_none());
        assert_eq!(out.get("x-api-key").unwrap(), "sk-upstream-real-key");
        assert!(out.get("x-api-key").unwrap().is_sensitive());
        assert_eq!(out.get("anthropic-version").unwrap(), "2023-06-01");
        assert_eq!(
            out.get("anthropic-beta").unwrap(),
            "prompt-caching-2024-07-31"
        );
        assert_eq!(out.get(ACCEPT_ENCODING).unwrap(), "identity");
    }

    #[test]
    fn strips_set_cookie_and_preserves_ratelimit_headers() {
        let mut upstream = HeaderMap::new();
        upstream.insert(SET_COOKIE, HeaderValue::from_static("track=1"));
        upstream.insert(
            HeaderName::from_static("retry-after"),
            HeaderValue::from_static("12"),
        );
        upstream.insert(
            HeaderName::from_static("anthropic-ratelimit-requests-remaining"),
            HeaderValue::from_static("49"),
        );

        let out = filter_response_headers(&upstream);
        assert!(out.get(SET_COOKIE).is_none());
        assert_eq!(out.get("retry-after").unwrap(), "12");
        assert_eq!(
            out.get("anthropic-ratelimit-requests-remaining").unwrap(),
            "49"
        );
    }
}
