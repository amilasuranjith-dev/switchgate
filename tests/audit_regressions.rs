use secrecy::SecretString;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use switchgate::clients::claude::{enable_claude_switchgate, revert_claude_switchgate};
use switchgate::config::{AppConfig, AuthHeaderMode, KeyProfile, RoutingMode, parse_env_str};
use switchgate::proxy::router::{KeyRouter, RetryScope, classify_http_status};
use switchgate::proxy::sse::TokenUsage;
use switchgate::security::{mask_secret, normalize_upstream_url, validate_upstream_base_url};
use tempfile::TempDir;

#[test]
fn h2_double_revert_preserves_user_own_claude_settings() {
    let tmp = TempDir::new().unwrap();
    let settings = tmp.path().join("settings.json");
    let data = tmp.path().join("data");

    let user_cfg = r#"{
  "env": {
    "ANTHROPIC_BASE_URL": "https://my-corp-gateway.example.com",
    "ANTHROPIC_AUTH_TOKEN": "corp-token-123",
    "NO_PROXY": "corp.internal"
  }
}
"#;
    fs::write(&settings, user_cfg).unwrap();

    enable_claude_switchgate(&settings, &data, 8787, "sg_local_test").unwrap();
    revert_claude_switchgate(&settings, &data).unwrap();
    // Second revert must be a no-op and never delete the user's own gateway settings
    revert_claude_switchgate(&settings, &data).unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(
        after["env"]["ANTHROPIC_BASE_URL"],
        "https://my-corp-gateway.example.com"
    );
    assert_eq!(after["env"]["ANTHROPIC_AUTH_TOKEN"], "corp-token-123");
    assert_eq!(after["env"]["NO_PROXY"], "corp.internal");
}

#[test]
fn h3_validation_400_mentioning_billing_never_blocks_key() {
    let body = r#"{"type":"error","error":{"type":"invalid_request_error","message":"Tool 'billing_lookup' not found in provided tools"}}"#;
    let dec = classify_http_status(400, None, body, 1000);
    assert!(dec.new_health.is_none());
    assert_eq!(dec.retry_scope, RetryScope::None);
}

#[test]
fn m13_option_a_auto_mode_falls_back_to_least_used_healthy_key() {
    let mk = |id: &str| KeyProfile {
        id: id.into(),
        label: id.into(),
        base_url: "https://api.example.com/v1".into(),
        api_key: SecretString::from(format!("sk-secret-key-for-testing-{id}")),
        masked_key: "sk-s...test".into(),
        auth_header: AuthHeaderMode::XApiKey,
        monthly_limit: 1000,
        warn_pct: 80,
        auto_switch_pct: 95,
    };
    let cfg = AppConfig {
        port: 8787,
        upstream_proxy: None,
        max_body_bytes: 32 * 1024 * 1024,
        global_body_budget_bytes: 64 * 1024 * 1024,
        monthly_reset_day: 1,
        timezone: "UTC".into(),
        cache_read_weight: 0.1,
        routing_mode: RoutingMode::Auto,
        active_key: Some("k1".into()),
        allow_private_ips: false,
        keys: vec![mk("k1"), mk("k2")],
        env_path: PathBuf::from(".env"),
        data_dir: PathBuf::from("."),
    };
    let router = KeyRouter::new(&cfg);

    // Both keys are past 95% auto_switch_pct; k2 has lower usage (96%) than k1 (99%)
    let mut totals = HashMap::new();
    totals.insert(
        "k1".into(),
        TokenUsage {
            input_tokens: 990,
            ..Default::default()
        },
    );
    totals.insert(
        "k2".into(),
        TokenUsage {
            input_tokens: 960,
            ..Default::default()
        },
    );

    let chosen = router
        .select_key(&cfg, &totals, &HashSet::new(), None)
        .expect("Option A must fall back to least-used healthy key instead of hard blocking");
    assert_eq!(chosen.id, "k2");
}

#[test]
fn m6_manual_mode_does_not_silently_switch_when_pinned_key_deleted() {
    let mk = |id: &str| KeyProfile {
        id: id.into(),
        label: id.into(),
        base_url: "https://api.example.com/v1".into(),
        api_key: SecretString::from(format!("sk-secret-key-for-testing-{id}")),
        masked_key: "sk-s...test".into(),
        auth_header: AuthHeaderMode::XApiKey,
        monthly_limit: 1000,
        warn_pct: 80,
        auto_switch_pct: 95,
    };
    let mut cfg = AppConfig {
        port: 8787,
        upstream_proxy: None,
        max_body_bytes: 32 * 1024 * 1024,
        global_body_budget_bytes: 64 * 1024 * 1024,
        monthly_reset_day: 1,
        timezone: "UTC".into(),
        cache_read_weight: 0.1,
        routing_mode: RoutingMode::Manual,
        active_key: Some("k1".into()),
        allow_private_ips: false,
        keys: vec![mk("k1"), mk("k2")],
        env_path: PathBuf::from(".env"),
        data_dir: PathBuf::from("."),
    };
    let router = KeyRouter::new(&cfg);
    // Simulate user deleting k1 while k1 was pinned in Manual mode
    cfg.keys.retain(|k| k.id != "k1");

    assert!(
        router
            .select_key(&cfg, &HashMap::new(), &HashSet::new(), None)
            .is_none(),
        "Manual mode must not silently switch to k2 after k1 is deleted"
    );
}

#[test]
fn l1_l7_l9_l14_security_and_parsing_regressions() {
    // L1: encoded dot traversal rejected, harmless query '..' allowed
    assert!(normalize_upstream_url("https://api.example.com/v1", "/v1/%2e%2e/admin").is_err());
    assert!(normalize_upstream_url("https://api.example.com/v1", "/v1/messages?q=a..b").is_ok());

    // L7: localhost variants, IPv4-mapped IPv6, and CGNAT rejected
    assert!(validate_upstream_base_url("https://localhost./v1", false, false).is_err());
    assert!(validate_upstream_base_url("https://sub.localhost/v1", false, false).is_err());
    assert!(validate_upstream_base_url("https://[::ffff:127.0.0.1]/v1", false, false).is_err());
    assert!(validate_upstream_base_url("https://100.64.0.1/v1", false, false).is_err());

    // L9: UTF-8 BOM and inline comments handled
    let parsed = parse_env_str("\u{feff}SWITCHGATE_PORT=8888 # local port\n");
    assert_eq!(
        parsed.get("SWITCHGATE_PORT").map(String::as_str),
        Some("8888")
    );

    // L14: 502 triggers failover cooldown, short keys fully masked
    let d502 = classify_http_status(502, None, "", 1000);
    assert!(d502.new_health.is_some());
    assert_eq!(d502.retry_scope, RetryScope::DifferentGatewayOnly);
    assert_eq!(mask_secret("sk-short-123456"), "****");
}
