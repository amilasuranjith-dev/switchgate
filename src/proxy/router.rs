use crate::config::{AppConfig, KeyProfile, RoutingMode};
use crate::proxy::sse::TokenUsage;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum KeyHealth {
    Ok,
    Cooling { until_epoch: i64, reason: String },
    Blocked { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsageLevel {
    Normal,
    Warn,
    Over,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryScope {
    None,
    AnyHealthyKey,
    DifferentGatewayOnly,
}

#[derive(Debug, Clone)]
pub struct FailureDecision {
    pub new_health: Option<KeyHealth>,
    pub retry_scope: RetryScope,
    pub alert_message: Option<String>,
}

/// Compute usage level from the 4-counter ledger without mutating key health.
pub fn compute_usage_level(
    usage: &TokenUsage,
    profile: &KeyProfile,
    cache_read_weight: f64,
) -> (UsageLevel, f64, u64) {
    let effective = usage.effective_tokens(cache_read_weight);
    if profile.monthly_limit == 0 {
        return (UsageLevel::Normal, 0.0, effective);
    }
    let pct = (effective as f64 / profile.monthly_limit as f64) * 100.0;
    let level = if pct >= 100.0 {
        UsageLevel::Over
    } else if pct >= f64::from(profile.warn_pct) {
        UsageLevel::Warn
    } else {
        UsageLevel::Normal
    };
    (level, pct, effective)
}

/// Classify an upstream HTTP status code into key health impact and retry eligibility.
pub fn classify_http_status(
    status: u16,
    retry_after_secs: Option<u64>,
    body_hint: &str,
    now_epoch: i64,
) -> FailureDecision {
    match status {
        401 => FailureDecision {
            new_health: Some(KeyHealth::Blocked {
                reason: "invalid_auth".into(),
            }),
            retry_scope: RetryScope::AnyHealthyKey,
            alert_message: Some("Authentication failed (401); key marked blocked".into()),
        },
        402 => FailureDecision {
            new_health: Some(KeyHealth::Blocked {
                reason: "exhausted".into(),
            }),
            retry_scope: RetryScope::AnyHealthyKey,
            alert_message: Some("Quota exhausted (402); key marked blocked".into()),
        },
        400 if is_spend_limit_error(body_hint) => FailureDecision {
            new_health: Some(KeyHealth::Blocked {
                reason: "exhausted".into(),
            }),
            retry_scope: RetryScope::AnyHealthyKey,
            alert_message: Some("Spend limit reached (400); key marked blocked".into()),
        },
        429 => {
            let secs = retry_after_secs.unwrap_or(300).clamp(5, 3600) as i64;
            let reason = if retry_after_secs.is_some() {
                "rate_limited"
            } else {
                "spend_cap_or_rate_limit"
            };
            FailureDecision {
                new_health: Some(KeyHealth::Cooling {
                    until_epoch: now_epoch + secs,
                    reason: reason.into(),
                }),
                retry_scope: RetryScope::AnyHealthyKey,
                alert_message: Some(format!("Rate limited (429); cooling for {secs}s")),
            }
        }
        // 403 may come from a blocked VPN/tunnel exit IP: NEVER invalidate keys!
        403 => FailureDecision {
            new_health: None,
            retry_scope: RetryScope::None,
            alert_message: Some("Forbidden (403) from upstream; key left usable".into()),
        },
        500 | 502 | 503 | 504 | 529 => FailureDecision {
            new_health: Some(KeyHealth::Cooling {
                until_epoch: now_epoch + 30,
                reason: format!("upstream_{status}"),
            }),
            retry_scope: RetryScope::DifferentGatewayOnly,
            alert_message: Some(format!("Upstream error ({status}); short 30s cooldown")),
        },
        _ => FailureDecision {
            new_health: None,
            retry_scope: RetryScope::None,
            alert_message: None,
        },
    }
}

/// Classify a transport/connect/TLS error (likely NetMod tunnel hiccup): NEVER penalize keys!
pub fn classify_transport_error() -> FailureDecision {
    FailureDecision {
        new_health: None,
        retry_scope: RetryScope::DifferentGatewayOnly,
        alert_message: Some(
            "Upstream connection failed (check NetMod tunnel); key left usable".into(),
        ),
    }
}

fn is_spend_limit_error(body_hint: &str) -> bool {
    // Validation errors echo user-controlled text (tool names, ids), so never match loose words.
    let Ok(body) = serde_json::from_str::<serde_json::Value>(body_hint) else {
        return false;
    };
    let field = |name: &str| {
        body["error"][name]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    matches!(
        field("type").as_str(),
        "billing_error" | "insufficient_quota"
    ) || field("code") == "insufficient_quota"
        || field("message").starts_with("your credit balance is too low")
}

/// Sticky, CAS-protected router holding decoupled key health and active routing mode.
pub struct KeyRouter {
    active_key_id: RwLock<Option<String>>,
    routing_mode: RwLock<RoutingMode>,
    health: RwLock<HashMap<String, KeyHealth>>,
}

impl KeyRouter {
    pub fn new(cfg: &AppConfig) -> Self {
        let configured = cfg.active_keys();
        let initial_active = cfg
            .active_key
            .as_ref()
            .filter(|id| configured.iter().any(|k| &k.id == *id))
            .cloned()
            .or_else(|| configured.first().map(|k| k.id.clone()));
        Self {
            active_key_id: RwLock::new(initial_active),
            routing_mode: RwLock::new(cfg.routing_mode),
            health: RwLock::new(HashMap::new()),
        }
    }

    pub fn routing_mode(&self) -> RoutingMode {
        *self.routing_mode.read().expect("routing_mode lock")
    }

    pub fn set_routing_mode(&self, mode: RoutingMode) {
        *self.routing_mode.write().expect("routing_mode lock") = mode;
    }

    pub fn active_key_id(&self) -> Option<String> {
        self.active_key_id
            .read()
            .expect("active_key_id lock")
            .clone()
    }

    /// Manually pin a key as active. Also clears Cooling/Blocked if the user explicitly activates it.
    pub fn pin_key(&self, key_id: &str) {
        *self.active_key_id.write().expect("active_key_id lock") = Some(key_id.to_string());
    }

    pub fn clear_key_health(&self, key_id: &str) {
        self.health.write().expect("health lock").remove(key_id);
    }

    pub fn clear_all_health(&self) {
        self.health.write().expect("health lock").clear();
    }

    pub fn set_key_health(&self, key_id: &str, state: KeyHealth) {
        self.health
            .write()
            .expect("health lock")
            .insert(key_id.to_string(), state);
    }

    pub fn get_health(&self, key_id: &str, now_epoch: i64) -> KeyHealth {
        let map = self.health.read().expect("health lock");
        match map.get(key_id) {
            Some(KeyHealth::Cooling { until_epoch, .. }) if *until_epoch <= now_epoch => {
                KeyHealth::Ok
            }
            Some(other) => other.clone(),
            None => KeyHealth::Ok,
        }
    }

    /// Select the next candidate key for a request, trying each key at most once.
    /// Keeps selection sticky to preserve prompt caches.
    pub fn select_key<'a>(
        &self,
        cfg: &'a AppConfig,
        totals: &HashMap<String, TokenUsage>,
        tried: &HashSet<String>,
        required_diff_gateway: Option<&str>,
    ) -> Option<&'a KeyProfile> {
        let configured = cfg.active_keys();
        if configured.is_empty() {
            return None;
        }
        let now = Utc::now().timestamp();
        let mode = self.routing_mode();

        // In Manual mode, ONLY use the pinned active key (never switch to another account if deleted).
        let mut active_id = self.active_key_id();
        if mode == RoutingMode::Manual {
            if active_id.is_none() {
                let first = configured[0].id.clone();
                self.pin_key(&first);
                active_id = Some(first);
            }
            let id = active_id?;
            if tried.contains(&id) {
                return None;
            }
            return configured.into_iter().find(|k| k.id == id);
        }

        // Auto mode: ensure active_key_id points to a configured key
        if active_id
            .as_deref()
            .is_none_or(|id| !configured.iter().any(|k| k.id == id))
        {
            let first = configured[0].id.clone();
            self.pin_key(&first);
            active_id = Some(first);
        }

        // Pass 1: prefer sticky active key if healthy and below auto_switch_pct
        if let Some(ref id) = active_id
            && !tried.contains(id)
            && let Some(k) = configured.iter().copied().find(|k| k.id == *id)
            && self.is_auto_eligible(
                k,
                totals,
                cfg.cache_read_weight,
                now,
                required_diff_gateway,
                true,
            )
        {
            return Some(k);
        }

        // Pass 1b: pick next healthy key below auto_switch_pct and promote via CAS
        for k in &configured {
            if tried.contains(&k.id) {
                continue;
            }
            if self.is_auto_eligible(
                k,
                totals,
                cfg.cache_read_weight,
                now,
                required_diff_gateway,
                true,
            ) {
                if let Some(ref expected) = active_id {
                    self.compare_and_swap_active(expected, &k.id);
                } else {
                    self.pin_key(&k.id);
                }
                return Some(k);
            }
        }

        // Pass 2 (Option A fallback): all healthy keys are past auto_switch_pct;
        // fall back to the healthy key with the lowest usage % so requests are not hard-blocked.
        let best_fallback = configured
            .iter()
            .copied()
            .filter(|k| {
                !tried.contains(&k.id)
                    && self.is_auto_eligible(
                        k,
                        totals,
                        cfg.cache_read_weight,
                        now,
                        required_diff_gateway,
                        false,
                    )
            })
            .min_by(|a, b| {
                let ua = totals.get(&a.id).cloned().unwrap_or_default();
                let ub = totals.get(&b.id).cloned().unwrap_or_default();
                let (_, pa, _) = compute_usage_level(&ua, a, cfg.cache_read_weight);
                let (_, pb, _) = compute_usage_level(&ub, b, cfg.cache_read_weight);
                pa.total_cmp(&pb)
            });

        if let Some(k) = best_fallback {
            if let Some(ref expected) = active_id {
                self.compare_and_swap_active(expected, &k.id);
            } else {
                self.pin_key(&k.id);
            }
            return Some(k);
        }
        None
    }

    /// Compare-and-swap active key so concurrent failures never cascade-skip multiple keys.
    pub fn compare_and_swap_active(&self, expected_current: &str, next_id: &str) -> bool {
        let mut guard = self.active_key_id.write().expect("active_key_id lock");
        if guard.as_deref() == Some(expected_current) {
            *guard = Some(next_id.to_string());
            true
        } else {
            false
        }
    }

    /// Earliest remaining cooldown seconds across all cooling keys (for 429 Retry-After).
    pub fn min_retry_after_secs(&self, cfg: &AppConfig, now_epoch: i64) -> u64 {
        let map = self.health.read().expect("health lock");
        cfg.active_keys()
            .iter()
            .filter_map(|k| match map.get(&k.id) {
                Some(KeyHealth::Cooling { until_epoch, .. }) if *until_epoch > now_epoch => {
                    Some((*until_epoch - now_epoch) as u64)
                }
                _ => None,
            })
            .min()
            .unwrap_or(30)
            .max(1)
    }

    fn is_auto_eligible(
        &self,
        key: &KeyProfile,
        totals: &HashMap<String, TokenUsage>,
        cache_read_weight: f64,
        now_epoch: i64,
        required_diff_gateway: Option<&str>,
        enforce_threshold: bool,
    ) -> bool {
        if let Some(prev_gw) = required_diff_gateway
            && key.base_url == prev_gw
        {
            return false;
        }
        if !matches!(self.get_health(&key.id, now_epoch), KeyHealth::Ok) {
            return false;
        }
        if !enforce_threshold || key.monthly_limit == 0 {
            return true;
        }
        let usage = totals.get(&key.id).cloned().unwrap_or_default();
        let (_, pct, _) = compute_usage_level(&usage, key, cache_read_weight);
        pct < f64::from(key.auto_switch_pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthHeaderMode;
    use secrecy::SecretString;
    use std::path::PathBuf;

    fn make_cfg(mode: RoutingMode) -> AppConfig {
        let mk = |id: &str, url: &str| KeyProfile {
            id: id.into(),
            label: id.into(),
            base_url: url.into(),
            api_key: SecretString::from(format!("sk-test-{id}")),
            masked_key: "sk-t...test".into(),
            auth_header: AuthHeaderMode::XApiKey,
            monthly_limit: 1000,
            warn_pct: 80,
            auto_switch_pct: 95,
        };
        AppConfig {
            port: 8787,
            upstream_proxy: None,
            max_body_bytes: 32 * 1024 * 1024,
            global_body_budget_bytes: 64 * 1024 * 1024,
            monthly_reset_day: 1,
            timezone: "UTC".into(),
            cache_read_weight: 0.1,
            routing_mode: mode,
            active_key: None,
            allow_private_ips: false,
            keys: vec![
                mk("k1", "https://gw1.example.com/v1"),
                mk("k2", "https://gw1.example.com/v1"),
                mk("k3", "https://gw2.example.com/v1"),
            ],
            env_path: PathBuf::from(".env"),
            data_dir: PathBuf::from("."),
        }
    }

    #[test]
    fn forbidden_403_and_dead_tunnel_leave_every_key_usable() {
        let cfg = make_cfg(RoutingMode::Auto);
        let router = KeyRouter::new(&cfg);
        let now = Utc::now().timestamp();

        let d403 = classify_http_status(403, None, "forbidden", now);
        assert!(d403.new_health.is_none());
        assert_eq!(d403.retry_scope, RetryScope::None);

        let dtunnel = classify_transport_error();
        assert!(dtunnel.new_health.is_none());
        assert_eq!(dtunnel.retry_scope, RetryScope::DifferentGatewayOnly);

        for k in &cfg.keys {
            assert_eq!(router.get_health(&k.id, now), KeyHealth::Ok);
        }
    }

    #[test]
    fn manual_mode_never_retries_another_key() {
        let cfg = make_cfg(RoutingMode::Manual);
        let router = KeyRouter::new(&cfg);
        let totals = HashMap::new();
        let mut tried = HashSet::new();

        let first = router.select_key(&cfg, &totals, &tried, None).unwrap();
        assert_eq!(first.id, "k1");
        tried.insert(first.id.clone());

        assert!(router.select_key(&cfg, &totals, &tried, None).is_none());
    }

    #[test]
    fn cas_prevents_concurrent_failures_from_skipping_multiple_keys() {
        let cfg = make_cfg(RoutingMode::Auto);
        let router = KeyRouter::new(&cfg);

        // Two concurrent tasks both saw "k1" fail and try to promote "k2" / "k3"
        assert!(router.compare_and_swap_active("k1", "k2"));
        assert!(!router.compare_and_swap_active("k1", "k3"));
        assert_eq!(router.active_key_id().as_deref(), Some("k2"));
    }

    #[test]
    fn health_and_usage_level_are_decoupled() {
        let cfg = make_cfg(RoutingMode::Auto);
        let usage = TokenUsage {
            input_tokens: 850,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };
        let (lvl, pct, _) = compute_usage_level(&usage, &cfg.keys[0], 0.1);
        assert_eq!(lvl, UsageLevel::Warn);
        assert!((pct - 85.0).abs() < 0.01);
    }
}
