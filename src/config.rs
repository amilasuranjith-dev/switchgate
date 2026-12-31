use crate::proxy::transport::build_upstream_client;
use crate::security::{
    SecurityError, enforce_owner_only_acl, generate_token, mask_secret, validate_upstream_base_url,
    write_private_file,
};
use arc_swap::ArcSwap;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read env file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error(transparent)]
    Security(#[from] SecurityError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthHeaderMode {
    XApiKey,
    Bearer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Manual,
    Auto,
}

#[derive(Clone)]
pub struct KeyProfile {
    pub id: String,
    pub label: String,
    pub base_url: String,
    pub api_key: SecretString,
    pub masked_key: String,
    pub auth_header: AuthHeaderMode,
    pub monthly_limit: u64,
    pub warn_pct: u8,
    pub auto_switch_pct: u8,
}

impl std::fmt::Debug for KeyProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyProfile")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("masked_key", &self.masked_key)
            .field("auth_header", &self.auth_header)
            .field("monthly_limit", &self.monthly_limit)
            .field("warn_pct", &self.warn_pct)
            .field("auto_switch_pct", &self.auto_switch_pct)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub port: u16,
    pub upstream_proxy: Option<String>,
    pub max_body_bytes: usize,
    pub global_body_budget_bytes: usize,
    pub monthly_reset_day: u8,
    pub timezone: String,
    pub cache_read_weight: f64,
    pub routing_mode: RoutingMode,
    pub active_key: Option<String>,
    pub allow_private_ips: bool,
    pub keys: Vec<KeyProfile>,
    pub env_path: PathBuf,
    pub data_dir: PathBuf,
}

impl AppConfig {
    pub fn find_key(&self, id: &str) -> Option<&KeyProfile> {
        self.keys.iter().find(|k| k.id == id)
    }

    pub fn active_keys(&self) -> Vec<&KeyProfile> {
        self.keys
            .iter()
            .filter(|k| !k.base_url.is_empty() && !k.api_key.expose_secret().is_empty())
            .collect()
    }
}

/// Default external data directory (`%APPDATA%\switchgate` on Windows, `~/.config/switchgate` on Unix).
pub fn default_data_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("switchgate")
}

/// Default external `.env` path (strictly outside any Git repo).
pub fn default_env_path() -> PathBuf {
    default_data_dir().join(".env")
}

/// Parse a `.env` file strictly into a map without exporting anything into process env.
pub fn parse_env_str(content: &str) -> HashMap<String, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let raw_val = v.trim();
            let val = if ((raw_val.starts_with('"') && raw_val.ends_with('"'))
                || (raw_val.starts_with('\'') && raw_val.ends_with('\'')))
                && raw_val.len() >= 2
            {
                raw_val[1..raw_val.len() - 1].to_string()
            } else {
                // Strip unquoted inline comments preceded by whitespace (` # ...`)
                raw_val
                    .split(" #")
                    .next()
                    .unwrap_or(raw_val)
                    .trim()
                    .to_string()
            };
            map.insert(key.to_string(), val);
        }
    }
    map
}

/// Validate key ID format (`[a-zA-Z0-9_-]+`, max 32 chars).
pub fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Load and strictly validate `AppConfig` from one explicit `.env` file path.
pub fn load_config_from_path(
    env_path: &Path,
    data_dir: &Path,
    allow_insecure_http_for_test: bool,
) -> Result<AppConfig, ConfigError> {
    let raw = fs::read_to_string(env_path).map_err(|source| ConfigError::Io {
        path: env_path.to_path_buf(),
        source,
    })?;
    let map = parse_env_str(&raw);

    let port: u16 = map
        .get("SWITCHGATE_PORT")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u16>()
                .map_err(|_| ConfigError::Invalid(format!("invalid SWITCHGATE_PORT: {s}")))
        })
        .transpose()?
        .unwrap_or(8787);

    let upstream_proxy = map
        .get("SWITCHGATE_UPSTREAM_PROXY")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // reqwest accepts unknown schemes and then silently connects directly, bypassing the tunnel.
    if let Some(p) = &upstream_proxy
        && !["http://", "https://", "socks5://", "socks5h://"]
            .iter()
            .any(|s| p.to_ascii_lowercase().starts_with(s))
    {
        return Err(ConfigError::Invalid(
            "SWITCHGATE_UPSTREAM_PROXY must start with http://, https://, socks5:// or socks5h://"
                .into(),
        ));
    }

    let max_body_mb: usize = map
        .get("SWITCHGATE_MAX_BODY_MB")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| ConfigError::Invalid(format!("invalid SWITCHGATE_MAX_BODY_MB: {s}")))
        })
        .transpose()?
        .unwrap_or(32)
        .clamp(1, 128);

    let global_budget_mb: usize = map
        .get("SWITCHGATE_GLOBAL_BODY_BUDGET_MB")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<usize>().map_err(|_| {
                ConfigError::Invalid(format!("invalid SWITCHGATE_GLOBAL_BODY_BUDGET_MB: {s}"))
            })
        })
        .transpose()?
        .unwrap_or(64)
        .max(max_body_mb);

    let monthly_reset_day: u8 = map
        .get("SWITCHGATE_MONTHLY_RESET_DAY")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u8>().map_err(|_| {
                ConfigError::Invalid(format!("invalid SWITCHGATE_MONTHLY_RESET_DAY: {s}"))
            })
        })
        .transpose()?
        .unwrap_or(1)
        .clamp(1, 28);

    let timezone = map
        .get("SWITCHGATE_TIMEZONE")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "UTC".into());

    let cache_read_weight: f64 = map
        .get("SWITCHGATE_CACHE_READ_WEIGHT")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<f64>().map_err(|_| {
                ConfigError::Invalid(format!("invalid SWITCHGATE_CACHE_READ_WEIGHT: {s}"))
            })
        })
        .transpose()?
        .unwrap_or(0.1)
        .clamp(0.0, 1.0);

    let routing_mode = match map
        .get("SWITCHGATE_ROUTING_MODE")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("auto") => RoutingMode::Auto,
        _ => RoutingMode::Manual,
    };

    let active_key = map
        .get("SWITCHGATE_ACTIVE_KEY")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let allow_private_ips = matches!(
        map.get("SWITCHGATE_ALLOW_PRIVATE_IPS")
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes")
    );

    let key_ids_raw = map.get("SWITCHGATE_KEYS").cloned().unwrap_or_default();
    let mut keys = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for raw_id in key_ids_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_key_id(raw_id) {
            return Err(ConfigError::Invalid(format!(
                "invalid key id '{raw_id}' in SWITCHGATE_KEYS"
            )));
        }
        if !seen.insert(raw_id.to_string()) {
            return Err(ConfigError::Invalid(format!(
                "duplicate key id '{raw_id}' in SWITCHGATE_KEYS"
            )));
        }

        let prefix = format!("SWITCHGATE_KEY_{raw_id}_");
        let label = map
            .get(&format!("{prefix}LABEL"))
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| raw_id.to_string());

        let raw_base_url = map
            .get(&format!("{prefix}BASE_URL"))
            .map(|s| s.trim())
            .unwrap_or("");
        let raw_api_key = map
            .get(&format!("{prefix}API_KEY"))
            .map(|s| s.trim())
            .unwrap_or("");

        // Allow placeholder entries in .env while user hasn't pasted keys yet,
        // but validate any non-empty Base URL strictly.
        let base_url = if raw_base_url.is_empty() {
            String::new()
        } else {
            validate_upstream_base_url(
                raw_base_url,
                allow_private_ips,
                allow_insecure_http_for_test,
            )?
        };

        let auth_header = match map
            .get(&format!("{prefix}AUTH_HEADER"))
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("bearer" | "authorization") => AuthHeaderMode::Bearer,
            _ => AuthHeaderMode::XApiKey,
        };

        let monthly_limit: u64 = map
            .get(&format!("{prefix}MONTHLY_LIMIT"))
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u64>().map_err(|_| {
                    ConfigError::Invalid(format!("invalid monthly limit for key '{raw_id}': {s}"))
                })
            })
            .transpose()?
            .unwrap_or(5_000_000);

        let warn_pct: u8 = map
            .get(&format!("{prefix}WARN_PCT"))
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u8>().map_err(|_| {
                    ConfigError::Invalid(format!("invalid warn_pct for key '{raw_id}': {s}"))
                })
            })
            .transpose()?
            .unwrap_or(80)
            .clamp(1, 100);

        let auto_switch_pct: u8 = map
            .get(&format!("{prefix}AUTO_SWITCH_PCT"))
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u8>().map_err(|_| {
                    ConfigError::Invalid(format!("invalid auto_switch_pct for key '{raw_id}': {s}"))
                })
            })
            .transpose()?
            .unwrap_or(95)
            .clamp(1, 100);

        keys.push(KeyProfile {
            id: raw_id.to_string(),
            label,
            base_url,
            masked_key: mask_secret(raw_api_key),
            api_key: SecretString::from(raw_api_key.to_string()),
            auth_header,
            monthly_limit,
            warn_pct,
            auto_switch_pct,
        });
    }

    Ok(AppConfig {
        port,
        upstream_proxy,
        max_body_bytes: max_body_mb * 1024 * 1024,
        global_body_budget_bytes: global_budget_mb * 1024 * 1024,
        monthly_reset_day,
        timezone,
        cache_read_weight,
        routing_mode,
        active_key,
        allow_private_ips,
        keys,
        env_path: env_path.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
    })
}

/// Create an empty, owner-only `.env` on first launch so the dashboard can open and add keys.
pub fn ensure_env_file(env_path: &Path) -> Result<(), ConfigError> {
    if env_path.exists() {
        return Ok(());
    }
    let io = |source| ConfigError::Io {
        path: env_path.to_path_buf(),
        source,
    };
    if let Some(parent) = env_path.parent() {
        fs::create_dir_all(parent).map_err(io)?;
    }
    write_private_file(env_path, b"SWITCHGATE_PORT=8787\nSWITCHGATE_KEYS=\n").map_err(io)
}

/// Load or create the persistent local proxy token (`sg_local_...`) with owner-only ACL.
pub fn load_or_create_local_token(data_dir: &Path) -> Result<SecretString, ConfigError> {
    fs::create_dir_all(data_dir).map_err(|source| ConfigError::Io {
        path: data_dir.to_path_buf(),
        source,
    })?;
    let token_path = data_dir.join("local.token");
    if token_path.exists() {
        let content = fs::read_to_string(&token_path).map_err(|source| ConfigError::Io {
            path: token_path.clone(),
            source,
        })?;
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::from(trimmed.to_string()));
        }
    }
    let token = generate_token("sg_local_");
    write_private_file(&token_path, format!("{token}\n").as_bytes()).map_err(|source| {
        ConfigError::Io {
            path: token_path.clone(),
            source,
        }
    })?;
    Ok(SecretString::from(token))
}

/// Thread-safe, atomic hot-reloadable configuration store.
pub struct ConfigStore {
    inner: ArcSwap<AppConfig>,
    allow_insecure_http_for_test: bool,
    write_lock: std::sync::Mutex<()>,
}

impl ConfigStore {
    pub fn new(initial: AppConfig, allow_insecure_http_for_test: bool) -> Self {
        Self {
            inner: ArcSwap::from_pointee(initial),
            allow_insecure_http_for_test,
            write_lock: std::sync::Mutex::new(()),
        }
    }

    pub fn current(&self) -> Arc<AppConfig> {
        self.inner.load_full()
    }

    /// Validate the full `.env` file before swapping; keeps old config intact on any error.
    pub fn reload(&self) -> Result<Arc<AppConfig>, ConfigError> {
        let _guard = self.write_lock.lock().expect("config write lock");
        let arc_next = Arc::new(self.load_validated()?);
        self.inner.store(arc_next.clone());
        Ok(arc_next)
    }

    fn load_validated(&self) -> Result<AppConfig, ConfigError> {
        let old = self.current();
        let next = load_config_from_path(
            &old.env_path,
            &old.data_dir,
            self.allow_insecure_http_for_test,
        )?;
        if next.port != old.port {
            return Err(ConfigError::Invalid(format!(
                "SWITCHGATE_PORT changed from {} to {}; restart SwitchGate to apply it",
                old.port, next.port
            )));
        }
        build_upstream_client(next.upstream_proxy.as_deref())
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        Ok(next)
    }

    /// Atomically persist an updated `AppConfig` to the external `.env` file (owner-only ACL)
    /// and swap it into memory.
    /// Starts from the file on disk, so edits made there since the last reload are not lost,
    /// and holds one lock so concurrent saves cannot drop each other.
    pub fn update(&self, edit: impl FnOnce(&mut AppConfig)) -> Result<Arc<AppConfig>, ConfigError> {
        let _guard = self.write_lock.lock().expect("config write lock");
        let mut next = self.load_validated()?;
        edit(&mut next);
        write_config_to_env(&next)?;
        let arc_next = Arc::new(next);
        self.inner.store(arc_next.clone());
        Ok(arc_next)
    }
}

/// Serialize `AppConfig` cleanly into the external `.env` file with owner-only ACL.
pub fn write_config_to_env(cfg: &AppConfig) -> Result<(), ConfigError> {
    if let Some(parent) = cfg.env_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut out = String::with_capacity(2048);
    out.push_str("# SwitchGate External Configuration (managed with owner-only ACL)\n");
    out.push_str(&format!("SWITCHGATE_PORT={}\n", cfg.port));
    out.push_str(&format!(
        "SWITCHGATE_UPSTREAM_PROXY={}\n",
        cfg.upstream_proxy.as_deref().unwrap_or("")
    ));
    out.push_str(&format!(
        "SWITCHGATE_MAX_BODY_MB={}\n",
        cfg.max_body_bytes / (1024 * 1024)
    ));
    out.push_str(&format!(
        "SWITCHGATE_GLOBAL_BODY_BUDGET_MB={}\n",
        cfg.global_body_budget_bytes / (1024 * 1024)
    ));
    out.push_str(&format!(
        "SWITCHGATE_MONTHLY_RESET_DAY={}\n",
        cfg.monthly_reset_day
    ));
    out.push_str(&format!("SWITCHGATE_TIMEZONE={}\n", cfg.timezone));
    out.push_str(&format!(
        "SWITCHGATE_CACHE_READ_WEIGHT={}\n",
        cfg.cache_read_weight
    ));
    out.push_str(&format!(
        "SWITCHGATE_ROUTING_MODE={}\n",
        match cfg.routing_mode {
            RoutingMode::Auto => "auto",
            RoutingMode::Manual => "manual",
        }
    ));
    if let Some(ref active) = cfg.active_key {
        out.push_str(&format!(
            "SWITCHGATE_ACTIVE_KEY={}\n",
            sanitize_env_val(active)
        ));
    }
    if cfg.allow_private_ips {
        out.push_str("SWITCHGATE_ALLOW_PRIVATE_IPS=true\n");
    }

    let ids: Vec<&str> = cfg.keys.iter().map(|k| k.id.as_str()).collect();
    out.push_str(&format!("\nSWITCHGATE_KEYS={}\n", ids.join(",")));

    for k in &cfg.keys {
        let p = format!("SWITCHGATE_KEY_{}_", k.id);
        let header = match k.auth_header {
            AuthHeaderMode::XApiKey => "x-api-key",
            AuthHeaderMode::Bearer => "bearer",
        };
        out.push_str(&format!("\n# {}\n", sanitize_env_val(&k.label)));
        out.push_str(&format!("{p}LABEL={}\n", sanitize_env_val(&k.label)));
        out.push_str(&format!("{p}BASE_URL={}\n", sanitize_env_val(&k.base_url)));
        out.push_str(&format!(
            "{p}API_KEY={}\n",
            sanitize_env_val(k.api_key.expose_secret())
        ));
        out.push_str(&format!("{p}AUTH_HEADER={header}\n"));
        out.push_str(&format!("{p}MONTHLY_LIMIT={}\n", k.monthly_limit));
        out.push_str(&format!("{p}WARN_PCT={}\n", k.warn_pct));
        out.push_str(&format!("{p}AUTO_SWITCH_PCT={}\n", k.auto_switch_pct));
    }

    let tmp_path = cfg.env_path.with_extension("env.tmp");
    write_private_file(&tmp_path, out.as_bytes()).map_err(|source| ConfigError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    if fs::rename(&tmp_path, &cfg.env_path).is_err() {
        fs::copy(&tmp_path, &cfg.env_path).map_err(|source| ConfigError::Io {
            path: cfg.env_path.clone(),
            source,
        })?;
        let _ = fs::remove_file(&tmp_path);
    }
    let _ = enforce_owner_only_acl(&cfg.env_path);
    Ok(())
}

fn sanitize_env_val(v: &str) -> String {
    v.replace(['\r', '\n'], "").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn loads_external_env_and_redacts_debug() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        fs::write(
            &env_path,
            r#"
SWITCHGATE_PORT=8899
SWITCHGATE_KEYS=kk1,kk2
SWITCHGATE_KEY_kk1_LABEL=Primary Pool
SWITCHGATE_KEY_kk1_BASE_URL=https://api.example.com/v1
SWITCHGATE_KEY_kk1_API_KEY=sk-secret-value-123456
SWITCHGATE_KEY_kk1_AUTH_HEADER=bearer
SWITCHGATE_KEY_kk2_LABEL=Standby
"#,
        )
        .unwrap();

        let cfg = load_config_from_path(&env_path, tmp.path(), false).unwrap();
        assert_eq!(cfg.port, 8899);
        assert_eq!(cfg.keys.len(), 2);
        assert_eq!(cfg.keys[0].id, "kk1");
        assert_eq!(cfg.keys[0].auth_header, AuthHeaderMode::Bearer);
        assert_eq!(cfg.active_keys().len(), 1);

        let dbg = format!("{:?}", cfg.keys[0]);
        assert!(!dbg.contains("sk-secret-value-123456"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn reload_keeps_previous_config_on_validation_error() {
        let tmp = TempDir::new().unwrap();
        let env_path = tmp.path().join(".env");
        fs::write(
            &env_path,
            "SWITCHGATE_KEYS=k1\nSWITCHGATE_KEY_k1_BASE_URL=https://api.example.com/v1\nSWITCHGATE_KEY_k1_API_KEY=sk-12345678901\n",
        )
        .unwrap();

        let cfg = load_config_from_path(&env_path, tmp.path(), false).unwrap();
        let store = ConfigStore::new(cfg, false);

        // Write broken http:// URL (rejected)
        fs::write(
            &env_path,
            "SWITCHGATE_KEYS=k1\nSWITCHGATE_KEY_k1_BASE_URL=http://insecure.example.com/v1\n",
        )
        .unwrap();

        assert!(store.reload().is_err());
        assert_eq!(
            store.current().keys[0].base_url,
            "https://api.example.com/v1"
        );
    }
}
