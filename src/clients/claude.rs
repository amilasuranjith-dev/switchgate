use crate::security::write_private_file;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientSwitchError {
    #[error("IO error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("JSON parse error: {0}")]
    Json(String),
    #[error("concurrent modification detected on {0}; retry the operation")]
    ConcurrentWrite(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeMode {
    PrimaryOauth,
    SwitchgateProxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClaudeRestoreState {
    env_existed: bool,
    prev_base_url: Option<String>,
    prev_auth_token: Option<String>,
    prev_no_proxy: Option<String>,
}

/// Default Claude Code CLI user settings path (`~/.claude/settings.json`).
pub fn default_claude_settings_path() -> PathBuf {
    if let Ok(custom) = std::env::var("CLAUDE_CONFIG_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom.trim()).join("settings.json");
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".claude")
        .join("settings.json")
}

/// Detect whether Claude Code CLI is currently routed through SwitchGate or using Primary OAuth.
pub fn claude_status(settings_path: &Path, port: u16) -> ClaudeMode {
    let expected = format!("http://127.0.0.1:{port}");
    if let Ok(raw) = fs::read_to_string(settings_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(url) = val
            .get("env")
            .and_then(|e| e.get("ANTHROPIC_BASE_URL"))
            .and_then(Value::as_str)
        && url.trim_end_matches('/') == expected
    {
        return ClaudeMode::SwitchgateProxy;
    }
    ClaudeMode::PrimaryOauth
}

/// Merge loopback hosts into an existing `NO_PROXY` string without dropping user entries.
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut parts: Vec<String> = existing
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    for required in ["127.0.0.1", "localhost", "::1"] {
        if !parts.iter().any(|p| p.eq_ignore_ascii_case(required)) {
            parts.push(required.to_string());
        }
    }
    parts.join(",")
}

/// Route Claude Code CLI through SwitchGate using `ANTHROPIC_AUTH_TOKEN` (replaces OAuth immediately).
/// Saves an immutable original backup and exact previous key values for 1-click revert.
pub fn enable_claude_switchgate(
    settings_path: &Path,
    data_dir: &Path,
    port: u16,
    local_token: &str,
) -> Result<(), ClientSwitchError> {
    let target_path = resolve_symlink(settings_path);
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ClientSwitchError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let original_raw = if target_path.exists() {
        fs::read_to_string(&target_path).map_err(|source| ClientSwitchError::Io {
            path: target_path.clone(),
            source,
        })?
    } else {
        "{}".to_string()
    };

    // Save immutable first-time backup with owner-only ACL
    let backup_dir = data_dir.join("backups");
    fs::create_dir_all(&backup_dir).map_err(|source| ClientSwitchError::Io {
        path: backup_dir.clone(),
        source,
    })?;
    let backup_path = backup_dir.join("claude-settings-original.json");
    if !backup_path.exists() && target_path.exists() {
        write_private_file(&backup_path, original_raw.as_bytes()).map_err(|source| {
            ClientSwitchError::Io {
                path: backup_path.clone(),
                source,
            }
        })?;
    }

    let mut root: Value =
        serde_json::from_str(&original_raw).map_err(|e| ClientSwitchError::Json(e.to_string()))?;
    let obj = root.as_object_mut().ok_or_else(|| {
        ClientSwitchError::Json("settings.json root must be a JSON object".into())
    })?;

    let restore_path = data_dir.join("claude-restore-state.json");
    // Snapshot whenever the file holds the user's own values, never when it already holds ours.
    if !is_switchgate_env(obj.get("env").and_then(Value::as_object)) {
        let env_obj = obj.get("env").and_then(Value::as_object);
        let state = ClaudeRestoreState {
            env_existed: env_obj.is_some(),
            prev_base_url: env_obj
                .and_then(|e| e.get("ANTHROPIC_BASE_URL"))
                .and_then(Value::as_str)
                .map(String::from),
            prev_auth_token: env_obj
                .and_then(|e| e.get("ANTHROPIC_AUTH_TOKEN"))
                .and_then(Value::as_str)
                .map(String::from),
            prev_no_proxy: env_obj
                .and_then(|e| e.get("NO_PROXY"))
                .and_then(Value::as_str)
                .map(String::from),
        };
        let state_json = serde_json::to_string_pretty(&state)
            .map_err(|e| ClientSwitchError::Json(e.to_string()))?;
        write_private_file(&restore_path, state_json.as_bytes()).map_err(|source| {
            ClientSwitchError::Io {
                path: restore_path.clone(),
                source,
            }
        })?;
    }

    let env_entry = obj
        .entry("env".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let env_map = env_entry
        .as_object_mut()
        .ok_or_else(|| ClientSwitchError::Json("\"env\" must be a JSON object".into()))?;

    let existing_no_proxy = env_map
        .get("NO_PROXY")
        .and_then(Value::as_str)
        .map(String::from);

    // Claude Code expects ANTHROPIC_BASE_URL without `/v1` suffix
    env_map.insert(
        "ANTHROPIC_BASE_URL".into(),
        Value::String(format!("http://127.0.0.1:{port}")),
    );
    // ANTHROPIC_AUTH_TOKEN replaces OAuth login immediately without approval prompt
    env_map.insert(
        "ANTHROPIC_AUTH_TOKEN".into(),
        Value::String(local_token.to_string()),
    );
    env_map.insert(
        "NO_PROXY".into(),
        Value::String(merge_no_proxy(existing_no_proxy.as_deref())),
    );

    let updated = serde_json::to_string_pretty(&root)
        .map_err(|e| ClientSwitchError::Json(e.to_string()))?
        + "\n";
    atomic_write_verified(&target_path, &original_raw, &updated)
}

/// Revert Claude Code CLI cleanly back to Primary OAuth login.
/// Works offline even when the SwitchGate daemon is stopped.
pub fn revert_claude_switchgate(
    settings_path: &Path,
    data_dir: &Path,
) -> Result<(), ClientSwitchError> {
    let target_path = resolve_symlink(settings_path);
    if !target_path.exists() {
        return Ok(());
    }

    let original_raw =
        fs::read_to_string(&target_path).map_err(|source| ClientSwitchError::Io {
            path: target_path.clone(),
            source,
        })?;
    let mut root: Value =
        serde_json::from_str(&original_raw).map_err(|e| ClientSwitchError::Json(e.to_string()))?;
    let obj = root.as_object_mut().ok_or_else(|| {
        ClientSwitchError::Json("settings.json root must be a JSON object".into())
    })?;

    let restore_path = data_dir.join("claude-restore-state.json");
    if !is_switchgate_env(obj.get("env").and_then(Value::as_object)) {
        // Already reverted, or the user changed it by hand: nothing here is ours to remove.
        let _ = fs::remove_file(&restore_path);
        return Ok(());
    }
    let saved: Option<ClaudeRestoreState> = fs::read_to_string(&restore_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    if let Some(env_map) = obj.get_mut("env").and_then(Value::as_object_mut) {
        match &saved {
            Some(st) => {
                restore_key(env_map, "ANTHROPIC_BASE_URL", &st.prev_base_url);
                restore_key(env_map, "ANTHROPIC_AUTH_TOKEN", &st.prev_auth_token);
                restore_key(env_map, "NO_PROXY", &st.prev_no_proxy);
            }
            None => {
                env_map.remove("ANTHROPIC_BASE_URL");
                env_map.remove("ANTHROPIC_AUTH_TOKEN");
                // No snapshot: drop only the loopback entries that enable() adds.
                let rest = env_map
                    .get("NO_PROXY")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !["", "127.0.0.1", "localhost", "::1"].contains(p))
                    .collect::<Vec<_>>()
                    .join(",");
                restore_key(env_map, "NO_PROXY", &Some(rest).filter(|r| !r.is_empty()));
            }
        }
        let remove_env = env_map.is_empty() && saved.as_ref().is_none_or(|s| !s.env_existed);
        if remove_env {
            obj.remove("env");
        }
    }

    let updated = serde_json::to_string_pretty(&root)
        .map_err(|e| ClientSwitchError::Json(e.to_string()))?
        + "\n";
    atomic_write_verified(&target_path, &original_raw, &updated)?;
    let _ = fs::remove_file(&restore_path);
    Ok(())
}

/// True when the settings currently hold the values written by `enable_claude_switchgate`.
fn is_switchgate_env(env: Option<&Map<String, Value>>) -> bool {
    let get = |k: &str| env.and_then(|e| e.get(k)).and_then(Value::as_str);
    get("ANTHROPIC_BASE_URL").is_some_and(|u| u.starts_with("http://127.0.0.1:"))
        && get("ANTHROPIC_AUTH_TOKEN").is_some_and(|t| t.starts_with("sg_local_"))
}

fn restore_key(map: &mut Map<String, Value>, key: &str, prev: &Option<String>) {
    match prev {
        Some(v) => {
            map.insert(key.to_string(), Value::String(v.clone()));
        }
        None => {
            map.remove(key);
        }
    }
}

pub(crate) fn resolve_symlink(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Atomic file replacement with pre-rename conflict check and Windows sharing-violation retry.
pub(crate) fn atomic_write_verified(
    target_path: &Path,
    expected_before: &str,
    new_content: &str,
) -> Result<(), ClientSwitchError> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".switchgate.{}.tmp", std::process::id()));

    // Holds the local token (and other providers' keys), so it stays owner-only after the rename.
    write_private_file(&tmp_path, new_content.as_bytes()).map_err(|source| {
        ClientSwitchError::Io {
            path: tmp_path.clone(),
            source,
        }
    })?;

    // Re-read and compare immediately before replacing to avoid clobbering concurrent writes
    if target_path.exists() {
        let current = fs::read_to_string(target_path).map_err(|source| ClientSwitchError::Io {
            path: target_path.to_path_buf(),
            source,
        })?;
        if current != expected_before {
            let _ = fs::remove_file(&tmp_path);
            return Err(ClientSwitchError::ConcurrentWrite(
                target_path.to_path_buf(),
            ));
        }
    }

    // Retry briefly on Windows sharing violations (os error 32 / PermissionDenied)
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp_path, target_path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                // On Windows, fs::rename over an existing file can fail with AlreadyExists/PermissionDenied
                #[cfg(windows)]
                if target_path.exists() && fs::copy(&tmp_path, target_path).is_ok() {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(());
                }
                last_err = Some(e);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(40 * (attempt + 1)));
                }
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    Err(ClientSwitchError::Io {
        path: target_path.to_path_buf(),
        source: last_err.unwrap_or_else(|| std::io::Error::other("rename failed")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn enable_and_revert_restores_preexisting_values_and_other_settings() {
        let tmp = TempDir::new().unwrap();
        let settings_path = tmp.path().join("settings.json");
        let data_dir = tmp.path().join("data");

        let initial = r#"{
  "theme": "dark",
  "model": "sonnet",
  "env": {
    "NO_PROXY": "corp.internal",
    "CUSTOM_FLAG": "keep-me"
  }
}
"#;
        fs::write(&settings_path, initial).unwrap();

        enable_claude_switchgate(&settings_path, &data_dir, 8787, "sg_local_tok").unwrap();
        assert_eq!(
            claude_status(&settings_path, 8787),
            ClaudeMode::SwitchgateProxy
        );

        let after_enable: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(
            after_enable["env"]["ANTHROPIC_BASE_URL"],
            "http://127.0.0.1:8787"
        );
        assert_eq!(after_enable["env"]["ANTHROPIC_AUTH_TOKEN"], "sg_local_tok");
        assert_eq!(
            after_enable["env"]["NO_PROXY"],
            "corp.internal,127.0.0.1,localhost,::1"
        );
        assert_eq!(after_enable["env"]["CUSTOM_FLAG"], "keep-me");
        assert_eq!(after_enable["theme"], "dark");

        // Now revert offline
        revert_claude_switchgate(&settings_path, &data_dir).unwrap();
        assert_eq!(
            claude_status(&settings_path, 8787),
            ClaudeMode::PrimaryOauth
        );

        let after_revert: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert!(after_revert["env"].get("ANTHROPIC_BASE_URL").is_none());
        assert!(after_revert["env"].get("ANTHROPIC_AUTH_TOKEN").is_none());
        assert_eq!(after_revert["env"]["NO_PROXY"], "corp.internal");
        assert_eq!(after_revert["env"]["CUSTOM_FLAG"], "keep-me");
        assert_eq!(after_revert["theme"], "dark");
    }
}
