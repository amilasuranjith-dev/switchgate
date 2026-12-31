use crate::clients::claude::{ClientSwitchError, atomic_write_verified, resolve_symlink};
use jsonc_parser::ast::{Object, ObjectProp, Value as AstValue};
use jsonc_parser::common::Ranged;
use jsonc_parser::{ParseOptions, parse_to_ast};
use std::fs;
use std::path::{Path, PathBuf};

/// Default OpenCode config path (`~/.config/opencode/opencode.json`).
pub fn default_opencode_config_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("opencode")
        .join("opencode.json")
}

/// Check if the `switchgate` provider is currently registered in OpenCode's JSONC config.
pub fn is_opencode_enabled(config_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(config_path) else {
        return false;
    };
    let Ok(ast) = parse_to_ast(&raw, &Default::default(), &ParseOptions::default()) else {
        return false;
    };
    let Some(AstValue::Object(root)) = ast.value else {
        return false;
    };
    find_providers_object(&root)
        .and_then(|(_, obj)| find_prop(obj, "switchgate"))
        .is_some()
}

/// Non-destructively add or update the `switchgate` provider in OpenCode's JSONC file.
/// - Detects whether the file uses `providers` (v2 native) or `provider` (v1).
/// - Uses AST byte-range splicing so comments and existing providers (like `tokenrouter`)
///   remain byte-for-byte unchanged.
pub fn enable_opencode_switchgate(
    config_path: &Path,
    port: u16,
    local_token: &str,
) -> Result<(), ClientSwitchError> {
    let config_path = &resolve_symlink(config_path);
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ClientSwitchError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let original_raw = if config_path.exists() {
        fs::read_to_string(config_path).map_err(|source| ClientSwitchError::Io {
            path: config_path.to_path_buf(),
            source,
        })?
    } else {
        "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"provider\": {}\n}\n"
            .to_string()
    };

    let ast = parse_to_ast(&original_raw, &Default::default(), &ParseOptions::default())
        .map_err(|e| ClientSwitchError::Json(e.to_string()))?;
    let Some(AstValue::Object(root)) = ast.value else {
        return Err(ClientSwitchError::Json(
            "opencode.json root must be an object".into(),
        ));
    };

    // OpenCode's @ai-sdk/anthropic expects baseURL ending in `/v1`
    let native_v2 = find_providers_object(&root).is_some_and(|(key, _)| key == "providers");
    // V1 `provider` entries use npm/options; V2 `providers` entries use package/settings.
    let (pkg_key, pkg, opt_key) = if native_v2 {
        ("package", "aisdk:@ai-sdk/anthropic", "settings")
    } else {
        ("npm", "@ai-sdk/anthropic", "options")
    };
    let sg_block = format!(
        "\"switchgate\": {{\n      \"{pkg_key}\": \"{pkg}\",\n      \"name\": \"SwitchGate Local Router\",\n      \"{opt_key}\": {{\n        \"baseURL\": \"http://127.0.0.1:{port}/v1\",\n        \"apiKey\": \"{local_token}\"\n      }},\n      \"models\": {{\n        \"claude-haiku-5-5\": {{\n          \"name\": \"Claude Haiku 5.5 (SwitchGate)\"\n        }}\n      }}\n    }}"
    );

    let updated = if let Some((_, providers_obj)) = find_providers_object(&root) {
        if let Some(existing_sg) = find_prop(providers_obj, "switchgate") {
            let r = existing_sg.range();
            let mut out = String::with_capacity(original_raw.len() + sg_block.len());
            out.push_str(&original_raw[..r.start]);
            out.push_str(&sg_block);
            out.push_str(&original_raw[r.end..]);
            out
        } else if let Some(last_prop) = providers_obj.properties.last() {
            let insert_at = last_prop.range().end;
            let mut out = String::with_capacity(original_raw.len() + sg_block.len() + 16);
            out.push_str(&original_raw[..insert_at]);
            out.push_str(",\n    ");
            out.push_str(&sg_block);
            out.push_str(&original_raw[insert_at..]);
            out
        } else {
            // Empty providers object `{}`
            let close_brace = providers_obj.range().end - 1;
            let mut out = String::with_capacity(original_raw.len() + sg_block.len() + 16);
            out.push_str(&original_raw[..close_brace]);
            out.push_str("\n    ");
            out.push_str(&sg_block);
            out.push_str("\n  ");
            out.push_str(&original_raw[close_brace..]);
            out
        }
    } else {
        // Neither `provider` nor `providers` existed yet: add `provider`, which V1 needs and V2 still reads
        let providers_prop = format!("\"provider\": {{\n    {sg_block}\n  }}");
        if let Some(last_prop) = root.properties.last() {
            let insert_at = last_prop.range().end;
            let mut out = String::with_capacity(original_raw.len() + providers_prop.len() + 16);
            out.push_str(&original_raw[..insert_at]);
            out.push_str(",\n  ");
            out.push_str(&providers_prop);
            out.push_str(&original_raw[insert_at..]);
            out
        } else {
            let close_brace = root.range().end - 1;
            let mut out = String::with_capacity(original_raw.len() + providers_prop.len() + 16);
            out.push_str(&original_raw[..close_brace]);
            out.push_str("\n  ");
            out.push_str(&providers_prop);
            out.push('\n');
            out.push_str(&original_raw[close_brace..]);
            out
        }
    };

    atomic_write_verified(config_path, &original_raw, &updated)
}

/// Remove ONLY the `switchgate` provider from OpenCode's JSONC file, leaving comments and
/// every other provider (such as `tokenrouter`) byte-for-byte intact.
pub fn disable_opencode_switchgate(config_path: &Path) -> Result<(), ClientSwitchError> {
    if !config_path.exists() {
        return Ok(());
    }
    let config_path = &resolve_symlink(config_path);
    let original_raw = fs::read_to_string(config_path).map_err(|source| ClientSwitchError::Io {
        path: config_path.to_path_buf(),
        source,
    })?;
    let ast = parse_to_ast(&original_raw, &Default::default(), &ParseOptions::default())
        .map_err(|e| ClientSwitchError::Json(e.to_string()))?;
    let Some(AstValue::Object(root)) = ast.value else {
        return Ok(());
    };
    let Some((_, providers_obj)) = find_providers_object(&root) else {
        return Ok(());
    };
    let Some(idx) = providers_obj
        .properties
        .iter()
        .position(|p| p.name.as_str() == "switchgate")
    else {
        return Ok(());
    };

    let prop_range = providers_obj.properties[idx].range();
    let updated = if idx > 0 {
        // Remove from end of previous property up to end of `switchgate` property
        let prev_end = providers_obj.properties[idx - 1].range().end;
        format!(
            "{}{}",
            &original_raw[..prev_end],
            &original_raw[prop_range.end..]
        )
    } else if providers_obj.properties.len() > 1 {
        // First of multiple properties: remove up to start of next property
        let next_start = providers_obj.properties[1].range().start;
        format!(
            "{}{}",
            &original_raw[..prop_range.start],
            &original_raw[next_start..]
        )
    } else {
        // Only property in object
        let open_end = providers_obj.range().start + 1;
        let close_start = providers_obj.range().end - 1;
        format!(
            "{}{}",
            &original_raw[..open_end],
            &original_raw[close_start..]
        )
    };

    atomic_write_verified(config_path, &original_raw, &updated)
}

fn find_providers_object<'a>(root: &'a Object<'a>) -> Option<(&'static str, &'a Object<'a>)> {
    if let Some(p) = find_prop(root, "providers")
        && let AstValue::Object(obj) = &p.value
    {
        return Some(("providers", obj));
    }
    if let Some(p) = find_prop(root, "provider")
        && let AstValue::Object(obj) = &p.value
    {
        return Some(("provider", obj));
    }
    None
}

fn find_prop<'a>(obj: &'a Object<'a>, name: &str) -> Option<&'a ObjectProp<'a>> {
    obj.properties.iter().find(|p| p.name.as_str() == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn golden_file_keeps_comments_and_tokenrouter_byte_for_byte_unchanged() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("opencode.json");

        let tokenrouter_block = r#""tokenrouter": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "TokenRouter",
      "options": {
        "baseURL": "https://api.tokenrouter.com/v1",
        "apiKey": "keep-this-untouched"
      }
    }"#;

        let golden = format!(
            "// User OpenCode JSONC config\n{{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"provider\": {{\n    {tokenrouter_block}\n  }},\n  \"model\": \"tokenrouter/deepseek\"\n}}\n"
        );
        fs::write(&cfg_path, &golden).unwrap();

        enable_opencode_switchgate(&cfg_path, 8787, "sg_local_tok").unwrap();
        assert!(is_opencode_enabled(&cfg_path));
        let enabled_raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(enabled_raw.contains("// User OpenCode JSONC config"));
        assert!(enabled_raw.contains(tokenrouter_block));
        assert!(enabled_raw.contains("http://127.0.0.1:8787/v1"));

        disable_opencode_switchgate(&cfg_path).unwrap();
        assert!(!is_opencode_enabled(&cfg_path));
        let reverted_raw = fs::read_to_string(&cfg_path).unwrap();
        assert_eq!(reverted_raw, golden);
    }
}
