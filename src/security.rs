use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderMap, HeaderValue, X_CONTENT_TYPE_OPTIONS,
};
use rand::RngCore;
use std::net::IpAddr;
use std::path::Path;
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;

pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'";

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("invalid upstream base URL: {0}")]
    InvalidBaseUrl(String),
    #[error("invalid inbound request path: {0}")]
    InvalidPath(String),
}

/// Generate a 32-byte CSPRNG hex token with the given prefix.
pub fn generate_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(prefix.len() + 64);
    hex.push_str(prefix);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Constant-time string comparison for auth tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}

/// Produce a safe masked preview of an API key for UI display.
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len == 0 {
        return String::from("(empty)");
    }
    if len < 20 {
        return String::from("****");
    }
    let prefix: String = trimmed.chars().take(4).collect();
    let suffix: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("{prefix}...{suffix}")
}

/// Validate an upstream base URL.
/// Requires HTTPS (unless `allow_insecure_http` is true for tests),
/// rejects query strings, fragments, and embedded credentials,
/// and optionally blocks private/loopback/link-local IP literals.
pub fn validate_upstream_base_url(
    raw: &str,
    allow_private_ips: bool,
    allow_insecure_http: bool,
) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::InvalidBaseUrl("empty URL".into()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| SecurityError::InvalidBaseUrl(format!("parse error: {e}")))?;

    let scheme = parsed.scheme();
    if scheme != "https" && !(allow_insecure_http && scheme == "http") {
        return Err(SecurityError::InvalidBaseUrl(format!(
            "scheme '{scheme}' is not allowed; must be https"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::InvalidBaseUrl(
            "embedded credentials are not allowed in base URL".into(),
        ));
    }
    if parsed.query().is_some() {
        return Err(SecurityError::InvalidBaseUrl(
            "query string is not allowed in base URL".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(SecurityError::InvalidBaseUrl(
            "fragment is not allowed in base URL".into(),
        ));
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| SecurityError::InvalidBaseUrl("missing host".into()))?;

    if !allow_private_ips {
        let norm_host = host_str.trim_end_matches('.').to_ascii_lowercase();
        if norm_host == "localhost" || norm_host.ends_with(".localhost") {
            return Err(SecurityError::InvalidBaseUrl(
                "localhost is blocked as upstream".into(),
            ));
        }
        if let Ok(ip) = norm_host.trim_matches(['[', ']']).parse::<IpAddr>()
            && is_private_or_loopback_ip(ip)
        {
            return Err(SecurityError::InvalidBaseUrl(format!(
                "private or loopback IP '{ip}' is blocked as upstream"
            )));
        }
    }

    Ok(trimmed.trim_end_matches('/').to_string())
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Normalize upstream URL without using `Url::join` (which drops `/v1` when no trailing slash).
/// Preserves path prefixes and query strings (such as `/v1/messages?beta=true`).
pub fn normalize_upstream_url(
    base_url: &str,
    inbound_path_and_query: &str,
) -> Result<String, SecurityError> {
    if !inbound_path_and_query.starts_with('/') {
        return Err(SecurityError::InvalidPath(
            "inbound path must start with '/'".into(),
        ));
    }
    // `Url` treats `%2e` as `.` and `\` as `/`, so check decoded path segments (never the query).
    let path_only = inbound_path_and_query.split('?').next().unwrap_or("");
    if path_only.split(['/', '\\']).any(|seg| {
        let seg = seg.to_ascii_lowercase().replace("%2e", ".");
        seg == "." || seg == ".."
    }) {
        return Err(SecurityError::InvalidPath(
            "path traversal sequence is not allowed".into(),
        ));
    }

    let clean_base = base_url.trim_end_matches('/');
    let (raw_path, query) = match inbound_path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (inbound_path_and_query, None),
    };

    let effective_path = if clean_base.ends_with("/v1") {
        if let Some(stripped) = raw_path.strip_prefix("/v1/") {
            format!("/{stripped}")
        } else if raw_path == "/v1" {
            String::new()
        } else {
            raw_path.to_string()
        }
    } else {
        raw_path.to_string()
    };

    let mut out = format!("{clean_base}{effective_path}");
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    Ok(out)
}

/// Validate exact Host header including port (`127.0.0.1:<port>` or `localhost:<port>`).
pub fn is_valid_loopback_host(host: &str, port: u16) -> bool {
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_local = format!("localhost:{port}");
    host.eq_ignore_ascii_case(&expected_ip) || host.eq_ignore_ascii_case(&expected_local)
}

/// Validate exact Origin header including port (`http://127.0.0.1:<port>` or `http://localhost:<port>`).
pub fn is_valid_loopback_origin(origin: &str, port: u16) -> bool {
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_local = format!("http://localhost:{port}");
    origin.eq_ignore_ascii_case(&expected_ip) || origin.eq_ignore_ascii_case(&expected_local)
}

/// Attach strict CSP, nosniff, and no-store headers to UI and admin responses.
pub fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// Install a panic hook that logs location without dumping payload strings that may contain secrets.
pub fn install_redacted_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(loc) = info.location() {
            eprintln!(
                "switchgate panic at {}:{}:{} (payload redacted for security)",
                loc.file(),
                loc.line(),
                loc.column()
            );
        } else {
            eprintln!("switchgate panic (payload redacted for security)");
        }
    }));
}

/// Create or replace a sensitive file that is owner-only from its first byte, and fsync it.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    // Never write through a pre-planted file or symlink at this path.
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    // Restrict the still-empty file before any secret is written to it.
    enforce_owner_only_acl(path).map_err(std::io::Error::other)?;
    f.write_all(content)?;
    f.sync_all()
}

/// Enforce owner-only file permissions on sensitive files (.env, local.token, backups).
pub fn enforce_owner_only_acl(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            return Err("USERNAME environment variable not set".into());
        }
        let grant = format!("{user}:(R,W)");
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let icacls_exe = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("icacls.exe");
        let status = std::process::Command::new(icacls_exe)
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .output()
            .map_err(|e| format!("failed to run icacls: {e}"))?;
        if !status.status.success() {
            return Err(format!(
                "icacls failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&status.stderr)
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("chmod 0600 failed for {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_v1_base_url_without_duplicating_v1() {
        let u =
            normalize_upstream_url("https://api.example.com/v1", "/v1/messages?beta=true").unwrap();
        assert_eq!(u, "https://api.example.com/v1/messages?beta=true");

        let u2 = normalize_upstream_url("https://api.example.com/v1/", "/v1/messages/count_tokens")
            .unwrap();
        assert_eq!(u2, "https://api.example.com/v1/messages/count_tokens");
    }

    #[test]
    fn preserves_v1_for_root_base_url() {
        let u =
            normalize_upstream_url("https://api.anthropic.com", "/v1/messages?beta=true").unwrap();
        assert_eq!(u, "https://api.anthropic.com/v1/messages?beta=true");
    }

    #[test]
    fn rejects_insecure_and_malformed_base_urls() {
        assert!(validate_upstream_base_url("http://api.example.com/v1", false, false).is_err());
        assert!(
            validate_upstream_base_url("https://user:pass@api.example.com/v1", false, false)
                .is_err()
        );
        assert!(
            validate_upstream_base_url("https://api.example.com/v1?foo=bar", false, false).is_err()
        );
        assert!(
            validate_upstream_base_url("https://api.example.com/v1#frag", false, false).is_err()
        );
        assert!(validate_upstream_base_url("https://127.0.0.1/v1", false, false).is_err());
        assert!(
            validate_upstream_base_url("https://169.254.169.254/latest", false, false).is_err()
        );
        assert!(validate_upstream_base_url("https://api.example.com/v1/", false, false).is_ok());
    }

    #[test]
    fn host_and_origin_checks_require_exact_port() {
        assert!(is_valid_loopback_host("127.0.0.1:8787", 8787));
        assert!(!is_valid_loopback_host("127.0.0.1:9999", 8787));
        assert!(!is_valid_loopback_host("evil.com:8787", 8787));

        assert!(is_valid_loopback_origin("http://127.0.0.1:8787", 8787));
        assert!(!is_valid_loopback_origin("http://127.0.0.1:3000", 8787));
        assert!(!is_valid_loopback_origin("https://127.0.0.1:8787", 8787));
    }

    #[test]
    fn constant_time_and_masking_work() {
        assert!(constant_time_eq("sg_local_abc", "sg_local_abc"));
        assert!(!constant_time_eq("sg_local_abc", "sg_local_abd"));
        assert!(!constant_time_eq("short", "longer"));
        assert_eq!(mask_secret("sk-ant-1234567890abcd"), "sk-a...abcd");
        assert_eq!(mask_secret("short"), "****");
        assert_eq!(mask_secret(""), "(empty)");
    }
}
