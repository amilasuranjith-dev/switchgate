use reqwest::redirect::Policy;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid upstream proxy URL: {0}")]
    InvalidProxy(String),
    #[error("failed to build HTTP client: {0}")]
    ClientBuild(String),
}

/// Build a hardened `reqwest::Client` for upstream API traffic.
/// - Disables HTTP redirects completely (`Policy::none()`) so `x-api-key` never leaks cross-host.
/// - Uses `.no_proxy()` in Direct/TUN mode so ambient proxy env vars or OS settings never hijack it.
/// - Supports explicit `socks5h://` or `http://` proxy for NetMod proxy mode.
pub fn build_upstream_client(
    upstream_proxy: Option<&str>,
) -> Result<reqwest::Client, TransportError> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .tcp_keepalive(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(600))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(4);

    match upstream_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        Some(proxy_url) => {
            let proxy = reqwest::Proxy::all(proxy_url)
                .map_err(|e| TransportError::InvalidProxy(e.to_string()))?;
            builder = builder.proxy(proxy);
        }
        None => {
            builder = builder.no_proxy();
        }
    }

    builder
        .build()
        .map_err(|e| TransportError::ClientBuild(e.to_string()))
}
