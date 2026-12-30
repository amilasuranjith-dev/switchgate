use axum::{
    Router, middleware,
    routing::{any, get, head, post},
};
use clap::{Parser, Subcommand, ValueEnum};
use secrecy::ExposeSecret;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use switchgate::admin::api::{
    AdminState, api_activate_key, api_events, api_exchange, api_issue_code, api_reload,
    api_reset_key, api_set_mode, api_state, api_toggle_claude, api_toggle_opencode,
    security_middleware, serve_app_js, serve_index, serve_styles,
};
use switchgate::clients::claude::{
    claude_status, default_claude_settings_path, enable_claude_switchgate, revert_claude_switchgate,
};
use switchgate::clients::opencode::{
    default_opencode_config_path, disable_opencode_switchgate, enable_opencode_switchgate,
    is_opencode_enabled,
};
use switchgate::config::{
    ConfigStore, default_data_dir, default_env_path, load_config_from_path,
    load_or_create_local_token,
};
use switchgate::proxy::handler::{ProxyState, handle_hello_probe, handle_proxy_request};
use switchgate::proxy::router::KeyRouter;
use switchgate::security::{enforce_owner_only_acl, install_redacted_panic_hook};
use switchgate::storage::db::Ledger;

#[derive(Debug, Parser)]
#[command(
    name = "switchgate",
    version,
    about = "Lightweight local API key router, token tracker, and switchboard for Claude Code and OpenCode"
)]
struct Cli {
    /// Explicit path to external .env file (defaults to %APPDATA%\switchgate\.env)
    #[arg(long, global = true)]
    env_file: Option<PathBuf>,

    /// Optional subcommand; omitting starts the daemon (if needed) and opens the dashboard
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ClientTarget {
    Claude,
    Opencode,
    All,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the SwitchGate local proxy daemon on 127.0.0.1
    Serve,
    /// Open the authenticated browser dashboard via a 30-second single-use code
    Ui,
    /// Route Claude Code CLI and/or OpenCode through SwitchGate
    Enable {
        #[arg(long, value_enum, default_value = "all")]
        client: ClientTarget,
    },
    /// Revert Claude Code CLI back to Primary OAuth and/or disable OpenCode provider (works offline)
    Revert {
        #[arg(long, value_enum, default_value = "all")]
        client: ClientTarget,
    },
    /// Print current client routing status and configured keys
    Status,
    /// Check external .env, ACLs, Claude overrides, and config health
    Doctor,
    /// Print the local proxy token path (for manual UI unlock)
    Token,
    /// Register SwitchGate to start silently at Windows logon (no console window)
    InstallAutostart,
    /// Remove SwitchGate from Windows logon startup
    UninstallAutostart,
}

fn main() {
    install_redacted_panic_hook();

    let cli = Cli::parse();
    let data_dir = default_data_dir();
    let env_path = cli.env_file.unwrap_or_else(default_env_path);

    match cli.command {
        None => {
            // Double-click / zero-arg launch:
            // If daemon is already running, just open the dashboard; otherwise start daemon + open dashboard.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(8)
                .enable_all()
                .build()
                .expect("failed to build tokio runtime");
            if let Err(e) = rt.block_on(run_default_launch(env_path, data_dir)) {
                eprintln!("switchgate launch error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Serve) => {
            // Bounded 2-worker Tokio runtime with capped blocking threads for minimal RAM footprint
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(8)
                .enable_all()
                .build()
                .expect("failed to build tokio runtime");
            if let Err(e) = rt.block_on(run_serve(env_path, data_dir, false)) {
                eprintln!("switchgate serve error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Ui) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime");
            if let Err(e) = rt.block_on(run_ui(env_path, data_dir)) {
                eprintln!("switchgate ui error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Enable { client }) => {
            if let Err(e) = run_enable(env_path, data_dir, client) {
                eprintln!("switchgate enable error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Revert { client }) => {
            if let Err(e) = run_revert(data_dir, client) {
                eprintln!("switchgate revert error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Status) => run_status(env_path, data_dir),
        Some(Commands::Doctor) => run_doctor(env_path, data_dir),
        Some(Commands::Token) => match load_or_create_local_token(&data_dir) {
            Ok(tok) => println!("{}", tok.expose_secret()),
            Err(e) => {
                eprintln!("failed to load local token: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::InstallAutostart) => {
            if let Err(e) = run_install_autostart(&data_dir) {
                eprintln!("switchgate install-autostart error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::UninstallAutostart) => {
            if let Err(e) = run_uninstall_autostart(&data_dir) {
                eprintln!("switchgate uninstall-autostart error: {e}");
                std::process::exit(1);
            }
        }
    }
}

async fn run_default_launch(env_path: PathBuf, data_dir: PathBuf) -> Result<(), String> {
    let port = load_config_from_path(&env_path, &data_dir, false)
        .map(|c| c.port)
        .unwrap_or(8787);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if tokio::net::TcpStream::connect(addr).await.is_ok() {
        return run_ui(env_path, data_dir).await;
    }
    run_serve(env_path, data_dir, true).await
}

async fn run_serve(
    env_path: PathBuf,
    data_dir: PathBuf,
    open_ui_on_start: bool,
) -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "switchgate=info,hyper=warn,reqwest=warn".into()),
        )
        .init();

    let cfg = load_config_from_path(&env_path, &data_dir, false).map_err(|e| e.to_string())?;
    let port = cfg.port;
    let local_token = load_or_create_local_token(&data_dir).map_err(|e| e.to_string())?;
    let ledger = Ledger::open(&data_dir.join("usage.db")).map_err(|e| e.to_string())?;
    let router = Arc::new(KeyRouter::new(&cfg));
    let config_store = Arc::new(ConfigStore::new(cfg, false));
    let proxy_state = Arc::new(
        ProxyState::new(config_store, router, ledger, local_token).map_err(|e| e.to_string())?,
    );
    let admin_state = Arc::new(AdminState::new(proxy_state.clone()));
    let admin_state_for_ui = admin_state.clone();

    let ui_and_admin = Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_styles))
        .route("/app.js", get(serve_app_js))
        .route("/api/auth/code", post(api_issue_code))
        .route("/api/auth/exchange", post(api_exchange))
        .route("/api/state", get(api_state))
        .route("/api/events", get(api_events))
        .route("/api/keys/{id}/activate", post(api_activate_key))
        .route("/api/keys/{id}/reset", post(api_reset_key))
        .route("/api/mode", post(api_set_mode))
        .route("/api/reload", post(api_reload))
        .route("/api/clients/claude", post(api_toggle_claude))
        .route("/api/clients/opencode", post(api_toggle_opencode))
        .layer(middleware::from_fn_with_state(
            admin_state.clone(),
            security_middleware,
        ))
        .with_state(admin_state);

    let proxy_routes = Router::new()
        .route("/api/hello", head(handle_hello_probe))
        .route("/v1/{*rest}", any(handle_proxy_request))
        .with_state(proxy_state);

    let app = ui_and_admin.merge(proxy_routes);

    // Strictly bind to loopback 127.0.0.1 only (never 0.0.0.0)
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;

    tracing::info!(
        "SwitchGate listening on http://{addr} (env: {})",
        env_path.display()
    );

    if open_ui_on_start {
        let code = admin_state_for_ui.issue_one_time_code();
        let url = format!("http://127.0.0.1:{port}/?code={code}");
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            open_browser(&url);
        });
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("SwitchGate shutting down cleanly...");
        })
        .await
        .map_err(|e| e.to_string())
}

async fn run_ui(env_path: PathBuf, data_dir: PathBuf) -> Result<(), String> {
    let cfg = load_config_from_path(&env_path, &data_dir, false).map_err(|e| e.to_string())?;
    let local_token = load_or_create_local_token(&data_dir).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .post(format!("http://127.0.0.1:{}/api/auth/code", cfg.port))
        .header("x-switchgate-local", local_token.expose_secret())
        .send()
        .await
        .map_err(|e| {
            format!(
                "could not reach SwitchGate daemon on port {}: {e}",
                cfg.port
            )
        })?;

    if !resp.status().is_success() {
        return Err(format!(
            "daemon rejected bootstrap request: {}",
            resp.status()
        ));
    }

    let raw = resp.bytes().await.map_err(|e| e.to_string())?;
    let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let code = body["code"]
        .as_str()
        .ok_or_else(|| "missing code in response".to_string())?;

    let url = format!("http://127.0.0.1:{}/?code={code}", cfg.port);
    println!(
        "Opening dashboard: http://127.0.0.1:{}/ (single-use code expires in 30s)",
        cfg.port
    );
    open_browser(&url);
    Ok(())
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn run_install_autostart(data_dir: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let vbs_path = data_dir.join("start-hidden.vbs");
        let escaped_exe = exe.display().to_string().replace('"', "\"\"");
        let vbs = format!(
            "Set sh = CreateObject(\"WScript.Shell\")\r\nsh.Run \"\"\"{escaped_exe}\"\" serve\", 0, False\r\n"
        );
        std::fs::write(&vbs_path, vbs).map_err(|e| e.to_string())?;

        let cmd_val = format!("wscript.exe \"{}\"", vbs_path.display());
        let out = std::process::Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "SwitchGate",
                "/t",
                "REG_SZ",
                "/d",
                &cmd_val,
                "/f",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        println!("SwitchGate registered for silent Windows logon startup.");
        println!("Launcher: {}", vbs_path.display());
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Err("install-autostart is currently implemented for Windows only".into())
    }
}

fn run_uninstall_autostart(data_dir: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "SwitchGate",
                "/f",
            ])
            .output();
        let _ = std::fs::remove_file(data_dir.join("start-hidden.vbs"));
        println!("SwitchGate removed from Windows logon startup.");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Err("uninstall-autostart is currently implemented for Windows only".into())
    }
}

fn run_enable(env_path: PathBuf, data_dir: PathBuf, client: ClientTarget) -> Result<(), String> {
    let cfg = load_config_from_path(&env_path, &data_dir, false).map_err(|e| e.to_string())?;
    let tok = load_or_create_local_token(&data_dir).map_err(|e| e.to_string())?;

    if matches!(client, ClientTarget::Claude | ClientTarget::All) {
        let p = default_claude_settings_path();
        enable_claude_switchgate(&p, &data_dir, cfg.port, tok.expose_secret())
            .map_err(|e| e.to_string())?;
        println!(
            "Claude Code CLI enabled -> http://127.0.0.1:{} ({})",
            cfg.port,
            p.display()
        );
    }
    if matches!(client, ClientTarget::Opencode | ClientTarget::All) {
        let p = default_opencode_config_path();
        enable_opencode_switchgate(&p, cfg.port, tok.expose_secret()).map_err(|e| e.to_string())?;
        println!(
            "OpenCode enabled -> http://127.0.0.1:{}/v1 ({})",
            cfg.port,
            p.display()
        );
    }
    Ok(())
}

fn run_revert(data_dir: PathBuf, client: ClientTarget) -> Result<(), String> {
    if matches!(client, ClientTarget::Claude | ClientTarget::All) {
        let p = default_claude_settings_path();
        revert_claude_switchgate(&p, &data_dir).map_err(|e| e.to_string())?;
        println!(
            "Claude Code CLI reverted to Primary OAuth ({})",
            p.display()
        );
    }
    if matches!(client, ClientTarget::Opencode | ClientTarget::All) {
        let p = default_opencode_config_path();
        disable_opencode_switchgate(&p).map_err(|e| e.to_string())?;
        println!("OpenCode switchgate provider removed ({})", p.display());
    }
    Ok(())
}

fn run_status(env_path: PathBuf, data_dir: PathBuf) {
    let port = load_config_from_path(&env_path, &data_dir, false)
        .map(|c| {
            println!(
                "External .env : {} ({} keys, {} configured)",
                env_path.display(),
                c.keys.len(),
                c.active_keys().len()
            );
            c.port
        })
        .unwrap_or(8787);
    let claude = claude_status(&default_claude_settings_path(), port);
    let oc = is_opencode_enabled(&default_opencode_config_path());
    println!("Claude Code   : {claude:?}");
    println!(
        "OpenCode      : {}",
        if oc { "enabled" } else { "disabled" }
    );
}

fn run_doctor(env_path: PathBuf, data_dir: PathBuf) {
    println!("SwitchGate Doctor");
    println!("-----------------");
    if env_path.exists() {
        println!("[OK] External .env found: {}", env_path.display());
        if let Err(e) = enforce_owner_only_acl(&env_path) {
            println!("[WARN] Could not verify ACL on .env: {e}");
        } else {
            println!("[OK] Owner-only ACL verified on .env");
        }
        match load_config_from_path(&env_path, &data_dir, false) {
            Ok(c) => println!(
                "[OK] Config parsed cleanly (port {}, {} configured keys)",
                c.port,
                c.active_keys().len()
            ),
            Err(e) => println!("[ERR] Config validation failed: {e}"),
        }
    } else {
        println!("[WARN] External .env missing at {}", env_path.display());
    }

    if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
        println!("[INFO] CLAUDE_CONFIG_DIR is set: {dir}");
    }
    if PathBuf::from(".claude/settings.json").exists() {
        println!(
            "[WARN] Project-level .claude/settings.json exists in current directory and may override user settings."
        );
    }
    println!(
        "[INFO] Claude settings path : {}",
        default_claude_settings_path().display()
    );
    println!(
        "[INFO] OpenCode config path : {}",
        default_opencode_config_path().display()
    );
}
