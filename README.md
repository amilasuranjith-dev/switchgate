# SwitchGate

SwitchGate is a lightweight local API key router, token usage tracker, and client switchboard for **Claude Code CLI** and **OpenCode**. It runs as a single Rust binary bound strictly to `127.0.0.1` and includes a minimal dark browser dashboard built directly into the executable.

## The Problem

If you work with multiple API accounts (for example, several monthly credit keys for code reviews, writing, and frontend work) alongside a primary Claude Code OAuth login, daily switching quickly becomes frustrating:

- Editing `~/.claude/settings.json` or OpenCode config files by hand every time a key runs low is slow and error prone.
- Putting real API keys inside project folders or editor configs increases the risk of accidental Git leaks or AI coding agents reading your credentials.
- Heavy proxy stacks written in Python or Node.js often consume 80 to 300 MB of RAM in the background just to route local requests.
- Standard proxies rarely track Anthropic's four token buckets separately, which causes prompt cache reads to trip monthly limits too early.

## The Solution

SwitchGate sits locally on `127.0.0.1:8787` as a thin reverse proxy between your local tools and your upstream API gateways.

1. You configure Claude Code CLI or OpenCode once (with a single click in the dashboard or one CLI command). Neither tool ever stores your real upstream API keys; they only receive a random local token (`sg_local_...`).
2. All requests pass through SwitchGate. You can switch active keys manually in the browser UI or turn on Auto-Switch failover without restarting OpenCode or editing any settings files.
3. Whenever you want your primary Claude Code email login (OAuth) back, one click (or `switchgate revert --client claude`, which works even if SwitchGate is stopped) cleanly restores your original settings.

## Architecture

```mermaid
flowchart LR
    CC["Claude Code CLI<br/>~/.claude/settings.json"] --> Guard["Security Guard<br/>Host+Port / Origin+Port / Token"]
    OC["OpenCode<br/>~/.config/opencode/opencode.json"] --> Guard
    UI["Embedded Browser UI<br/>http://127.0.0.1:8787"] --> Guard

    subgraph SwitchGate ["SwitchGate Daemon (Rust, 127.0.0.1:8787)"]
        Guard --> Router["Key Router & Circuit Breaker<br/>Health + UsageLevel + CAS"]
        Env["External .env<br/>%APPDATA%/switchgate/.env"] --> Router
        Guard --> Switcher["Atomic Config Switcher<br/>Backup & Offline Revert"]
        Router --> Tee["Zero-Copy SSE Observer<br/>4-Counter Token Extractor"]
        Tee --> DB[("SQLite WAL<br/>1 Writer Thread")]
    end

    Router --> Tunnel["Direct / TUN (.no_proxy)<br/>or Custom socks5h / http"]
    Tunnel --> Upstream["Configured Upstream API<br/>(HTTPS only, No Redirects)"]
```

### Core Engineering Concepts

- **Zero-Copy SSE Stream Observer:** Streaming chunks forward immediately to your client without buffering delay. An observer splits raw bytes on `\n` (safe across multi-byte UTF-8 and arbitrary TCP chunk boundaries), caps line buffers to prevent memory spikes, and reads cumulative `message_delta` usage without double counting.
- **Four-Counter Token Ledger:** `input_tokens`, `output_tokens`, `cache_creation_input_tokens`, and `cache_read_input_tokens` are stored separately in SQLite WAL mode using a single dedicated writer thread and a bounded channel. Monthly limit calculations weight cache reads cleanly (default `0.1x`) so agent prompt caches do not cause false exhaustion alerts.
- **Decoupled Health and Usage State Machine:** Key health (`OK`, `Cooling`, `Blocked`) and monthly usage level (`Normal`, `Warn`, `Over`) are tracked independently. A `403` error (which can happen on a blocked VPN or tunnel exit IP) or a dropped tunnel connection never invalidates your keys.
- **Compare-and-Swap (CAS) Failover:** When Auto-Switch mode is enabled, active key promotion uses compare-and-swap so concurrent failures from parallel subagents do not skip multiple healthy keys at once. In Manual mode, SwitchGate never retries on another key behind your back.
- **Atomic Config Patching & JSONC Splicing:** Claude Code switching uses `ANTHROPIC_AUTH_TOKEN` (replacing OAuth immediately), merges `NO_PROXY` instead of overwriting it, checks for concurrent edits before renaming, and saves an original backup before the first change. OpenCode switching parses JSONC (`provider` v1 or `providers` v2) and splices only the `switchgate` byte range so comments and other providers stay byte-for-byte intact.

### Project Layout

```text
src/
  main.rs               CLI, bounded 2-worker Tokio runtime, auto-launch & Windows autostart
  config.rs             External .env loader/writer, ArcSwap atomic hot reload
  security.rs           URL normalization (/v1 deduplication), constant-time auth, CSP, ACLs
  proxy/
    transport.rs        reqwest client (Policy::none redirects, .no_proxy or socks5h/http)
    headers.rs          Inbound credential stripping and response header filtering
    sse.rs              Byte-boundary-safe SSE parser and 4-counter usage model
    router.rs           Decoupled health/usage circuit breaker and CAS failover
    handler.rs          Axum proxy handler with per-request and global body byte budgets
  storage/db.rs         SQLite WAL ledger with dedicated background writer thread
  clients/
    claude.rs           Atomic Claude Code CLI switcher and offline revert
    opencode.rs         Comment-preserving JSONC OpenCode switcher
    autostart.rs        Windows Registry logon autostart install/uninstall
  admin/api.rs          Local dashboard REST API, UI key upsert, and live SSE events
ui/
  index.html            Minimal dark dashboard (embedded via include_str!)
  styles.css            shadcn-inspired neutral zinc styles
  app.js                XSS-safe DOM rendering and fetch-based SSE client
```

## Why Rust

SwitchGate runs in the background all day alongside heavy IDEs, browsers, and coding agents. Rust was chosen specifically for low resource usage, predictable memory behavior, and simple open-source distribution:

| Measured Metric (Windows 11 Release Build) | Result |
|---|---|
| Single standalone binary (`switchgate.exe`) | **5.33 MB** (includes UI, SQLite, TLS, SOCKS5) |
| Idle Private Memory | **1.98 MB** |
| Idle Working Set | **11.12 MB** |
| Idle CPU | **~0.0%** (event-driven, zero polling) |

- **No runtime needed:** Users download or build one executable with no Node.js or Python environment to maintain.
- **Bounded memory under load:** Runs on a 2-worker Tokio runtime with capped blocking threads (`8`), a configurable per-request body limit (`32 MB` default), and a global in-flight body budget (`64 MB` default).
- **Stronger secret hygiene:** Uses `secrecy` (`zeroize`), marks upstream auth headers sensitive, installs a redacted panic hook, and uses `panic = "unwind"` in release builds so one bad request never crashes the daemon.

## Security Model

- **Secrets stay outside Git repos:** Real API keys and base URLs are stored only at `%APPDATA%\switchgate\.env` (Windows) or `~/.config/switchgate/.env` (macOS/Linux) with owner-only ACL permissions. Nothing is hardcoded in source code or UI files.
- **No credential forwarding leaks:** Every inbound `authorization`, `x-api-key`, and `cookie` header is stripped before attaching the selected upstream key. HTTP redirects are disabled (`redirect::Policy::none()`) so `x-api-key` is never sent to a second host.
- **Hardened localhost UI:** Strictly binds to `127.0.0.1` (never `0.0.0.0`). Instead of cookies (which ignore ports on localhost), `switchgate ui` exchanges a single-use 30-second code for a `sessionStorage` token sent via `X-SwitchGate-Token`. Every admin request checks exact `Host` and `Origin` including the port, and returns strict CSP, `nosniff`, and `no-store` headers with no CORS headers.
- **Masked UI display:** Once a key is saved through the UI or `.env`, the backend never sends the raw API key back to the browser.

## Tunnel and VPN Support (NetMod)

SwitchGate works cleanly with local tunneling tools such as NetMod:

- **Direct / TUN mode (default):** Calls `.no_proxy()` on the upstream HTTP client so ambient proxy environment variables do not hijack requests, while loopback traffic stays local and outbound HTTPS routes through your TUN adapter.
- **Custom proxy mode:** Set `SWITCHGATE_UPSTREAM_PROXY=socks5h://127.0.0.1:<port>` (or `http://...`) in your external `.env` to route upstream traffic through a local SOCKS5/HTTP tunnel with remote DNS resolution.
- **Loopback protection:** Managed Claude Code configs automatically merge `127.0.0.1,localhost,::1` into `NO_PROXY`.

## Getting Started

### Build from Source

Requires Rust (stable toolchain):

```bash
cargo build --release
```

The compiled executable is placed at `target/release/switchgate.exe` (or `target/release/switchgate` on macOS/Linux).

### One-Click Run (No Daily CLI Needed)

Double-click `switchgate.exe` (or run it with no arguments):

- If the daemon is not running, it starts on `127.0.0.1:8787` and opens the authenticated browser dashboard automatically.
- If the daemon is already running, it opens the dashboard immediately.

### Adding and Editing API Keys

You can manage keys in two ways:

1. **From the Browser UI:** Click **+ Add Key** (or **Edit** on any key card) in the dashboard. Enter the label, HTTPS base URL, API key, auth header type, and monthly limit. SwitchGate validates the URL and saves it directly to your external `.env` file with owner-only permissions.
2. **Directly in the External `.env` File:** Copy `.env.example` to `%APPDATA%\switchgate\.env` (Windows) or `~/.config/switchgate/.env` (macOS/Linux), fill in your keys, and click **Reload .env** in the dashboard.

### Windows Auto-Start (Activate and Deactivate)

To run SwitchGate silently in the background every time you sign into Windows (with no console window):

- **From the Dashboard:** Click the **Auto-Start: Off / On** button in the top bar.
- **From the CLI:**

```bash
# Activate silent Windows logon startup
switchgate install-autostart

# Deactivate and remove Windows logon startup
switchgate uninstall-autostart
```

### CLI Reference

```bash
switchgate                       # Start daemon (if stopped) and open dashboard
switchgate serve                 # Run proxy daemon only
switchgate ui                    # Open authenticated dashboard in browser
switchgate enable --client all   # Route Claude Code CLI and OpenCode via SwitchGate
switchgate revert --client claude # Revert Claude Code CLI to Primary OAuth (works offline)
switchgate revert --client all   # Revert both Claude Code CLI and OpenCode
switchgate status                # Show current client routing and key count
switchgate doctor                # Check external .env, ACLs, and config overrides
switchgate install-autostart     # Enable silent Windows logon startup
switchgate uninstall-autostart   # Disable Windows logon startup
```

## Notes for Claude Code Users

- v1 targets the **Claude Code CLI** (`~/.claude/settings.json`). The Claude Desktop app and VS Code extension maintain separate settings.
- Restart open Claude Code CLI sessions after switching between Primary OAuth and SwitchGate if a running session does not pick up the new base URL.
- While a gateway token (`ANTHROPIC_AUTH_TOKEN`) is active, Claude Code Remote Control and voice dictation are unavailable until you revert to Primary OAuth.
- Review each API provider's terms of service before rotating accounts across usage limits.

## License

MIT
