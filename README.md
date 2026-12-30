# SwitchGate

SwitchGate is a lightweight local API key router, token tracker, and switchboard for **Claude Code CLI** and **OpenCode**, written in Rust.

It lets you manage multiple API keys from a single local proxy on `127.0.0.1` without editing `settings.json` or restarting your tools when switching keys. It also lets you toggle Claude Code CLI between your SwitchGate key pool and your primary OAuth email login with one click or one CLI command.

## Why SwitchGate

- **Very low footprint:** Runs as a single native Rust binary with a bounded 2-worker Tokio runtime and an embedded UI (`include_str!`). No Node.js or Python runtime required.
- **No secrets inside Git repos:** Real API keys and upstream base URLs live in one explicit external `.env` file (`%APPDATA%\switchgate\.env` on Windows or `~/.config/switchgate/.env` on macOS/Linux) with owner-only file permissions.
- **Zero-restart key switching:** Switch active keys manually or enable Auto-Switch failover without touching Claude Code or OpenCode config files.
- **Accurate 4-counter token tracking:** Tracks `input_tokens`, `output_tokens`, `cache_creation_input_tokens`, and `cache_read_input_tokens` separately in SQLite WAL mode.
- **Safe Claude Code revert:** Uses `ANTHROPIC_AUTH_TOKEN` for immediate gateway routing, saves an original backup before the first edit, merges `NO_PROXY` instead of overwriting it, and supports offline `switchgate revert` even when the daemon is stopped.
- **Comment-preserving OpenCode sync:** Detects `provider` (v1) or `providers` (v2) in JSONC and updates only the `switchgate` block, leaving comments and other providers byte-for-byte untouched.
- **Tunnel friendly (NetMod / VPN):** Works out of the box in Direct/TUN mode (with `.no_proxy()` enabled so ambient proxy settings do not interfere) or with an explicit `socks5h://` or `http://` upstream proxy.

## Security Design

- Strictly binds to `127.0.0.1` (never `0.0.0.0`).
- Strips all inbound `authorization`, `x-api-key`, and `cookie` headers before forwarding upstream.
- Disables HTTP redirects (`redirect::Policy::none()`) so `x-api-key` is never leaked to a redirected host.
- Real upstream keys are never written to `~/.claude/settings.json` or `opencode.json` (clients only receive SwitchGate's local proxy token).
- Dashboard authentication uses a 30-second single-use code exchanged for a `sessionStorage` token sent via `X-SwitchGate-Token`, with exact `Host` and `Origin` (including port) validation and strict CSP headers.
- Never invalidates a key on HTTP `403` (which can come from a blocked VPN/tunnel exit IP) or tunnel connection drops.

## Quick Start

### 1. Build

```bash
cargo build --release
```

### 2. Configure your external `.env`

Copy `.env.example` to your OS config directory (outside any Git repository):

- Windows: `%APPDATA%\switchgate\.env`
- macOS / Linux: `~/.config/switchgate/.env`

Fill in your stable key IDs, `BASE_URL`, and `API_KEY` values. Nothing is hardcoded in the binary or UI.

### 3. Run (One-Click or Auto-Start)

Double-click `switchgate.exe` (or run it with no arguments):
- If the daemon is not running, it starts the local proxy on `127.0.0.1:8787` and opens the authenticated dashboard automatically.
- If the daemon is already running, it opens the dashboard right away.

To start SwitchGate silently in the background every time Windows boots (with no console window):

```bash
switchgate install-autostart
```

You can also use the CLI commands directly when needed:

```bash
# Check .env permissions and config paths
switchgate doctor

# Start the local proxy daemon only
switchgate serve

# Open the authenticated shadcn dashboard
switchgate ui
```

### 4. Switch Claude Code CLI or OpenCode

```bash
# Route Claude Code CLI and OpenCode through SwitchGate
switchgate enable --client all

# Revert Claude Code CLI back to your primary OAuth email login (works offline)
switchgate revert --client claude
```

> **Note for Claude Code users:**
> - v1 targets the **Claude Code CLI** (`~/.claude/settings.json`). The Claude Desktop app and VS Code extension use separate settings.
> - Restart open Claude Code sessions after toggling between Primary OAuth and SwitchGate if needed.
> - While a gateway token (`ANTHROPIC_AUTH_TOKEN`) is active, Claude Code Remote Control and voice dictation are unavailable until you revert to Primary OAuth.
> - Check each API provider's terms of service before rotating accounts across limits.

## License

MIT
