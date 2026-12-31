# SwitchGate

A small local API key router and token tracker for **Claude Code CLI** and **OpenCode**, written in Rust.

I built SwitchGate because I got tired of manually editing `settings.json` every time I wanted to switch between API keys or go back to my primary Claude Code OAuth account. Existing proxy tools worked, but running a Python or Node stack in the background just to route local requests used way too much RAM.

## What it does

- Runs a local proxy on `127.0.0.1:8787` with a small dark browser dashboard built right into the binary.
- Lets you switch between multiple API keys (manually or with Auto-Switch failover) without editing config files or restarting OpenCode.
- Switches Claude Code CLI between your SwitchGate key pool and your primary OAuth email login in one click (and `switchgate revert` works even if the daemon is off).
- Tracks `input`, `output`, `cache_write`, and `cache_read` tokens separately in SQLite so prompt cache reads do not falsely trip monthly limits.
- Works cleanly with VPN/tunnel tools like NetMod (Direct/TUN mode by default, or explicit `socks5h://` / `http://` proxy).

## Why Rust

On Windows 11, the release build (`switchgate.exe`) is **~5.6 MB** with the UI, icon, SQLite, TLS, and SOCKS5 support compiled in. At idle it uses **~2 MB private memory** (~11 MB working set) and basically **0% CPU**. No Node.js, Python, or Docker required.

## Security notes

- Binds strictly to `127.0.0.1` (never exposed to your LAN or internet).
- Real API keys are stored outside any Git repo (`%APPDATA%\switchgate\.env` on Windows, `~/.config/switchgate/.env` on macOS/Linux) with owner-only file permissions.
- Client configs (`~/.claude/settings.json` and `opencode.json`) never hold your real API keys, only a random local token.
- Strips all inbound auth headers before forwarding upstream, disables HTTP redirects (`reqwest` redirect policy set to `none`), and protects the local UI with short-lived code exchange, `sessionStorage` header tokens, strict Host/Origin port checks, and CSP headers.
- Never marks a key invalid on `403` (common with VPN exit IPs) or dropped tunnel connections.

## Quick start

Build it with Rust:

```bash
cargo build --release
```

Then just double-click `target/release/switchgate.exe` (or run it with no arguments). It starts the local proxy if it is not running and opens the dashboard in your browser.

From the dashboard you can:
1. Click **+ Add Key** to add your API keys and base URLs (saved straight to your external `.env` file; set monthly limit to `0` if you do not want a manual cap).
2. Click **Switch to Proxy** / **Revert to Primary OAuth** for Claude Code CLI, or **Enable Provider** for OpenCode.
3. Click **Auto-Start: On / Off** in the top bar to enable or disable silent startup on Windows logon.

## CLI commands

```bash
switchgate                        # start daemon (if needed) and open dashboard
switchgate serve                  # run daemon only
switchgate ui                     # open dashboard
switchgate enable --client all    # route Claude Code CLI and OpenCode through SwitchGate
switchgate revert --client claude # restore Claude Code CLI to primary OAuth (works offline)
switchgate status                 # show current client modes and key count
switchgate doctor                 # check .env permissions and config overrides
switchgate install-autostart      # enable silent Windows startup
switchgate uninstall-autostart    # disable Windows startup
```

## Good to know

- Claude Code support targets the CLI (`~/.claude/settings.json`). Restart open CLI sessions if a running session does not pick up a mode change right away.
- While a gateway token (`ANTHROPIC_AUTH_TOKEN`) is active, Claude Code Remote Control and voice dictation are disabled until you revert to Primary OAuth.
- Check your API provider's terms before rotating multiple accounts.

## License

MIT
