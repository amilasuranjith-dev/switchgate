# Security Policy

## Reporting a Vulnerability

If you discover a security issue in SwitchGate, please do not open a public GitHub issue.
Instead, report it privately via GitHub Security Advisories on this repository.

Include:
- A clear description of the vulnerability
- Steps to reproduce
- Impact assessment (for example: credential leak, localhost bypass, config corruption)

We will review and respond as quickly as possible.

## Security Design Principles

SwitchGate is built around strict local-first security:
- Binds strictly to `127.0.0.1` (never `0.0.0.0`).
- Loads real API keys only from an explicit external `.env` file (`%APPDATA%\switchgate\.env` on Windows or `~/.config/switchgate/.env` on Unix) with owner-only file permissions.
- Never writes real upstream API keys into `~/.claude/settings.json` or `opencode.json`.
- Strips all inbound authentication headers (`authorization`, `x-api-key`, `cookie`) before forwarding requests upstream.
- Disables HTTP redirects in the upstream HTTP client so credentials are never forwarded across hosts.
- Enforces exact `Host` and `Origin` (including port) validation and constant-time token comparison on all proxy and admin endpoints.
