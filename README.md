# FIXpraja (All-Linux Portable Edition)

Unified, modular, zero-hardcoded-path pentest & MCP orchestration platform designed for all major Linux distributions (Debian/Ubuntu/Kali/Parrot, Arch, Fedora/RHEL, openSUSE) in both desktop GUI and headless VPS environments.

## Architecture (8 Modules)
1. **`core/`** — Dynamic path resolver (`paths.py`), unified `.env`/profile config (`config.py`), Linux process-group supervisor (`proc_ctl.py`), rotating logger & audit trail (`logger.py`), and preflight diagnostics (`doctor.py`).
2. **`modules/hexstrike/`** — Hardened Flask Control Plane (`:8888`), Unified MCP Gateway (`:8889`), OAuth Discovery Proxy (`:8890`), and native Linux CLI runner with command guardrails.
3. **`modules/burp/`** — Auto-installer, headless `loader.jar` auto-activator, JVM launcher (`:2027` REST API / `:8080` Proxy), and async Burp Pro MCP (`:8897`).
4. **`modules/waf_captcha/`** — Isolated `.venv-waf` 6-engine WAF unlocker + local captcha solver (`:8899` Bridge / `:8898` MCP).
5. **`modules/fast_cdp/`** — Fast-CDP Node.js MCP (`:3100`), Chromium/Chrome CDP (`:9222`), optional Camoufox (`:9333`), and Docker PostgreSQL (`:5432`) with automatic in-memory fallback.
6. **`modules/hex_barrier/`** — DMZ WebSocket broker (`:8895`), portable VPS agent (`hexbr`), and unified Cloudflare/Ngrok tunnel manager.
7. **`installers/`** — Checkpoint-based All-Linux auto-installer, dependency manager, Linux terminal evidence screenshot tool, and Stage 2 Windows Hybrid placeholder.
8. **`modules/license/`** — Stage 3 private license gatekeeper placeholder.

## Quick CLI Usage
```bash
python3 fixpraja.py doctor
python3 fixpraja.py profiles
python3 fixpraja.py config
python3 fixpraja.py status
python3 fixpraja.py start --profile core
python3 fixpraja.py stop
```

## License
Distributed under the **MIT License**. See `LICENSE` for details.
