# FIXpraja v2 Hybrid (All-Linux Portable Edition)

Unified, modular, zero-hardcoded-path pentest & MCP orchestration platform designed for all major Linux distributions (Debian/Ubuntu/Kali/Parrot, Arch, Fedora/RHEL, openSUSE) in both desktop GUI and headless VPS environments.

Powered by a **Hybrid Golang + Python Worker architecture** (`FIXPRAJA_ENGINE=go`):
- **`bin/fixpraja-core` (Go Static Binary, ~11–16 MB RAM, ~14 ms startup):** Consolidates the Web Control Panel (`:8888`, embedded `index.html`), OAuth Discovery + Unified MCP Streamable-HTTP (`:8890` & `:8889`, **23 sharp `lean` tools**), direct Burp Suite Pro control (10 curated Java BApps + 2 Bridges), Fast-CDP bridge, and PGID-isolated CLI runner.
- **`modules/worker/py_worker.py` (Unified Python Worker, `:8899`):** Single lightweight Python worker hosting ARTEX-style stateful `py_exec` (`session`, `curl_cffi` Chrome TLS impersonation, optional Burp Proxy `:8080` routing) alongside the 6-engine WAF & Captcha Bypass Bridge.
- **Instant Legacy Rollback:** Set `FIXPRAJA_ENGINE=python` (and optionally `MCP_TOOL_PROFILE=full`) in `config/fixpraja.env` anytime to run the legacy Python stack.

## Architecture Overview
1. **`core_go/`** — Static Golang Unified Daemon (`fixpraja-core`) with `//go:embed` dashboard, Streamable-HTTP MCP, OAuth discovery, Burp Pro REST/OmniBridge client, Fast-CDP bridge, and Stage 3 C++ native license hook (`internal/license/`).
2. **`modules/worker/`** — Unified Python Worker (`py_worker.py`) for stateful `py_exec` + WAF/Captcha Bridge.
3. **`core/`** — Dynamic path resolver (`paths.py`), unified `.env`/profile config (`config.py`), `flock`-synchronized process supervisor (`proc_ctl.py`), rotating logger (`logger.py`), and diagnostics (`doctor.py`).
4. **`modules/burp/`** — Auto-installer, headless `loader.jar` auto-activator, 10 curated Java BApp Store manager (`bapp_manager.py`), and JVM launcher (`:2027` REST / `:8080` Proxy / `:8089` REST Ext / `:8091` OmniBridge).
5. **`modules/waf_captcha/`** — 6-engine WAF unlocker (`local_stealth`, ZenRows, Scrapfly, ScraperAPI, Crawlbase, Bright Data), Chrome CDP session export, and local captcha solver.
6. **`modules/fast_cdp/`** — Fast-CDP Node.js MCP (`:3100`), Chromium/Chrome CDP (`:9222`), and Docker PostgreSQL (`:5432`) with in-memory fallback.
7. **`modules/hex_barrier/`** — DMZ WebSocket broker (`:8895`), portable VPS agent (`hexbr`), and unified Cloudflare/Ngrok tunnel manager.
8. **`installers/` & `modules/license/`** — Checkpoint-based All-Linux auto-installer (auto-builds `bin/fixpraja-core`) and Stage 3 private license hook.

## Quick Install & Usage
```bash
git clone <FIXPRAJA_REPO_URL>
cd FIXpraja
bash installers/linux/install.sh
```

```bash
fixpraja doctor
fixpraja status
fixpraja urls
fixpraja start --profile full
fixpraja update
fixpraja stop
```

## License
Distributed under the **MIT License**. See `LICENSE` for details.
