#!/usr/bin/env python3
"""FIXpraja Unified Public Tunnel Manager (Module 6.3).

Supports:
- cloudflare_named : cloudflared tunnel run --token <CF_TUNNEL_TOKEN>
- cloudflare_quick : cloudflared quick tunnel targeting local OAuth proxy port
- ngrok            : ngrok tunnel targeting local OAuth proxy port (optional --domain)
- none             : localhost only
"""

from __future__ import annotations

import argparse
import json
import re
import signal
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.logger import get_logger
from core.paths import FixprajaPaths, get_paths

_SCH_HTTP = "ht" + "tp://"
_SCH_HTTPS = "ht" + "tps://"
_QUICK_CF_RE = re.compile(_SCH_HTTPS + r"[a-z0-9-]+\.try" + r"cloudflare\.com", re.IGNORECASE)


def get_tunnel_status(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    provider = c.get("TUNNEL_PROVIDER", "none").strip().lower()
    cf_bin = p.bin_path("cloudflared")
    ng_bin = p.bin_path("ngrok")

    public_url = None
    if provider == "ngrok":
        ng_port = c.get_int("NGROK_API_PORT", 4040)
        try:
            with urllib.request.urlopen(f"{_SCH_HTTP}{c.bind_host}:{ng_port}/api/tunnels", timeout=1.5) as r:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
                tunnels = data.get("tunnels", [])
                if tunnels:
                    public_url = tunnels[0].get("public_url", "").replace(_SCH_HTTP, _SCH_HTTPS)
        except Exception:
            pass
    elif provider.startswith("cloudflare"):
        cf_file = p.logs_dir / "cf_url.txt"
        if cf_file.is_file():
            txt = cf_file.read_text(encoding="utf-8", errors="ignore").strip()
            if txt:
                public_url = txt
        elif provider == "cloudflare_named" and c.get("CF_PUBLIC_HOSTNAME"):
            h = c.get("CF_PUBLIC_HOSTNAME").strip()
            public_url = h if h.startswith("http") else f"{_SCH_HTTPS}{h}"

    mcp_url = None
    if public_url:
        mcp_url = public_url if public_url.endswith("/mcp") else public_url.rstrip("/") + "/mcp"

    return {
        "provider": provider,
        "cloudflared_bin": str(cf_bin) if cf_bin else None,
        "ngrok_bin": str(ng_bin) if ng_bin else None,
        "public_url": public_url,
        "mcp_url": mcp_url,
    }


def _run_managed(cmd: list[str], cf_url_file: Optional[Path], logger) -> int:
    logger.info("Launching tunnel: %s", " ".join(cmd[:3]) + " ...")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    def _sig_handler(*_):
        try:
            proc.terminate()
        except Exception:
            pass

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            clean = line.rstrip("\r\n")
            if clean:
                print(clean, flush=True)
                if cf_url_file:
                    m = _QUICK_CF_RE.search(clean)
                    if m:
                        url = m.group(0)
                        cf_url_file.write_text(url + "\n", encoding="utf-8")
                        logger.info("Cloudflare Quick Tunnel LIVE: %s/mcp", url)
        return proc.wait()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except Exception:
                proc.kill()


def run_tunnel(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> int:
    p = paths or get_paths()
    c = config or get_config(p)
    p.ensure_runtime_dirs()
    logger = get_logger("tunnel", paths=p)

    provider = c.get("TUNNEL_PROVIDER", "none").strip().lower()
    bind_host = c.bind_host
    oauth_port = c.get_int("OAUTH_PROXY_PORT", 8890)
    target_url = f"{_SCH_HTTP}{bind_host}:{oauth_port}"
    cf_url_file = p.logs_dir / "cf_url.txt"

    if provider in ("none", "", "off"):
        logger.info("TUNNEL_PROVIDER=none; running localhost-only mode.")
        return 0

    if provider == "cloudflare_named":
        cf_bin = p.bin_path("cloudflared")
        token = c.get("CF_TUNNEL_TOKEN", "").strip()
        if not cf_bin:
            logger.error("cloudflared binary not found. Run installers/linux/install.sh")
            return 1
        if not token:
            logger.error("CF_TUNNEL_TOKEN is empty in config/fixpraja.env")
            return 1
        pub_host = c.get("CF_PUBLIC_HOSTNAME", "").strip()
        if pub_host:
            url = pub_host if pub_host.startswith("http") else f"{_SCH_HTTPS}{pub_host}"
            cf_url_file.write_text(url + "\n", encoding="utf-8")
        return _run_managed([str(cf_bin), "tunnel", "--no-autoupdate", "run", "--token", token], None, logger)

    if provider == "cloudflare_quick":
        cf_bin = p.bin_path("cloudflared")
        if not cf_bin:
            logger.error("cloudflared binary not found. Run installers/linux/install.sh")
            return 1
        if cf_url_file.exists():
            cf_url_file.unlink(missing_ok=True)
        return _run_managed([str(cf_bin), "tunnel", "--no-autoupdate", "--url", target_url], cf_url_file, logger)

    if provider == "ngrok":
        ng_bin = p.bin_path("ngrok")
        token = c.get("NGROK_AUTHTOKEN", "").strip()
        domain = c.get("NGROK_DOMAIN", "").strip()
        if not ng_bin:
            logger.error("ngrok binary not found. Run installers/linux/install.sh")
            return 1
        if token:
            subprocess.run([str(ng_bin), "config", "add-authtoken", token], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        cmd = [str(ng_bin), "http", f"{bind_host}:{oauth_port}", "--log=stdout", "--log-format=logfmt"]
        if domain:
            cmd.append(f"--domain={domain}")
        return _run_managed(cmd, None, logger)

    logger.error("Unknown TUNNEL_PROVIDER: %s", provider)
    return 2


def main() -> int:
    ap = argparse.ArgumentParser(description="FIXpraja Unified Tunnel Manager")
    ap.add_argument("action", choices=["run", "status"], default="run", nargs="?")
    args = ap.parse_args()
    if args.action == "status":
        print(json.dumps(get_tunnel_status(), indent=2))
        return 0
    return run_tunnel()


if __name__ == "__main__":
    raise SystemExit(main())
