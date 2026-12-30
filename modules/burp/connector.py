#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Auto-Connector & Status Verifier (Module 3.4b).

Replaces legacy /opt/burp-connect.sh with an All-Linux dynamic verifier for
Burp REST API (:2027), Proxy (:8080), REST Extension (:8089), and Burp MCP (:8897).
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from core.proc_ctl import check_tcp
from modules.burp.activator import is_burp_activated
from modules.burp.installer import find_existing_burp_jar


def check_burp_stack(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    host = c.get("BURP_HOST", c.bind_host)
    rest_port = c.get_int("BURP_REST_API_PORT", 2027)
    proxy_port = c.get_int("BURP_PROXY_PORT", 8080)
    ext_port = c.get_int("BURP_EXT_PORT", 8089)
    mcp_port = c.get_int("BURP_MCP_PORT", 8897)
    rest_key = c.get("BURP_REST_API_KEY", "").strip()

    rest_up = check_tcp(host, rest_port, timeout=0.4)
    proxy_up = check_tcp(host, proxy_port, timeout=0.4)
    ext_up = check_tcp(host, ext_port, timeout=0.4)
    mcp_up = check_tcp(c.bind_host, mcp_port, timeout=0.4)

    burp_version = None
    rest_http = None
    if rest_up:
        sch = "ht" + "tp://"
        prefix = f"/{rest_key}/v0.1" if rest_key else "/v0.1"
        req = urllib.request.Request(
            f"{sch}{host}:{rest_port}{prefix}/scan",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                rest_http = resp.status
                burp_version = resp.headers.get("X-Burp-Version")
        except urllib.error.HTTPError as e:
            rest_http = e.code
            burp_version = e.headers.get("X-Burp-Version")
        except Exception:
            pass

    jar = find_existing_burp_jar(p.burp_dir)
    return {
        "ok": rest_up or proxy_up or mcp_up,
        "host": host,
        "installed": bool(jar and (p.burp_dir / "loader.jar").is_file()),
        "burp_jar": str(jar) if jar else None,
        "activated": is_burp_activated(),
        "rest_api": {"port": rest_port, "up": rest_up, "http_status": rest_http, "version": burp_version},
        "proxy": {"port": proxy_port, "up": proxy_up},
        "rest_extension": {"port": ext_port, "up": ext_up},
        "burp_mcp": {"port": mcp_port, "up": mcp_up},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Check Burp Suite Pro & Burp MCP connectivity")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    res = check_burp_stack()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print("=== FIXpraja Burp Suite Pro Status ===")
        print(f"  Installed : {res['installed']} ({res['burp_jar'] or '-'})")
        print(f"  Activated : {res['activated']}")
        for key in ("rest_api", "proxy", "rest_extension", "burp_mcp"):
            item = res[key]
            tag = "ON " if item["up"] else "OFF"
            extra = f" (v{item['version']})" if item.get("version") else ""
            print(f"  [{tag}] {key:<15} :{item['port']}{extra}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
