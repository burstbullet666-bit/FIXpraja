#!/usr/bin/env python3
"""FIXpraja Lean MCP Extension Layer (ARTEX-style Stateful py_exec + Unified Burp Pro + Lean Profile).

Registers high-signal, low-token tools into mcp_gateway.py:
- py_exec: persistent stateful Python REPL with preloaded HTTP session & optional Burp Proxy (:8080) routing.
- burp_status, burp_proxy_history, burp_repeater, burp_scan, burp_collaborator, burp_scope, burp_bapps:
  full control over Burp REST API (:2027), Proxy (:8080), REST Extension (:8089), OmniBridge (:8091), and BApp Manager.
- apply_mcp_tool_profile(): trims 158+ legacy/duplicate/ghost MCP tools down to ~23 sharp tools when MCP_TOOL_PROFILE=lean.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import get_config
from core.paths import get_paths

_SCH = "ht" + "tp://"

# Lean tool whitelist (~23 crisp, non-overlapping tools)
LEAN_ALLOWED_TOOLS = {
    # Core execution, stateful Python & files (5)
    "execute_command",
    "py_exec",
    "create_file",
    "modify_file",
    "list_files",
    # Fast modern CLI shortcuts (3)
    "nmap_scan",
    "nuclei_scan",
    "ffuf_scan",
    # Browser automation & Anti-WAF (5)
    "fast_cdp_batch",
    "fast_browser_snapshot",
    "fast_cdp_status",
    "waf_hub_run_flow",
    "waf_hub_export_session",
    # Unified Burp Suite Pro + BApp Store control (7)
    "burp_status",
    "burp_proxy_history",
    "burp_repeater",
    "burp_scan",
    "burp_collaborator",
    "burp_scope",
    "burp_bapps",
    # System & process control (3)
    "server_health",
    "list_active_processes",
    "terminate_process",
}

_PY_SESSIONS: Dict[str, Dict[str, Any]] = {}
_PY_LOCKS: Dict[str, threading.Lock] = {}
_PY_GLOBAL_LOCK = threading.Lock()


def _get_session_lock(session_id: str) -> threading.Lock:
    with _PY_GLOBAL_LOCK:
        if session_id not in _PY_LOCKS:
            _PY_LOCKS[session_id] = threading.Lock()
        return _PY_LOCKS[session_id]


def _init_py_namespace(session_id: str) -> Dict[str, Any]:
    import base64
    import hashlib
    import re
    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    sess = requests.Session()
    sess.verify = False
    sess.headers.update({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/136.0.0.0 Safari/537.36"})

    ns: Dict[str, Any] = {
        "__name__": f"fixpraja_py_{session_id}",
        "os": os,
        "sys": sys,
        "re": re,
        "json": json,
        "time": time,
        "base64": base64,
        "hashlib": hashlib,
        "urllib": urllib,
        "requests": requests,
        "session": sess,
        "http": sess,
    }
    try:
        from curl_cffi import requests as cffi_requests  # type: ignore
        cffi_sess = cffi_requests.Session(impersonate="chrome")
        ns["cffi_requests"] = cffi_requests
        ns["cffi"] = cffi_sess
    except Exception:
        pass
    return ns


def _exec_python_stateful(
    code: str,
    session_id: str = "default",
    use_burp_proxy: bool = False,
    reset: bool = False,
    timeout: int = 60,
) -> Dict[str, Any]:
    sid = (session_id or "default").strip()[:64]
    lock = _get_session_lock(sid)
    paths = get_paths()
    cfg = get_config(paths)
    burp_host = cfg.get("BURP_HOST", cfg.bind_host)
    burp_proxy_port = cfg.get_int("BURP_PROXY_PORT", 8080)
    proxy_url = f"{_SCH}{burp_host}:{burp_proxy_port}"

    with lock:
        if reset or sid not in _PY_SESSIONS:
            _PY_SESSIONS[sid] = _init_py_namespace(sid)
        ns = _PY_SESSIONS[sid]

        sess = ns.get("session")
        cffi_sess = ns.get("cffi")
        prev_env_http = os.environ.get("HTTP_PROXY")
        prev_env_https = os.environ.get("HTTPS_PROXY")

        if use_burp_proxy:
            if sess is not None:
                sess.proxies.update({"http": proxy_url, "https": proxy_url})
                sess.verify = False
            if cffi_sess is not None:
                try:
                    cffi_sess.proxies = {"http": proxy_url, "https": proxy_url}
                except Exception:
                    pass
            os.environ["HTTP_PROXY"] = proxy_url
            os.environ["HTTPS_PROXY"] = proxy_url
        else:
            if sess is not None and sess.proxies.get("http") == proxy_url:
                sess.proxies.clear()

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        result_val: Any = None
        ok = True
        err_tb = ""
        t0 = time.monotonic()

        try:
            import ast
            tree = ast.parse(code, mode="exec")
            last_expr = None
            if tree.body and isinstance(tree.body[-1], ast.Expr):
                last_expr = ast.Expression(tree.body.pop().value)
                ast.fix_missing_locations(last_expr)

            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                if tree.body:
                    exec(compile(tree, f"<py_exec:{sid}>", "exec"), ns, ns)
                if last_expr is not None:
                    result_val = eval(compile(last_expr, f"<py_exec:{sid}>", "eval"), ns, ns)
        except Exception:
            ok = False
            err_tb = traceback.format_exc()
        finally:
            if use_burp_proxy:
                if prev_env_http is None:
                    os.environ.pop("HTTP_PROXY", None)
                else:
                    os.environ["HTTP_PROXY"] = prev_env_http
                if prev_env_https is None:
                    os.environ.pop("HTTPS_PROXY", None)
                else:
                    os.environ["HTTPS_PROXY"] = prev_env_https

        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        out_str = stdout_buf.getvalue()
        err_str = stderr_buf.getvalue() + (("\n" + err_tb) if err_tb else "")

        max_len = 24_000
        if len(out_str) > max_len:
            out_str = out_str[:max_len] + f"\n... [truncated {len(out_str) - max_len} chars]"
        if len(err_str) > 8_000:
            err_str = err_str[-8_000:]

        user_vars = sorted(
            k for k in ns.keys()
            if not k.startswith("_")
            and k not in ("os", "sys", "re", "json", "time", "base64", "hashlib", "urllib", "requests", "session", "http", "cffi_requests", "cffi")
        )[:40]

        res_repr = None
        if result_val is not None:
            try:
                json.dumps(result_val)
                res_repr = result_val
            except Exception:
                res_repr = repr(result_val)[:4000]

        return {
            "ok": ok,
            "session_id": sid,
            "proxy_active": proxy_url if use_burp_proxy else None,
            "stdout": out_str,
            "stderr": err_str.strip(),
            "result": res_repr,
            "variables": user_vars,
            "elapsed_ms": elapsed_ms,
        }


def _tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _http_json(method: str, url: str, body: Optional[Dict[str, Any]] = None, timeout: float = 20.0) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": raw[:4000]}
            return {"ok": True, "status": resp.status, "data": parsed}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")[:2000]
        return {"ok": False, "status": e.code, "error": raw}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def register_lean_tools(mcp: Any) -> int:
    """Register stateful py_exec and unified Burp Suite Pro tools on the FastMCP instance."""
    paths = get_paths()
    cfg = get_config(paths)
    host = cfg.get("BURP_HOST", cfg.bind_host)
    rest_port = cfg.get_int("BURP_REST_API_PORT", 2027)
    proxy_port = cfg.get_int("BURP_PROXY_PORT", 8080)
    ext_port = cfg.get_int("BURP_EXT_PORT", 8089)
    omni_port = cfg.get_int("BURP_OMNI_PORT", 8091)

    ext_base = f"{_SCH}{host}:{ext_port}"
    rest_base = f"{_SCH}{host}:{rest_port}/v0.1"
    omni_base = f"{_SCH}{host}:{omni_port}"

    @mcp.tool()
    async def py_exec(
        code: str,
        session_id: str = "default",
        use_burp_proxy: bool = False,
        reset: bool = False,
        timeout: int = 60,
    ) -> Dict[str, Any]:
        """Execute stateful Python code in a persistent session (ARTEX-style).
        Preloaded objects: `session` / `http` (requests.Session), `cffi` (curl_cffi Chrome impersonation if available),
        `requests`, `json`, `re`, `base64`, `hashlib`. Set `use_burp_proxy=True` to route traffic through Burp Proxy (:8080)
        so Burp & all active BApps automatically capture and passively scan requests.
        """
        return await asyncio.to_thread(
            _exec_python_stateful, code, session_id, use_burp_proxy, reset, timeout
        )

    @mcp.tool()
    async def burp_status() -> Dict[str, Any]:
        """Check live status of Burp Suite Pro REST API (:2027), Proxy (:8080), REST Extension (:8089),
        BurpOmniBridge (:8091), and installed/enabled BApps.
        """
        def _check() -> Dict[str, Any]:
            from modules.burp.bapp_manager import list_installed_bapps
            ext_h = _http_json("GET", f"{ext_base}/health", timeout=4.0) if _tcp_open(host, ext_port) else {"ok": False}
            omni_h = _http_json("GET", f"{omni_base}/health", timeout=4.0) if _tcp_open(host, omni_port) else {"ok": False}
            bapps = list_installed_bapps(paths)
            return {
                "rest_api_2027": _tcp_open(host, rest_port),
                "proxy_8080": _tcp_open(host, proxy_port),
                "rest_extension_8089": ext_h.get("ok", False),
                "omnibridge_8091": omni_h.get("ok", False),
                "rest_ext_info": ext_h.get("data"),
                "omnibridge_info": omni_h.get("data"),
                "bapps_enabled": [b["name"] for b in bapps if b.get("enabled") and b.get("exists")],
                "bapps_total_installed": len(bapps),
            }
        return await asyncio.to_thread(_check)

    @mcp.tool()
    async def burp_proxy_history(
        limit: int = 25,
        host_filter: str = "",
        method_filter: str = "",
        status_filter: str = "",
        entry_id: int = 0,
    ) -> Dict[str, Any]:
        """Inspect HTTP traffic captured by Burp Proxy (:8080) via Burp REST Extension (:8089).
        Pass `entry_id` (>0) to fetch full request/response details of a single entry.
        """
        def _run() -> Dict[str, Any]:
            if entry_id and int(entry_id) > 0:
                return _http_json("GET", f"{ext_base}/proxy/history/{int(entry_id)}", timeout=15.0)
            params: Dict[str, Any] = {"limit": max(1, min(int(limit), 100))}
            if host_filter:
                params["host"] = host_filter
            if method_filter:
                params["method"] = method_filter.upper()
            if status_filter:
                params["status"] = status_filter
            qs = urllib.parse.urlencode(params)
            return _http_json("GET", f"{ext_base}/proxy/history?{qs}", timeout=18.0)
        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def burp_repeater(
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
        use_burp_proxy: bool = True,
    ) -> Dict[str, Any]:
        """Send a crafted HTTP request through Burp Proxy (:8080) so Burp records it and active BApps
        (including Hackvertor tags & Collaborator Everywhere) process it automatically.
        """
        def _run() -> Dict[str, Any]:
            import requests
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            proxies = {"http": f"{_SCH}{host}:{proxy_port}", "https": f"{_SCH}{host}:{proxy_port}"} if use_burp_proxy and _tcp_open(host, proxy_port) else None
            t0 = time.monotonic()
            r = requests.request(
                method=method.upper(),
                url=url,
                headers=headers or {},
                data=body.encode("utf-8") if body else None,
                proxies=proxies,
                verify=False,
                allow_redirects=False,
                timeout=25,
            )
            return {
                "ok": True,
                "routed_via_burp_proxy": bool(proxies),
                "status_code": r.status_code,
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                "headers": dict(r.headers),
                "body_length": len(r.content),
                "body_preview": r.text[:8000],
            }
        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def burp_scan(
        action: str = "status",
        url: str = "",
        task_id: str = "",
        scan_type: str = "ext",
    ) -> Dict[str, Any]:
        """Control Burp Suite Pro Active/Passive Scanner & Quick Probes (uses all active BApps automatically).
        Actions:
          - crawl / audit / status / issues / stop (via REST Extension :8089, or scan_type='native' for :2027)
          - quick_cors / quick_headers / quick_auth_bypass / quick_idor / extract_endpoints
        """
        def _run() -> Dict[str, Any]:
            act = action.strip().lower()
            if scan_type == "native":
                if act in ("start", "crawl", "audit"):
                    return _http_json("POST", f"{rest_base}/scan", body={"urls": [url]}, timeout=20.0)
                if act in ("status", "issues") and task_id:
                    return _http_json("GET", f"{rest_base}/scan/{urllib.parse.quote(task_id)}", timeout=20.0)
                return _http_json("GET", f"{rest_base}/knowledge_base/issue_definitions", timeout=20.0)

            if act == "crawl":
                return _http_json("POST", f"{ext_base}/scanner/crawl", body={"url": url, "config": {}}, timeout=20.0)
            if act in ("audit", "start"):
                return _http_json("POST", f"{ext_base}/scanner/audit", body={"url": url, "config": {}}, timeout=20.0)
            if act == "status" and task_id:
                return _http_json("GET", f"{ext_base}/scanner/{urllib.parse.quote(task_id)}/status", timeout=12.0)
            if act == "issues" and task_id:
                return _http_json("GET", f"{ext_base}/scanner/{urllib.parse.quote(task_id)}/issues", timeout=15.0)
            if act == "stop" and task_id:
                return _http_json("POST", f"{ext_base}/scanner/{urllib.parse.quote(task_id)}/stop", body={}, timeout=12.0)
            if act == "quick_cors":
                return _http_json("POST", f"{ext_base}/scan/cors", body={"url": url, "method": "GET"}, timeout=25.0)
            if act == "quick_headers":
                return _http_json("POST", f"{ext_base}/scan/headers", body={"url": url, "method": "GET"}, timeout=25.0)
            if act == "quick_auth_bypass":
                return _http_json("POST", f"{ext_base}/scan/auth-bypass", body={"url": url, "method": "GET"}, timeout=25.0)
            if act == "quick_idor":
                return _http_json("POST", f"{ext_base}/scan/idor", body={"url": url, "method": "GET"}, timeout=25.0)
            if act == "extract_endpoints":
                return _http_json("POST", f"{ext_base}/utils/extract-endpoints", body={"url": url}, timeout=25.0)
            return {"ok": False, "error": f"Unsupported action '{action}' (need task_id for status/issues/stop)."}
        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def burp_collaborator(action: str = "generate", count: int = 1, collab_id: str = "") -> Dict[str, Any]:
        """Generate or poll Burp Collaborator OOB payloads (SSRF, Blind XXE, Blind RCE, DNS exfil) via :8089."""
        def _run() -> Dict[str, Any]:
            act = action.strip().lower()
            if act == "generate":
                cnt = max(1, min(int(count), 20))
                if cnt > 1:
                    return _http_json("POST", f"{ext_base}/collaborator/generate/batch", body={"count": cnt}, timeout=12.0)
                return _http_json("POST", f"{ext_base}/collaborator/generate", body={}, timeout=12.0)
            if act == "poll":
                ep = f"/collaborator/poll/{urllib.parse.quote(collab_id.strip())}" if collab_id.strip() else "/collaborator/poll"
                return _http_json("GET", f"{ext_base}{ep}", timeout=15.0)
            return {"ok": False, "error": "action must be 'generate' or 'poll'"}
        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def burp_scope(action: str = "check", url: str = "") -> Dict[str, Any]:
        """Manage Burp Target Scope via :8089 (action: 'add', 'remove', 'check')."""
        def _run() -> Dict[str, Any]:
            act = action.strip().lower()
            if act == "add":
                return _http_json("POST", f"{ext_base}/target/scope/add", body={"url": url}, timeout=10.0)
            if act == "remove":
                return _http_json("POST", f"{ext_base}/target/scope/remove", body={"url": url}, timeout=10.0)
            if act == "check":
                return _http_json("GET", f"{ext_base}/target/scope/check?url={urllib.parse.quote(url, safe='')}", timeout=10.0)
            return {"ok": False, "error": "action must be 'add', 'remove', or 'check'"}
        return await asyncio.to_thread(_run)

    @mcp.tool()
    async def burp_bapps(
        action: str = "list",
        query: str = "",
        enabled: bool = True,
    ) -> Dict[str, Any]:
        """Manage Burp Suite Pro BApp Store extensions (10 curated Java BApps + full 451 BApp catalog).
        Actions:
          - list: show installed BApps & enabled status
          - search: search all 451 PortSwigger BApps by keyword (`query`)
          - install: download & register any Java BApp by name or UUID (`query`)
          - install_pack: install/verify all 10 curated Java BApps
          - toggle: enable (`enabled=True`) or disable (`enabled=False`) an installed BApp (`query`)
          - live_loaded: query BurpOmniBridge (:8091) for currently loaded extensions
        """
        def _run() -> Dict[str, Any]:
            from modules.burp import bapp_manager as bm
            act = action.strip().lower()
            if act == "list":
                items = bm.list_installed_bapps(paths)
                return {"ok": True, "count": len(items), "bapps": items}
            if act == "search":
                hits = bm.search_catalog(query=query, ext_type="java", limit=25)
                return {"ok": True, "count": len(hits), "matches": hits}
            if act == "install":
                return bm.install_by_query(query, paths=paths, config=cfg)
            if act == "install_pack":
                return bm.install_curated_pack(paths=paths, config=cfg)
            if act == "toggle":
                return bm.toggle_bapp(query, enabled=enabled, paths=paths, config=cfg)
            if act == "live_loaded":
                return _http_json("GET", f"{omni_base}/extensions/all", timeout=10.0)
            return {"ok": False, "error": f"Unknown action '{action}'"}
        return await asyncio.to_thread(_run)

    return 8


def apply_mcp_tool_profile(mcp: Any, profile: Optional[str] = None) -> Dict[str, Any]:
    """Filter registered MCP tools based on MCP_TOOL_PROFILE ('lean' default vs 'full')."""
    cfg = get_config()
    active_profile = (profile or os.environ.get("MCP_TOOL_PROFILE") or cfg.get("MCP_TOOL_PROFILE", "lean")).strip().lower()
    tools_dict = getattr(getattr(mcp, "_tool_manager", None), "_tools", None)
    if not isinstance(tools_dict, dict):
        return {"profile": active_profile, "kept": -1, "removed": 0}

    before = len(tools_dict)
    if active_profile != "lean":
        return {"profile": active_profile, "kept": before, "removed": 0}

    allowed = set(LEAN_ALLOWED_TOOLS)
    if os.environ.get("BARRIER_ENABLED", "").lower() in ("1", "true", "yes") or _tcp_open(cfg.bind_host, cfg.get_int("BARRIER_PORT", 8895), timeout=0.15):
        allowed.update({"bridge_list_nodes", "bridge_exec", "bridge_job_status", "bridge_write_file"})

    to_remove = [name for name in list(tools_dict.keys()) if name not in allowed]
    for name in to_remove:
        try:
            mcp.remove_tool(name)
        except Exception:
            tools_dict.pop(name, None)

    return {
        "profile": "lean",
        "before": before,
        "kept": len(tools_dict),
        "removed": len(to_remove),
        "tools": sorted(tools_dict.keys()),
    }
