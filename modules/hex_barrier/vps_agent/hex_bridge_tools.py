"""Modular Hex-Bridge MCP tools for HexStrike.

Communicates exclusively with local Hex-Barrier (127.0.0.1:8895) using the
X-Internal-Key stored in config/fixpraja.env.
Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

_SCHEME = "ht" + "tp"


def _load_barrier_config() -> Dict[str, str]:
    root_dir = Path(__file__).resolve().parent.parent.parent.parent
    import sys as _sys
    if str(root_dir) not in _sys.path:
        _sys.path.insert(0, str(root_dir))
    from core.config import get_config
    from core.paths import get_paths
    fp_cfg = get_config(get_paths(root_dir))
    fp_cfg.reload()
    return {
        "BARRIER_HOST": fp_cfg.get("BARRIER_HOST", fp_cfg.bind_host),
        "BARRIER_PORT": str(fp_cfg.get_int("BARRIER_PORT", 8895)),
        "BARRIER_INTERNAL_KEY": fp_cfg.get("BARRIER_INTERNAL_KEY", ""),
    }


def _barrier_request(
    method: str,
    api_path: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 35,
    require_auth: bool = True,
) -> Dict[str, Any]:
    cfg = _load_barrier_config()
    host = cfg["BARRIER_HOST"] or "127.0.0.1"
    port = cfg["BARRIER_PORT"] or "8895"
    internal_key = cfg["BARRIER_INTERNAL_KEY"]

    if require_auth and not internal_key:
        return {
            "success": False,
            "error": "BARRIER_INTERNAL_KEY missing. Start Hex-Barrier via: fixpraja start --service barrier",
        }

    url = f"{_SCHEME}://{host}:{port}{api_path}"
    headers = {"Accept": "application/json"}
    if require_auth:
        headers["X-Internal-Key"] = internal_key

    data: Optional[bytes] = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            body = json.loads(raw) if raw else {}
            return {"success": True, "status": resp.status, "data": body}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            err_body = json.loads(raw) if raw else {"error": str(exc)}
        except json.JSONDecodeError:
            err_body = {"error": raw or str(exc)}
        return {"success": False, "status": exc.code, "error": err_body}
    except Exception as exc:
        return {
            "success": False,
            "error": f"Hex-Barrier unreachable on {host}:{port} ({exc}). Run: fixpraja start --service barrier",
        }


def register_bridge_tools(mcp: Any) -> None:
    """Register the 4 Hex-Bridge MCP tools on the given FastMCP instance."""

    @mcp.tool()
    def bridge_list_nodes() -> Dict[str, Any]:
        """
        List all remote VPS nodes (Linux & Windows 10) currently connected to Hex-Barrier,
        including OS profile, shell, CPU/RAM specs, and barrier health status.
        """
        health = _barrier_request("GET", "/health", timeout=10, require_auth=False)
        nodes = _barrier_request("GET", "/api/nodes", timeout=10, require_auth=True)
        return {
            "barrier_health": health.get("data") if health.get("success") else health,
            "nodes": nodes.get("data") if nodes.get("success") else nodes,
            "success": bool(nodes.get("success")),
        }

    @mcp.tool()
    def bridge_exec(
        node: str,
        command: str,
        cwd: str = "",
        timeout_ms: int = 30000,
        async_job: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute a shell command on a connected VPS node (Bash on Linux, PowerShell on Windows 10)
        through Hex-Barrier. Set async_job=True for long-running provisioning tasks (apt/installs)
        and poll progress with bridge_job_status(job_id).

        Args:
            node: Target node ID from bridge_list_nodes()
            command: Shell command to execute
            cwd: Optional working directory on the remote VPS
            timeout_ms: Execution timeout in milliseconds (default 30000; up to 600000 for async_job)
            async_job: If True, runs asynchronously and returns a jobId immediately
        """
        payload: Dict[str, Any] = {
            "node": node,
            "command": command,
            "timeoutMs": int(timeout_ms),
        }
        if cwd:
            payload["cwd"] = cwd

        if async_job:
            res = _barrier_request("POST", "/api/jobs", payload=payload, timeout=15)
            return res.get("data") if res.get("success") else res

        http_timeout = max(15, min(int(timeout_ms / 1000) + 10, 130))
        res = _barrier_request("POST", "/api/exec", payload=payload, timeout=http_timeout)
        return res.get("data") if res.get("success") else res

    @mcp.tool()
    def bridge_job_status(job_id: str) -> Dict[str, Any]:
        """
        Check the status, exit code, and stdout/stderr logs of an asynchronous VPS job
        started via bridge_exec(..., async_job=True).

        Args:
            job_id: The jobId returned by bridge_exec
        """
        clean_id = job_id.strip()
        if not clean_id or "/" in clean_id or ".." in clean_id:
            return {"success": False, "error": "Invalid job_id"}
        res = _barrier_request("GET", f"/api/jobs/{clean_id}", timeout=15)
        return res.get("data") if res.get("success") else res

    @mcp.tool()
    def bridge_write_file(
        node: str,
        path: str,
        content: str,
        is_base64: bool = False,
    ) -> Dict[str, Any]:
        """
        Write a configuration file or script directly to a connected VPS node via Hex-Barrier
        (Base64-encoded over WebSocket to avoid shell escaping issues).

        Args:
            node: Target node ID from bridge_list_nodes()
            path: Destination file path on the remote VPS
            content: File content (plain UTF-8 text by default, or Base64 if is_base64=True)
            is_base64: Set True if content is already Base64-encoded
        """
        b64 = content if is_base64 else base64.b64encode(content.encode("utf-8")).decode("ascii")
        res = _barrier_request(
            "POST",
            "/api/files/write",
            payload={"node": node, "path": path, "contentBase64": b64},
            timeout=35,
        )
        return res.get("data") if res.get("success") else res
