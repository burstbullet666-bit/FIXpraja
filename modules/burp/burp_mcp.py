#!/usr/bin/env python3
"""FIXpraja Async Parallel Burp Suite Pro MCP Server (Module 3.4)."""

import asyncio
import json
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import httpx
from mcp.server.fastmcp import FastMCP

from core.config import get_config
from core.paths import get_paths

_PATHS = get_paths()
_CFG = get_config(_PATHS)

BURP_API_HOST = _CFG.get("BURP_HOST", _CFG.bind_host)
BURP_API_PORT = _CFG.get_int("BURP_REST_API_PORT", 2027)
BURP_REST_API_KEY = _CFG.get("BURP_REST_API_KEY", "").strip()
BURP_API_PREFIX = f"/{BURP_REST_API_KEY}/v0.1" if BURP_REST_API_KEY else "/v0.1"
BURP_PROXY_PORT = _CFG.get_int("BURP_PROXY_PORT", 8080)
BURP_EXT_PORT = _CFG.get_int("BURP_EXT_PORT", 8089)
BURP_MCP_HOST = _CFG.bind_host
BURP_MCP_PORT = _CFG.get_int("BURP_MCP_PORT", 8897)

mcp = FastMCP(
    "burp-suite-pro-mcp",
    instructions=(
        "High-Speed Async Parallel Burp Suite Professional MCP Server (v3). "
        "Connects concurrently with HTTP keep-alive pools to Burp Suite Pro native REST API (:2027 /v0.1), "
        "Burp Proxy (:8080), and Burp REST Extension (:8089, burp-rest-extension.jar). "
        "Supports parallel multi-worker calls, Repeater & Batch Repeater, Parallel Intruder with RoE rate limiting, "
        "Proxy HTTP/WebSocket History inspection & native Replay, Burp Collaborator OOB/OAST (generate & poll), "
        "Authenticated Session Send & Cookie Jar, Differential A/B Diff, Scope/Sitemap, Decoder/Hasher, "
        "Scanner control, and targeted CORS/IDOR/Header-Bypass/Auth-Bypass/Endpoints probes."
    ),
    host=BURP_MCP_HOST,
    port=BURP_MCP_PORT,
    stateless_http=True,
    json_response=True,
)

# ============================================================================
# SHARED ASYNC CONNECTION POOLS (KEEP-ALIVE, NON-BLOCKING, MULTI-WORKER SAFE)
# ============================================================================

_POOL_LIMITS = httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=60.0)
_api_client: httpx.AsyncClient | None = None
_ext_client: httpx.AsyncClient | None = None
_http_clients: dict[tuple[bool, int, bool], httpx.AsyncClient] = {}
_tcp_cache: dict[tuple[str, int], tuple[float, bool]] = {}


def _get_api_client() -> httpx.AsyncClient:
    global _api_client
    if _api_client is None or _api_client.is_closed:
        sch = "ht" + "tp"
        _api_client = httpx.AsyncClient(
            base_url=f"{sch}://{BURP_API_HOST}:{BURP_API_PORT}",
            limits=_POOL_LIMITS,
            trust_env=False,
            timeout=httpx.Timeout(20.0, connect=4.0),
        )
    return _api_client


def _get_ext_client() -> httpx.AsyncClient:
    global _ext_client
    if _ext_client is None or _ext_client.is_closed:
        sch = "ht" + "tp"
        _ext_client = httpx.AsyncClient(
            base_url=f"{sch}://{BURP_API_HOST}:{BURP_EXT_PORT}",
            limits=_POOL_LIMITS,
            trust_env=False,
            timeout=httpx.Timeout(25.0, connect=4.0),
        )
    return _ext_client


def _get_http_client(use_proxy: bool, proxy_port: int, follow_redirects: bool) -> httpx.AsyncClient:
    key = (use_proxy, int(proxy_port), bool(follow_redirects))
    client = _http_clients.get(key)
    if client is None or client.is_closed:
        sch = "ht" + "tp"
        proxy_url = f"{sch}://{BURP_API_HOST}:{int(proxy_port)}" if use_proxy else None
        client = httpx.AsyncClient(
            proxy=proxy_url,
            verify=False,
            follow_redirects=follow_redirects,
            limits=_POOL_LIMITS,
            trust_env=False,
            timeout=httpx.Timeout(20.0, connect=6.0),
        )
        _http_clients[key] = client
    return client


async def _check_tcp(host: str, port: int, timeout: float = 0.4, use_cache: bool = False) -> bool:
    key = (host, int(port))
    now = time.monotonic()
    if use_cache:
        cached = _tcp_cache.get(key)
        if cached and (now - cached[0]) < 3.0:
            return cached[1]
    ok = False
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        ok = True
    except Exception:
        ok = False
    _tcp_cache[key] = (now, ok)
    return ok


async def _burp_api(
    method: str,
    endpoint: str,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    path = f"{BURP_API_PREFIX}{endpoint}" if not endpoint.startswith(BURP_API_PREFIX) else endpoint
    client = _get_api_client()
    headers = {"Accept": "application/json"}
    t0 = time.perf_counter()
    try:
        resp = await client.request(
            method.upper(),
            path,
            json=body if body is not None else None,
            headers=headers,
            timeout=timeout,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        raw = resp.text
        parsed: Any = None
        if raw.strip():
            try:
                parsed = resp.json()
            except Exception:
                parsed = raw[:4000]
        return {
            "ok": 200 <= resp.status_code < 300,
            "status": resp.status_code,
            "elapsed_ms": elapsed_ms,
            "headers": dict(resp.headers),
            "data": parsed,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Burp Suite Pro REST API ({BURP_API_HOST}:{BURP_API_PORT}) unreachable: {exc}",
        }


async def _burp_ext(
    method: str,
    endpoint: str,
    body: dict[str, Any] | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
    client = _get_ext_client()
    headers = {"Accept": "application/json"}
    t0 = time.perf_counter()
    try:
        resp = await client.request(
            method.upper(),
            path,
            json=body if body is not None else None,
            headers=headers,
            timeout=timeout,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        raw = resp.text
        parsed: Any = None
        if raw.strip():
            try:
                parsed = resp.json()
            except Exception:
                parsed = raw[:4000]
        if isinstance(parsed, dict) and "success" in parsed:
            return {
                "ok": bool(200 <= resp.status_code < 300 and parsed.get("success")),
                "status": resp.status_code,
                "elapsed_ms": elapsed_ms,
                "data": parsed.get("data"),
                "error": parsed.get("error"),
            }
        return {
            "ok": 200 <= resp.status_code < 300,
            "status": resp.status_code,
            "elapsed_ms": elapsed_ms,
            "data": parsed,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Burp REST Extension ({BURP_API_HOST}:{BURP_EXT_PORT}) unreachable: {exc}",
        }


def _compact_history_entry(entry: dict[str, Any], include_bodies: bool = False) -> dict[str, Any]:
    req = entry.get("request") or {}
    resp = entry.get("response") or {}
    req_headers = req.get("headers") or []
    resp_headers = resp.get("headers") or []
    req_body = req.get("body") or ""
    resp_body = resp.get("body") or ""
    out: dict[str, Any] = {
        "id": entry.get("id"),
        "method": req.get("method"),
        "url": req.get("url"),
        "status": resp.get("statusCode"),
        "req_body_len": len(req_body) if isinstance(req_body, str) else 0,
        "resp_body_len": len(resp_body) if isinstance(resp_body, str) else 0,
    }
    if include_bodies:
        out["req_headers"] = req_headers[:30]
        out["resp_headers"] = resp_headers[:30]
        if isinstance(req_body, str) and req_body:
            out["req_body_preview"] = req_body[:4000]
        if isinstance(resp_body, str) and resp_body:
            out["resp_body_preview"] = resp_body[:6000]
    return out


async def _send_http(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str = "",
    use_burp_proxy: bool = True,
    proxy_port: int = BURP_PROXY_PORT,
    follow_redirects: bool = True,
    timeout: float = 20.0,
) -> dict[str, Any]:
    req_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BurpRepeater/2026"}
    if headers:
        req_headers.update(headers)
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if "Cookie" in req_headers:
            req_headers["Cookie"] = f"{req_headers['Cookie']}; {cookie_str}"
        else:
            req_headers["Cookie"] = cookie_str

    routed_proxy = bool(use_burp_proxy and await _check_tcp(BURP_API_HOST, proxy_port, timeout=0.35, use_cache=True))
    client = _get_http_client(routed_proxy, proxy_port, follow_redirects)
    raw_data = body.encode("utf-8") if body else None

    t0 = time.perf_counter()
    try:
        resp = await client.request(
            method.upper(),
            url,
            content=raw_data,
            headers=req_headers,
            timeout=timeout,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        raw = resp.content
        text = raw.decode("utf-8", errors="replace")
        return {
            "ok": True,
            "status": resp.status_code,
            "url": str(resp.url),
            "routed_via_burp_proxy": routed_proxy,
            "elapsed_ms": elapsed_ms,
            "content_length": len(raw),
            "headers": dict(resp.headers.items()),
            "body_preview": text[:12000],
        }
    except Exception as exc:
        return {
            "ok": False,
            "url": url,
            "routed_via_burp_proxy": routed_proxy,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "error": str(exc),
        }


# ============================================================================
# CORE TOOLS (ASYNC PARALLEL, BACKWARDS-COMPATIBLE WITH ORIGINAL 6 TOOLS)
# ============================================================================

@mcp.tool()
async def burp_pro_status(proxy_port: int = BURP_PROXY_PORT) -> dict[str, Any]:
    """Check concurrently if Burp Suite Pro REST API (:2027), Burp Proxy (:8080), and Burp REST Extension (:8089) are active."""
    api_open, proxy_open, ext_open = await asyncio.gather(
        _check_tcp(BURP_API_HOST, BURP_API_PORT, use_cache=False),
        _check_tcp(BURP_API_HOST, proxy_port, use_cache=False),
        _check_tcp(BURP_API_HOST, BURP_EXT_PORT, use_cache=False),
    )
    ext_health = await _burp_ext("GET", "/health", timeout=4.0) if ext_open else {"ok": False}
    scheme = "ht" + "tp"
    return {
        "ok": api_open or ext_open,
        "mode": "async-parallel-v3",
        "burp_rest_api": {
            "endpoint": f"{scheme}://{BURP_API_HOST}:{BURP_API_PORT}{BURP_API_PREFIX}/",
            "connected": api_open,
        },
        "burp_proxy": {
            "endpoint": f"{scheme}://{BURP_API_HOST}:{proxy_port}",
            "connected": proxy_open,
        },
        "burp_rest_extension": {
            "endpoint": f"{scheme}://{BURP_API_HOST}:{BURP_EXT_PORT}",
            "connected": bool(ext_open and ext_health.get("ok")),
            "info": ext_health.get("data"),
            "elapsed_ms": ext_health.get("elapsed_ms"),
        },
        "built_in_scan_configs": [
            "Crawl and Audit - Fast",
            "Crawl and Audit - Balanced",
            "Crawl and Audit - Deep",
            "Crawl and Audit - Lightweight",
            "Audit checks - critical issues only",
            "Audit checks - all except time-based detection methods",
            "Crawl strategy - fastest",
        ],
    }


@mcp.tool()
async def burp_pro_scan_start(
    urls: list[str],
    scan_config: str = "",
    scope_include: list[str] | None = None,
    scope_exclude: list[str] | None = None,
    username: str = "",
    password: str = "",
) -> dict[str, Any]:
    """Start a Burp Suite Professional crawl/audit scan via POST /v0.1/scan."""
    payload: dict[str, Any] = {"urls": urls}
    if scan_config:
        payload["scan_configurations"] = [{"name": scan_config, "type": "NamedConfiguration"}]
    if scope_include or scope_exclude:
        scope_obj: dict[str, Any] = {"type": "SimpleScope"}
        if scope_include:
            scope_obj["include"] = [{"rule": u} for u in scope_include]
        if scope_exclude:
            scope_obj["exclude"] = [{"rule": u} for u in scope_exclude]
        payload["scope"] = scope_obj
    if username or password:
        payload["application_logins"] = [
            {"type": "UsernameAndPasswordLogin", "username": username, "password": password}
        ]

    res = await _burp_api("POST", "/scan", body=payload, timeout=20.0)
    hdrs = res.get("headers") or {}
    location = hdrs.get("location") or hdrs.get("Location") or ""
    task_id = location.rstrip("/").split("/")[-1] if location else None
    if task_id:
        res["task_id"] = task_id
    return res


@mcp.tool()
async def burp_pro_scan_status(task_id: str, after: str = "", issue_events: int = 50) -> dict[str, Any]:
    """Get progress, scan metrics, and discovered vulnerability issues for a Burp Suite Pro scan task (GET /v0.1/scan/{task_id})."""
    qs = []
    if after:
        qs.append(f"after={urllib.parse.quote(after)}")
    if issue_events > 0:
        qs.append(f"issue_events={int(issue_events)}")
    suffix = f"?{'&'.join(qs)}" if qs else ""
    return await _burp_api("GET", f"/scan/{urllib.parse.quote(str(task_id))}{suffix}", timeout=20.0)


@mcp.tool()
async def burp_pro_issue_definitions(filter_keyword: str = "") -> dict[str, Any]:
    """List Burp Suite Professional vulnerability issue definitions (GET /v0.1/knowledge_base/issue_definitions), optionally filtered by keyword."""
    res = await _burp_api("GET", "/knowledge_base/issue_definitions", timeout=20.0)
    if res.get("ok") and isinstance(res.get("data"), list) and filter_keyword:
        kw = filter_keyword.lower()
        filtered = [
            d for d in res["data"]
            if kw in str(d.get("name", "")).lower() or kw in str(d.get("description", "")).lower()
        ]
        res["data"] = filtered[:40]
        res["matched_count"] = len(filtered)
    elif res.get("ok") and isinstance(res.get("data"), list):
        res["total_definitions"] = len(res["data"])
        res["data"] = res["data"][:40]
    res.pop("headers", None)
    return res


@mcp.tool()
async def burp_pro_repeater(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str = "",
    use_burp_proxy: bool = True,
    proxy_port: int = BURP_PROXY_PORT,
    follow_redirects: bool = True,
    timeout: int = 20,
) -> dict[str, Any]:
    """Send a crafted HTTP request asynchronously (Burp Repeater). Auto-routes through Burp Proxy (:8080) by default so it is recorded in Proxy HTTP History."""
    return await _send_http(
        url=url,
        method=method,
        headers=headers,
        cookies=cookies,
        body=body,
        use_burp_proxy=use_burp_proxy,
        proxy_port=proxy_port,
        follow_redirects=follow_redirects,
        timeout=float(timeout),
    )


@mcp.tool()
async def burp_pro_repeater_batch(
    requests: list[dict[str, Any]],
    concurrency: int = 6,
    rate_limit_rps: float = 0.0,
    use_burp_proxy: bool = True,
    proxy_port: int = BURP_PROXY_PORT,
    timeout: int = 15,
) -> dict[str, Any]:
    """Send multiple HTTP requests IN PARALLEL in one MCP call (keep-alive pooled, non-blocking).

    Args:
        requests: List of request dicts, each supporting {url, method='GET', headers={}, cookies={}, body='', follow_redirects=True}
        concurrency: Max concurrent in-flight requests (1-16, default 6)
        rate_limit_rps: Optional RoE pacing cap (requests/sec, e.g., 1.5 for strict bug bounty RoE; 0 = unlimited)
        use_burp_proxy: Route all requests through Burp Proxy (:8080) (default True)
    """
    if not requests:
        return {"ok": True, "total": 0, "results": []}

    conc = max(1, min(int(concurrency), 16))
    sem = asyncio.Semaphore(conc)
    pace_lock = asyncio.Lock()
    last_ts = [0.0]
    min_interval = (1.0 / float(rate_limit_rps)) if rate_limit_rps and rate_limit_rps > 0 else 0.0

    async def _run_one(idx: int, spec: dict[str, Any]) -> dict[str, Any]:
        async with sem:
            if min_interval > 0:
                async with pace_lock:
                    now = time.monotonic()
                    wait_s = min_interval - (now - last_ts[0])
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    last_ts[0] = time.monotonic()
            r = await _send_http(
                url=str(spec.get("url", "")),
                method=str(spec.get("method", "GET")),
                headers=spec.get("headers"),
                cookies=spec.get("cookies"),
                body=str(spec.get("body", "")),
                use_burp_proxy=use_burp_proxy,
                proxy_port=proxy_port,
                follow_redirects=bool(spec.get("follow_redirects", True)),
                timeout=float(timeout),
            )
            return {
                "index": idx,
                "ok": r.get("ok"),
                "url": r.get("url"),
                "status": r.get("status"),
                "content_length": r.get("content_length"),
                "elapsed_ms": r.get("elapsed_ms"),
                "routed_via_burp_proxy": r.get("routed_via_burp_proxy"),
                "body_preview": (r.get("body_preview") or "")[:1500],
                "error": r.get("error"),
            }

    t0 = time.perf_counter()
    results = await asyncio.gather(*(_run_one(i, spec) for i, spec in enumerate(requests[:40])))
    return {
        "ok": True,
        "total": len(results),
        "concurrency": conc,
        "rate_limit_rps": rate_limit_rps,
        "wall_ms": round((time.perf_counter() - t0) * 1000, 1),
        "results": results,
    }


@mcp.tool()
async def burp_pro_intruder(
    url: str,
    params: list[str],
    payloads: list[str],
    method: str = "GET",
    location: str = "query",
    base_data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    use_burp_proxy: bool = True,
    proxy_port: int = BURP_PROXY_PORT,
    max_requests: int = 60,
    concurrency: int = 6,
    rate_limit_rps: float = 0.0,
) -> dict[str, Any]:
    """Run PARALLEL Sniper fuzzing across specified parameters (Burp Intruder). Supports concurrency (1-16) and optional RoE rate_limit_rps."""
    t0 = time.perf_counter()
    baseline = await _send_http(
        url=url,
        method=method,
        headers=headers,
        cookies=cookies,
        use_burp_proxy=use_burp_proxy,
        proxy_port=proxy_port,
        follow_redirects=False,
        timeout=12.0,
    )
    base_len = baseline.get("content_length", -1)
    base_status = baseline.get("status", -1)

    jobs: list[tuple[str, str]] = []
    for param in params:
        for payload in payloads:
            if len(jobs) >= int(max_requests):
                break
            jobs.append((param, payload))

    conc = max(1, min(int(concurrency), 16))
    sem = asyncio.Semaphore(conc)
    pace_lock = asyncio.Lock()
    last_ts = [0.0]
    min_interval = (1.0 / float(rate_limit_rps)) if rate_limit_rps and rate_limit_rps > 0 else 0.0

    async def _run_job(param: str, payload: str) -> dict[str, Any]:
        async with sem:
            if min_interval > 0:
                async with pace_lock:
                    now = time.monotonic()
                    wait_s = min_interval - (now - last_ts[0])
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    last_ts[0] = time.monotonic()

            t_url = url
            t_headers = dict(headers or {})
            t_cookies = dict(cookies or {})
            t_body = ""

            if location == "query":
                parsed = urllib.parse.urlsplit(url)
                q = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
                q[param] = payload
                t_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(q), parsed.fragment))
            elif location == "body":
                form = dict(base_data or {})
                form[param] = payload
                t_body = urllib.parse.urlencode(form)
                t_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            elif location == "headers":
                t_headers[param] = payload
            elif location == "cookie":
                t_cookies[param] = payload

            r = await _send_http(
                url=t_url,
                method=method,
                headers=t_headers,
                cookies=t_cookies,
                body=t_body,
                use_burp_proxy=use_burp_proxy,
                proxy_port=proxy_port,
                follow_redirects=False,
                timeout=12.0,
            )
            st = r.get("status", -1)
            cl = r.get("content_length", -1)
            return {
                "param": param,
                "payload": payload,
                "status": st,
                "length": cl,
                "elapsed_ms": r.get("elapsed_ms"),
                "anomaly": (st != base_status) or (abs(cl - base_len) > 40),
                "snippet": (r.get("body_preview") or "")[:300],
            }

    results = await asyncio.gather(*(_run_job(p, pl) for p, pl in jobs))
    return {
        "ok": True,
        "baseline": {"status": base_status, "length": base_len},
        "total_requests": len(results),
        "concurrency": conc,
        "rate_limit_rps": rate_limit_rps,
        "wall_ms": round((time.perf_counter() - t0) * 1000, 1),
        "results": results,
    }


# ============================================================================
# BURP REST EXTENSION (:8089 / burp-rest-extension.jar) ASYNC TOOLS
# ============================================================================

@mcp.tool()
async def burp_pro_proxy_history(
    host: str = "",
    limit: int = 20,
    offset: int = -1,
    entry_id: int = -1,
    include_bodies: bool = False,
) -> dict[str, Any]:
    """Read Burp Suite Pro Proxy HTTP History (including traffic captured from Fast-CDP Chrome :9222 and Repeater).

    Args:
        host: Optional host filter (e.g., 'console.posti.com')
        limit: Number of entries to return (default 20, max 50)
        offset: Starting offset. Use -1 (default) to fetch the MOST RECENT entries automatically.
        entry_id: If >= 0, fetch the single full request/response for that specific proxy history ID.
        include_bodies: Include headers and truncated request/response body previews (default False).
    """
    if entry_id >= 0:
        res = await _burp_ext("GET", f"/proxy/history/{int(entry_id)}", timeout=15.0)
        if res.get("ok") and isinstance(res.get("data"), dict):
            res["data"] = _compact_history_entry(res["data"], include_bodies=True)
        return res

    lim = max(1, min(int(limit), 50))
    qs_base = []
    if host:
        qs_base.append(f"host={urllib.parse.quote(host.strip())}")

    if offset < 0:
        probe_qs = "&".join(qs_base + ["limit=1", "offset=0"])
        probe = await _burp_ext("GET", f"/proxy/history?{probe_qs}", timeout=15.0)
        if not probe.get("ok"):
            return probe
        total = int((probe.get("data") or {}).get("total", 0))
        calc_offset = max(0, total - lim)
    else:
        calc_offset = max(0, int(offset))

    qs = "&".join(qs_base + [f"offset={calc_offset}", f"limit={lim}"])
    res = await _burp_ext("GET", f"/proxy/history?{qs}", timeout=20.0)
    if res.get("ok") and isinstance(res.get("data"), dict):
        entries = res["data"].get("entries") or []
        res["data"] = {
            "total": res["data"].get("total", len(entries)),
            "offset": calc_offset,
            "returned": len(entries),
            "entries": [_compact_history_entry(e, include_bodies=include_bodies) for e in entries],
        }
    return res


@mcp.tool()
async def burp_pro_replay_history(
    request_id: int,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    method: str = "",
    path: str = "",
) -> dict[str, Any]:
    """Replay a captured Proxy History entry natively via Burp's Repeater engine (POST /repeater/send) with optional header/body/method/path edits."""
    payload: dict[str, Any] = {"requestId": int(request_id)}
    mods: dict[str, Any] = {}
    if headers:
        mods["headers"] = headers
    if body is not None:
        mods["body"] = body
    if method.strip():
        mods["method"] = method.strip().upper()
    if path.strip():
        mods["path"] = path.strip()
    if mods:
        payload["modifications"] = mods
    res = await _burp_ext("POST", "/repeater/send", body=payload, timeout=25.0)
    if res.get("ok") and isinstance(res.get("data"), dict) and isinstance(res["data"].get("body"), str):
        res["data"]["body"] = res["data"]["body"][:10000]
    return res


@mcp.tool()
async def burp_pro_websocket_history(limit: int = 20) -> dict[str, Any]:
    """Read recent WebSocket messages captured by Burp Proxy (:8089 /proxy/websocket/history)."""
    lim = max(1, min(int(limit), 50))
    return await _burp_ext("GET", f"/proxy/websocket/history?limit={lim}", timeout=12.0)


@mcp.tool()
async def burp_pro_collaborator_generate(count: int = 1) -> dict[str, Any]:
    """Generate live Burp Collaborator OOB/OAST payload domain(s) for Blind SSRF, XXE, Blind XSS, or OOB RCE detection."""
    cnt = max(1, min(int(count), 10))
    if cnt > 1:
        return await _burp_ext("POST", "/collaborator/generate/batch", body={"count": cnt}, timeout=12.0)
    return await _burp_ext("POST", "/collaborator/generate", body={}, timeout=12.0)


@mcp.tool()
async def burp_pro_collaborator_poll(collab_id: str = "") -> dict[str, Any]:
    """Poll Burp Collaborator for DNS/HTTP/SMTP out-of-band interactions. Pass collab_id for a specific payload or leave empty to poll all."""
    if collab_id.strip():
        return await _burp_ext("GET", f"/collaborator/poll/{urllib.parse.quote(collab_id.strip())}", timeout=15.0)
    return await _burp_ext("GET", "/collaborator/poll", timeout=15.0)


@mcp.tool()
async def burp_pro_scope(action: str, url: str) -> dict[str, Any]:
    """Manage or verify Burp Suite Pro Target Scope ('add', 'remove', or 'check')."""
    act = (action or "").strip().lower()
    if act == "add":
        return await _burp_ext("POST", "/target/scope/add", body={"url": url}, timeout=10.0)
    if act == "remove":
        return await _burp_ext("POST", "/target/scope/remove", body={"url": url}, timeout=10.0)
    if act == "check":
        return await _burp_ext("GET", f"/target/scope/check?url={urllib.parse.quote(url, safe='')}", timeout=10.0)
    return {"ok": False, "error": "Invalid action. Use 'add', 'remove', or 'check'."}


@mcp.tool()
async def burp_pro_sitemap(limit: int = 40, host_filter: str = "", source: str = "target") -> dict[str, Any]:
    """Read Burp Sitemap entries. source='target' (/target/sitemap) or source='history' (/history/sitemap for extension-recorded endpoints)."""
    ep = "/history/sitemap" if (source or "").strip().lower() == "history" else "/target/sitemap"
    res = await _burp_ext("GET", ep, timeout=15.0)
    if res.get("ok") and isinstance(res.get("data"), dict):
        entries = res["data"].get("entries") or []
        if host_filter.strip():
            hf = host_filter.strip().lower()
            entries = [e for e in entries if hf in json.dumps(e).lower()]
        lim = max(1, min(int(limit), 100))
        res["data"] = {
            "source": ep,
            "total": res["data"].get("total", len(entries)),
            "returned": len(entries[:lim]),
            "entries": entries[:lim],
        }
    return res


@mcp.tool()
async def burp_pro_session(
    action: str = "get",
    name: str = "default",
    cookies: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Manage Burp REST Extension active session & inspect Burp's Cookie Jar ('get', 'set', 'clear', 'cookie_jar', 'clear_cookie_jar')."""
    act = (action or "get").strip().lower()
    if act == "get":
        return await _burp_ext("GET", "/session/get", timeout=10.0)
    if act == "set":
        body: dict[str, Any] = {"name": name or "default"}
        if cookies is not None:
            body["cookies"] = cookies
        if headers is not None:
            body["headers"] = headers
        return await _burp_ext("POST", "/session/set", body=body, timeout=10.0)
    if act == "clear":
        return await _burp_ext("DELETE", "/session/clear", timeout=10.0)
    if act == "cookie_jar":
        return await _burp_ext("GET", "/session/cookie-jar", timeout=10.0)
    if act == "clear_cookie_jar":
        return await _burp_ext("DELETE", "/session/cookie-jar", timeout=10.0)
    return {"ok": False, "error": "Invalid action. Use 'get', 'set', 'clear', 'cookie_jar', or 'clear_cookie_jar'."}


@mcp.tool()
async def burp_pro_session_send(
    url: str,
    method: str = "GET",
    body: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Send an authenticated HTTP request via Burp Extension's active session (POST /session/send), automatically inheriting stored session cookies and headers."""
    payload: dict[str, Any] = {"method": method.upper(), "url": url}
    if body is not None:
        payload["body"] = body
    if extra_headers:
        payload["extraHeaders"] = extra_headers
    res = await _burp_ext("POST", "/session/send", body=payload, timeout=20.0)
    if res.get("ok") and isinstance(res.get("data"), dict) and isinstance(res["data"].get("body"), str):
        res["data"]["body"] = res["data"]["body"][:10000]
    return res


@mcp.tool()
async def burp_pro_diff(
    url_a: str,
    url_b: str,
    method_a: str = "GET",
    method_b: str = "GET",
    body_a: str | None = None,
    body_b: str | None = None,
) -> dict[str, Any]:
    """Fire two live HTTP requests via Burp Extension (POST /utils/diff) and compare status, content length, and header deltas (ideal for IDOR / BFLA / Auth-Bypass checks)."""
    target_a: dict[str, Any] = {"url": url_a, "method": method_a.upper()}
    target_b: dict[str, Any] = {"url": url_b, "method": method_b.upper()}
    if body_a is not None:
        target_a["body"] = body_a
    if body_b is not None:
        target_b["body"] = body_b
    return await _burp_ext("POST", "/utils/diff", body={"a": target_a, "b": target_b}, timeout=25.0)


@mcp.tool()
async def burp_pro_decoder(action: str, data: str, encoding_or_algo: str = "") -> dict[str, Any]:
    """Encode, decode, multi-layer smart-decode, or hash payloads via Burp Decoder (:8089).

    Args:
        action: 'encode' | 'decode' | 'smart_decode' | 'hash'
        data: Input string to transform
        encoding_or_algo: For encode/decode: 'base64', 'url', 'hex', 'html'. For hash: 'md5', 'sha1', 'sha256', 'sha-512'.
    """
    act = (action or "").strip().lower()
    if act == "encode":
        return await _burp_ext("POST", "/decoder/encode", body={"data": data, "encoding": encoding_or_algo or "base64"}, timeout=10.0)
    if act == "decode":
        body: dict[str, Any] = {"data": data}
        if encoding_or_algo:
            body["encoding"] = encoding_or_algo
        return await _burp_ext("POST", "/decoder/decode", body=body, timeout=10.0)
    if act == "smart_decode":
        return await _burp_ext("POST", "/decoder/smart-decode", body={"data": data}, timeout=10.0)
    if act == "hash":
        return await _burp_ext("POST", "/decoder/hash", body={"data": data, "algorithm": encoding_or_algo or "sha256"}, timeout=10.0)
    return {"ok": False, "error": "Invalid action. Use 'encode', 'decode', 'smart_decode', or 'hash'."}


@mcp.tool()
async def burp_pro_quick_scan(
    scan_type: str,
    url: str = "",
    method: str = "GET",
    param: str = "",
    own_values: list[str] | None = None,
    target_values: list[str] | None = None,
    endpoints: list[str] | None = None,
    host: str = "",
    tests: list[str] | None = None,
    limit: int = 50,
    body: str = "",
    protected_marker: str = "",
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run fast, targeted Burp Extension security probes (:8089/scan/* and /utils/extract-endpoints).

    Args:
        scan_type: 'cors' | 'headers' (403/header bypass) | 'auth_bypass' | 'idor' | 'endpoints' | 'extract_endpoints'
        url: Target URL (or baseUrl for auth_bypass, or endpoint URL for idor)
        host: Hostname for scan_type='endpoints' (sweeps extension-owned send history)
        tests: Test list for scan_type='endpoints' (default ['auth-bypass', 'method-switch'])
    """
    st = (scan_type or "").strip().lower()
    if st == "cors":
        return await _burp_ext("POST", "/scan/cors", body={"url": url, "method": method.upper()}, timeout=25.0)
    if st == "headers":
        req: dict[str, Any] = {"url": url, "method": method.upper()}
        if body:
            req["body"] = body
        if protected_marker:
            req["protectedContentMarker"] = protected_marker
        return await _burp_ext("POST", "/scan/headers", body=req, timeout=25.0)
    if st == "auth_bypass":
        req = {"baseUrl": url, "endpoints": endpoints or ["/"], "method": method.upper()}
        return await _burp_ext("POST", "/scan/auth-bypass", body=req, timeout=25.0)
    if st == "idor":
        req = {
            "endpoint": url,
            "param": param,
            "ownValues": own_values or [],
            "targetValues": target_values or [],
            "method": method.upper(),
        }
        if body:
            req["body"] = body
        if extra_headers:
            req["extraHeaders"] = extra_headers
        return await _burp_ext("POST", "/scan/idor", body=req, timeout=25.0)
    if st == "endpoints":
        req = {
            "host": host or urllib.parse.urlsplit(url).hostname or url,
            "tests": tests or ["auth-bypass", "method-switch"],
            "limit": max(1, min(int(limit), 200)),
        }
        return await _burp_ext("POST", "/scan/endpoints", body=req, timeout=30.0)
    if st == "extract_endpoints":
        return await _burp_ext("POST", "/utils/extract-endpoints", body={"url": url}, timeout=25.0)
    return {"ok": False, "error": "Invalid scan_type. Use 'cors', 'headers', 'auth_bypass', 'idor', 'endpoints', or 'extract_endpoints'."}


@mcp.tool()
async def burp_pro_ext_scanner(
    action: str,
    url: str = "",
    scan_id: str = "",
) -> dict[str, Any]:
    """Control Burp Pro Scanner via REST Extension (:8089): 'crawl', 'audit', 'status', 'issues', or 'stop'."""
    act = (action or "").strip().lower()
    if act == "crawl":
        return await _burp_ext("POST", "/scanner/crawl", body={"url": url, "config": {}}, timeout=20.0)
    if act == "audit":
        return await _burp_ext("POST", "/scanner/audit", body={"url": url, "config": {}}, timeout=20.0)
    if act == "status":
        return await _burp_ext("GET", f"/scanner/{urllib.parse.quote(str(scan_id))}/status", timeout=12.0)
    if act == "issues":
        return await _burp_ext("GET", f"/scanner/{urllib.parse.quote(str(scan_id))}/issues", timeout=15.0)
    if act == "stop":
        return await _burp_ext("POST", f"/scanner/{urllib.parse.quote(str(scan_id))}/stop", body={}, timeout=12.0)
    return {"ok": False, "error": "Invalid action. Use 'crawl', 'audit', 'status', 'issues', or 'stop'."}


@mcp.tool()
async def burp_pro_repeater_tab(request_id: int, name: str = "") -> dict[str, Any]:
    """Send a captured Proxy History entry (by ID) directly into a new Burp Suite Pro Repeater UI tab for visual inspection."""
    body: dict[str, Any] = {"requestId": int(request_id)}
    if name.strip():
        body["name"] = name.strip()
    return await _burp_ext("POST", "/repeater/tab/create", body=body, timeout=10.0)


@mcp.tool()
async def burp_pro_intercept_control(action: str = "status") -> dict[str, Any]:
    """Check or toggle Burp Proxy Intercept state: 'status', 'enable', or 'disable'."""
    act = (action or "status").strip().lower()
    if act == "status":
        return await _burp_ext("GET", "/proxy/intercept", timeout=8.0)
    if act == "enable":
        return await _burp_ext("POST", "/proxy/intercept/enable", body={}, timeout=8.0)
    if act == "disable":
        return await _burp_ext("POST", "/proxy/intercept/disable", body={}, timeout=8.0)
    return {"ok": False, "error": "Invalid action. Use 'status', 'enable', or 'disable'."}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
