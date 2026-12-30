import asyncio
import sys
import time
from pathlib import Path
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

import sys as _fp_sys
from pathlib import Path as _fp_Path

_FP_ROOT = _fp_Path(__file__).resolve().parent.parent.parent
if str(_FP_ROOT) not in _fp_sys.path:
    _fp_sys.path.insert(0, str(_FP_ROOT))

from core.config import get_config as _fp_get_config
from core.paths import get_paths as _fp_get_paths

_FP_PATHS = _fp_get_paths()
_FP_PATHS.ensure_runtime_dirs()
_FP_CFG = _fp_get_config(_FP_PATHS)

from modules.waf_captcha import unlocker_hub as hub

LOCAL_HOST = _FP_CFG.bind_host
BRIDGE_PORT = _FP_CFG.get_int("WAF_BRIDGE_PORT", 8899)
CDP_PORT = _FP_CFG.get_int("CHROME_CDP_PORT", 9222)
WAF_MCP_PORT = _FP_CFG.get_int("WAF_MCP_PORT", 8898)

mcp = FastMCP(
    "waf-captcha-hub-mcp",
    instructions=(
        "High-Speed Async Parallel WAF Unlocker & Captcha Solver MCP Server (v3). "
        "Uses non-blocking HTTP/1.1 keep-alive pools to :8899 bridge (venv with curl_cffi + nodriver + Faster-Whisper) "
        "and Chrome CDP (:9222) so multiple Artex workers can call WAF unlock, batch unlock, session export, "
        "and captcha solving concurrently without blocking each other."
    ),
    host=LOCAL_HOST,
    port=WAF_MCP_PORT,
    stateless_http=True,
    json_response=True,
)

_POOL_LIMITS = httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=60.0)
_bridge_client: httpx.AsyncClient | None = None


def _get_bridge_client() -> httpx.AsyncClient:
    global _bridge_client
    if _bridge_client is None or _bridge_client.is_closed:
        sch = "ht" + "tp"
        _bridge_client = httpx.AsyncClient(
            base_url=f"{sch}://{LOCAL_HOST}:{BRIDGE_PORT}",
            limits=_POOL_LIMITS,
            trust_env=False,
            timeout=httpx.Timeout(60.0, connect=4.0),
        )
    return _bridge_client


async def _check_tcp(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _bridge_request(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 35.0,
) -> dict[str, Any]:
    client = _get_bridge_client()
    t0 = time.perf_counter()
    try:
        resp = await client.request(
            method.upper(),
            path,
            json=payload if payload is not None else None,
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        try:
            data = resp.json() if resp.text.strip() else {}
        except Exception:
            data = {"raw": resp.text[:4000]}
        if isinstance(data, dict):
            data.setdefault("http_status", resp.status_code)
            data.setdefault("elapsed_ms", elapsed_ms)
            if resp.status_code >= 400 and "ok" not in data:
                data["ok"] = False
        return data
    except Exception as exc:
        return {
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": f"Bridge :{BRIDGE_PORT} unreachable: {exc}",
        }


@mcp.tool()
async def waf_hub_status() -> dict[str, Any]:
    """Check WAF & Captcha Hub status concurrently (:8899 bridge, :9222 Chrome CDP, and configured API key pools for all 5 cloud providers + local_stealth)."""
    env = hub.load_env()
    provider_specs = [
        ("zenrows", "ZenRows", "ZENROWS_API_KEY"),
        ("scrapfly", "Scrapfly", "SCRAPFLY_API_KEY"),
        ("scraperapi", "ScraperAPI", "SCRAPERAPI_API_KEY"),
        ("crawlbase", "Crawlbase", "CRAWLBASE_TOKEN"),
        ("brightdata", "Bright Data", "BRIGHTDATA_API_KEY"),
    ]
    providers: dict[str, Any] = {
        "local_stealth": {
            "configured": True,
            "free": True,
            "label": "local_stealth (curl_cffi + nodriver via :8899 venv)",
        }
    }
    for slug, label, env_key in provider_specs:
        keys = hub.parse_api_keys(env, env_key)
        providers[slug] = {
            "configured": len(keys) > 0,
            "key_count": len(keys),
            "keys_masked": [hub._mask_key(k) for k in keys],
            "label": label,
        }

    bridge_8899, chrome_cdp_9222 = await asyncio.gather(
        _check_tcp(LOCAL_HOST, BRIDGE_PORT),
        _check_tcp(LOCAL_HOST, CDP_PORT),
    )
    bridge_health = await _bridge_request("GET", "/health", timeout=4.0) if bridge_8899 else {"ok": False}
    return {
        "ok": True,
        "mode": "async-parallel-v3",
        "bridge_8899": bridge_8899,
        "bridge_health": bridge_health,
        "chrome_cdp_9222": chrome_cdp_9222,
        "providers": providers,
    }


@mcp.tool()
async def waf_hub_run_flow(url: str, mode: str = "race", provider: str = "all") -> dict[str, Any]:
    """Run multi-provider WAF bypass / web unlocker flow via :8899 bridge (venv with curl_cffi + nodriver) with automatic API key failover.

    Args:
        url: Target URL to fetch or unlock (e.g., https://example.com)
        mode: Execution mode - 'race' (fastest provider wins), 'benchmark' (test all), or 'single'
        provider: 'all', 'local_stealth' (FREE), 'zenrows', 'scrapfly', 'scraperapi', 'crawlbase', or 'brightdata'
    """
    mode_clean = (mode or "race").strip().lower()
    if mode_clean not in ("race", "benchmark", "single"):
        mode_clean = "race"
    prov_clean = (provider or "all").strip().lower()
    res = await _bridge_request(
        "POST",
        "/unlock",
        payload={"url": url, "mode": mode_clean, "provider": prov_clean},
        timeout=55.0,
    )
    if isinstance(res, dict) and "ok" not in res:
        results_list = res.get("results") or []
        res["ok"] = any(bool(r.get("ok")) for r in results_list if isinstance(r, dict))
    return res


@mcp.tool()
async def waf_hub_export_session(domain: str = "", include_storage: bool = False) -> dict[str, Any]:
    """Export active browser session cookies (e.g. cf_clearance, auth tokens), User-Agent, and ready-to-use HTTP headers directly from Chrome CDP (:9222) in ~30-60ms."""
    payload: dict[str, Any] = {"include_storage": bool(include_storage)}
    if domain:
        payload["domain"] = domain
    return await _bridge_request("POST", "/export-session", payload=payload, timeout=12.0)


@mcp.tool()
async def captcha_transcribe_audio(audio_url: str = "", audio_path: str = "", source: str = "") -> dict[str, Any]:
    """Transcribe an audio captcha challenge locally using Faster-Whisper (free, offline). Provide audio_url, audio_path, or source."""
    src = (source or audio_url or audio_path or "").strip()
    if not src:
        return {"ok": False, "error": "Provide audio_url, audio_path, or source."}
    return await _bridge_request("POST", "/transcribe", payload={"source": src}, timeout=60.0)


@mcp.tool()
async def captcha_latest_status() -> dict[str, Any]:
    """Get metadata and grid overlay info for the latest captured captcha screenshot on :8899."""
    return await _bridge_request("GET", "/latest", timeout=10.0)


@mcp.tool()
async def waf_hub_run_batch(
    urls: list[str],
    mode: str = "single",
    provider: str = "local_stealth",
    concurrency: int = 4,
    rate_limit_rps: float = 0.0,
) -> dict[str, Any]:
    """Unlock/fetch multiple URLs IN PARALLEL in one MCP call via :8899 bridge (default: free local_stealth TLS impersonation).

    Args:
        urls: List of target URLs (max 20 per call)
        mode: 'single' (default, fastest & cheapest) or 'race'
        provider: 'local_stealth' (free default), 'all', 'zenrows', 'scrapfly', 'scraperapi', 'crawlbase', or 'brightdata'
        concurrency: Max concurrent unlocks (1-8, default 4)
        rate_limit_rps: Optional RoE pacing cap (e.g., 1.5 req/s; 0 = unlimited)
    """
    if not urls:
        return {"ok": True, "total": 0, "results": []}

    conc = max(1, min(int(concurrency), 8))
    sem = asyncio.Semaphore(conc)
    pace_lock = asyncio.Lock()
    last_ts = [0.0]
    min_interval = (1.0 / float(rate_limit_rps)) if rate_limit_rps and rate_limit_rps > 0 else 0.0
    mode_clean = (mode or "single").strip().lower()
    if mode_clean not in ("single", "race", "benchmark"):
        mode_clean = "single"
    prov_clean = (provider or "local_stealth").strip().lower()

    async def _one(idx: int, u: str) -> dict[str, Any]:
        async with sem:
            if min_interval > 0:
                async with pace_lock:
                    now = time.monotonic()
                    wait_s = min_interval - (now - last_ts[0])
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    last_ts[0] = time.monotonic()
            r = await _bridge_request(
                "POST",
                "/unlock",
                payload={"url": u, "mode": mode_clean, "provider": prov_clean},
                timeout=55.0,
            )
            res_list = r.get("results") or []
            ok_flag = any(bool(x.get("ok")) for x in res_list if isinstance(x, dict))
            first = res_list[0] if res_list else r
            return {
                "index": idx,
                "url": u,
                "ok": ok_flag,
                "status_code": first.get("status_code"),
                "stage": first.get("stage") or first.get("provider"),
                "detail": first.get("detail") or first.get("error"),
                "elapsed_ms": r.get("elapsed_ms"),
            }

    t0 = time.perf_counter()
    results = await asyncio.gather(*(_one(i, u) for i, u in enumerate(urls[:20])))
    return {
        "ok": any(r.get("ok") for r in results),
        "total": len(results),
        "succeeded": sum(1 for r in results if r.get("ok")),
        "concurrency": conc,
        "rate_limit_rps": rate_limit_rps,
        "wall_ms": round((time.perf_counter() - t0) * 1000, 1),
        "results": results,
    }


@mcp.tool()
async def captcha_analyze_latest(file_path: str = "") -> dict[str, Any]:
    """Analyze the latest captured captcha screenshot (or a specific file_path) via :8899/analyze Vision solver."""
    payload: dict[str, Any] = {}
    if file_path.strip():
        payload["file_path"] = file_path.strip()
    return await _bridge_request("POST", "/analyze", payload=payload, timeout=45.0)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
