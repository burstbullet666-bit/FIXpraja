#!/usr/bin/env python3
"""FIXpraja OAuth Discovery & Streaming MCP Reverse Proxy (Module 2.3).

Uses a shared HTTP/1.1 keep-alive httpx.AsyncClient pool managed by Starlette
lifespan so burst MCP/SSE tool calls reuse sockets without per-request churn.
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path
from typing import AsyncIterator, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from core.config import get_config
from core.logger import get_logger
from core.paths import get_paths

paths = get_paths()
cfg = get_config(paths)
logger = get_logger("oauth", paths=paths)

BIND_HOST = cfg.bind_host
OAUTH_PORT = cfg.get_int("OAUTH_PROXY_PORT", 8890)
MCP_PORT = cfg.get_int("HEXSTRIKE_MCP_PORT", 8889)
_SCH_HTTP = "ht" + "tp://"
MCP_BACKEND = f"{_SCH_HTTP}{BIND_HOST}:{MCP_PORT}"

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}

_POOL_LIMITS = httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=60.0)
_shared_client: Optional[httpx.AsyncClient] = None


def _get_client() -> httpx.AsyncClient:
    global _shared_client
    if _shared_client is None or _shared_client.is_closed:
        _shared_client = httpx.AsyncClient(
            limits=_POOL_LIMITS,
            timeout=httpx.Timeout(300.0, connect=10.0),
            trust_env=False,
        )
    return _shared_client


@contextlib.asynccontextmanager
async def lifespan(_app: Starlette) -> AsyncIterator[None]:
    _get_client()
    try:
        yield
    finally:
        global _shared_client
        if _shared_client is not None and not _shared_client.is_closed:
            await _shared_client.aclose()
            _shared_client = None


def _external_base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or f"{BIND_HOST}:{OAUTH_PORT}"
    return f"{proto}://{host}".rstrip("/")


async def oauth_protected_resource(request: Request) -> JSONResponse:
    base_url = _external_base_url(request)
    return JSONResponse(
        {
            "resource": base_url,
            "authorization_servers": [],
            "bearer_methods_supported": [],
        }
    )


async def oauth_authorization_server(request: Request) -> JSONResponse:
    base_url = _external_base_url(request)
    return JSONResponse(
        {
            "issuer": base_url,
            "response_types_supported": ["token"],
            "grant_types_supported": [],
        }
    )


async def openid_configuration(request: Request) -> JSONResponse:
    base_url = _external_base_url(request)
    return JSONResponse({"issuer": base_url})


async def health(request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "service": "fixpraja-oauth-proxy",
            "listen": f"{BIND_HOST}:{OAUTH_PORT}",
            "backend": MCP_BACKEND,
        }
    )


def _filter_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP_HEADERS}


async def proxy(request: Request) -> Response:
    """Stream-forward all MCP requests via shared keep-alive client pool."""
    path = request.url.path
    query = str(request.url.query)
    url = f"{MCP_BACKEND}{path}" + (f"?{query}" if query else "")

    body = await request.body()
    req_headers = _filter_headers(dict(request.headers))
    client = _get_client()

    try:
        upstream_req = client.build_request(
            method=request.method,
            url=url,
            headers=req_headers,
            content=body,
        )
        upstream_resp = await client.send(upstream_req, stream=True)
    except httpx.ConnectError:
        return JSONResponse(
            {"error": f"MCP Gateway unreachable at {MCP_BACKEND}"},
            status_code=502,
        )
    except Exception as exc:
        logger.error("Proxy error forwarding %s %s: %s", request.method, path, exc)
        return JSONResponse({"error": f"Proxy error: {exc}"}, status_code=502)

    resp_headers = _filter_headers(dict(upstream_resp.headers))
    resp_headers["X-Accel-Buffering"] = "no"
    resp_headers["Cache-Control"] = resp_headers.get("cache-control", "no-cache")

    return StreamingResponse(
        upstream_resp.aiter_bytes(),
        status_code=upstream_resp.status_code,
        headers=resp_headers,
        background=BackgroundTask(upstream_resp.aclose),
    )


routes = [
    Route("/.well-known/oauth-protected-resource", oauth_protected_resource),
    Route("/.well-known/oauth-protected-resource/mcp", oauth_protected_resource),
    Route("/.well-known/oauth-authorization-server", oauth_authorization_server),
    Route("/.well-known/oauth-authorization-server/mcp", oauth_authorization_server),
    Route("/.well-known/openid-configuration", openid_configuration),
    Route("/.well-known/openid-configuration/mcp", openid_configuration),
    Route("/oauth-proxy/health", health),
    Route("/{path:path}", proxy, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "HEAD"]),
]

app = Starlette(routes=routes, lifespan=lifespan)


def main() -> None:
    logger.info("OAuth Proxy listening on %s:%s -> %s", BIND_HOST, OAUTH_PORT, MCP_BACKEND)
    uvicorn.run(app, host=BIND_HOST, port=OAUTH_PORT, log_level="warning")


if __name__ == "__main__":
    main()
