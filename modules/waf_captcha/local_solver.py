import asyncio
import json
import re
import socket
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path

from curl_cffi import requests as cffi_requests
import nodriver as uc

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

ROOT = _FP_PATHS.data_dir
RESULTS_DIR = _FP_PATHS.waf_results_dir
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CDP_HOST = _FP_CFG.bind_host
CDP_PORT = _FP_CFG.get_int("CHROME_CDP_PORT", 9222)
_NODRIVER_LOCK = threading.Lock()
_FILE_LOCK = threading.Lock()

BLOCK_PATTERNS = [
    r"just a moment\.\.\.",
    r"checking your browser before accessing",
    r"attention required!\s*\|\s*cloudflare",
    r"cf-browser-verification",
    r"access denied.*akamai",
    r"reference\s*#\d+\.\w+\.\d+",
    r"please enable cookies",
    r"you have been blocked",
]


def is_bypassed(status_code: int, html: str) -> tuple[bool, str]:
    if status_code not in (200, 201, 202):
        return False, f"HTTP_{status_code}"
    low = (html or "")[:20000].lower()
    if len(low.strip()) < 150:
        return False, "EMPTY_OR_TINY_BODY"
    for pat in BLOCK_PATTERNS:
        if re.search(pat, low):
            return False, f"WAF_CHALLENGE ({pat})"
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", m.group(1)).strip() if m else "(no title)"
    return True, f"BYPASSED | Title: {title[:90]}"


def probe_tls_fingerprint(target_url: str, cookies: dict | None = None, user_agent: str | None = None, impersonate: str = "chrome131") -> dict:
    t0 = time.perf_counter()
    headers = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
    }
    if user_agent:
        headers["User-Agent"] = user_agent
    try:
        resp = cffi_requests.get(
            target_url,
            headers=headers,
            cookies=cookies or {},
            impersonate=impersonate,
            timeout=15,
            allow_redirects=True,
        )
        ok, detail = is_bypassed(resp.status_code, resp.text)
        return {
            "ok": ok,
            "stage": f"tls_impersonate:{impersonate}",
            "status_code": resp.status_code,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "html_bytes": len(resp.text),
            "detail": detail,
            "cookies": dict(resp.cookies),
            "html": resp.text,
        }
    except Exception as e:
        return {
            "ok": False,
            "stage": f"tls_impersonate:{impersonate}",
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "error": str(e),
            "cookies": {},
            "html": "",
        }


def _is_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def _ensure_cdp():
    if _is_port_open(CDP_HOST, CDP_PORT):
        return
    from core.proc_ctl import ProcessController
    ctl = ProcessController(paths=_FP_PATHS, config=_FP_CFG)
    res = ctl.start_service("chrome_cdp", wait=True)
    if not res.get("ok"):
        raise RuntimeError(f"Failed to start Chrome CDP on {CDP_HOST}:{CDP_PORT}: {res.get('error')}")


async def _solve_via_nodriver(target_url: str, max_wait: int = 22) -> dict:
    _ensure_cdp()
    browser = await uc.start(host=CDP_HOST, port=CDP_PORT)
    tab = await browser.get(target_url, new_tab=True)
    try:
        ua = str(await tab.evaluate("navigator.userAgent"))
        html = ""
        title = ""
        final_url = target_url
        solved = False

        for _ in range(max_wait):
            await asyncio.sleep(1.0)
            try:
                final_url = str(await tab.evaluate("location.href"))
                title = str(await tab.evaluate("document.title"))
                html = str(await tab.evaluate("document.documentElement ? document.documentElement.outerHTML : ''"))
            except Exception:
                # Tab or CDP browser window was closed manually
                break
            ok, _ = is_bypassed(200, html)
            if ok:
                solved = True
                break

        try:
            raw_cookies = await browser.cookies.get_all()
        except Exception:
            raw_cookies = []
        domain_host = urllib.parse.urlparse(final_url).hostname or ""
        base_domain = ".".join(domain_host.split(".")[-2:]) if "." in domain_host else domain_host

        matched_cookies = []
        cookie_dict = {}
        for c in raw_cookies:
            c_dom = getattr(c, "domain", "") or ""
            if base_domain and base_domain in c_dom:
                name = getattr(c, "name", "")
                val = getattr(c, "value", "")
                matched_cookies.append({
                    "name": name,
                    "value": val,
                    "domain": c_dom,
                    "path": getattr(c, "path", "/"),
                    "httpOnly": getattr(c, "http_only", False),
                    "secure": getattr(c, "secure", False),
                })
                cookie_dict[name] = val

        return {
            "solved": solved,
            "final_url": final_url,
            "title": title,
            "user_agent": ua,
            "cookies": matched_cookies,
            "cookie_dict": cookie_dict,
            "html": html,
        }
    finally:
        try:
            await tab.close()
        except Exception:
            pass


def solve_local_waf(target_url: str, max_wait: int = 22) -> dict:
    t0 = time.perf_counter()

    # Stage 1: Direct TLS/HTTP2 Fingerprint spoofing (0 browser overhead, <1s)
    tls_res = probe_tls_fingerprint(target_url, impersonate="chrome131")
    if tls_res.get("ok"):
        out = {
            "provider": "local_stealth",
            "ok": True,
            "stage": tls_res["stage"],
            "status_code": tls_res["status_code"],
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "html_bytes": tls_res["html_bytes"],
            "detail": tls_res["detail"],
            "cookies_count": len(tls_res.get("cookies", {})),
            "cookie_dict": tls_res.get("cookies", {}),
        }
        with _FILE_LOCK:
            (RESULTS_DIR / "local_stealth_latest.html").write_text(tls_res["html"], encoding="utf-8", errors="ignore")
            (RESULTS_DIR / "local_stealth_latest.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
        return out

    # Stage 2: Local Stealth Browser (nodriver + NoneCap/Buster) + TLS Replay Verification
    with _NODRIVER_LOCK:
        nd = uc.loop().run_until_complete(_solve_via_nodriver(target_url, max_wait=max_wait))
    cookie_dict = nd.get("cookie_dict", {})
    ua = nd.get("user_agent", "")

    # Verify whether harvested cookies can now be replayed directly via curl_cffi TLS spoofing
    replay = probe_tls_fingerprint(target_url, cookies=cookie_dict, user_agent=ua, impersonate="chrome131") if cookie_dict else {"ok": False}

    ok, detail = is_bypassed(200 if nd.get("solved") else tls_res.get("status_code", 403), nd.get("html", ""))
    out = {
        "provider": "local_stealth",
        "ok": ok,
        "stage": "nodriver_stealth_browser",
        "tls_replay_ok": bool(replay.get("ok")),
        "status_code": 200 if ok else tls_res.get("status_code", 403),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "html_bytes": len(nd.get("html", "")),
        "detail": detail,
        "user_agent": ua,
        "cookies_count": len(cookie_dict),
        "cookie_header": "; ".join(f"{k}={v}" for k, v in cookie_dict.items()),
        "cookies": nd.get("cookies", []),
    }
    with _FILE_LOCK:
        (RESULTS_DIR / "local_stealth_latest.html").write_text(nd.get("html", ""), encoding="utf-8", errors="ignore")
        (RESULTS_DIR / "local_stealth_latest.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


if __name__ == "__main__":
    import sys
    u = sys.argv[1] if len(sys.argv) > 1 else "https://www.scrapingcourse.com/antibot-challenge"
    print(json.dumps(solve_local_waf(u), indent=2, ensure_ascii=False))