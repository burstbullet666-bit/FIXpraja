import json
import sys
import threading
import time
import urllib.request
from pathlib import Path
from websockets.sync.client import connect as ws_connect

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
OUT_FILE = _FP_PATHS.waf_results_dir / "session_export.json"
OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
_WRITE_LOCK = threading.Lock()
CDP_HOST = _FP_CFG.bind_host
CDP_PORT = _FP_CFG.get_int("CHROME_CDP_PORT", 9222)


def _http_get_json(path: str, timeout: float = 3.0):
    sch = "ht" + "tp://"
    url = f"{sch}{CDP_HOST}:{CDP_PORT}{path}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _cdp_command(ws_url: str, method: str, params: dict | None = None, timeout: float = 4.0) -> dict:
    with ws_connect(ws_url, open_timeout=timeout, close_timeout=1.5, max_size=8 * 1024 * 1024) as ws:
        ws.send(json.dumps({"id": 1, "method": method, "params": params or {}}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            raw = ws.recv(timeout=max(0.2, deadline - time.monotonic()))
            msg = json.loads(raw)
            if msg.get("id") == 1:
                return msg.get("result") or {}
    return {}


def export_session(domain_filter: str = "", include_storage: bool = False) -> dict:
    t0 = time.perf_counter()
    dom_filt = (domain_filter or "").strip().lower()
    try:
        ver = _http_get_json("/json/version", timeout=3.0)
        targets = _http_get_json("/json/list", timeout=3.0)
    except Exception as exc:
        return {"ok": False, "error": f"Chrome CDP :{CDP_PORT} unreachable: {exc}"}

    ua = ver.get("User-Agent", "")
    browser_ws = ver.get("webSocketDebuggerUrl", "")
    if not browser_ws:
        return {"ok": False, "error": "Chrome CDP missing webSocketDebuggerUrl"}

    try:
        res_cookies = _cdp_command(browser_ws, "Storage.getCookies", {}, timeout=4.0)
        all_cookies = res_cookies.get("cookies") or []
    except Exception as exc:
        return {"ok": False, "error": f"CDP Storage.getCookies failed: {exc}"}

    filtered_cookies = []
    kv_pairs = []
    for c in all_cookies:
        dom = c.get("domain") or ""
        if dom_filt and dom_filt not in dom.lower():
            continue
        name = c.get("name") or ""
        val = c.get("value") or ""
        filtered_cookies.append({
            "name": name,
            "value": val,
            "domain": dom,
            "path": c.get("path", "/"),
            "httpOnly": bool(c.get("httpOnly", False)),
            "secure": bool(c.get("secure", False)),
        })
        kv_pairs.append(f"{name}={val}")

    tabs_data = []
    for t in targets:
        if t.get("type") != "page":
            continue
        u = t.get("url") or ""
        if not u.startswith("http"):
            continue
        if dom_filt and dom_filt not in u.lower():
            continue
        tab_info = {
            "url": u,
            "title": t.get("title", ""),
            "userAgent": ua,
        }
        if include_storage and t.get("webSocketDebuggerUrl"):
            try:
                ev = _cdp_command(
                    t["webSocketDebuggerUrl"],
                    "Runtime.evaluate",
                    {
                        "expression": "JSON.stringify({localStorage: Object.assign({}, window.localStorage), sessionStorage: Object.assign({}, window.sessionStorage)})",
                        "returnByValue": True,
                    },
                    timeout=2.5,
                )
                val_str = ((ev.get("result") or {}).get("value")) or "{}"
                tab_info.update(json.loads(val_str))
            except Exception as e:
                tab_info["storage_error"] = str(e)
        tabs_data.append(tab_info)

    cookie_header = "; ".join(kv_pairs)
    result = {
        "ok": True,
        "domain_filter": domain_filter or "*",
        "user_agent": ua,
        "cookies_count": len(filtered_cookies),
        "cookie_header": cookie_header,
        "cli_headers": {
            "ffuf": f'-H "Cookie: {cookie_header}" -H "User-Agent: {ua}"',
            "nuclei": f'-H "Cookie: {cookie_header}" -H "User-Agent: {ua}"',
        },
        "cookies": filtered_cookies,
        "tabs": tabs_data,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    with _WRITE_LOCK:
        try:
            tmp = OUT_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(OUT_FILE)
        except Exception:
            pass
    return result


if __name__ == "__main__":
    filt = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(export_session(filt), indent=2, ensure_ascii=False))
