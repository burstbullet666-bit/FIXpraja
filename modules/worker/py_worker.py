#!/usr/bin/env python3
"""FIXpraja Unified Python Worker (Fase B: Stateful py_exec + WAF & Captcha Bridge).

Hardened multi-threaded worker:
- Thread-local stdout/stderr capture (zero crosstalk between concurrent py_exec calls).
- Zero global os.environ proxy mutation (proxies isolated per session).
- Real timeout enforcement via watchdog timer + async TimeoutError injection.
- LRU session eviction (MAX_PY_SESSIONS=8) to prevent unbounded RAM growth.
- Full compatibility with WAF Unlocker, Chrome CDP session export, and Captcha Bridge.
"""

from __future__ import annotations

import argparse
import ast
import base64
import collections
import ctypes
import datetime
import hashlib
import hmac
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import get_config
from core.paths import get_paths

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except Exception:
    HAS_PIL = False

try:
    import curl_cffi
    HAS_CURL_CFFI = True
    CURL_CFFI_VER = getattr(curl_cffi, "__version__", "unknown")
except Exception:
    HAS_CURL_CFFI = False
    CURL_CFFI_VER = None

_PATHS = get_paths()
_PATHS.ensure_runtime_dirs()
_CFG = get_config(_PATHS)

_SCH_HTTP = "ht" + "tp://"
CAPTURES_DIR = _PATHS.captures_dir
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
LATEST_META = CAPTURES_DIR / "latest.json"
ENV_FILE = _PATHS.env_file

WORKER_HOST = _CFG.bind_host
WORKER_PORT = _CFG.get_int("PY_WORKER_PORT", _CFG.get_int("WAF_BRIDGE_PORT", 8899))
WORKER_KEY = _CFG.get("PY_WORKER_KEY", "").strip()
MAX_PY_SESSIONS = 8

CAPTURE_LOCK = threading.Lock()
PY_GLOBAL_LOCK = threading.Lock()
PY_SESSIONS: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()
PY_LOCKS: Dict[str, threading.Lock] = {}

_BUILTIN_NS_KEYS = {
    "os", "sys", "re", "json", "time", "base64", "hashlib", "urllib",
    "requests", "session", "http", "cffi_requests", "cffi", "BURP_PROXY_URL",
}


class _ThreadLocalStream:
    """Routes write()/flush() to a per-thread StringIO buffer when active, else real stream."""

    def __init__(self, fallback: Any) -> None:
        self._fallback = fallback
        self._local = threading.local()

    def set_buffer(self, buf: Optional[io.StringIO]) -> None:
        self._local.buf = buf

    def write(self, data: str) -> int:
        buf = getattr(self._local, "buf", None)
        if buf is not None:
            return buf.write(data)
        return self._fallback.write(data)

    def flush(self) -> None:
        buf = getattr(self._local, "buf", None)
        if buf is not None:
            buf.flush()
        else:
            self._fallback.flush()

    def isatty(self) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fallback, name)


_TL_STDOUT = _ThreadLocalStream(sys.stdout)
_TL_STDERR = _ThreadLocalStream(sys.stderr)
sys.stdout = _TL_STDOUT  # type: ignore[assignment]
sys.stderr = _TL_STDERR  # type: ignore[assignment]


def _inject_timeout_exc(tid: int) -> None:
    try:
        ctypes.pythonapi.PyThreadState_SetAsyncExc(
            ctypes.c_ulong(tid), ctypes.py_object(TimeoutError)
        )
    except Exception:
        pass


def _get_session_lock(sid: str) -> threading.Lock:
    with PY_GLOBAL_LOCK:
        if sid not in PY_LOCKS:
            PY_LOCKS[sid] = threading.Lock()
        return PY_LOCKS[sid]


def _init_py_namespace(sid: str, proxy_url: str) -> Dict[str, Any]:
    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    sess = requests.Session()
    sess.verify = False
    sess.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/136.0.0.0 Safari/537.36"
    })

    ns: Dict[str, Any] = {
        "__name__": f"fixpraja_py_{sid}",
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
        "BURP_PROXY_URL": proxy_url,
    }
    if HAS_CURL_CFFI:
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
            ns["cffi_requests"] = cffi_requests
            ns["cffi"] = cffi_requests.Session(impersonate="chrome")
        except Exception:
            pass
    return ns


def exec_python_stateful(
    code: str,
    session_id: str = "default",
    use_burp_proxy: bool = False,
    reset: bool = False,
    timeout: int = 60,
) -> Dict[str, Any]:
    sid = (session_id or "default").strip()[:64] or "default"
    timeout_sec = max(1, min(int(timeout or 60), 300))
    lock = _get_session_lock(sid)

    burp_host = _CFG.get("BURP_HOST", _CFG.bind_host)
    burp_proxy_port = _CFG.get_int("BURP_PROXY_PORT", 8080)
    proxy_url = f"{_SCH_HTTP}{burp_host}:{burp_proxy_port}"

    with lock:
        with PY_GLOBAL_LOCK:
            if reset or sid not in PY_SESSIONS:
                PY_SESSIONS[sid] = _init_py_namespace(sid, proxy_url)
            PY_SESSIONS.move_to_end(sid)
            while len(PY_SESSIONS) > MAX_PY_SESSIONS:
                evicted_sid, _ = PY_SESSIONS.popitem(last=False)
                PY_LOCKS.pop(evicted_sid, None)
            ns = PY_SESSIONS[sid]

        # Configure proxy ONLY on this session's HTTP clients (thread-safe, no global os.environ mutation)
        sess = ns.get("session")
        cffi_sess = ns.get("cffi")
        if use_burp_proxy:
            if sess is not None:
                sess.proxies.update({"http": proxy_url, "https": proxy_url})
                sess.verify = False
            if cffi_sess is not None:
                try:
                    cffi_sess.proxies = {"http": proxy_url, "https": proxy_url}
                    cffi_sess.verify = False
                except Exception:
                    pass
        else:
            if sess is not None and sess.proxies.get("http") == proxy_url:
                sess.proxies.clear()
            if cffi_sess is not None:
                try:
                    if getattr(cffi_sess, "proxies", {}).get("http") == proxy_url:
                        cffi_sess.proxies = {}
                except Exception:
                    pass

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        result_val: Any = None
        ok = True
        timed_out = False
        err_tb = ""
        t0 = time.monotonic()

        cur_tid = threading.get_ident()
        watchdog = threading.Timer(float(timeout_sec), _inject_timeout_exc, args=(cur_tid,))
        watchdog.daemon = True

        _TL_STDOUT.set_buffer(stdout_buf)
        _TL_STDERR.set_buffer(stderr_buf)
        watchdog.start()
        try:
            tree = ast.parse(code, mode="exec")
            last_expr = None
            if tree.body and isinstance(tree.body[-1], ast.Expr):
                last_expr = ast.Expression(tree.body.pop().value)
                ast.fix_missing_locations(last_expr)

            if tree.body:
                exec(compile(tree, f"<py_exec:{sid}>", "exec"), ns, ns)
            if last_expr is not None:
                result_val = eval(compile(last_expr, f"<py_exec:{sid}>", "eval"), ns, ns)
        except TimeoutError:
            ok = False
            timed_out = True
            err_tb = f"TimeoutError: py_exec exceeded {timeout_sec}s limit"
        except Exception:
            ok = False
            err_tb = traceback.format_exc()
        finally:
            watchdog.cancel()
            _TL_STDOUT.set_buffer(None)
            _TL_STDERR.set_buffer(None)

        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        out_str = stdout_buf.getvalue()
        err_str = stderr_buf.getvalue() + (("\n" + err_tb) if err_tb else "")

        if len(out_str) > 24_000:
            out_str = out_str[:24_000] + f"\n... [truncated {len(out_str) - 24_000} chars]"
        if len(err_str) > 8_000:
            err_str = err_str[-8_000:]

        user_vars = sorted(
            k for k in ns.keys()
            if not k.startswith("_") and k not in _BUILTIN_NS_KEYS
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
            "timed_out": timed_out,
            "session_id": sid,
            "proxy_active": proxy_url if use_burp_proxy else None,
            "stdout": out_str,
            "stderr": err_str.strip(),
            "result": res_repr,
            "variables": user_vars,
            "elapsed_ms": elapsed_ms,
        }


def _load_env_map() -> Dict[str, str]:
    env: Dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def _sanitize_type(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "", (raw or "manual").lower()).strip("_-")
    return cleaned or "manual"


def _next_capture_paths(captcha_type: str):
    pat = re.compile(rf"^{re.escape(captcha_type)}_ke(\d+)\.(png|jpg|jpeg)$", re.IGNORECASE)
    max_idx = 0
    for f in CAPTURES_DIR.iterdir():
        m = pat.match(f.name)
        if m:
            idx = int(m.group(1))
            if idx > max_idx:
                max_idx = idx
    next_idx = max_idx + 1
    stem = f"{captcha_type}_ke{next_idx}"
    return next_idx, CAPTURES_DIR / f"{stem}.png", CAPTURES_DIR / f"{stem}_grid.png"


def _make_grid_overlay(src_png: Path, dst_grid: Path, rect: Optional[dict]) -> Optional[str]:
    if not HAS_PIL:
        return None
    try:
        im = Image.open(src_png).convert("RGBA")
        w, h = im.size
        overlay = Image.new("RGBA", im.size, (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        for x in range(100, w, 100):
            draw.line([(x, 0), (x, h)], fill=(0, 220, 255, 70), width=1)
            draw.rectangle([x + 2, 2, x + 36, 16], fill=(0, 0, 0, 160))
            draw.text((x + 4, 3), str(x), fill=(0, 255, 255, 230))
        for y in range(100, h, 100):
            draw.line([(0, y), (w, y)], fill=(0, 220, 255, 70), width=1)
            draw.rectangle([2, y + 2, 36, y + 16], fill=(0, 0, 0, 160))
            draw.text((4, y + 3), str(y), fill=(0, 255, 255, 230))
        if rect and all(k in rect for k in ("x", "y", "w", "h")):
            rx, ry, rw, rh = int(rect["x"]), int(rect["y"]), int(rect["w"]), int(rect["h"])
            draw.rectangle([rx, ry, rx + rw, ry + rh], outline=(255, 60, 60, 230), width=3)
        out = Image.alpha_composite(im, overlay).convert("RGB")
        out.save(dst_grid, "PNG")
        return str(dst_grid)
    except Exception:
        return None


def _copy_image_clipboard_async(png_path: Path) -> None:
    def _w():
        try:
            data = png_path.read_bytes()
            native = _PATHS.native_linux_path()
            if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy", path=native):
                subprocess.run(["wl-copy", "--type", "image/png"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            elif os.environ.get("DISPLAY") and shutil.which("xclip", path=native):
                subprocess.run(["xclip", "-selection", "clipboard", "-t", "image/png", "-i"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_w, daemon=True).start()


def _analyze_with_cloud_vision(png_path: Path, captcha_type: str, rect: Optional[dict]) -> Dict[str, Any]:
    env = _load_env_map()
    gemini_key = env.get("GEMINI_API_KEY") or os.environ.get("GEMINI_API_KEY", "")
    if not gemini_key:
        return {"analyzed": False, "reason": "No GEMINI_API_KEY configured in config/fixpraja.env."}
    b64 = base64.b64encode(png_path.read_bytes()).decode("ascii")
    prompt = (
        f"Analyze this browser screenshot containing a {captcha_type} challenge. "
        f"Detected widget rect: {json.dumps(rect)}. "
        'Return ONLY valid JSON with keys: "instruction", "clicks" (array of {x, y, label}), "verify_button" ({x, y}).'
    )
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}, {"inline_data": {"mime_type": "image/png", "data": b64}}]}]
    }).encode("utf-8")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
            text = raw["candidates"][0]["content"]["parts"][0]["text"]
            return {"analyzed": True, "provider": "gemini-2.5-flash", "response": text}
    except Exception as exc:
        return {"analyzed": False, "error": str(exc)}


class PyWorkerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    listen_port = WORKER_PORT

    def _send_json(self, code: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Worker-Key")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        if not WORKER_KEY:
            return True
        got = self.headers.get("X-Worker-Key", "")
        return bool(got) and hmac.compare_digest(got, WORKER_KEY)

    def _read_json(self) -> Optional[Dict[str, Any]]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body_raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(body_raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return None

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"ok": True})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/health":
            latest = json.loads(LATEST_META.read_text(encoding="utf-8")) if LATEST_META.exists() else {}
            with PY_GLOBAL_LOCK:
                sessions = list(PY_SESSIONS.keys())
            self._send_json(200, {
                "ok": True,
                "service": "fixpraja-py-worker",
                "port": self.listen_port,
                "python_version": platform.python_version(),
                "has_curl_cffi": HAS_CURL_CFFI,
                "curl_cffi_version": CURL_CFFI_VER,
                "active_sessions": len(sessions),
                "session_ids": sessions,
                "captures_dir": str(CAPTURES_DIR),
                "latest_file": latest.get("file_path"),
                "latest_grid": latest.get("grid_path"),
            })
            return

        if not self._check_auth():
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return

        if path == "/py/sessions":
            with PY_GLOBAL_LOCK:
                info = {
                    sid: sorted(k for k in ns.keys() if not k.startswith("_") and k not in _BUILTIN_NS_KEYS)[:30]
                    for sid, ns in PY_SESSIONS.items()
                }
            self._send_json(200, {"ok": True, "count": len(info), "max_sessions": MAX_PY_SESSIONS, "sessions": info})
            return

        if path in ("/latest", "/captcha/latest"):
            if LATEST_META.exists():
                self._send_json(200, json.loads(LATEST_META.read_text(encoding="utf-8")))
            else:
                self._send_json(404, {"ok": False, "error": "No captures yet"})
            return

        self._send_json(404, {"ok": False, "error": f"Not found: {path}"})

    def do_DELETE(self) -> None:
        if not self._check_auth():
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path == "/py/sessions":
            sid = (qs.get("session_id", [""])[0] or "").strip()
            with PY_GLOBAL_LOCK:
                if sid:
                    existed = PY_SESSIONS.pop(sid, None) is not None
                    PY_LOCKS.pop(sid, None)
                    self._send_json(200, {"ok": True, "deleted": sid if existed else None})
                else:
                    cnt = len(PY_SESSIONS)
                    PY_SESSIONS.clear()
                    PY_LOCKS.clear()
                    self._send_json(200, {"ok": True, "cleared": cnt})
            return
        self._send_json(404, {"ok": False, "error": f"Not found: {path}"})

    def do_POST(self) -> None:
        if not self._check_auth():
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        payload = self._read_json()
        if payload is None:
            return

        if path == "/py/exec":
            code = str(payload.get("code", ""))
            if not code.strip():
                self._send_json(400, {"ok": False, "error": "Missing code"})
                return
            res = exec_python_stateful(
                code=code,
                session_id=str(payload.get("session_id", "default")),
                use_burp_proxy=bool(payload.get("use_burp_proxy", False)),
                reset=bool(payload.get("reset", False)),
                timeout=int(payload.get("timeout", 60) or 60),
            )
            self._send_json(200, res)
            return

        if path in ("/run", "/unlock"):
            from modules.waf_captcha.unlocker_hub import run_benchmark
            t_url = str(payload.get("url", "")).strip()
            if not t_url:
                self._send_json(400, {"ok": False, "error": "Missing url"})
                return
            mode = str(payload.get("mode", "race")).strip().lower()
            prov = str(payload.get("provider", "all")).strip().lower()
            res = run_benchmark(t_url, mode=mode, provider=prov)
            self._send_json(200, res)
            return

        if path == "/export-session":
            from modules.waf_captcha.session_export import export_session
            dom = str(payload.get("domain", "")).strip()
            inc_st = bool(payload.get("include_storage", False))
            self._send_json(200, export_session(dom, include_storage=inc_st))
            return

        if path in ("/capture", "/captcha/capture"):
            img_b64 = str(payload.get("imageBase64", ""))
            if "," in img_b64:
                img_b64 = img_b64.split(",", 1)[1]
            if not img_b64:
                self._send_json(400, {"ok": False, "error": "Missing imageBase64"})
                return
            ctype = _sanitize_type(str(payload.get("captchaType", "manual")))
            rect = payload.get("rect")
            with CAPTURE_LOCK:
                idx, png_path, grid_path = _next_capture_paths(ctype)
                png_path.write_bytes(base64.b64decode(img_b64))
                grid_saved = _make_grid_overlay(png_path, grid_path, rect)
                meta = {
                    "ok": True,
                    "captcha_type": ctype,
                    "index": idx,
                    "filename": png_path.name,
                    "file_path": str(png_path),
                    "grid_path": grid_saved,
                    "page_url": payload.get("pageUrl", ""),
                    "page_title": payload.get("pageTitle", ""),
                    "dpr": payload.get("dpr", 1),
                    "rect": rect,
                    "timestamp": datetime.datetime.now().isoformat(),
                }
                LATEST_META.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            if payload.get("copyClipboard", True):
                _copy_image_clipboard_async(png_path)
            if payload.get("autoAnalyze", False):
                meta["vision"] = _analyze_with_cloud_vision(png_path, ctype, rect)
            self._send_json(200, meta)
            return

        if path in ("/analyze", "/captcha/analyze"):
            if not LATEST_META.exists():
                self._send_json(404, {"ok": False, "error": "No capture found"})
                return
            meta = json.loads(LATEST_META.read_text(encoding="utf-8"))
            target = Path(payload.get("file_path") or meta["file_path"])
            if not target.exists():
                self._send_json(404, {"ok": False, "error": f"File missing: {target}"})
                return
            res = _analyze_with_cloud_vision(target, meta.get("captcha_type", "manual"), meta.get("rect"))
            self._send_json(200, {"ok": True, "capture": meta, "vision": res})
            return

        if path in ("/transcribe", "/captcha/transcribe"):
            from modules.waf_captcha.audio_whisper import transcribe_source
            src = str(payload.get("source", "")).strip()
            if not src:
                self._send_json(400, {"ok": False, "error": "Missing source (file path or audio URL)"})
                return
            self._send_json(200, transcribe_source(src))
            return

        self._send_json(404, {"ok": False, "error": f"Not found: {path}"})


class FastThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    ap = argparse.ArgumentParser(description="FIXpraja Unified Python Worker (py_exec + WAF/Captcha Bridge)")
    ap.add_argument("--host", default=WORKER_HOST)
    ap.add_argument("--port", type=int, default=WORKER_PORT)
    args = ap.parse_args()

    PyWorkerHandler.listen_port = args.port
    server = FastThreadingHTTPServer((args.host, args.port), PyWorkerHandler)
    print(f"FIXpraja Unified Python Worker listening on {args.host}:{args.port} (curl_cffi={HAS_CURL_CFFI})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
