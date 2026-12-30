import base64
import datetime
import json
import os
import re
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except Exception:
    HAS_PIL = False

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
CAPTURES_DIR = _FP_PATHS.captures_dir
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
LATEST_META = CAPTURES_DIR / "latest.json"
ENV_FILE = _FP_PATHS.env_file
BRIDGE_HOST = _FP_CFG.bind_host
BRIDGE_PORT = _FP_CFG.get_int("WAF_BRIDGE_PORT", 8899)

LOCK = threading.Lock()


def load_env():
    env = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip("\"").strip("'\''")
    return env


def sanitize_type(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "", (raw or "manual").lower()).strip("_-")
    return cleaned or "manual"


def next_capture_paths(captcha_type: str):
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


def make_grid_overlay(src_png: Path, dst_grid: Path, rect: dict | None):
    if not HAS_PIL:
        return None
    try:
        im = Image.open(src_png).convert("RGBA")
        w, h = im.size
        overlay = Image.new("RGBA", im.size, (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        step = 100
        for x in range(step, w, step):
            draw.line([(x, 0), (x, h)], fill=(0, 220, 255, 70), width=1)
            draw.rectangle([x + 2, 2, x + 36, 16], fill=(0, 0, 0, 160))
            draw.text((x + 4, 3), str(x), fill=(0, 255, 255, 230))
        for y in range(step, h, step):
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


def copy_image_to_clipboard_async(png_path: Path):
    import shutil
    def _worker():
        try:
            data = png_path.read_bytes()
            if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy", path=_FP_PATHS.native_linux_path()):
                subprocess.run(["wl-copy", "--type", "image/png"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            elif os.environ.get("DISPLAY") and shutil.which("xclip", path=_FP_PATHS.native_linux_path()):
                subprocess.run(["xclip", "-selection", "clipboard", "-t", "image/png", "-i"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_worker, daemon=True).start()


def analyze_with_cloud_vision(png_path: Path, captcha_type: str, rect: dict | None):
    env = load_env()
    gemini_key = env.get("GEMINI_API_KEY") or os.environ.get("GEMINI_API_KEY", "")
    if not gemini_key:
        return {
            "analyzed": False,
            "reason": "No GEMINI_API_KEY configured in config/fixpraja.env (image saved to captures directory)."
        }

    b64 = base64.b64encode(png_path.read_bytes()).decode("ascii")
    prompt = (
        f"Analyze this browser screenshot containing a {captcha_type} challenge. "
        f"Detected widget rect: {json.dumps(rect)}. "
        "Return ONLY valid JSON with keys: "
        "\"instruction\" (the challenge prompt text), "
        "\"clicks\" (array of {\"x\": int, \"y\": int, \"label\": str} viewport pixel coordinates to click), "
        "\"verify_button\" ({\"x\": int, \"y\": int} for the Verify/Submit button)."
    )
    body = json.dumps({
        "contents": [{
            "parts": [
                {"text": prompt},
                {"inline_data": {"mime_type": "image/png", "data": b64}}
            ]
        }]
    }).encode("utf-8")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
            text = raw["candidates"][0]["content"]["parts"][0]["text"]
            return {"analyzed": True, "provider": "gemini-2.5-flash", "response": text}
    except Exception as e:
        return {"analyzed": False, "error": str(e)}


class BridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send_json(self, code: int, data: dict):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        self._send_json(200, {"ok": True})

    def do_GET(self):
        if self.path == "/health":
            latest = json.loads(LATEST_META.read_text(encoding="utf-8")) if LATEST_META.exists() else {}
            self._send_json(200, {
                "ok": True,
                "service": "fixpraja-waf-bridge",
                "port": BRIDGE_PORT,
                "captures_dir": str(CAPTURES_DIR),
                "latest_file": latest.get("file_path"),
                "latest_grid": latest.get("grid_path"),
            })
            return

        if self.path == "/latest":
            if LATEST_META.exists():
                self._send_json(200, json.loads(LATEST_META.read_text(encoding="utf-8")))
            else:
                self._send_json(404, {"ok": False, "error": "No captures yet"})
            return

        if self.path == "/export-session":
            from modules.waf_captcha.session_export import export_session
            dom = payload.get("domain", "")
            self._send_json(200, export_session(dom))
            return

        if self.path == "/unlock":
            from modules.waf_captcha.unlocker_hub import run_benchmark
            t_url = payload.get("url", "")
            if not t_url:
                self._send_json(400, {"ok": False, "error": "Missing url"})
                return
            mode = payload.get("mode", "race")
            prov = payload.get("provider", "all")
            self._send_json(200, run_benchmark(t_url, mode=mode, provider=prov))
            return

        if self.path == "/transcribe":
            from modules.waf_captcha.audio_whisper import transcribe_source
            src = payload.get("source", "")
            if not src:
                self._send_json(400, {"ok": False, "error": "Missing source (file path or audio URL)"})
                return
            self._send_json(200, transcribe_source(src))
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body_raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(body_raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return

        if self.path == "/capture":
            img_b64 = payload.get("imageBase64", "")
            if "," in img_b64:
                img_b64 = img_b64.split(",", 1)[1]
            if not img_b64:
                self._send_json(400, {"ok": False, "error": "Missing imageBase64"})
                return

            ctype = sanitize_type(payload.get("captchaType", "manual"))
            rect = payload.get("rect")
            with LOCK:
                idx, png_path, grid_path = next_capture_paths(ctype)
                png_bytes = base64.b64decode(img_b64)
                png_path.write_bytes(png_bytes)
                grid_saved = make_grid_overlay(png_path, grid_path, rect)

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
                copy_image_to_clipboard_async(png_path)

            if payload.get("autoAnalyze", False):
                meta["vision"] = analyze_with_cloud_vision(png_path, ctype, rect)

            self._send_json(200, meta)
            return

        if self.path == "/analyze":
            if not LATEST_META.exists():
                self._send_json(404, {"ok": False, "error": "No capture found"})
                return
            meta = json.loads(LATEST_META.read_text(encoding="utf-8"))
            target = Path(payload.get("file_path") or meta["file_path"])
            if not target.exists():
                self._send_json(404, {"ok": False, "error": f"File missing: {target}"})
                return
            res = analyze_with_cloud_vision(target, meta.get("captcha_type", "manual"), meta.get("rect"))
            self._send_json(200, {"ok": True, "capture": meta, "vision": res})
            return

        if self.path == "/export-session":
            from modules.waf_captcha.session_export import export_session
            dom = payload.get("domain", "")
            inc_st = bool(payload.get("include_storage", False))
            self._send_json(200, export_session(dom, include_storage=inc_st))
            return

        if self.path == "/unlock":
            from modules.waf_captcha.unlocker_hub import run_benchmark
            t_url = payload.get("url", "")
            if not t_url:
                self._send_json(400, {"ok": False, "error": "Missing url"})
                return
            mode = payload.get("mode", "race")
            prov = payload.get("provider", "all")
            self._send_json(200, run_benchmark(t_url, mode=mode, provider=prov))
            return

        if self.path == "/transcribe":
            from modules.waf_captcha.audio_whisper import transcribe_source
            src = payload.get("source", "")
            if not src:
                self._send_json(400, {"ok": False, "error": "Missing source (file path or audio URL)"})
                return
            self._send_json(200, transcribe_source(src))
            return

        self._send_json(404, {"ok": False, "error": "Not found"})


class FastThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    server = FastThreadingHTTPServer((BRIDGE_HOST, BRIDGE_PORT), BridgeHandler)
    print(f"FIXpraja WAF & Captcha Bridge listening on {BRIDGE_HOST}:{BRIDGE_PORT} (HTTP/1.1 Keep-Alive)", flush=True)
    server.serve_forever()