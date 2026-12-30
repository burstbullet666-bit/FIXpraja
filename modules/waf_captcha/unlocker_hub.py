import argparse
import concurrent.futures
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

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
ENV_FILE = _FP_PATHS.env_file
RESULTS_DIR = _FP_PATHS.waf_results_dir
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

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

QUOTA_OR_AUTH_HTTP_CODES = {401, 402, 403, 429}
QUOTA_OR_AUTH_PATTERNS = (
    "quota",
    "credit",
    "credits",
    "limit exceeded",
    "rate limit",
    "too many requests",
    "unauthorized",
    "invalid api key",
    "invalid key",
    "invalid token",
    "expired",
    "suspended",
    "insufficient",
    "payment required",
    "billing",
    "plan limit",
    "usage limit",
    "out of requests",
    "no remaining",
)


def load_env() -> dict:
    env: dict = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    for k, v in os.environ.items():
        if v != "":
            env[k] = v
    return env


def parse_api_keys(env: dict, base_key: str) -> list[str]:
    """
    Collects 1..N API keys for a provider from:
      1) Comma / semicolon / newline separated values in `BASE_KEY`
      2) Numbered keys `BASE_KEY_1`, `BASE_KEY_2`, `BASE_KEY_3`, ... in .env
    Preserves order and deduplicates.
    """
    candidates: list[str] = []

    def _extend_from_raw(raw: str):
        if not raw:
            return
        for part in re.split(r"[,;\r\n]+", str(raw)):
            cleaned = part.strip().strip('"').strip("'")
            if cleaned and "••••" not in cleaned:
                candidates.append(cleaned)

    _extend_from_raw(env.get(base_key, ""))

    numbered = []
    prefix = f"{base_key}_"
    for k, v in env.items():
        if k.startswith(prefix):
            suffix = k[len(prefix):]
            if suffix.isdigit():
                numbered.append((int(suffix), v))
    for _, v in sorted(numbered, key=lambda item: item[0]):
        _extend_from_raw(v)

    seen = set()
    ordered = []
    for key in candidates:
        if key not in seen:
            seen.add(key)
            ordered.append(key)
    return ordered


def is_key_exhausted_or_invalid(status_code: int | None, error_text: str = "") -> bool:
    if status_code in QUOTA_OR_AUTH_HTTP_CODES:
        return True
    low = (error_text or "").lower()
    return any(pat in low for pat in QUOTA_OR_AUTH_PATTERNS)


def _mask_key(k: str) -> str:
    if len(k) <= 8:
        return "****" + k[-2:] if len(k) > 2 else "****"
    return f"{k[:4]}...{k[-4:]}"


def detect_bypass(status_code: int, html: str) -> tuple[bool, str]:
    if status_code not in (200, 201, 202):
        return False, f"HTTP_{status_code}"
    text_low = (html or "")[:20000].lower()
    if len(text_low.strip()) < 100:
        return False, "EMPTY_OR_TINY_BODY"
    for pat in BLOCK_PATTERNS:
        if re.search(pat, text_low):
            return False, f"WAF_CHALLENGE_STILL_PRESENT ({pat})"
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else "(JSON/Raw Response)"
    return True, f"BYPASSED | Title: {title[:90]}"


def save_artifact(provider: str, target_url: str, html: str, meta: dict) -> str:
    out_html = RESULTS_DIR / f"{provider}_latest.html"
    out_meta = RESULTS_DIR / f"{provider}_latest.json"
    out_html.write_text(html or "", encoding="utf-8", errors="ignore")
    out_meta.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(out_html)


def test_local_stealth(target_url: str, env: dict, timeout: int = 30) -> dict:
    from modules.waf_captcha.local_solver import solve_local_waf
    return solve_local_waf(target_url, max_wait=min(timeout, 22))


def test_zenrows(target_url: str, env: dict, timeout: int = 35) -> dict:
    t0 = time.perf_counter()
    keys = parse_api_keys(env, "ZENROWS_API_KEY")
    if not keys:
        return {"provider": "zenrows", "ok": False, "error": "Missing ZENROWS_API_KEY"}

    last_err = {}
    rotations = []
    for idx, key in enumerate(keys, start=1):
        params = urllib.parse.urlencode({
            "apikey": key,
            "url": target_url,
            "js_render": "true",
            "premium_proxy": "true",
        })
        api_url = f"https://api.zenrows.com/v1/?{params}"
        req = urllib.request.Request(api_url, headers={"User-Agent": "WAFUnlockerHub/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.getcode()
                html = resp.read().decode("utf-8", errors="ignore")
                hdrs = dict(resp.headers)
                elapsed = round(time.perf_counter() - t0, 2)
                bypassed, reason = detect_bypass(status, html)
                res = {
                    "provider": "zenrows",
                    "ok": bypassed,
                    "key_index": idx,
                    "keys_total": len(keys),
                    "key_hint": _mask_key(key),
                    "status_code": status,
                    "elapsed_sec": elapsed,
                    "html_bytes": len(html),
                    "detail": reason,
                    "zr_final_url": hdrs.get("Zr-Final-Url", ""),
                    "zr_cost": hdrs.get("Zr-Cost", hdrs.get("X-Request-Cost", "")),
                }
                if rotations:
                    res["key_rotations"] = rotations
                res["saved_html"] = save_artifact("zenrows", target_url, html, res)
                return res
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")[:300]
            last_err = {
                "provider": "zenrows",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": err_body,
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(e.code, err_body):
                rotations.append(f"key#{idx} HTTP_{e.code} -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err
        except Exception as e:
            last_err = {
                "provider": "zenrows",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": str(e),
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(None, str(e)):
                rotations.append(f"key#{idx} error -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err

    if rotations:
        last_err["key_rotations"] = rotations
    return last_err


def test_scrapfly(target_url: str, env: dict, timeout: int = 35) -> dict:
    t0 = time.perf_counter()
    keys = parse_api_keys(env, "SCRAPFLY_API_KEY")
    if not keys:
        return {"provider": "scrapfly", "ok": False, "error": "Missing SCRAPFLY_API_KEY"}

    last_err = {}
    rotations = []
    for idx, key in enumerate(keys, start=1):
        params = urllib.parse.urlencode({
            "key": key,
            "url": target_url,
            "asp": "true",
            "render_js": "true",
        })
        api_url = f"https://api.scrapfly.io/scrape?{params}"
        req = urllib.request.Request(api_url, headers={"Accept": "application/json", "User-Agent": "WAFUnlockerHub/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8", errors="ignore"))
                result = raw.get("result", {})
                ctx = raw.get("context", {})
                status = int(result.get("status_code", 0))
                html = result.get("content", "")
                cookies = result.get("cookies", {})
                elapsed = round(time.perf_counter() - t0, 2)
                bypassed, reason = detect_bypass(status, html)
                res = {
                    "provider": "scrapfly",
                    "ok": bypassed,
                    "key_index": idx,
                    "keys_total": len(keys),
                    "key_hint": _mask_key(key),
                    "status_code": status,
                    "elapsed_sec": elapsed,
                    "html_bytes": len(html),
                    "detail": reason,
                    "asp_info": ctx.get("asp", {}),
                    "cost_credits": ctx.get("cost", {}),
                    "cookies_count": len(cookies) if isinstance(cookies, (dict, list)) else 0,
                    "cookies": cookies,
                }
                if rotations:
                    res["key_rotations"] = rotations
                res["saved_html"] = save_artifact("scrapfly", target_url, html, res)
                return res
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")[:350]
            last_err = {
                "provider": "scrapfly",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": err_body,
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(e.code, err_body):
                rotations.append(f"key#{idx} HTTP_{e.code} -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err
        except Exception as e:
            last_err = {
                "provider": "scrapfly",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": str(e),
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(None, str(e)):
                rotations.append(f"key#{idx} error -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err

    if rotations:
        last_err["key_rotations"] = rotations
    return last_err


def test_scraperapi(target_url: str, env: dict, timeout: int = 25) -> dict:
    t0 = time.perf_counter()
    keys = parse_api_keys(env, "SCRAPERAPI_API_KEY")
    if not keys:
        return {"provider": "scraperapi", "ok": False, "error": "Missing SCRAPERAPI_API_KEY"}

    use_ultra = env.get("SCRAPERAPI_ULTRA", "false").lower() == "true"
    last_err = {}
    rotations = []

    for idx, key in enumerate(keys, start=1):
        q = {"api_key": key, "url": target_url, "render": "true"}
        if use_ultra:
            q["ultra_premium"] = "true"

        api_url = f"https://api.scraperapi.com/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(api_url, headers={"User-Agent": "WAFUnlockerHub/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.getcode()
                html = resp.read().decode("utf-8", errors="ignore")
                bypassed, reason = detect_bypass(status, html)
                res = {
                    "provider": "scraperapi",
                    "ok": bypassed,
                    "key_index": idx,
                    "keys_total": len(keys),
                    "key_hint": _mask_key(key),
                    "mode_used": "ultra_premium=true" if use_ultra else "render=true (free_tier)",
                    "status_code": status,
                    "elapsed_sec": round(time.perf_counter() - t0, 2),
                    "html_bytes": len(html),
                    "detail": reason,
                }
                if rotations:
                    res["key_rotations"] = rotations
                res["saved_html"] = save_artifact("scraperapi", target_url, html, res)
                return res
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")[:260]
            last_err = {
                "provider": "scraperapi",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": err_body,
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(e.code, err_body):
                rotations.append(f"key#{idx} HTTP_{e.code} -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err
        except Exception as e:
            last_err = {
                "provider": "scraperapi",
                "ok": False,
                "key_index": idx,
                "keys_total": len(keys),
                "key_hint": _mask_key(key),
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": str(e),
            }
            if idx < len(keys) and is_key_exhausted_or_invalid(None, str(e)):
                rotations.append(f"key#{idx} error -> fallback to key#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err

    if rotations:
        last_err["key_rotations"] = rotations
    return last_err


def test_crawlbase(target_url: str, env: dict, timeout: int = 22) -> dict:
    t0 = time.perf_counter()
    js_tokens = parse_api_keys(env, "CRAWLBASE_JS_TOKEN")
    norm_tokens = parse_api_keys(env, "CRAWLBASE_TOKEN")

    token_pool: list[tuple[str, str]] = [("js_token", t) for t in js_tokens] + [("normal_token", t) for t in norm_tokens]
    if not token_pool:
        return {"provider": "crawlbase", "ok": False, "error": "Missing CRAWLBASE_TOKEN"}

    last_err = {}
    rotations = []
    total = len(token_pool)

    for idx, (mode_used, tok) in enumerate(token_pool, start=1):
        if mode_used == "js_token":
            q = {"token": tok, "url": target_url, "ajax_wait": "true"}
        else:
            q = {"token": tok, "url": target_url}

        api_url = f"https://api.crawlbase.com/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(api_url, headers={"User-Agent": "WAFUnlockerHub/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.getcode()
                html = resp.read().decode("utf-8", errors="ignore")
                orig_status = int(resp.headers.get("original_status", status))
                pc_status = resp.headers.get("pc_status", "")
                bypassed, reason = detect_bypass(orig_status, html)
                res = {
                    "provider": "crawlbase",
                    "ok": bypassed,
                    "key_index": idx,
                    "keys_total": total,
                    "key_hint": _mask_key(tok),
                    "mode_used": mode_used,
                    "status_code": orig_status,
                    "pc_status": pc_status,
                    "elapsed_sec": round(time.perf_counter() - t0, 2),
                    "html_bytes": len(html),
                    "detail": reason,
                }
                if rotations:
                    res["key_rotations"] = rotations
                res["saved_html"] = save_artifact("crawlbase", target_url, html, res)
                return res
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")[:260]
            last_err = {
                "provider": "crawlbase",
                "ok": False,
                "key_index": idx,
                "keys_total": total,
                "key_hint": _mask_key(tok),
                "mode_used": mode_used,
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": err_body,
            }
            if idx < total and is_key_exhausted_or_invalid(e.code, err_body):
                rotations.append(f"token#{idx} ({mode_used}) HTTP_{e.code} -> fallback to token#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err
        except Exception as e:
            last_err = {
                "provider": "crawlbase",
                "ok": False,
                "key_index": idx,
                "keys_total": total,
                "key_hint": _mask_key(tok),
                "mode_used": mode_used,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": str(e),
            }
            if idx < total and is_key_exhausted_or_invalid(None, str(e)):
                rotations.append(f"token#{idx} ({mode_used}) error -> fallback to token#{idx+1}")
                continue
            if rotations:
                last_err["key_rotations"] = rotations
            return last_err

    if rotations:
        last_err["key_rotations"] = rotations
    return last_err


def _brightdata_single_attempt(target_url: str, key: str, cust_id: str, dataset_id: str, zone: str, timeout: int, t0: float) -> dict:
    # Mode A: Fetch API (datasets/v3/scrape)
    if dataset_id:
        api_url = (
            "https://api.brightdata.com/datasets/v3/scrape?"
            + urllib.parse.urlencode({
                "dataset_id": dataset_id,
                "notify": "false",
                "include_errors": "true",
            })
        )
        payload = json.dumps({"input": [{"url": target_url}]}).encode("utf-8")
        req = urllib.request.Request(
            api_url,
            data=payload,
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                http_code = resp.getcode()
                raw_text = resp.read().decode("utf-8", errors="ignore")

            records = []
            try:
                parsed = json.loads(raw_text)
                records = parsed if isinstance(parsed, list) else [parsed]
            except Exception:
                for line in raw_text.splitlines():
                    line = line.strip()
                    if line:
                        try:
                            records.append(json.loads(line))
                        except Exception:
                            pass

            first = records[0] if records else {}

            if isinstance(first, dict) and first.get("snapshot_id") and not first.get("page_html"):
                snap_id = first["snapshot_id"]
                snap_url = f"https://api.brightdata.com/datasets/v3/snapshot/{snap_id}?format=json"
                for _ in range(12):
                    time.sleep(1.5)
                    sreq = urllib.request.Request(
                        snap_url,
                        headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
                    )
                    try:
                        with urllib.request.urlopen(sreq, timeout=15) as sresp:
                            if sresp.getcode() == 200:
                                sraw = sresp.read().decode("utf-8", errors="ignore")
                                sp = json.loads(sraw)
                                records = sp if isinstance(sp, list) else [sp]
                                first = records[0] if records else {}
                                http_code = 200
                                break
                    except urllib.error.HTTPError as he:
                        if he.code == 202:
                            continue
                        raise

            elapsed = round(time.perf_counter() - t0, 2)
            if isinstance(first, dict) and first.get("error"):
                return {
                    "provider": "brightdata",
                    "ok": False,
                    "mode_used": f"fetch_api:{dataset_id}",
                    "status_code": http_code,
                    "elapsed_sec": elapsed,
                    "error": str(first.get("error"))[:300],
                }

            if isinstance(first, dict):
                html = (
                    first.get("page_html")
                    or first.get("html")
                    or first.get("raw_html")
                    or first.get("content")
                    or first.get("markdown")
                    or first.get("html2text")
                    or json.dumps(first, ensure_ascii=False)
                )
            else:
                html = raw_text

            bypassed, reason = detect_bypass(200 if http_code in (200, 202) else http_code, str(html))
            res = {
                "provider": "brightdata",
                "ok": bypassed,
                "mode_used": f"fetch_api:{dataset_id}",
                "customer_id": cust_id,
                "status_code": http_code,
                "elapsed_sec": elapsed,
                "html_bytes": len(str(html)),
                "detail": reason,
                "final_url": first.get("final_url", "") if isinstance(first, dict) else "",
                "fields": list(first.keys()) if isinstance(first, dict) else [],
            }
            res["saved_html"] = save_artifact("brightdata", target_url, str(html), res)
            return res
        except urllib.error.HTTPError as e:
            return {
                "provider": "brightdata",
                "ok": False,
                "mode_used": f"fetch_api:{dataset_id}",
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": e.read().decode("utf-8", errors="ignore")[:350],
            }
        except Exception as e:
            return {
                "provider": "brightdata",
                "ok": False,
                "mode_used": f"fetch_api:{dataset_id}",
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": str(e),
            }

    # Mode B: Web Unlocker Zone (/request)
    if not zone:
        try:
            zreq = urllib.request.Request(
                "https://api.brightdata.com/zone/get_active_zones",
                headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(zreq, timeout=15) as zr:
                zones = json.loads(zr.read().decode("utf-8", errors="ignore"))
                if isinstance(zones, list) and zones:
                    preferred = next((z for z in zones if "unlock" in str(z).lower()), zones[0])
                    zone = preferred.get("name", "") if isinstance(preferred, dict) else str(preferred)
        except urllib.error.HTTPError as e:
            return {
                "provider": "brightdata",
                "ok": False,
                "status_code": e.code,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": f"Zone lookup HTTP {e.code}: {e.read().decode('utf-8', errors='ignore')[:220]}",
            }
        except Exception as e:
            return {
                "provider": "brightdata",
                "ok": False,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "error": f"Zone lookup failed: {e}",
            }

    if not zone:
        return {
            "provider": "brightdata",
            "ok": False,
            "customer_id": cust_id,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "error": "No active Bright Data zone or dataset_id configured.",
        }

    payload = json.dumps({"zone": zone, "url": target_url, "format": "raw"}).encode("utf-8")
    req = urllib.request.Request(
        "https://api.brightdata.com/request",
        data=payload,
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.getcode()
            html = resp.read().decode("utf-8", errors="ignore")
            bypassed, reason = detect_bypass(status, html)
            res = {
                "provider": "brightdata",
                "ok": bypassed,
                "zone": zone,
                "status_code": status,
                "elapsed_sec": round(time.perf_counter() - t0, 2),
                "html_bytes": len(html),
                "detail": reason,
            }
            res["saved_html"] = save_artifact("brightdata", target_url, html, res)
            return res
    except urllib.error.HTTPError as e:
        return {
            "provider": "brightdata",
            "ok": False,
            "zone": zone,
            "status_code": e.code,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "error": e.read().decode("utf-8", errors="ignore")[:300],
        }
    except Exception as e:
        return {
            "provider": "brightdata",
            "ok": False,
            "zone": zone,
            "elapsed_sec": round(time.perf_counter() - t0, 2),
            "error": str(e),
        }


def test_brightdata(target_url: str, env: dict, timeout: int = 35) -> dict:
    t0 = time.perf_counter()
    keys = parse_api_keys(env, "BRIGHTDATA_API_KEY")
    cust_ids = parse_api_keys(env, "BRIGHTDATA_CUSTOMER_ID")
    dataset_ids = parse_api_keys(env, "BRIGHTDATA_DATASET_ID")
    zones = parse_api_keys(env, "BRIGHTDATA_ZONE")

    if not keys:
        return {"provider": "brightdata", "ok": False, "error": "Missing BRIGHTDATA_API_KEY"}

    last_err = {}
    rotations = []
    for idx, key in enumerate(keys, start=1):
        cust_id = cust_ids[min(idx - 1, len(cust_ids) - 1)] if cust_ids else ""
        dataset_id = dataset_ids[min(idx - 1, len(dataset_ids) - 1)] if dataset_ids else ""
        zone = zones[min(idx - 1, len(zones) - 1)] if zones else ""

        res = _brightdata_single_attempt(target_url, key, cust_id, dataset_id, zone, timeout, t0)
        res["key_index"] = idx
        res["keys_total"] = len(keys)
        res["key_hint"] = _mask_key(key)
        if res.get("ok"):
            if rotations:
                res["key_rotations"] = rotations
            return res

        last_err = res
        if idx < len(keys) and is_key_exhausted_or_invalid(res.get("status_code"), res.get("error", "")):
            rotations.append(f"key#{idx} ({res.get('status_code') or 'err'}) -> fallback to key#{idx+1}")
            continue
        if rotations:
            last_err["key_rotations"] = rotations
        return last_err

    if rotations:
        last_err["key_rotations"] = rotations
    return last_err


PROVIDERS = {
    "local_stealth": test_local_stealth,
    "scrapfly": test_scrapfly,
    "zenrows": test_zenrows,
    "scraperapi": test_scraperapi,
    "crawlbase": test_crawlbase,
    "brightdata": test_brightdata,
}


def run_benchmark(target_url: str, mode: str = "benchmark", provider: str = "all") -> dict:
    env = load_env()
    t_start = time.perf_counter()

    if mode == "single" and provider in PROVIDERS:
        res = PROVIDERS[provider](target_url, env)
        return {
            "target_url": target_url,
            "mode": "single",
            "total_elapsed_sec": round(time.perf_counter() - t_start, 2),
            "results": [res],
        }

    selected = list(PROVIDERS.items()) if provider == "all" else [(provider, PROVIDERS[provider])]
    results = []
    winner = None
    max_wall_sec = 35.0 if mode == "race" else 48.0

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(selected))
    future_map = {pool.submit(fn, target_url, env): name for name, fn in selected}
    pending = set(future_map.keys())

    try:
        while pending:
            remaining = max_wall_sec - (time.perf_counter() - t_start)
            if remaining <= 0:
                break
            done, pending = concurrent.futures.wait(
                pending,
                timeout=min(1.0, remaining),
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for fut in done:
                pname = future_map[fut]
                try:
                    item = fut.result()
                except Exception as exc:
                    item = {
                        "provider": pname,
                        "ok": False,
                        "elapsed_sec": round(time.perf_counter() - t_start, 2),
                        "error": str(exc),
                    }
                results.append(item)
                if mode == "race" and item.get("ok") and winner is None:
                    winner = item
                    break
            if mode == "race" and winner is not None:
                break

        # Record any still-pending providers cleanly without blocking HTTP response
        elapsed_now = round(time.perf_counter() - t_start, 2)
        for fut in pending:
            pname = future_map[fut]
            fut.cancel()
            if mode == "race" and winner is not None:
                results.append({
                    "provider": pname,
                    "ok": False,
                    "elapsed_sec": elapsed_now,
                    "error": f"Cancelled after {winner.get('provider')} won race",
                })
            else:
                results.append({
                    "provider": pname,
                    "ok": False,
                    "status_code": 408,
                    "elapsed_sec": elapsed_now,
                    "error": f"Provider timed out (>{int(max_wall_sec)}s)",
                })
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    results.sort(key=lambda x: (not x.get("ok", False), x.get("elapsed_sec", 999)))
    total_sec = round(time.perf_counter() - t_start, 2)
    summary = {
        "target_url": target_url,
        "mode": mode,
        "total_elapsed_sec": total_sec,
        "under_2_min": total_sec < 120,
        "winner": winner or (results[0] if results and results[0].get("ok") else None),
        "results": results,
    }
    (RESULTS_DIR / "last_benchmark.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Multi-Provider WAF Bypass & Unlocker Hub")
    parser.add_argument("--url", default="https://www.scrapingcourse.com/antibot-challenge", help="Target URL")
    parser.add_argument("--mode", choices=["benchmark", "race", "single"], default="benchmark")
    parser.add_argument("--provider", default="all")
    args = parser.parse_args()
    out = run_benchmark(args.url, mode=args.mode, provider=args.provider)
    print(json.dumps(out, indent=2, ensure_ascii=False))
