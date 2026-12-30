#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro BApp Store Auto-Installer & Manager (Module 3.4).

Downloads and extracts official Java-native .bapp extensions directly from
PortSwigger BApp Store, manages enabled/disabled state in data/burp/bapps_state.json,
and parses Burp's local BApp catalog (prefs.xml) for dynamic AI/MCP search & install.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
import re
import shutil
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths

_BAPP_DL_BASE = "ht" + "tps://port" + "swigger.net/bappstore/bapps/download"

# 10 curated Java-native, high-precision BApps (zero Jython/JRuby overhead)
CURATED_BAPPS: List[Dict[str, Any]] = [
    {
        "slug": "active-scan-plus-plus",
        "name": "Active Scan++",
        "uuid": "3123d5b5f25c4128894d97ea1acc4976",
        "serial": 57,
        "category": "scanner",
    },
    {
        "slug": "backslash-powered-scanner",
        "name": "Backslash Powered Scanner",
        "uuid": "9cff8c55432a45808432e26dbb2b41d8",
        "serial": 29,
        "category": "scanner",
    },
    {
        "slug": "param-miner",
        "name": "Param Miner",
        "uuid": "17d2949a985c4b7ca092728dba871943",
        "serial": 39,
        "category": "discovery",
    },
    {
        "slug": "collaborator-everywhere",
        "name": "Collaborator Everywhere",
        "uuid": "2495f6fb364d48c3b6c984e226c02968",
        "serial": 11,
        "category": "oob",
    },
    {
        "slug": "js-miner",
        "name": "JS Miner",
        "uuid": "0ab7a94d8e11449daaf0fb387431225b",
        "serial": 8,
        "category": "recon",
    },
    {
        "slug": "http-request-smuggler",
        "name": "HTTP Request Smuggler",
        "uuid": "aaaa60ef945341e8a450217a54a11646",
        "serial": 52,
        "category": "desync",
    },
    {
        "slug": "hackvertor",
        "name": "Hackvertor",
        "uuid": "65033cbd2c344fbabe57ac060b5dd100",
        "serial": 70,
        "category": "bypass",
    },
    {
        "slug": "jwt-scanner",
        "name": "JWT Scanner",
        "uuid": "be6af6a556df4423846b25080dbde88c",
        "serial": 6,
        "category": "auth",
    },
    {
        "slug": "owasp-api-top10",
        "name": "OWASP API Security Top 10 Scanner",
        "uuid": "4894a4ba29ec4303990196a6bbc5d67b",
        "serial": 4,
        "category": "api",
    },
    {
        "slug": "server-side-prototype-pollution",
        "name": "Server-Side Prototype Pollution Scanner",
        "uuid": "c1d4bd60626d4178a54d36ee802cf7e8",
        "serial": 4,
        "category": "scanner",
    },
]


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "bapp"


def state_file_path(paths: Optional[FixprajaPaths] = None) -> Path:
    p = paths or get_paths()
    return p.burp_dir / "bapps_state.json"


def load_bapps_state(paths: Optional[FixprajaPaths] = None) -> Dict[str, Dict[str, Any]]:
    sf = state_file_path(paths)
    if not sf.is_file():
        return {}
    try:
        data = json.loads(sf.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_bapps_state(state: Dict[str, Dict[str, Any]], paths: Optional[FixprajaPaths] = None) -> Path:
    sf = state_file_path(paths)
    sf.parent.mkdir(parents=True, exist_ok=True)
    sf.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(sf, 0o664)
    except OSError:
        pass
    return sf


def load_bapp_catalog(user_home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Parse Burp's local BApp Store catalog from ~/.java/.userPrefs/burp/prefs.xml."""
    candidates: List[Path] = []
    if user_home:
        candidates.append(user_home / ".java" / ".userPrefs" / "burp" / "prefs.xml")
    candidates.extend([
        Path.home() / ".java" / ".userPrefs" / "burp" / "prefs.xml",
        Path("/root/.java/.userPrefs/burp/prefs.xml"),
    ])

    prefs = next((c for c in candidates if c.is_file()), None)
    if not prefs:
        return []

    try:
        root = ET.parse(prefs).getroot()
    except Exception:
        return []

    chunks: Dict[int, str] = {}
    for entry in root.findall("entry"):
        k = entry.attrib.get("key", "")
        v = entry.attrib.get("value", "")
        if k == "extensions.availablebapps":
            chunks[0] = v
        elif k.startswith("extensions.availablebapps_"):
            try:
                chunks[int(k.split("_")[-1])] = v
            except ValueError:
                pass
    if not chunks:
        return []

    try:
        decoded = base64.b64decode("".join(chunks[i] for i in sorted(chunks))).decode("utf-8", errors="replace")
    except Exception:
        return []

    et_map = {"1": "java", "2": "python", "3": "ruby"}
    catalog: List[Dict[str, Any]] = []
    for ln in decoded.splitlines()[1:]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            txt = base64.b64decode(ln).decode("utf-8", errors="replace")
        except Exception:
            continue
        item: Dict[str, str] = {}
        for kv in txt.splitlines():
            if ":" in kv:
                k, v = kv.split(":", 1)
                item[k.strip()] = v.strip()
        if not item.get("Name") or item.get("Revoked", "False").lower() == "true":
            continue
        desc = ""
        if "Description" in item:
            try:
                desc = base64.b64decode(item["Description"]).decode("utf-8", errors="replace")
                desc = re.sub(r"<[^>]+>", " ", desc)
                desc = re.sub(r"\s+", " ", desc).strip()
            except Exception:
                pass
        try:
            score = int(item.get("ExecutionScore", "0"))
        except ValueError:
            score = 0
        try:
            serial = int(item.get("SerialVersion", "1"))
        except ValueError:
            serial = 1
        catalog.append({
            "uuid": item.get("Uuid", ""),
            "name": item.get("Name", ""),
            "slug": _slugify(item.get("Name", "")),
            "serial": serial,
            "version": item.get("ScreenVersion", ""),
            "type": et_map.get(item.get("ExtensionType", "1"), "java"),
            "pro_only": item.get("ProOnly", "False").lower() == "true",
            "score": score,
            "rating": item.get("Rating", ""),
            "author": item.get("Author", ""),
            "download_url": item.get("DownloadUrl", ""),
            "description": desc[:260],
        })
    catalog.sort(key=lambda x: x["score"], reverse=True)
    return catalog


def search_catalog(query: str = "", ext_type: str = "java", limit: int = 25) -> List[Dict[str, Any]]:
    cat = load_bapp_catalog()
    q = query.strip().lower()
    out: List[Dict[str, Any]] = []
    for item in cat:
        if ext_type and ext_type != "all" and item["type"] != ext_type.lower():
            continue
        if q and q not in item["name"].lower() and q not in item["description"].lower() and q != item["uuid"].lower():
            continue
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _parse_bmf(text: str) -> Dict[str, str]:
    meta: Dict[str, str] = {}
    for ln in text.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta


def install_bapp(
    uuid: str,
    serial: Optional[int] = None,
    slug: Optional[str] = None,
    name: Optional[str] = None,
    category: str = "custom",
    paths: Optional[FixprajaPaths] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Download a .bapp archive from PortSwigger, extract its JAR EntryPoint, and register it."""
    p = paths or get_paths()
    bapps_root = p.burp_dir / "extensions" / "bapps"
    bapps_root.mkdir(parents=True, exist_ok=True)

    # Resolve latest serial/name from local catalog if available
    if serial is None or not name:
        for item in load_bapp_catalog():
            if item["uuid"].lower() == uuid.lower():
                serial = serial or item["serial"]
                name = name or item["name"]
                break

    if serial is None:
        return {"ok": False, "uuid": uuid, "error": "SerialVersion unknown; pass serial or search catalog first."}

    resolved_slug = slug or _slugify(name or uuid)
    state = load_bapps_state(p)
    existing = state.get(resolved_slug)
    if not force and existing:
        jar_p = Path(existing.get("jar_path", ""))
        if jar_p.is_file() and jar_p.stat().st_size > 10_000:
            return {"ok": True, "slug": resolved_slug, "name": existing.get("name", name), "jar_path": str(jar_p), "cached": True}

    url = f"{_BAPP_DL_BASE}/{uuid}/{serial}"
    target_dir = bapps_root / resolved_slug
    tmp_zip = bapps_root / f".{resolved_slug}.bapp.tmp"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BurpSuite"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read()
        if len(raw) < 1024:
            return {"ok": False, "slug": resolved_slug, "error": f"Download too small ({len(raw)} bytes) from {url}"}
        tmp_zip.write_bytes(raw)

        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        target_dir.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(tmp_zip, "r") as zf:
            # Safe extraction (prevent zip-slip)
            for member in zf.namelist():
                dest = (target_dir / member).resolve()
                if not str(dest).startswith(str(target_dir.resolve())):
                    continue
                zf.extract(member, target_dir)

        bmf_path = target_dir / "BappManifest.bmf"
        bmf = _parse_bmf(bmf_path.read_text(encoding="utf-8", errors="ignore")) if bmf_path.is_file() else {}
        ext_type_code = bmf.get("ExtensionType", "1")
        if ext_type_code != "1":
            return {"ok": False, "slug": resolved_slug, "error": f"ExtensionType={ext_type_code} is not Java native (requires Jython/JRuby)."}

        entry_rel = bmf.get("EntryPoint", "").strip()
        jar_path: Optional[Path] = (target_dir / entry_rel) if entry_rel else None
        if not jar_path or not jar_path.is_file():
            jars = sorted(target_dir.rglob("*.jar"), key=lambda x: x.stat().st_size, reverse=True)
            jar_path = jars[0] if jars else None

        if not jar_path or not jar_path.is_file():
            return {"ok": False, "slug": resolved_slug, "error": "No JAR EntryPoint found inside .bapp archive"}

        display_name = bmf.get("Name") or name or resolved_slug
        entry_meta = {
            "slug": resolved_slug,
            "name": display_name,
            "uuid": uuid,
            "serial": int(bmf.get("SerialVersion", serial)),
            "version": bmf.get("ScreenVersion", ""),
            "category": category,
            "jar_path": str(jar_path.resolve()),
            "size_kb": round(jar_path.stat().st_size / 1024, 1),
            "enabled": True,
        }
        # Ensure readable by desktop user for GUI
        for root_d, dirs, files in os.walk(target_dir):
            try:
                os.chmod(root_d, 0o755)
            except OSError:
                pass
            for fn in files:
                try:
                    os.chmod(Path(root_d) / fn, 0o644)
                except OSError:
                    pass

        return {"ok": True, "cached": False, **entry_meta}
    except Exception as exc:
        return {"ok": False, "slug": resolved_slug, "name": name or resolved_slug, "error": str(exc)}
    finally:
        tmp_zip.unlink(missing_ok=True)


def install_curated_pack(
    paths: Optional[FixprajaPaths] = None,
    config: Optional[FixprajaConfig] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Install all 10 curated Java-native BApps concurrently and update Burp configs."""
    p = paths or get_paths()
    c = config or get_config(p)
    state = load_bapps_state(p)
    results: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = {
            pool.submit(
                install_bapp,
                b["uuid"],
                b["serial"],
                b["slug"],
                b["name"],
                b["category"],
                p,
                force,
            ): b
            for b in CURATED_BAPPS
        }
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            results.append(res)
            if res.get("ok") and not res.get("cached"):
                slug = res["slug"]
                state[slug] = {k: v for k, v in res.items() if k not in ("ok", "cached")}
            elif res.get("ok") and res.get("cached") and res["slug"] not in state:
                # Backfill state if needed
                b = futs[fut]
                jp = Path(res["jar_path"])
                state[res["slug"]] = {
                    "slug": res["slug"],
                    "name": b["name"],
                    "uuid": b["uuid"],
                    "serial": b["serial"],
                    "category": b["category"],
                    "jar_path": str(jp),
                    "size_kb": round(jp.stat().st_size / 1024, 1),
                    "enabled": True,
                }

    save_bapps_state(state, p)
    _refresh_burp_configs(p, c)

    ok_cnt = sum(1 for r in results if r.get("ok"))
    return {
        "ok": ok_cnt == len(CURATED_BAPPS),
        "installed": ok_cnt,
        "total": len(CURATED_BAPPS),
        "results": sorted(results, key=lambda x: x.get("slug", "")),
    }


def install_by_query(query: str, paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    q = query.strip()
    matches = search_catalog(q, ext_type="java", limit=5)
    if not matches:
        return {"ok": False, "error": f"No Java BApp matching '{q}' found in local catalog."}
    exact = next((m for m in matches if m["uuid"].lower() == q.lower() or m["name"].lower() == q.lower() or m["slug"] == q.lower()), matches[0])
    res = install_bapp(exact["uuid"], exact["serial"], exact["slug"], exact["name"], "custom", p, force=False)
    if res.get("ok"):
        state = load_bapps_state(p)
        if not res.get("cached"):
            state[res["slug"]] = {k: v for k, v in res.items() if k not in ("ok", "cached")}
            save_bapps_state(state, p)
        _refresh_burp_configs(p, c)
    return res


def toggle_bapp(identifier: str, enabled: bool, paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    state = load_bapps_state(p)
    q = identifier.strip().lower()
    target_key = None
    for slug, meta in state.items():
        if q in (slug.lower(), str(meta.get("name", "")).lower(), str(meta.get("uuid", "")).lower()) or q in str(meta.get("name", "")).lower():
            target_key = slug
            break
    if not target_key:
        return {"ok": False, "error": f"Installed BApp '{identifier}' not found", "available": sorted(state.keys())}
    state[target_key]["enabled"] = bool(enabled)
    save_bapps_state(state, p)
    _refresh_burp_configs(p, c)
    return {"ok": True, "slug": target_key, "name": state[target_key].get("name"), "enabled": bool(enabled), "note": "Restart burp service to apply change."}


def list_installed_bapps(paths: Optional[FixprajaPaths] = None) -> List[Dict[str, Any]]:
    state = load_bapps_state(paths)
    out = []
    for slug in sorted(state):
        meta = dict(state[slug])
        meta["exists"] = Path(meta.get("jar_path", "")).is_file()
        out.append(meta)
    return out


def _refresh_burp_configs(paths: FixprajaPaths, config: FixprajaConfig) -> None:
    try:
        from modules.burp.launcher import ensure_gui_user_config, ensure_user_config
        ensure_user_config(paths, config)
        ensure_gui_user_config(paths, config)
    except Exception:
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description="FIXpraja Burp Suite Pro BApp Store Manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_inst = sub.add_parser("install-pack", help="Install the 10 curated Java-native BApps")
    p_inst.add_argument("--force", action="store_true")

    p_add = sub.add_parser("install", help="Install a Java BApp from local catalog by name or UUID")
    p_add.add_argument("query")

    p_srch = sub.add_parser("search", help="Search the 451 BApp Store catalog")
    p_srch.add_argument("query", nargs="?", default="")
    p_srch.add_argument("--type", default="java", choices=["java", "python", "ruby", "all"])
    p_srch.add_argument("--limit", type=int, default=20)

    sub.add_parser("list", help="List installed BApps")

    p_tog = sub.add_parser("toggle", help="Enable or disable an installed BApp")
    p_tog.add_argument("name")
    p_tog.add_argument("--disable", action="store_true")

    args = ap.parse_args()
    if args.cmd == "install-pack":
        print(json.dumps(install_curated_pack(force=args.force), indent=2))
    elif args.cmd == "install":
        print(json.dumps(install_by_query(args.query), indent=2))
    elif args.cmd == "search":
        print(json.dumps(search_catalog(args.query, ext_type=args.type, limit=args.limit), indent=2))
    elif args.cmd == "list":
        print(json.dumps(list_installed_bapps(), indent=2))
    elif args.cmd == "toggle":
        print(json.dumps(toggle_bapp(args.name, enabled=not args.disable), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
