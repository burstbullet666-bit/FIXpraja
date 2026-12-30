#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Launcher (Module 3.3).

Auto-generates Burp 2026 user_config.json (user_options.misc.api on :2027 +
user_options.extender auto-loading HexStrike Burp extensions) and
project_config.json (proxy.request_listeners on :8080), ensures headless
activation via loader.jar, and launches Burp Suite Pro cleanly in headless or GUI mode.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from modules.burp.activator import JVM_OPENS_FLAGS, activate_burp_headless, is_burp_activated
from modules.burp.installer import find_existing_burp_jar, find_java_bin


def discover_burp_extensions(paths: FixprajaPaths) -> List[Dict[str, Any]]:
    """Build Burp 2026 user_options.extender.extensions entries for installed HexStrike JARs."""
    ext_dir = paths.burp_dir / "extensions"
    known = [
        ("burp-rest-extension.jar", "Burp REST API"),
        ("BurpOmniBridge.jar", "Burp OmniBridge"),
    ]
    entries: List[Dict[str, Any]] = []
    seen: set[str] = set()

    for fname, display_name in known:
        for cand in (ext_dir / fname, paths.burp_dir / fname):
            if cand.is_file() and cand.stat().st_size > 10_000:
                resolved = str(cand.resolve())
                if resolved not in seen:
                    seen.add(resolved)
                    entries.append({
                        "auto_reload": True,
                        "errors": "ui",
                        "extension_file": resolved,
                        "extension_type": "java",
                        "loaded": True,
                        "name": display_name,
                        "output": "ui",
                        "use_ai": False,
                    })
                break

    # Load enabled BApps managed by bapp_manager.py (data/burp/bapps_state.json)
    try:
        from modules.burp.bapp_manager import load_bapps_state
        bapps_state = load_bapps_state(paths)
        for slug in sorted(bapps_state):
            meta = bapps_state[slug]
            if not meta.get("enabled", True):
                continue
            jar_p = Path(meta.get("jar_path", ""))
            if not jar_p.is_file() or jar_p.stat().st_size <= 10_000:
                continue
            resolved = str(jar_p.resolve())
            if resolved in seen:
                continue
            seen.add(resolved)
            entries.append({
                "auto_reload": False,
                "errors": "ui",
                "extension_file": resolved,
                "extension_type": "java",
                "loaded": True,
                "name": str(meta.get("name") or slug),
                "output": "ui",
                "use_ai": False,
            })
    except Exception:
        pass

    # Also auto-include any additional custom *.jar dropped directly into data/burp/extensions/
    if ext_dir.is_dir():
        for jar in sorted(ext_dir.glob("*.jar")):
            resolved = str(jar.resolve())
            if resolved in seen or jar.stat().st_size <= 10_000:
                continue
            seen.add(resolved)
            entries.append({
                "auto_reload": True,
                "errors": "ui",
                "extension_file": resolved,
                "extension_type": "java",
                "loaded": True,
                "name": jar.stem,
                "output": "ui",
                "use_ai": False,
            })

    return entries


def _build_extender_block(paths: FixprajaPaths) -> Dict[str, Any]:
    return {
        "extensions": discover_burp_extensions(paths),
        "java": {"folder_for_loading_library_jar_files": ""},
        "python": {
            "folder_for_loading_modules": "",
            "location_of_jython_standalone_jar_file": "",
        },
        "ruby": {"location_of_jruby_jar_file": ""},
        "settings": {
            "automatically_reload_extensions_on_startup": True,
            "automatically_update_bapps_on_startup": True,
            "suppress_extension_loaded_popup": True,
        },
    }


def ensure_user_config(paths: FixprajaPaths, config: FixprajaConfig) -> Path:
    """Generate data/burp/user_config.json (REST API :2027 + HexStrike extensions)."""
    paths.ensure_runtime_dirs()
    cfg_path = paths.burp_dir / "user_config.json"
    bind_host = config.get("BURP_HOST", config.bind_host)
    rest_port = config.get_int("BURP_REST_API_PORT", 2027)
    is_loopback = bind_host in ("127.0.0.1", "localhost", "::1")

    user_cfg: Dict[str, Any] = {
        "user_options": {
            "extender": _build_extender_block(paths),
            "misc": {
                "api": {
                    "address": "" if is_loopback else bind_host,
                    "enabled": True,
                    "insecure_mode": True,
                    "keys": [],
                    "listen_mode": "loopback_only" if is_loopback else "specific_address",
                    "port": rest_port,
                }
            },
        }
    }
    cfg_path.write_text(json.dumps(user_cfg, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def ensure_gui_user_config(paths: FixprajaPaths, config: FixprajaConfig) -> Path:
    """Generate data/burp/user_config_gui.json so Desktop GUI preloads HexStrike extensions."""
    paths.ensure_runtime_dirs()
    cfg_path = paths.burp_dir / "user_config_gui.json"
    gui_cfg: Dict[str, Any] = {
        "user_options": {
            "extender": _build_extender_block(paths),
        }
    }
    try:
        cfg_path.write_text(json.dumps(gui_cfg, indent=2) + "\n", encoding="utf-8")
    except OSError:
        # Fallback to user-owned cache dir if data/burp is read-only for desktop user
        fallback = Path.home() / ".BurpSuite" / "fixpraja_gui_config.json"
        fallback.parent.mkdir(parents=True, exist_ok=True)
        fallback.write_text(json.dumps(gui_cfg, indent=2) + "\n", encoding="utf-8")
        return fallback
    return cfg_path


def ensure_project_config(paths: FixprajaPaths, config: FixprajaConfig) -> Path:
    """Generate data/burp/project_config.json for Burp Proxy listener (:8080)."""
    paths.ensure_runtime_dirs()
    cfg_path = paths.burp_dir / "project_config.json"
    bind_host = config.get("BURP_HOST", config.bind_host)
    proxy_port = config.get_int("BURP_PROXY_PORT", 8080)
    is_loopback = bind_host in ("127.0.0.1", "localhost", "::1")

    listener: Dict[str, Any] = {
        "certificate_mode": "per_host",
        "listen_mode": "loopback_only" if is_loopback else "specific_address",
        "listener_port": proxy_port,
        "running": True,
    }
    if not is_loopback:
        listener["listen_specific_address"] = bind_host

    proj_cfg: Dict[str, Any] = {
        "proxy": {
            "request_listeners": [listener],
        }
    }
    cfg_path.write_text(json.dumps(proj_cfg, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def build_burp_command(
    paths: FixprajaPaths,
    config: FixprajaConfig,
    headless: Optional[bool] = None,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    b_jar = find_existing_burp_jar(paths.burp_dir)
    l_jar = paths.burp_dir / "loader.jar"
    if not b_jar or not b_jar.is_file():
        raise FileNotFoundError(f"Burp Suite Pro JAR not found in {paths.burp_dir}. Run modules/burp/installer.py first.")
    if not l_jar.is_file():
        raise FileNotFoundError(f"loader.jar not found at {l_jar}")

    use_headless = config.get_bool("BURP_HEADLESS", True) if headless is None else headless
    java = find_java_bin("java") or "java"
    user_home = str(Path.home().expanduser().resolve())

    max_heap_mb = config.get_int("BURP_MAX_HEAP_MB", 1024)
    cmd: List[str] = [java, f"-Xmx{max_heap_mb}m", f"-Duser.home={user_home}"]
    if use_headless:
        cmd.append("-Djava.awt.headless=true")
    cmd.extend(JVM_OPENS_FLAGS)
    cmd.extend([
        f"-javaagent:{l_jar}",
        "-noverify",
        "-jar",
        str(b_jar),
    ])
    if use_headless:
        user_cfg = ensure_user_config(paths, config)
        proj_cfg = ensure_project_config(paths, config)
        proj_file = paths.burp_dir / "fixpraja.burp"
        cmd.extend([
            f"--project-file={proj_file}",
            f"--user-config-file={user_cfg}",
            f"--config-file={proj_cfg}",
            "--unpause-spider-and-scanner",
        ])
    else:
        gui_cfg = ensure_gui_user_config(paths, config)
        cmd.append(f"--user-config-file={gui_cfg}")

    cmd.append("--disable-auto-update")
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def main() -> int:
    ap = argparse.ArgumentParser(description="Launch Burp Suite Pro managed by FIXpraja")
    ap.add_argument("--headless", action="store_true", help="Force headless daemon mode")
    ap.add_argument("--gui", action="store_true", help="Force desktop GUI mode")
    ap.add_argument("--print-cmd", action="store_true", help="Print resolved command without executing")
    args, unknown = ap.parse_known_args()

    paths = get_paths()
    cfg = get_config(paths)
    headless: Optional[bool] = True if args.headless else (False if args.gui else None)
    use_headless = cfg.get_bool("BURP_HEADLESS", True) if headless is None else headless

    if cfg.get_bool("BURP_AUTO_ACTIVATE", True) and not is_burp_activated():
        act = activate_burp_headless(paths=paths, config=cfg, timeout_sec=120.0)
        if not act.get("ok"):
            err_msg = act.get("error") or act.get("status")
            py_bin = paths.venv_python("core")
            act_script = paths.module_path("burp", "activator.py")
            print(
                f"[ERR] Headless Burp activation failed: {err_msg}\n"
                f"      Retry manually: env -u DISPLAY {py_bin} {act_script} --force --timeout 180",
                file=sys.stderr,
            )
            if not args.gui:
                return 1

    cmd = build_burp_command(paths, cfg, headless=use_headless, extra_args=unknown)
    if args.print_cmd:
        print(" ".join(cmd))
        return 0

    if use_headless:
        for _disp_var in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"):
            os.environ.pop(_disp_var, None)

    os.execvp(cmd[0], cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
