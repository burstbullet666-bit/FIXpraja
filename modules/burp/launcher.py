#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Launcher (Module 3.3).

Auto-generates Burp 2026 user_config.json (user_options.misc.api on :2027) and
project_config.json (proxy.request_listeners on :8080), ensures headless
activation via loader.jar, and launches Burp Suite Pro cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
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


def ensure_user_config(paths: FixprajaPaths, config: FixprajaConfig) -> Path:
    """Generate data/burp/user_config.json using Burp 2026 user_options.misc.api schema."""
    paths.ensure_runtime_dirs()
    cfg_path = paths.burp_dir / "user_config.json"
    bind_host = config.get("BURP_HOST", config.bind_host)
    rest_port = config.get_int("BURP_REST_API_PORT", 2027)
    is_loopback = bind_host in ("127.0.0.1", "localhost", "::1")

    user_cfg: Dict[str, Any] = {
        "user_options": {
            "misc": {
                "api": {
                    "address": "" if is_loopback else bind_host,
                    "enabled": True,
                    "insecure_mode": True,
                    "keys": [],
                    "listen_mode": "loopback_only" if is_loopback else "specific_address",
                    "port": rest_port,
                }
            }
        }
    }
    cfg_path.write_text(json.dumps(user_cfg, indent=2) + "\n", encoding="utf-8")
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

    cmd: List[str] = [java, f"-Duser.home={user_home}"]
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
