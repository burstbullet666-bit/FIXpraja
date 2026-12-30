#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Launcher (Module 3.3).

Auto-generates user_config.json (Proxy :8080, REST API :2027), verifies
headless activation if enabled, and starts Burp Suite Pro in GUI or headless mode.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from modules.burp.activator import JVM_OPENS_FLAGS, activate_burp_headless, is_burp_activated
from modules.burp.installer import find_existing_burp_jar


def ensure_user_config(paths: FixprajaPaths, config: FixprajaConfig) -> Path:
    """Generate or update data/burp/user_config.json for REST API + Proxy."""
    paths.ensure_runtime_dirs()
    cfg_path = paths.burp_dir / "user_config.json"
    bind_host = config.get("BURP_HOST", config.bind_host)
    rest_port = config.get_int("BURP_REST_API_PORT", 2027)
    proxy_port = config.get_int("BURP_PROXY_PORT", 8080)
    rest_key = config.get("BURP_REST_API_KEY", "").strip()

    user_cfg: Dict[str, Any] = {
        "user_options": {
            "misc": {
                "rest_api": {
                    "enabled": True,
                    "listen_mode": "specific_address",
                    "listen_specific_address": bind_host,
                    "listen_port": rest_port,
                    "keys": [{"key": rest_key, "name": "FIXpraja"}] if rest_key else [],
                }
            },
            "proxy": {
                "request_listeners": [
                    {
                        "certificate_mode": "per_host",
                        "listen_mode": "specific_address",
                        "listen_specific_address": bind_host,
                        "listener_port": proxy_port,
                        "running": True,
                    }
                ]
            },
        }
    }
    cfg_path.write_text(json.dumps(user_cfg, indent=2) + "\n", encoding="utf-8")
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

    use_headless = config.is_headless() if headless is None else headless
    user_cfg = ensure_user_config(paths, config)
    java = shutil.which("java", path=FixprajaPaths.native_linux_path()) or "java"

    cmd: List[str] = [java]
    if use_headless:
        cmd.append("-Djava.awt.headless=true")
    cmd.extend(JVM_OPENS_FLAGS)
    cmd.extend([
        f"-javaagent:{l_jar}",
        "-noverify",
        "-jar",
        str(b_jar),
        f"--user-config-file={user_cfg}",
        "--unpause-spider-and-scanner",
    ])
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def main() -> int:
    ap = argparse.ArgumentParser(description="Launch Burp Suite Pro managed by FIXpraja")
    ap.add_argument("--headless", action="store_true", help="Force headless mode")
    ap.add_argument("--gui", action="store_true", help="Force GUI mode")
    ap.add_argument("--print-cmd", action="store_true", help="Print resolved command without executing")
    args, unknown = ap.parse_known_args()

    paths = get_paths()
    cfg = get_config(paths)
    headless: Optional[bool] = True if args.headless else (False if args.gui else None)

    if cfg.get_bool("BURP_AUTO_ACTIVATE", True) and not is_burp_activated():
        act = activate_burp_headless(paths=paths, config=cfg)
        if not act.get("ok"):
            print(f"[WARN] Auto-activation did not complete: {act.get('error') or act.get('status')}", file=sys.stderr)

    cmd = build_burp_command(paths, cfg, headless=headless, extra_args=unknown)
    if args.print_cmd:
        print(" ".join(cmd))
        return 0

    os.execvp(cmd[0], cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
