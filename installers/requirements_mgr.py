#!/usr/bin/env python3
"""FIXpraja Dependency & Venv Verifier / Sync Manager (Module 7.2)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.doctor import check_venvs
from core.paths import get_paths


def check_all() -> Dict[str, Any]:
    paths = get_paths()
    venvs = check_venvs(paths)
    fast_cdp_nm = (paths.module_path("fast_cdp", "mcp_server", "node_modules")).is_dir()
    fast_cdp_dist = (paths.module_path("fast_cdp", "mcp_server", "dist", "index.js")).is_file()
    barrier_nm = (paths.module_path("hex_barrier", "dmz_broker", "node_modules")).is_dir()
    return {
        "venvs": venvs,
        "node": {
            "fast_cdp_node_modules": fast_cdp_nm,
            "fast_cdp_built": fast_cdp_dist,
            "barrier_node_modules": barrier_nm,
        },
    }


def sync_venvs(include_extras: bool = False) -> int:
    paths = get_paths()
    pairs = [
        (paths.venv_core_dir, paths.requirements_dir / "core.txt"),
        (paths.venv_waf_dir, paths.requirements_dir / "waf.txt"),
    ]
    for vdir, req in pairs:
        if not req.is_file():
            continue
        py = vdir / "bin" / "python"
        if not py.is_file():
            subprocess.run([sys.executable, "-m", "venv", str(vdir)], check=True)
        subprocess.run([str(vdir / "bin" / "pip"), "install", "--upgrade", "pip"], check=True)
        subprocess.run([str(vdir / "bin" / "pip"), "install", "-r", str(req)], check=True)

    if include_extras:
        extras = paths.requirements_dir / "security_extras.txt"
        if extras.is_file():
            subprocess.run([str(paths.venv_core_dir / "bin" / "pip"), "install", "-r", str(extras)], check=False)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Check or synchronize FIXpraja Python/Node dependencies")
    ap.add_argument("action", choices=["check", "sync"], default="check", nargs="?")
    ap.add_argument("--with-extras", action="store_true")
    args = ap.parse_args()
    if args.action == "sync":
        return sync_venvs(include_extras=args.with_extras)
    print(json.dumps(check_all(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
