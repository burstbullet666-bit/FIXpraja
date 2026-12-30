#!/usr/bin/env python3
"""Docker PostgreSQL state store manager with automatic in-memory fallback (Module 5.3)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from core.proc_ctl import check_tcp, wait_for_port

COMPOSE_FILE = Path(__file__).resolve().parent / "docker-compose.yml"


def docker_ready() -> bool:
    if not shutil.which("docker", path=FixprajaPaths.native_linux_path()):
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=4)
        return r.returncode == 0
    except Exception:
        return False


def ensure_postgres(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    pg_port = c.get_int("FAST_CDP_PG_PORT", 5432)

    if not c.get_bool("FAST_CDP_USE_DOCKER_PG", True):
        return {"ok": True, "mode": "in-memory-fallback", "reason": "FAST_CDP_USE_DOCKER_PG=false"}

    if check_tcp(c.bind_host, pg_port, timeout=0.4):
        return {"ok": True, "mode": "postgres", "port": pg_port, "already_running": True}

    if not docker_ready():
        return {"ok": True, "mode": "in-memory-fallback", "reason": "Docker daemon offline or unavailable"}

    res = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"],
        capture_output=True,
        text=True,
        timeout=90,
    )
    if res.returncode != 0:
        return {
            "ok": True,
            "mode": "in-memory-fallback",
            "reason": f"docker compose up failed: {res.stderr.strip()[:200]}",
        }

    ready = wait_for_port(c.bind_host, pg_port, timeout=15.0)
    return {
        "ok": True,
        "mode": "postgres" if ready else "in-memory-fallback",
        "port": pg_port,
        "ready": ready,
    }


def stop_postgres() -> Dict[str, Any]:
    if not docker_ready():
        return {"ok": True, "stopped": False, "reason": "Docker daemon not running"}
    res = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "down"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return {"ok": res.returncode == 0, "stdout": res.stdout.strip(), "stderr": res.stderr.strip()}


def main() -> int:
    ap = argparse.ArgumentParser(description="Manage Fast-CDP Docker PostgreSQL store")
    ap.add_argument("action", choices=["up", "down", "status"], default="status", nargs="?")
    args = ap.parse_args()
    cfg = get_config()
    if args.action == "up":
        print(json.dumps(ensure_postgres(config=cfg), indent=2))
    elif args.action == "down":
        print(json.dumps(stop_postgres(), indent=2))
    else:
        port = cfg.get_int("FAST_CDP_PG_PORT", 5432)
        print(json.dumps({
            "docker_ready": docker_ready(),
            "pg_port": port,
            "pg_listening": check_tcp(cfg.bind_host, port, timeout=0.4),
            "mode": "postgres" if check_tcp(cfg.bind_host, port, timeout=0.4) else "in-memory-fallback",
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
