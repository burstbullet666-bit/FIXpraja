#!/usr/bin/env python3
"""Docker PostgreSQL state store manager with automatic in-memory fallback (Module 5.3)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from core.proc_ctl import check_tcp, wait_for_port

COMPOSE_FILE = Path(__file__).resolve().parent / "docker-compose.yml"
CONTAINER_NAME = "fixpraja-fast-cdp-postgres"


def docker_ready() -> bool:
    if not shutil.which("docker", path=FixprajaPaths.native_linux_path()):
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=4)
        return r.returncode == 0
    except Exception:
        return False


def _compose_cmd() -> Optional[List[str]]:
    native = FixprajaPaths.native_linux_path()
    if shutil.which("docker", path=native):
        try:
            r = subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=4)
            if r.returncode == 0:
                return ["docker", "compose"]
        except Exception:
            pass
    if shutil.which("docker-compose", path=native):
        return ["docker-compose"]
    return None


def _wait_pg_ready(user: str, database: str, timeout: float = 35.0) -> bool:
    """Wait until PostgreSQL inside the container accepts real queries (post-initdb)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            # Prefer Docker health status if available
            h = subprocess.run(
                ["docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", CONTAINER_NAME],
                capture_output=True,
                text=True,
                timeout=4,
            )
            status = h.stdout.strip()
            if status == "healthy":
                return True
            if status == "none":
                r = subprocess.run(
                    ["docker", "exec", CONTAINER_NAME, "pg_isready", "-U", user, "-d", database],
                    capture_output=True,
                    timeout=4,
                )
                if r.returncode == 0:
                    return True
        except Exception:
            pass
        time.sleep(1.0)
    return False


def ensure_postgres(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    pg_port = c.get_int("FAST_CDP_PG_PORT", 5432)
    pg_user = c.get("PG_USER", "cdp_admin")
    pg_db = c.get("PG_DATABASE", "fast_cdp_mcp")

    if not c.get_bool("FAST_CDP_USE_DOCKER_PG", True):
        return {"ok": True, "mode": "in-memory-fallback", "reason": "FAST_CDP_USE_DOCKER_PG=false"}

    if check_tcp(c.bind_host, pg_port, timeout=0.4):
        if docker_ready():
            _wait_pg_ready(pg_user, pg_db, timeout=15.0)
        return {"ok": True, "mode": "postgres", "port": pg_port, "already_running": True}

    if not docker_ready():
        return {"ok": True, "mode": "in-memory-fallback", "reason": "Docker daemon offline or unavailable"}

    compose = _compose_cmd()
    if not compose:
        return {"ok": True, "mode": "in-memory-fallback", "reason": "docker compose / docker-compose not installed"}

    res = subprocess.run(
        [*compose, "-f", str(COMPOSE_FILE), "up", "-d"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if res.returncode != 0:
        return {
            "ok": True,
            "mode": "in-memory-fallback",
            "reason": f"compose up failed: {res.stderr.strip()[:200]}",
        }

    port_up = wait_for_port(c.bind_host, pg_port, timeout=20.0)
    healthy = _wait_pg_ready(pg_user, pg_db, timeout=35.0) if port_up else False
    return {
        "ok": True,
        "mode": "postgres" if healthy else "in-memory-fallback",
        "port": pg_port,
        "ready": healthy,
    }


def stop_postgres() -> Dict[str, Any]:
    if not docker_ready():
        return {"ok": True, "stopped": False, "reason": "Docker daemon not running"}
    compose = _compose_cmd()
    if not compose:
        return {"ok": False, "reason": "docker compose / docker-compose not installed"}
    res = subprocess.run(
        [*compose, "-f", str(COMPOSE_FILE), "down"],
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
        listening = check_tcp(cfg.bind_host, port, timeout=0.4)
        print(json.dumps({
            "docker_ready": docker_ready(),
            "pg_port": port,
            "pg_listening": listening,
            "mode": "postgres" if listening else "in-memory-fallback",
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
