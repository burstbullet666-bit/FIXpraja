"""Unified rotating logger and command audit trail for FIXpraja."""

from __future__ import annotations

import datetime
import json
import logging
from collections import deque
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.paths import FixprajaPaths, get_paths

MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB
BACKUP_COUNT = 3


def get_logger(
    name: str,
    log_file: Optional[Path] = None,
    level: str = "INFO",
    console: bool = False,
    paths: Optional[FixprajaPaths] = None,
) -> logging.Logger:
    """Return a rotating file logger (idempotent per logger name)."""
    p = paths or get_paths()
    p.ensure_runtime_dirs()

    logger = logging.getLogger(f"fixpraja.{name}")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    if logger.handlers:
        return logger

    target_file = log_file or p.service_log(name)
    target_file.parent.mkdir(parents=True, exist_ok=True)

    fmt = logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    fh = RotatingFileHandler(str(target_file), maxBytes=MAX_LOG_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    if console:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        logger.addHandler(sh)

    return logger


def tail_log(service_name: str, lines: int = 80, paths: Optional[FixprajaPaths] = None) -> List[str]:
    """Read the last N lines of a service log safely."""
    p = paths or get_paths()
    log_path = p.launcher_log if service_name == "launcher" else p.service_log(service_name)
    if not log_path.is_file():
        return []
    with log_path.open("r", encoding="utf-8", errors="replace") as fp:
        return [line.rstrip("\r\n") for line in deque(fp, maxlen=max(1, lines))]


def audit_command(
    command: str,
    actor: str = "system",
    allowed: bool = True,
    reason: str = "",
    return_code: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
    paths: Optional[FixprajaPaths] = None,
) -> None:
    """Append a structured UTC JSONL record to logs/audit_commands.jsonl."""
    p = paths or get_paths()
    p.ensure_runtime_dirs()
    record: Dict[str, Any] = {
        "ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "actor": actor,
        "allowed": allowed,
        "command": command[:2000],
    }
    if reason:
        record["reason"] = reason
    if return_code is not None:
        record["return_code"] = return_code
    if extra:
        record["extra"] = extra
    with p.audit_log.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(record, ensure_ascii=False) + "\n")
