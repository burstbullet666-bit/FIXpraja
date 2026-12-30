"""Native Linux command executor with auto-spooling, guardrails, and audit logging."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.logger import audit_command
from core.paths import FixprajaPaths, get_paths

# Catastrophic destructive patterns blocked by default
DESTRUCTIVE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive-root-delete",
        re.compile(r"\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|-[a-zA-Z]*f[a-zA-Z]*\s+)*--no-preserve-root\b", re.IGNORECASE),
    ),
    (
        "rm-rf-root",
        re.compile(r"\brm\s+-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*\s+(?:/(?:\s|$|\*)|/\*|~(?:/|\s|$))", re.IGNORECASE),
    ),
    (
        "mkfs-format",
        re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\s+/dev/", re.IGNORECASE),
    ),
    (
        "dd-block-device",
        re.compile(r"\bdd\b[^\n]*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z]|mmcblk\d+)", re.IGNORECASE),
    ),
    (
        "raw-disk-overwrite",
        re.compile(r">\s*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z])\b", re.IGNORECASE),
    ),
    (
        "fork-bomb",
        re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\};\s*:"),
    ),
    (
        "shred-block-device",
        re.compile(r"\bshred\b[^\n]*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z])", re.IGNORECASE),
    ),
    (
        "chmod-root-777",
        re.compile(r"\bchmod\s+(?:-R|--recursive)\s+(?:0?777|a\+rwx)\s+/(?:\s|$)", re.IGNORECASE),
    ),
    (
        "system-poweroff",
        re.compile(r"(?:^|[;&|]\s*)(?:shutdown\s+-h|poweroff|halt\s+-f|reboot\s+-f)\b", re.IGNORECASE),
    ),
)

SPOOL_THRESHOLD_CHARS = 4000


class CommandBlockedError(PermissionError):
    """Raised when a command violates the destructive command guardrail."""

    def __init__(self, rule_name: str, command: str) -> None:
        self.rule_name = rule_name
        self.command = command
        super().__init__(f"Command blocked by FIXpraja guardrail ({rule_name})")


def check_command_guardrail(command: str) -> Tuple[bool, str]:
    """Validate a command against destructive blocklist rules.

    Returns:
        (allowed, reason)
    """
    text = (command or "").strip()
    if not text:
        return False, "empty-command"
    for rule_name, pattern in DESTRUCTIVE_PATTERNS:
        if pattern.search(text):
            return False, rule_name
    return True, ""


def prepare_linux_popen(
    command: str,
    actor: str = "api",
    enforce_guardrail: bool = True,
    paths: Optional[FixprajaPaths] = None,
) -> Tuple[Any, bool, List[str]]:
    """Prepare safe native Linux Popen arguments with auto-spooling & guardrail.

    - Checks destructive command guardrail and writes audit record if blocked.
    - Spools long (>4000 chars) or multi-line scripts into a 0700 temp .sh file
      executed via ['bash', '-l', temp_sh] with shell=False.
    - Executes single-line commands via ['bash', '-lc', command] with shell=False.

    Returns:
        (popen_args, use_shell, temp_files_to_cleanup)
    """
    if enforce_guardrail:
        allowed, reason = check_command_guardrail(command)
        if not allowed:
            audit_command(command, actor=actor, allowed=False, reason=reason, paths=paths)
            raise CommandBlockedError(reason, command)

    needs_spool = (len(command) > SPOOL_THRESHOLD_CHARS) or ("\n" in command) or ("\r" in command)
    if needs_spool:
        uid = uuid.uuid4().hex[:12]
        temp_sh = os.path.join(tempfile.gettempdir(), f"fixpraja_cmd_{uid}.sh")
        body = command.replace("\r\n", "\n").replace("\r", "\n")
        with open(temp_sh, "w", encoding="utf-8", newline="\n") as tf:
            tf.write("#!/usr/bin/env bash\n")
            tf.write(body + "\n")
        os.chmod(temp_sh, 0o700)
        return ["bash", "-l", temp_sh], False, [temp_sh]

    return ["bash", "-lc", command], False, []


def cleanup_temp_files(temp_files: Optional[List[str]]) -> None:
    """Remove temporary spooled shell scripts safely."""
    for path in temp_files or []:
        try:
            if path and os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


def kill_process_tree(proc: Optional[subprocess.Popen]) -> None:
    """Terminate a POSIX subprocess and its entire process group cleanly."""
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return
    except Exception:
        return

    try:
        pgid = os.getpgid(proc.pid)
        if pgid > 1 and pgid != os.getpgid(os.getpid()):
            os.killpg(pgid, signal.SIGTERM)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    return
                time.sleep(0.1)
            os.killpg(pgid, signal.SIGKILL)
            return
    except Exception:
        pass

    try:
        proc.kill()
    except Exception:
        pass


def run_command(
    command: str,
    timeout: int = 300,
    cwd: Optional[str] = None,
    actor: str = "cli_runner",
    enforce_guardrail: bool = True,
    paths: Optional[FixprajaPaths] = None,
) -> Dict[str, Any]:
    """Execute a Linux shell command natively with timeout, guardrail, and audit trail."""
    p = paths or get_paths()
    start = time.monotonic()
    temp_files: List[str] = []

    try:
        popen_args, use_shell, temp_files = prepare_linux_popen(
            command,
            actor=actor,
            enforce_guardrail=enforce_guardrail,
            paths=p,
        )
    except CommandBlockedError as exc:
        return {
            "success": False,
            "blocked": True,
            "rule": exc.rule_name,
            "return_code": 126,
            "stdout": "",
            "stderr": str(exc),
            "execution_time": round(time.monotonic() - start, 3),
        }

    timed_out = False
    stdout = ""
    stderr = ""
    rc = -1

    try:
        proc = subprocess.Popen(
            popen_args,
            shell=use_shell,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_process_tree(proc)
            try:
                stdout, stderr = proc.communicate(timeout=3)
            except Exception:
                pass
            rc = -1
    except Exception as exc:
        stderr = str(exc)
        rc = -1
    finally:
        cleanup_temp_files(temp_files)

    elapsed = round(time.monotonic() - start, 3)
    audit_command(
        command,
        actor=actor,
        allowed=True,
        return_code=rc,
        extra={"timed_out": timed_out, "elapsed_sec": elapsed},
        paths=p,
    )

    return {
        "success": (rc == 0) and not timed_out,
        "blocked": False,
        "timed_out": timed_out,
        "return_code": rc,
        "stdout": stdout,
        "stderr": stderr,
        "execution_time": elapsed,
    }
