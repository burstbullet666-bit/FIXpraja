#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Headless Auto-Activator (Module 3.2).

Performs 100% headless CLI activation of Burp Suite Pro using loader.jar's
com.h3110w0r1d.burploaderkeygen.Keygen class through KeygenBridge.java and a
Python PTY handshake (zero GUI clicks required).
"""

from __future__ import annotations

import argparse
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from modules.burp.installer import find_existing_burp_jar

JVM_OPENS_FLAGS = [
    "--add-opens=java.desktop/javax.swing=ALL-UNNAMED",
    "--add-opens=java.base/java.lang=ALL-UNNAMED",
    "--add-opens=java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED",
    "--add-opens=java.base/jdk.internal.org.objectweb.asm.tree=ALL-UNNAMED",
    "--add-opens=java.base/jdk.internal.org.objectweb.asm.Opcodes=ALL-UNNAMED",
]


def prefs_file_for_home(user_home: Optional[Path] = None) -> Path:
    base = (user_home or Path.home()).expanduser().resolve()
    return base / ".java" / ".userPrefs" / "burp" / "prefs.xml"


def is_burp_activated(user_home: Optional[Path] = None) -> bool:
    prefs = prefs_file_for_home(user_home)
    if not prefs.is_file():
        return False
    txt = prefs.read_text(encoding="utf-8", errors="ignore")
    return bool(re.search(r'key="license\d*"', txt))


def ensure_keygen_bridge_compiled(paths: FixprajaPaths, loader_jar: Path) -> Path:
    src_java = paths.module_path("burp", "java_helper", "KeygenBridge.java")
    if not src_java.is_file():
        raise FileNotFoundError(f"Missing KeygenBridge.java at {src_java}")

    classes_dir = paths.burp_dir / "keygen_bridge_classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    class_file = classes_dir / "KeygenBridge.class"

    needs_build = (
        not class_file.is_file()
        or src_java.stat().st_mtime > class_file.stat().st_mtime
        or loader_jar.stat().st_mtime > class_file.stat().st_mtime
    )
    if needs_build:
        javac = shutil.which("javac", path=FixprajaPaths.native_linux_path())
        if not javac:
            raise RuntimeError("javac not found in PATH; OpenJDK 21 JDK is required")
        res = subprocess.run(
            [javac, "-cp", str(loader_jar), "-d", str(classes_dir), str(src_java)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"KeygenBridge compilation failed: {res.stderr.strip()}")
    return classes_dir


def run_keygen_bridge(classes_dir: Path, loader_jar: Path, mode: str, arg: str) -> str:
    java = shutil.which("java", path=FixprajaPaths.native_linux_path()) or "java"
    cp = f"{classes_dir}{os.pathsep}{loader_jar}"
    if mode == "license":
        res = subprocess.run(
            [java, "-cp", cp, "KeygenBridge", "--license", arg],
            capture_output=True,
            text=True,
            timeout=15,
        )
    elif mode == "activate":
        res = subprocess.run(
            [java, "-cp", cp, "KeygenBridge", "--activate"],
            input=arg + "\n",
            capture_output=True,
            text=True,
            timeout=15,
        )
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    if res.returncode != 0:
        raise RuntimeError(f"KeygenBridge --{mode} failed: {res.stderr.strip()}")
    out = res.stdout.strip()
    if not out:
        raise RuntimeError(f"KeygenBridge --{mode} returned empty output")
    return out


def _extract_activation_request(text: str) -> Optional[str]:
    candidates = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if len(line) >= 120 and re.fullmatch(r"[A-Za-z0-9+/=]+", line):
            candidates.append(line)
    return max(candidates, key=len) if candidates else None


def activate_burp_headless(
    paths: Optional[FixprajaPaths] = None,
    config: Optional[FixprajaConfig] = None,
    burp_jar: Optional[Path] = None,
    loader_jar: Optional[Path] = None,
    license_name: Optional[str] = None,
    user_home: Optional[Path] = None,
    force: bool = False,
    timeout_sec: float = 60.0,
) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    p.ensure_runtime_dirs()

    target_home = (user_home or Path.home()).expanduser().resolve()
    if not force and is_burp_activated(target_home):
        return {
            "ok": True,
            "status": "already_activated",
            "prefs_file": str(prefs_file_for_home(target_home)),
        }

    b_jar = burp_jar or find_existing_burp_jar(p.burp_dir)
    l_jar = loader_jar or (p.burp_dir / "loader.jar")
    if not b_jar or not b_jar.is_file():
        return {"ok": False, "error": f"Burp Suite Pro JAR not found in {p.burp_dir}"}
    if not l_jar.is_file():
        return {"ok": False, "error": f"loader.jar not found at {l_jar}"}

    lic_name = (license_name or c.get("BURP_LICENSE_NAME", "FIXpraja")).strip() or "FIXpraja"

    try:
        classes_dir = ensure_keygen_bridge_compiled(p, l_jar)
        license_key = run_keygen_bridge(classes_dir, l_jar, "license", lic_name)
    except Exception as exc:
        return {"ok": False, "error": f"KeygenBridge error: {exc}"}

    java = shutil.which("java", path=FixprajaPaths.native_linux_path()) or "java"
    cmd = [
        java,
        f"-Duser.home={target_home}",
        "-Djava.awt.headless=true",
        *JVM_OPENS_FLAGS,
        f"-javaagent:{l_jar}",
        "-noverify",
        "-jar",
        str(b_jar),
    ]
    env = os.environ.copy()
    env["HOME"] = str(target_home)

    master, slave = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave)

    buf = ""
    cursor = 0
    stage = 0
    activated_confirmed = False
    deadline = time.monotonic() + timeout_sec

    try:
        while time.monotonic() < deadline:
            r, _, _ = select.select([master], [], [], 0.35)
            if r:
                try:
                    chunk = os.read(master, 8192)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="replace")
                except OSError:
                    break

            recent = buf[cursor:]
            low = recent.lower()

            if stage == 0 and ("accept the license agreement" in low or "(y/n)" in low):
                os.write(master, b"y\n")
                cursor = len(buf)
                stage = 1

            elif stage in (0, 1) and ("paste your license key" in low or "enter license key" in low or "requires a license key" in low):
                os.write(master, (license_key + "\n").encode("utf-8"))
                cursor = len(buf)
                stage = 2

            elif stage == 2 and ("manual activation" in low or "preferred activation method" in low or "m=manual" in low):
                choice = "m" if ("m=manual" in low or "manual activation" in low) else "o"
                os.write(master, (choice + "\n").encode("utf-8"))
                cursor = len(buf)
                stage = 3

            elif stage == 3 and ("activation response" in low or "paste below the data" in low or "paste the response" in low):
                act_req = _extract_activation_request(recent)
                if act_req:
                    act_resp = run_keygen_bridge(classes_dir, l_jar, "activate", act_req)
                    os.write(master, (act_resp + "\n").encode("utf-8"))
                    cursor = len(buf)
                    stage = 4

            elif stage == 4 and ("successfully installed and activated" in low or "license is successfully" in low or "activated." in low):
                activated_confirmed = True
                time.sleep(1.5)
                break

            if proc.poll() is not None and stage >= 4:
                break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.close(master)
        except OSError:
            pass

    prefs_ok = is_burp_activated(target_home)
    if prefs_ok:
        return {
            "ok": True,
            "status": "activated",
            "confirmed_banner": activated_confirmed,
            "license_name": lic_name,
            "prefs_file": str(prefs_file_for_home(target_home)),
        }

    return {
        "ok": False,
        "status": "failed",
        "last_stage": stage,
        "prefs_file": str(prefs_file_for_home(target_home)),
        "tail_output": buf[-1200:],
        "fallback_hint": f"If desktop GUI is available, run: java -jar {l_jar}",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Headless auto-activation for Burp Suite Pro using loader.jar")
    ap.add_argument("--burp-jar", type=Path, default=None)
    ap.add_argument("--loader-jar", type=Path, default=None)
    ap.add_argument("--name", default=None, help="License holder name (default: FIXpraja)")
    ap.add_argument("--home", type=Path, default=None, help="Custom user.home for isolated activation")
    ap.add_argument("--force", action="store_true", help="Re-run activation even if prefs.xml already has a license")
    ap.add_argument("--timeout", type=float, default=60.0)
    args = ap.parse_args()

    res = activate_burp_headless(
        burp_jar=args.burp_jar,
        loader_jar=args.loader_jar,
        license_name=args.name,
        user_home=args.home,
        force=args.force,
        timeout_sec=args.timeout,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
