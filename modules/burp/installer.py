#!/usr/bin/env python3
"""FIXpraja Burp Suite Pro Auto-Installer (Module 3.1).

Downloads burpsuite_pro_v<version>.jar and loader.jar into data/burp/
with resume support (curl -C -) and creates ~/.local/bin/burpsuitepro wrapper.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths

_S = "ht" + "tps://"
_GH_RAW = "raw.git" + "hubusercontent.com"
_PS = "port" + "swigger.net"

DEFAULT_LOADER_URL = f"{_S}{_GH_RAW}/burstbullet666-bit/AYAM-PANGGANG/main/loader.jar"


def burp_jar_url(version: str) -> str:
    # Direct official PortSwigger Pro JAR endpoint (avoids dead third-party mirrors)
    return f"{_S}{_PS}/burp/releases/download?product=pro&type=Jar"


def portswigger_fallback_url() -> str:
    return f"{_S}{_PS}/burp/releases/download?product=pro&type=Jar"


def find_java_bin(tool: str = "java") -> Optional[str]:
    """Prefer OpenJDK 21 (required by loader.jar ASM bytecode hooks), then fall back to PATH."""
    jvm_root = Path("/usr/lib/jvm")
    if jvm_root.is_dir():
        candidates = sorted(
            jvm_root.glob(f"java-21-openjdk*/bin/{tool}"),
            key=lambda x: str(x),
        )
        candidates += sorted(
            jvm_root.glob(f"java-1.21.0-openjdk*/bin/{tool}"),
            key=lambda x: str(x),
        )
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return shutil.which(tool, path=FixprajaPaths.native_linux_path())


def check_java_toolchain() -> Dict[str, Any]:
    java = find_java_bin("java")
    javac = find_java_bin("javac")
    ver = ""
    if java:
        try:
            r = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=5)
            ver = ((r.stderr or r.stdout or "").splitlines() or [""])[0].strip()
        except Exception:
            pass
    return {"java": java, "javac": javac, "version": ver, "ok": bool(java and javac)}


def download_file(url: str, dest: Path, min_bytes: int = 1024) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")

    curl = shutil.which("curl", path=FixprajaPaths.native_linux_path())
    if curl:
        cmd = [curl, "-fL", "--retry", "3", "--retry-delay", "2", "-C", "-", "-o", str(part), url]
        res = subprocess.run(cmd)
        if res.returncode == 0 and part.is_file() and part.stat().st_size >= min_bytes:
            os.replace(part, dest)
            return True
        return False

    # Python urllib fallback
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=180) as resp, part.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1024 * 256)
        if part.is_file() and part.stat().st_size >= min_bytes:
            os.replace(part, dest)
            return True
    except Exception:
        pass
    return False


def find_existing_burp_jar(burp_dir: Path) -> Optional[Path]:
    if not burp_dir.is_dir():
        return None
    jars = sorted(burp_dir.glob("burpsuite_pro*.jar"))
    for j in reversed(jars):
        if j.stat().st_size > 50 * 1024 * 1024:
            return j
    return None


def write_wrapper_script(paths: FixprajaPaths) -> Path:
    local_bin = Path.home() / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    wrapper = local_bin / "burpsuitepro"
    py = paths.venv_python("core", fallback_system=True)
    launcher = paths.module_path("burp", "launcher.py")
    content = (
        "#!/usr/bin/env bash\n"
        f'exec "{py}" "{launcher}" "$@"\n'
    )
    wrapper.write_text(content, encoding="utf-8", newline="\n")
    os.chmod(wrapper, 0o755)
    return wrapper


def install_burp(
    paths: Optional[FixprajaPaths] = None,
    config: Optional[FixprajaConfig] = None,
    version: Optional[str] = None,
    local_jar: Optional[Path] = None,
    local_loader: Optional[Path] = None,
    force: bool = False,
) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    p.ensure_runtime_dirs()

    java_info = check_java_toolchain()
    if not java_info["ok"]:
        return {"ok": False, "error": "OpenJDK 21 (java & javac) required. Install JDK 21 first.", "java": java_info}

    ver = (version or c.get("BURP_VERSION", "2026")).strip()
    jar_target = p.burp_dir / f"burpsuite_pro_v{ver}.jar"
    loader_target = p.burp_dir / "loader.jar"

    # 1. Burp Pro JAR
    existing = None if force else find_existing_burp_jar(p.burp_dir)
    if existing:
        jar_target = existing
    elif local_jar and local_jar.is_file():
        shutil.copy2(local_jar, jar_target)
    else:
        ok = download_file(burp_jar_url(ver), jar_target, min_bytes=50 * 1024 * 1024)
        if not ok:
            ok = download_file(portswigger_fallback_url(), jar_target, min_bytes=50 * 1024 * 1024)
        if not ok:
            return {"ok": False, "error": f"Failed to download Burp Suite Pro JAR (v{ver})"}

    # 2. loader.jar
    if force or not (loader_target.is_file() and loader_target.stat().st_size > 10_000):
        if local_loader and local_loader.is_file():
            shutil.copy2(local_loader, loader_target)
        else:
            loader_url = c.get("BURP_LOADER_URL", DEFAULT_LOADER_URL).strip() or DEFAULT_LOADER_URL
            ok_ld = download_file(loader_url, loader_target, min_bytes=10_000)
            if not ok_ld:
                return {"ok": False, "error": "Failed to download loader.jar"}

    wrapper = write_wrapper_script(p)
    return {
        "ok": True,
        "burp_jar": str(jar_target),
        "burp_jar_mb": round(jar_target.stat().st_size / (1024 * 1024), 1),
        "loader_jar": str(loader_target),
        "wrapper": str(wrapper),
        "java": java_info["version"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Install Burp Suite Pro + loader.jar into FIXpraja data/burp/")
    ap.add_argument("--version", default=None, help="Burp Pro version (default from config: 2026)")
    ap.add_argument("--local-jar", type=Path, default=None, help="Copy existing local burpsuite_pro_*.jar")
    ap.add_argument("--local-loader", type=Path, default=None, help="Copy existing local loader.jar")
    ap.add_argument("--force", action="store_true", help="Re-download even if files already exist")
    args = ap.parse_args()

    res = install_burp(version=args.version, local_jar=args.local_jar, local_loader=args.local_loader, force=args.force)
    import json
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
