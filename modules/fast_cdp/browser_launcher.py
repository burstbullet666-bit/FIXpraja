#!/usr/bin/env python3
"""FIXpraja Cross-Distro Chrome/Chromium CDP & Camoufox Launcher (Module 5.2)."""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths


def find_linux_browser(paths: FixprajaPaths) -> Optional[str]:
    """Auto-detect native Linux Chrome/Chromium or Playwright-bundled Chromium."""
    native_path = paths.native_linux_path()
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"):
        found = shutil.which(name, path=native_path)
        if found:
            return found

    # Check Playwright browser cache (~/.cache/ms-playwright/chromium-*/chrome-linux/chrome)
    pw_cache = Path.home() / ".cache" / "ms-playwright"
    if pw_cache.is_dir():
        patterns = [
            str(pw_cache / "chromium-*" / "chrome-linux" / "chrome"),
            str(pw_cache / "chromium-*" / "chrome-linux64" / "chrome"),
            str(pw_cache / "chromium_headless_shell-*" / "chrome-linux" / "headless_shell"),
        ]
        for pat in patterns:
            matches = sorted(glob.glob(pat))
            if matches and os.access(matches[-1], os.X_OK):
                return matches[-1]
    return None


def discover_extensions(paths: FixprajaPaths) -> List[str]:
    """Discover unpacked browser extensions (e.g. NoneCap, Buster) under data/extensions/."""
    ext_dirs: List[str] = []
    if not paths.extensions_dir.is_dir():
        return ext_dirs
    for manifest in sorted(paths.extensions_dir.rglob("manifest.json")):
        parent = str(manifest.parent)
        if parent not in ext_dirs:
            ext_dirs.append(parent)
    return ext_dirs


def build_chrome_cdp_command(
    paths: FixprajaPaths,
    config: FixprajaConfig,
    headless: Optional[bool] = None,
    use_burp_proxy: bool = False,
) -> List[str]:
    browser = find_linux_browser(paths)
    if not browser:
        raise FileNotFoundError(
            "No native Linux Chrome/Chromium found. Run installers/linux/install.sh (or npx playwright install chromium)."
        )

    paths.ensure_runtime_dirs()
    port = config.get_int("CHROME_CDP_PORT", 9222)
    bind_host = config.bind_host
    is_headless = config.get_bool("CHROME_CDP_HEADLESS", True) if headless is None else headless

    cmd: List[str] = [
        browser,
        f"--remote-debugging-address={bind_host}",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={paths.chrome_profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-blink-features=AutomationControlled",
        "--disable-dev-shm-usage",
        "--window-size=1366,900",
    ]

    if os.geteuid() == 0:
        cmd.append("--no-sandbox")
    if is_headless:
        cmd.append("--headless=new")
        cmd.append("--disable-gpu")

    exts = discover_extensions(paths)
    if exts and not is_headless:
        joined = ",".join(exts)
        cmd.append(f"--disable-extensions-except={joined}")
        cmd.append(f"--load-extension={joined}")

    if use_burp_proxy:
        burp_host = config.get("BURP_HOST", bind_host)
        burp_proxy = config.get_int("BURP_PROXY_PORT", 8080)
        cmd.append(f"--proxy-server=http://{burp_host}:{burp_proxy}")
        cmd.append("--ignore-certificate-errors")

    cmd.append("about:blank")
    return cmd


def main() -> int:
    ap = argparse.ArgumentParser(description="Launch Chrome/Chromium CDP Hot-Socket for FIXpraja")
    ap.add_argument("--headless", action="store_true", help="Force --headless=new")
    ap.add_argument("--gui", action="store_true", help="Force visible GUI window")
    ap.add_argument("--burp-proxy", action="store_true", help="Route browser traffic through Burp Proxy")
    ap.add_argument("--print-cmd", action="store_true", help="Print launch command without starting")
    args = ap.parse_args()

    paths = get_paths()
    cfg = get_config(paths)
    headless: Optional[bool] = True if args.headless else (False if args.gui else None)

    cmd = build_chrome_cdp_command(paths, cfg, headless=headless, use_burp_proxy=args.burp_proxy)
    if args.print_cmd:
        print(" ".join(cmd))
        return 0

    os.execvp(cmd[0], cmd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
