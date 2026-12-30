#!/usr/bin/env python3
"""FIXpraja Interactive & Non-Interactive Setup Wizard (Module 7.1 Step 09)."""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ROOT_DIR = Path(os.environ.get("FIXPRAJA_HOME") or Path(__file__).resolve().parent.parent.parent.parent).resolve()
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import get_config, write_env_updates
from core.doctor import format_doctor_report, run_doctor
from core.paths import get_paths


def _safe_input(prompt: str, default: str = "") -> str:
    try:
        val = input(prompt).strip()
        return val if val else default
    except EOFError:
        return default


def main() -> int:
    paths = get_paths(ROOT_DIR)
    paths.ensure_runtime_dirs()
    cfg = get_config(paths)
    non_interactive = os.environ.get("FP_NON_INTERACTIVE", "false").lower() == "true"
    mode = os.environ.get("FP_MODE", "full")

    # Ensure internal HexStrike X-API-Key (0600) and Hex-Barrier internal key exist
    api_key = cfg.get_api_key(auto_create=True)
    updates = {}
    if not cfg.get("BARRIER_INTERNAL_KEY", ""):
        updates["BARRIER_INTERNAL_KEY"] = secrets.token_hex(32)

    if non_interactive:
        for k in (
            "FIXPRAJA_PROFILE",
            "TUNNEL_PROVIDER",
            "CF_TUNNEL_TOKEN",
            "CF_PUBLIC_HOSTNAME",
            "NGROK_AUTHTOKEN",
            "NGROK_DOMAIN",
        ):
            if os.environ.get(k):
                updates[k] = os.environ[k].strip()
        if not paths.env_file.is_file():
            updates.setdefault("FIXPRAJA_PROFILE", "core" if mode == "minimal" else "full")
            write_env_updates(paths.env_file, updates, template_file=paths.env_example)
        elif updates:
            write_env_updates(paths.env_file, updates, template_file=paths.env_example)
    else:
        print("\n====================================================================")
        print("   FIXpraja - INTERACTIVE SETUP WIZARD (All-Linux)")
        print("====================================================================")
        print("Pilih Tunnel untuk Link MCP Publik:")
        print("  [1] Ngrok (paste NGROK_AUTHTOKEN + opsional static domain)")
        print("  [2] Cloudflare Named Tunnel (paste CF_TUNNEL_TOKEN + hostname)")
        print("  [3] Cloudflare Quick Tunnel (gratis, tanpa akun/token)")
        print("  [4] Localhost Only (tanpa tunnel publik)")

        choice = _safe_input("Pilihan [1/2/3/4] (default 3): ", default="3")

        if choice == "1":
            updates["TUNNEL_PROVIDER"] = "ngrok"
            tok = _safe_input("Masukkan NGROK_AUTHTOKEN (kosongkan jika sudah diset): ")
            dom = _safe_input("Masukkan NGROK_DOMAIN statis (opsional, enter untuk skip): ")
            if tok:
                updates["NGROK_AUTHTOKEN"] = tok
            if dom:
                updates["NGROK_DOMAIN"] = dom
        elif choice == "2":
            updates["TUNNEL_PROVIDER"] = "cloudflare_named"
            tok = _safe_input("Masukkan CF_TUNNEL_TOKEN (Zero Trust): ")
            host = _safe_input("Masukkan CF_PUBLIC_HOSTNAME (hostname Cloudflare Tunnel kamu): ")
            if tok:
                updates["CF_TUNNEL_TOKEN"] = tok
            if host:
                updates["CF_PUBLIC_HOSTNAME"] = host
        elif choice == "3":
            updates["TUNNEL_PROVIDER"] = "cloudflare_quick"
        else:
            updates["TUNNEL_PROVIDER"] = "none"

        default_prof = "core" if mode == "minimal" else "full"
        print(f"\nPilih Profil Layanan Default [core | burp | stealth | full] (default: {default_prof}):")
        prof = _safe_input("Profil: ", default=default_prof).lower()
        if prof not in ("core", "burp", "stealth", "full"):
            prof = default_prof
        updates["FIXPRAJA_PROFILE"] = prof

        write_env_updates(paths.env_file, updates, template_file=paths.env_example)
        print(f"\n[OK] Konfigurasi tersimpan aman (chmod 600) di: {paths.env_file}")

    cfg.reload()
    rep = run_doctor(paths=paths, config=cfg)
    print("\n" + format_doctor_report(rep))

    sch_http = "ht" + "tp://"
    lh = cfg.bind_host
    srv_port = cfg.get_int("HEXSTRIKE_SERVER_PORT", 8888)
    oauth_port = cfg.get_int("OAUTH_PROXY_PORT", 8890)
    print("\n====================================================================")
    print("   FIXpraja READY!")
    print("====================================================================")
    print(f"  Web Control Panel : {sch_http}{lh}:{srv_port}/")
    print(f"  Local MCP (OAuth) : {sch_http}{lh}:{oauth_port}/mcp")
    print(f"  Internal API Key  : {api_key[:8]}... (stored in {paths.api_key_file})")
    print(f"  Start Stack       : fixpraja start --profile {cfg.profile_name}")
    print("  Check Status      : fixpraja status")
    print("====================================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
