#!/usr/bin/env python3
"""FIXpraja - Unified CLI Orchestrator (All-Linux Portable Edition)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core import __version__
from core.config import get_config
from core.doctor import format_doctor_report, run_doctor
from core.logger import tail_log
from core.paths import get_paths
from core.proc_ctl import SERVICE_SPECS, ProcessController
from modules.license.gatekeeper import verify_license


def cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_report(report))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    ctl = ProcessController()
    status = ctl.status_all()
    if args.json:
        print(json.dumps(status, indent=2))
        return 0

    print("========================================================================")
    print("   FIXpraja SERVICE STATUS")
    print("========================================================================")
    for key, info in status.items():
        state = "ON " if info["running"] else "OFF"
        port_s = f":{info['port']}" if info["port"] > 0 else "  -  "
        pid_s = str(info["pid"]) if info["pid"] else "-"
        ram_s = f"{info['rss_mb']} MB" if info["rss_mb"] else "-"
        ep_s = "" if info["entrypoint_ready"] else " [TODO]"
        print(f"  [{state}] {key:<11} {port_s:<6} PID={pid_s:<7} RAM={ram_s:<9} {info['name']}{ep_s}")
    print("========================================================================")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    ctl = ProcessController()
    if args.service:
        res = ctl.start_service(args.service, wait=not args.no_wait)
    else:
        res = ctl.start_profile(args.profile)
    print(json.dumps(res, indent=2))
    if args.service:
        return 0 if res.get("ok") else 1
    results = res.get("results", {})
    failed = [k for k, v in results.items() if not v.get("ok")]
    return 0 if not failed else 1


def cmd_stop(args: argparse.Namespace) -> int:
    ctl = ProcessController()
    if args.service:
        res = ctl.stop_service(args.service)
    else:
        res = ctl.stop_all()
    print(json.dumps(res, indent=2))
    return 0


def cmd_restart(args: argparse.Namespace) -> int:
    ctl = ProcessController()
    if args.service:
        res = ctl.restart_service(args.service)
    else:
        ctl.stop_all()
        res = ctl.start_profile(args.profile)
    print(json.dumps(res, indent=2))
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    lines = tail_log(args.service, lines=args.lines)
    if not lines:
        print(f"[INFO] No log output yet for '{args.service}'.")
        return 0
    for line in lines:
        print(line)
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    cfg = get_config()
    profiles = cfg.list_profiles()
    if args.json:
        print(json.dumps(profiles, indent=2))
        return 0
    print("Available FIXpraja Profiles:")
    for name, data in profiles.items():
        svcs = ", ".join(data.get("services", []))
        mark = " (default)" if name == cfg.profile_name else ""
        print(f"  - {name}{mark}: {data.get('description', '')}")
        print(f"    services: {svcs}")
    return 0


def cmd_config(args: argparse.Namespace) -> int:
    paths = get_paths()
    cfg = get_config(paths)
    payload = {
        "paths": paths.to_dict(),
        "env_exists": paths.env_file.is_file(),
        "headless": cfg.is_headless(),
        "values": cfg.masked_summary(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"FIXPRAJA_HOME : {paths.root}")
        print(f"Env File      : {paths.env_file} ({'loaded' if paths.env_file.is_file() else 'not created, using example defaults'})")
        print(f"Display Mode  : {'headless' if cfg.is_headless() else 'gui'}")
        print("\nMasked Configuration:")
        for k, v in payload["values"].items():
            print(f"  {k} = {v}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fixpraja",
        description="FIXpraja - Modular All-Linux Portable Pentest & MCP Orchestrator",
    )
    parser.add_argument("--version", action="version", version=f"FIXpraja {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Run preflight diagnostics (OS, runtimes, venvs, Burp, ports)")
    p_doc.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_doc.set_defaults(func=cmd_doctor)

    p_st = sub.add_parser("status", help="Show live status of all FIXpraja services")
    p_st.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_st.set_defaults(func=cmd_status)

    p_start = sub.add_parser("start", help="Start a profile or a single service")
    p_start.add_argument("--profile", default=None, help="Profile name (core | burp | stealth | full)")
    p_start.add_argument("--service", choices=sorted(SERVICE_SPECS.keys()), default=None, help="Start single service")
    p_start.add_argument("--no-wait", action="store_true", help="Do not wait for TCP readiness")
    p_start.set_defaults(func=cmd_start)

    p_stop = sub.add_parser("stop", help="Stop all services or a single service")
    p_stop.add_argument("--service", choices=sorted(SERVICE_SPECS.keys()), default=None, help="Stop single service")
    p_stop.set_defaults(func=cmd_stop)

    p_rst = sub.add_parser("restart", help="Restart a profile or a single service")
    p_rst.add_argument("--profile", default=None, help="Profile name")
    p_rst.add_argument("--service", choices=sorted(SERVICE_SPECS.keys()), default=None, help="Restart single service")
    p_rst.set_defaults(func=cmd_restart)

    p_log = sub.add_parser("logs", help="Tail logs for a service (or 'launcher')")
    p_log.add_argument("service", nargs="?", default="launcher", help="Service key or 'launcher'")
    p_log.add_argument("-n", "--lines", type=int, default=60, help="Number of lines to display")
    p_log.set_defaults(func=cmd_logs)

    p_prof = sub.add_parser("profiles", help="List available service profiles")
    p_prof.add_argument("--json", action="store_true", help="Output JSON")
    p_prof.set_defaults(func=cmd_profiles)

    p_cfg = sub.add_parser("config", help="Show resolved paths and masked configuration")
    p_cfg.add_argument("--json", action="store_true", help="Output JSON")
    p_cfg.set_defaults(func=cmd_config)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    gate = verify_license()
    if not gate.get("allowed"):
        print(f"[ERROR] License verification failed (mode={gate.get('mode')}).", file=sys.stderr)
        return 2

    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
