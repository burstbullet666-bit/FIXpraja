#!/usr/bin/env python3
"""FIXpraja - Unified CLI Orchestrator (All-Linux Portable Edition)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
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


def _collect_access_links() -> dict:
    paths = get_paths()
    cfg = get_config(paths)
    ctl = ProcessController(paths=paths, config=cfg)
    engine = "go" if ctl.use_go_engine() else "python"
    host = cfg.bind_host
    web_port = cfg.get_int("HEXSTRIKE_SERVER_PORT", cfg.get_int("HEXSTRIKE_PORT", 8888))
    oauth_port = cfg.get_int("OAUTH_PROXY_PORT", 8890)
    burp_port = cfg.get_int("BURP_REST_API_PORT", 2027)
    burp_mcp_port = cfg.get_int("BURP_MCP_PORT", 8897)
    waf_mcp_port = cfg.get_int("WAF_MCP_PORT", 8898)
    worker_port = cfg.get_int("PY_WORKER_PORT", cfg.get_int("WAF_BRIDGE_PORT", 8899))
    fast_cdp_port = cfg.get_int("FAST_CDP_PORT", 3100)

    tunnel = {"provider": cfg.get("TUNNEL_PROVIDER", "none"), "public_url": None, "mcp_url": None}
    try:
        from modules.hex_barrier.tunnels import get_tunnel_status
        tunnel = get_tunnel_status(paths=paths, config=cfg)
    except Exception:
        pass

    return {
        "engine": engine,
        "web_panel": f"http://{host}:{web_port}/",
        "local_mcp": f"http://{host}:{oauth_port}/mcp",
        "public_mcp": tunnel.get("mcp_url"),
        "public_url": tunnel.get("public_url"),
        "tunnel_provider": tunnel.get("provider", "none"),
        "burp_rest": f"http://{host}:{burp_port}/v0.1/",
        "burp_mcp": f"http://{host}:{burp_mcp_port}/mcp",
        "waf_mcp": f"http://{host}:{waf_mcp_port}/mcp",
        "py_worker": f"http://{host}:{worker_port}/health",
        "fast_cdp_mcp": f"http://{host}:{fast_cdp_port}/mcp",
    }


def _print_access_links() -> None:
    links = _collect_access_links()
    pub_mcp = links["public_mcp"] or f"(offline / provider={links['tunnel_provider']})"
    eng = links.get("engine", "python")
    print("========================================================================")
    print(f"   FIXpraja ACCESS LINKS & MCP URLS  [engine={eng}]")
    print("========================================================================")
    print(f"  Web Control Panel : {links['web_panel']}")
    print(f"  Public MCP URL    : {pub_mcp}")
    print(f"  Local MCP (OAuth) : {links['local_mcp']}")
    if eng == "go":
        print(f"  Python Worker     : {links['py_worker']}  (py_exec + WAF Hub)")
        print(f"  Burp Pro REST     : {links['burp_rest']}  (7 Burp tools built into Unified MCP)")
        print(f"  Fast-CDP MCP      : {links['fast_cdp_mcp']}")
    else:
        print(f"  Burp Pro MCP      : {links['burp_mcp']}  (REST: {links['burp_rest']})")
        print(f"  Fast-CDP MCP      : {links['fast_cdp_mcp']}")
        print(f"  WAF & Captcha MCP : {links['waf_mcp']}")
    print("========================================================================")


def cmd_urls(args: argparse.Namespace) -> int:
    links = _collect_access_links()
    if args.json:
        print(json.dumps(links, indent=2))
    else:
        _print_access_links()
    return 0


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
        ram_s = "shared" if info.get("hosted_in_go") else (f"{info['rss_mb']} MB" if info["rss_mb"] else "-")
        ep_s = "" if info["entrypoint_ready"] else " [TODO]"
        print(f"  [{state}] {key:<11} {port_s:<6} PID={pid_s:<7} RAM={ram_s:<9} {info['name']}{ep_s}")
    _print_access_links()
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    ctl = ProcessController()
    if args.service:
        res = ctl.start_service(args.service, wait=not args.no_wait)
    else:
        res = ctl.start_profile(args.profile)
    print(json.dumps(res, indent=2))
    if not args.service:
        _print_access_links()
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
    if not args.service:
        _print_access_links()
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




def cmd_update(args: argparse.Namespace) -> int:
    paths = get_paths()
    cfg = get_config(paths)
    root = paths.root
    print(f"[*] Updating FIXpraja in {root} from GitHub...")

    if (root / ".git").exists():
        res = subprocess.run(
            ["git", "pull", "--rebase", "--autostash", "origin", args.branch],
            cwd=str(root),
            text=True,
        )
        if res.returncode != 0:
            print("[ERR] git pull failed. Resolve local conflicts or check network.", file=sys.stderr)
            return res.returncode
    else:
        print("[WARN] Not a git checkout; skipping git pull.")

    # Refresh CLI wrapper in ~/.local/bin and /usr/local/bin
    py_bin = paths.venv_python("core", fallback_system=True)
    wrapper_body = f"#!/usr/bin/env bash\nexec \"{py_bin}\" \"{root / '''fixpraja.py'''}\" \"$@\"\n"
    local_bin = Path.home() / ".local" / "bin" / "fixpraja"
    local_bin.parent.mkdir(parents=True, exist_ok=True)
    local_bin.write_text(wrapper_body, encoding="utf-8", newline="\n")
    os.chmod(local_bin, 0o755)
    global_bin = Path("/usr/local/bin/fixpraja")
    try:
        if os.geteuid() == 0 or os.access(global_bin.parent, os.W_OK):
            global_bin.write_text(wrapper_body, encoding="utf-8", newline="\n")
            os.chmod(global_bin, 0o755)
            print(f"[OK] Synced global CLI wrapper: {global_bin}")
    except Exception as exc:
        print(f"[WARN] Could not update {global_bin}: {exc}")

    # Refresh Burp configs & auto-activate if JAR + loader exist
    try:
        from modules.burp.activator import activate_burp_headless, is_burp_activated
        from modules.burp.installer import find_existing_burp_jar
        from modules.burp.launcher import ensure_project_config, ensure_user_config

        ensure_user_config(paths, cfg)
        ensure_project_config(paths, cfg)
        print("[OK] Refreshed Burp 2026 user_config.json (:2027) & project_config.json (:8080)")

        b_jar = find_existing_burp_jar(paths.burp_dir)
        l_jar = paths.burp_dir / "loader.jar"
        if b_jar and l_jar.is_file() and (args.reactivate_burp or not is_burp_activated()):
            print("[*] Running headless Burp Suite Pro auto-activation...")
            act = activate_burp_headless(
                paths=paths,
                config=cfg,
                force=args.reactivate_burp,
                timeout_sec=180.0,
                verbose=True,
            )
            if act.get("ok"):
                print(f"[OK] Burp Suite Pro activated: {act.get('''prefs_file''')}")
            else:
                print(f"[WARN] Burp auto-activation did not finish: {act.get('''error''') or act.get('''status''')}")
    except Exception as exc:
        print(f"[WARN] Burp refresh skipped: {exc}")

    # Rebuild FIXpraja Go Core static binary (bin/fixpraja-core) if Go toolchain & core_go exist
    go_dir = root / "core_go"
    go_bin = paths.bin_path("go", prefer_native=True)
    if go_bin and (go_dir / "go.mod").is_file():
        print("[*] Rebuilding FIXpraja Go Core static binary (bin/fixpraja-core)...")
        static_src = root / "modules" / "hexstrike" / "static" / "index.html"
        static_dst = go_dir / "internal" / "web" / "static" / "index.html"
        if static_src.is_file():
            static_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(static_src, static_dst)
        (root / "bin").mkdir(parents=True, exist_ok=True)
        build_env = os.environ.copy()
        build_env["CGO_ENABLED"] = "0"
        res_go = subprocess.run(
            [str(go_bin), "build", "-trimpath", "-ldflags=-s -w", "-o", str(root / "bin" / "fixpraja-core"), "./cmd/fixpraja-core"],
            cwd=str(go_dir),
            env=build_env,
            check=False,
        )
        if res_go.returncode == 0:
            print(f"[OK] Built static Go binary: {root / 'bin' / 'fixpraja-core'}")
        else:
            print("[WARN] Go Core rebuild failed (keeping previous binary or Python fallback).")

    # Rebuild Fast-CDP TypeScript server if source changed and node_modules exist
    cdp_dir = root / "modules" / "fast_cdp" / "mcp_server"
    npm_bin = paths.bin_path("npm", prefer_native=True)
    if npm_bin and (cdp_dir / "node_modules").is_dir() and (cdp_dir / "package.json").is_file():
        print("[*] Rebuilding Fast-CDP MCP Server (npm run build)...")
        subprocess.run([str(npm_bin), "run", "build"], cwd=str(cdp_dir), check=False)

    # Ensure Docker PostgreSQL is healthy if Docker daemon is active
    try:
        from modules.fast_cdp.state_store.pg_manager import docker_ready, ensure_postgres
        if docker_ready():
            pg_res = ensure_postgres(paths=paths, config=cfg)
            print(f"[OK] Fast-CDP state store: {pg_res.get('''mode''')} (ready={pg_res.get('''ready''', pg_res.get('''already_running''', False))})")
    except Exception as exc:
        print(f"[WARN] Postgres check skipped: {exc}")

    if args.sync_deps:
        pip_core = paths.root / ".venv-core" / "bin" / "pip"
        if pip_core.is_file():
            subprocess.run([str(pip_core), "install", "-q", "-r", str(paths.root / "requirements" / "core.txt")], check=False)
        pip_waf = paths.root / ".venv-waf" / "bin" / "pip"
        worker_req = paths.root / "requirements" / "worker.txt"
        if pip_waf.is_file() and worker_req.is_file():
            subprocess.run([str(pip_waf), "install", "-q", "-r", str(worker_req)], check=False)

    print("[OK] FIXpraja update complete! Run '''fixpraja doctor''' or '''fixpraja restart'''.")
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

    p_urls = sub.add_parser("urls", help="Show Web Control Panel URL, Public Tunnel MCP URL, and Local MCP URLs")
    p_urls.add_argument("--json", action="store_true", help="Output JSON")
    p_urls.set_defaults(func=cmd_urls)

    p_upd = sub.add_parser("update", help="Pull latest updates from GitHub, refresh CLI wrappers & Burp configs")
    p_upd.add_argument("--branch", default="main", help="Git branch to pull (default: main)")
    p_upd.add_argument("--reactivate-burp", action="store_true", help="Force re-run headless Burp activation")
    p_upd.add_argument("--sync-deps", action="store_true", help="Also re-sync Python core dependencies")
    p_upd.set_defaults(func=cmd_update)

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
