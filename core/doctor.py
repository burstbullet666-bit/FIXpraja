"""Preflight & environment diagnostics engine for FIXpraja (All-Linux Portable)."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.config import FixprajaConfig, get_config
from core.paths import FixprajaPaths, get_paths
from core.proc_ctl import SERVICE_SPECS, START_ORDER, ProcessController, check_tcp

try:
    import psutil  # type: ignore
    HAS_PSUTIL = True
except Exception:
    psutil = None
    HAS_PSUTIL = False


PENTEST_TOOLS = [
    "nmap",
    "nuclei",
    "ffuf",
    "gobuster",
    "sqlmap",
    "httpx",
    "subfinder",
    "katana",
    "nikto",
    "dalfox",
    "wafw00f",
    "hydra",
]


def _cmd_version(cmd: List[str], timeout: float = 4.0) -> Optional[str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (res.stdout or res.stderr or "").strip()
        if out:
            return out.splitlines()[0].strip()
    except Exception:
        pass
    return None


def detect_distro() -> Dict[str, str]:
    info: Dict[str, str] = {
        "os": platform.system(),
        "kernel": platform.release(),
        "arch_raw": platform.machine(),
        "arch": "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64",
        "distro_id": "unknown",
        "distro_name": platform.platform(),
        "pkg_manager": "unknown",
    }
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        data: Dict[str, str] = {}
        for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip().strip('"')
        info["distro_id"] = data.get("ID", "unknown")
        info["distro_name"] = data.get("PRETTY_NAME", data.get("NAME", "Linux"))

    native = FixprajaPaths.native_linux_path() if os.name == "posix" else None
    for pm in ("apt-get", "pacman", "dnf", "zypper", "apk"):
        if shutil.which(pm, path=native):
            info["pkg_manager"] = pm
            break
    return info


def check_resources(paths: FixprajaPaths) -> Dict[str, Any]:
    ram_total_gb = 0.0
    ram_avail_gb = 0.0
    if HAS_PSUTIL:
        vm = psutil.virtual_memory()
        ram_total_gb = round(vm.total / (1024 ** 3), 2)
        ram_avail_gb = round(vm.available / (1024 ** 3), 2)
    else:
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            vals: Dict[str, int] = {}
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].endswith(":"):
                    try:
                        vals[parts[0][:-1]] = int(parts[1])
                    except ValueError:
                        pass
            ram_total_gb = round(vals.get("MemTotal", 0) / (1024 ** 2), 2)
            ram_avail_gb = round(vals.get("MemAvailable", vals.get("MemFree", 0)) / (1024 ** 2), 2)

    du = shutil.disk_usage(paths.root)
    disk_total_gb = round(du.total / (1024 ** 3), 2)
    disk_free_gb = round(du.free / (1024 ** 3), 2)

    return {
        "ram_total_gb": ram_total_gb,
        "ram_avail_gb": ram_avail_gb,
        "disk_total_gb": disk_total_gb,
        "disk_free_gb": disk_free_gb,
        "disk_ok_for_full": disk_free_gb >= 5.0,
    }


def _find_browser() -> Optional[str]:
    native = FixprajaPaths.native_linux_path() if os.name == "posix" else None
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"):
        found = shutil.which(name, path=native)
        if found:
            return found
    return None


def _is_wsl_windows_binary(path: Optional[str]) -> bool:
    return bool(path and path.startswith("/mnt/"))


def check_runtimes(paths: FixprajaPaths) -> Dict[str, Dict[str, Any]]:
    native = paths.native_linux_path() if os.name == "posix" else None
    specs = [
        ("python3", ["python3"], ["--version"], False),
        ("go", ["go"], ["version"], False),
        ("git", ["git"], ["--version"], False),
        ("curl", ["curl"], ["--version"], False),
        ("node", ["node"], ["--version"], False),
        ("npm", ["npm"], ["--version"], False),
        ("java", ["java"], ["-version"], False),
        ("javac", ["javac"], ["-version"], False),
        ("docker", ["docker"], ["--version"], False),
        ("cloudflared", ["cloudflared"], ["--version"], True),
        ("ngrok", ["ngrok"], ["version"], True),
    ]

    def _probe_one(item):
        name, bin_candidates, version_args, check_local_bin = item
        found: Optional[str] = None
        for b in bin_candidates:
            if check_local_bin:
                lp = paths.bin_path(b, prefer_native=True)
                if lp:
                    found = str(lp)
                    break
            else:
                w = shutil.which(b, path=native) if native else shutil.which(b)
                if w:
                    found = w
                    break
        ver = _cmd_version([found, *version_args]) if found else None
        info: Dict[str, Any] = {
            "installed": bool(found),
            "path": found,
            "version": ver,
            "wsl_windows_fallback": _is_wsl_windows_binary(found),
        }
        if name == "docker":
            daemon_ok = False
            if found:
                try:
                    r = subprocess.run([found, "info"], capture_output=True, timeout=3)
                    daemon_ok = r.returncode == 0
                except Exception:
                    daemon_ok = False
            info["daemon_running"] = daemon_ok
        return name, info

    runtimes: Dict[str, Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for name, info in pool.map(_probe_one, specs):
            runtimes[name] = info

    browser = _find_browser()
    runtimes["browser"] = {
        "installed": bool(browser),
        "path": browser,
        "version": _cmd_version([browser, "--version"]) if browser else None,
        "wsl_windows_fallback": _is_wsl_windows_binary(browser),
    }
    return runtimes


def check_venvs(paths: FixprajaPaths) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for env_name, pkgs in [
        ("core", ["flask", "psutil", "httpx", "starlette", "uvicorn"]),
        ("waf", ["requests", "curl_cffi", "nodriver", "faster_whisper", "PIL", "httpx"]),
    ]:
        py = paths.venv_python(env_name, fallback_system=False)
        exists = py is not None and py.is_file()
        missing: List[str] = []
        if exists:
            check_code = (
                "import importlib.util, json; "
                f"pkgs = {pkgs!r}; "
                "print(json.dumps([p for p in pkgs if importlib.util.find_spec(p) is None]))"
            )
            try:
                res = subprocess.run([str(py), "-c", check_code], capture_output=True, text=True, timeout=6)
                if res.returncode == 0:
                    import json
                    missing = json.loads(res.stdout.strip() or "[]")
                else:
                    missing = list(pkgs)
            except Exception:
                missing = list(pkgs)
        else:
            missing = list(pkgs)

        out[env_name] = {
            "exists": exists,
            "python": str(py) if py else None,
            "missing_packages": missing,
            "ready": exists and len(missing) == 0,
        }
    return out


def check_burp(paths: FixprajaPaths) -> Dict[str, Any]:
    jars = sorted(paths.burp_dir.glob("burpsuite_pro*.jar")) if paths.burp_dir.is_dir() else []
    loader = paths.burp_dir / "loader.jar"
    prefs = Path.home() / ".java" / ".userPrefs" / "burp" / "prefs.xml"
    activated = False
    if prefs.is_file():
        txt = prefs.read_text(encoding="utf-8", errors="ignore")
        if re.search(r'key="license\d*"', txt):
            activated = True
    return {
        "burp_jar": str(jars[-1]) if jars else None,
        "loader_jar": str(loader) if loader.is_file() else None,
        "prefs_exists": prefs.is_file(),
        "activated": activated,
    }


def check_ports(config: FixprajaConfig, ctl: ProcessController) -> Dict[str, Dict[str, Any]]:
    status = ctl.status_all()
    host = config.bind_host
    ports: Dict[str, Dict[str, Any]] = {}
    for key in START_ORDER:
        spec = SERVICE_SPECS[key]
        info = status[key]
        port = info["port"]
        if port <= 0:
            state = "N/A"
        elif info.get("hosted_in_go"):
            state = "RUNNING (Go Core)"
        elif info["managed_alive"]:
            state = "RUNNING (FIXpraja)"
        elif check_tcp(host, port, timeout=0.25):
            state = "IN USE (external)"
        else:
            state = "FREE"
        ports[key] = {
            "name": spec.name,
            "port": port,
            "state": state,
            "entrypoint_ready": info["entrypoint_ready"],
        }
    return ports


def check_pentest_cli() -> Dict[str, Any]:
    native = FixprajaPaths.native_linux_path() if os.name == "posix" else None
    present = [t for t in PENTEST_TOOLS if shutil.which(t, path=native)]
    missing = [t for t in PENTEST_TOOLS if t not in present]
    return {
        "installed_count": len(present),
        "total": len(PENTEST_TOOLS),
        "installed": present,
        "missing": missing,
    }


def run_doctor(paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> Dict[str, Any]:
    p = paths or get_paths()
    c = config or get_config(p)
    ctl = ProcessController(paths=p, config=c)

    distro = detect_distro()
    resources = check_resources(p)
    runtimes = check_runtimes(p)
    venvs = check_venvs(p)
    burp = check_burp(p)
    ports = check_ports(c, ctl)
    pentest = check_pentest_cli()

    warnings: List[str] = []
    if not c.paths.env_file.is_file():
        warnings.append("config/fixpraja.env not created yet (using defaults from .env.example)")
    if not venvs["core"]["ready"]:
        warnings.append(".venv-core is not ready (run installers/linux/install.sh)")
    if not venvs["waf"]["ready"]:
        warnings.append(".venv-waf is not ready (optional unless using stealth/full profile)")
    if not runtimes["node"]["installed"] or runtimes["node"]["wsl_windows_fallback"]:
        warnings.append("Native Linux Node.js 20+ not detected in PATH (needed for Fast-CDP & Hex-Barrier)")
    if not runtimes["java"]["installed"]:
        warnings.append("OpenJDK 21 not installed (needed for Burp Suite Pro)")
    if not runtimes["docker"]["daemon_running"]:
        warnings.append("Docker daemon not active (Fast-CDP will use in-memory fallback)")
    if not resources["disk_ok_for_full"]:
        warnings.append(f"Low free disk space ({resources['disk_free_gb']} GB < 5.0 GB recommended for full install)")

    return {
        "fixpraja_home": str(p.root),
        "python_current": sys.version.split()[0],
        "psutil_loaded": HAS_PSUTIL,
        "headless_mode": c.is_headless(),
        "active_profile": c.profile_name,
        "active_engine": "go" if ctl.use_go_engine() else "python",
        "go_core_binary": str(p.root / "bin" / "fixpraja-core") if (p.root / "bin" / "fixpraja-core").is_file() else None,
        "tunnel_provider": c.get("TUNNEL_PROVIDER", "none"),
        "env_configured": p.env_file.is_file(),
        "distro": distro,
        "resources": resources,
        "runtimes": runtimes,
        "venvs": venvs,
        "burp": burp,
        "ports": ports,
        "pentest_cli": pentest,
        "warnings": warnings,
    }


def format_doctor_report(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("====================================================================")
    lines.append("   FIXpraja DOCTOR - All-Linux Portable Preflight Diagnostics")
    lines.append("====================================================================")

    d = report["distro"]
    r = report["resources"]
    lines.append(f"Home Path   : {report['fixpraja_home']}")
    lines.append(f"System      : {d['distro_name']} ({d['arch']}, pkg={d['pkg_manager']})")
    lines.append(f"Display Mode: {'HEADLESS (server/no DISPLAY)' if report['headless_mode'] else 'GUI (Desktop)'}")
    lines.append(f"Resources   : RAM {r['ram_avail_gb']}/{r['ram_total_gb']} GB avail | Disk {r['disk_free_gb']}/{r['disk_total_gb']} GB free")
    go_bin_tag = "READY" if report.get("go_core_binary") else "MISSING"
    lines.append(f"Profile     : {report['active_profile']} | Engine: {report.get('active_engine', 'python')} (bin/fixpraja-core={go_bin_tag}) | Tunnel: {report['tunnel_provider']} | .env: {'YES' if report['env_configured'] else 'DEFAULT'}")

    lines.append("")
    lines.append("[1] Runtimes & Binaries:")
    for key, info in report["runtimes"].items():
        tag = "[OK ]" if info["installed"] else "[MIS]"
        extra = ""
        if key == "docker" and info["installed"]:
            extra = " (daemon UP)" if info.get("daemon_running") else " (daemon OFF -> in-memory fallback)"
        if info.get("wsl_windows_fallback"):
            extra += " [WARN: Windows /mnt path]"
        ver = info["version"] or "not found"
        lines.append(f"  {tag} {key:<12}: {ver}{extra}")

    lines.append("")
    lines.append("[2] Python Virtual Environments:")
    for name, info in report["venvs"].items():
        tag = "[OK ]" if info["ready"] else "[MIS]"
        detail = "ready" if info["ready"] else (f"missing pkgs: {', '.join(info['missing_packages'])}" if info["exists"] else "not created")
        lines.append(f"  {tag} .venv-{name:<6}: {detail}")

    lines.append("")
    lines.append("[3] Burp Suite Pro:")
    b = report["burp"]
    lines.append(f"  [{'OK ' if b['burp_jar'] else 'MIS'}] JAR         : {b['burp_jar'] or 'not downloaded'}")
    lines.append(f"  [{'OK ' if b['loader_jar'] else 'MIS'}] loader.jar  : {b['loader_jar'] or 'not downloaded'}")
    lines.append(f"  [{'OK ' if b['activated'] else 'MIS'}] License     : {'ACTIVATED' if b['activated'] else 'not activated yet'}")

    lines.append("")
    lines.append("[4] Service Ports & Module Readiness:")
    for key, pinfo in report["ports"].items():
        ep_tag = "READY" if pinfo["entrypoint_ready"] else "TODO "
        port_str = f":{pinfo['port']}" if pinfo["port"] > 0 else "  -  "
        lines.append(f"  [{ep_tag}] {key:<11} {port_str:<6} | {pinfo['state']:<18} | {pinfo['name']}")

    pt = report["pentest_cli"]
    lines.append("")
    lines.append(f"[5] Pentest CLI Suite: {pt['installed_count']}/{pt['total']} installed")
    if pt["missing"]:
        lines.append(f"  Missing: {', '.join(pt['missing'])}")

    if report["warnings"]:
        lines.append("")
        lines.append("[!] Recommendations / Warnings:")
        for w in report["warnings"]:
            lines.append(f"  - {w}")

    lines.append("====================================================================")
    return "\n".join(lines)
