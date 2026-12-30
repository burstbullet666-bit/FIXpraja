"""Cross-platform (Linux-first) process supervisor and reaper for FIXpraja."""

from __future__ import annotations

import json
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore
import os
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import FixprajaConfig, get_config, write_env_updates
from core.logger import get_logger
from core.paths import FixprajaPaths, get_paths

try:
    import psutil  # type: ignore
    HAS_PSUTIL = True
except Exception:
    psutil = None
    HAS_PSUTIL = False


@dataclass(frozen=True)
class ServiceSpec:
    key: str
    name: str
    port_env: Optional[str]
    default_port: int
    runtime: str  # 'venv-core' | 'venv-waf' | 'node'
    entrypoint_rel: str
    endpoint_suffix: str = ""
    args: Tuple[str, ...] = ()
    ready_timeout: float = 12.0


SERVICE_SPECS: Dict[str, ServiceSpec] = {
    "server": ServiceSpec(
        key="server",
        name="HexStrike Control Plane",
        port_env="HEXSTRIKE_SERVER_PORT",
        default_port=8888,
        runtime="venv-core",
        entrypoint_rel="modules/hexstrike/flask_server.py",
        endpoint_suffix="/",
    ),
    "mcp": ServiceSpec(
        key="mcp",
        name="HexStrike MCP Gateway",
        port_env="HEXSTRIKE_MCP_PORT",
        default_port=8889,
        runtime="venv-core",
        entrypoint_rel="modules/hexstrike/mcp_gateway.py",
        endpoint_suffix="/mcp",
    ),
    "oauth": ServiceSpec(
        key="oauth",
        name="OAuth Discovery Proxy",
        port_env="OAUTH_PROXY_PORT",
        default_port=8890,
        runtime="venv-core",
        entrypoint_rel="modules/hexstrike/oauth_proxy.py",
        endpoint_suffix="/mcp",
    ),
    "burp": ServiceSpec(
        key="burp",
        name="Burp Suite Pro",
        port_env="BURP_REST_API_PORT",
        default_port=2027,
        runtime="venv-core",
        entrypoint_rel="modules/burp/launcher.py",
        endpoint_suffix="/v0.1/",
        ready_timeout=30.0,
    ),
    "burp_mcp": ServiceSpec(
        key="burp_mcp",
        name="Burp Suite Pro MCP",
        port_env="BURP_MCP_PORT",
        default_port=8897,
        runtime="venv-core",
        entrypoint_rel="modules/burp/burp_mcp.py",
        endpoint_suffix="/mcp",
    ),
    "waf_bridge": ServiceSpec(
        key="waf_bridge",
        name="WAF & Captcha Bridge",
        port_env="WAF_BRIDGE_PORT",
        default_port=8899,
        runtime="venv-waf",
        entrypoint_rel="modules/waf_captcha/bridge_api.py",
        endpoint_suffix="/health",
    ),
    "waf_mcp": ServiceSpec(
        key="waf_mcp",
        name="WAF & Captcha MCP",
        port_env="WAF_MCP_PORT",
        default_port=8898,
        runtime="venv-waf",
        entrypoint_rel="modules/waf_captcha/waf_mcp.py",
        endpoint_suffix="/mcp",
    ),
    "chrome_cdp": ServiceSpec(
        key="chrome_cdp",
        name="Chrome CDP Hot-Socket",
        port_env="CHROME_CDP_PORT",
        default_port=9222,
        runtime="venv-core",
        entrypoint_rel="modules/fast_cdp/browser_launcher.py",
        endpoint_suffix="/json/version",
        ready_timeout=15.0,
    ),
    "fast_cdp": ServiceSpec(
        key="fast_cdp",
        name="Fast-CDP MCP Server",
        port_env="FAST_CDP_PORT",
        default_port=3100,
        runtime="node",
        entrypoint_rel="modules/fast_cdp/mcp_server/dist/index.js",
        endpoint_suffix="/mcp",
        args=("--transport=http",),
    ),
    "barrier": ServiceSpec(
        key="barrier",
        name="Hex-Barrier DMZ Broker",
        port_env="BARRIER_PORT",
        default_port=8895,
        runtime="node",
        entrypoint_rel="modules/hex_barrier/dmz_broker/src/server.mjs",
        endpoint_suffix="/health",
    ),
    "tunnel": ServiceSpec(
        key="tunnel",
        name="Public Tunnel (Cloudflare/Ngrok)",
        port_env="NGROK_API_PORT",
        default_port=0,
        runtime="venv-core",
        entrypoint_rel="modules/hex_barrier/tunnels.py",
        endpoint_suffix="",
    ),
}

START_ORDER = [
    "server",
    "mcp",
    "oauth",
    "burp",
    "burp_mcp",
    "waf_bridge",
    "waf_mcp",
    "chrome_cdp",
    "fast_cdp",
    "barrier",
    "tunnel",
]


def check_tcp(host: str, port: int, timeout: float = 0.5) -> bool:
    if not port or port <= 0:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_port(host: str, port: int, timeout: float = 12.0, interval: float = 0.25) -> bool:
    if not port or port <= 0:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check_tcp(host, port, timeout=0.4):
            return True
        time.sleep(interval)
    return False


def is_pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 1:
        return False
    if HAS_PSUTIL:
        try:
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Check Linux /proc stat for zombie state
    stat_file = Path(f"/proc/{pid}/stat")
    if stat_file.is_file():
        try:
            content = stat_file.read_text(encoding="utf-8", errors="ignore")
            rparen = content.rfind(")")
            if rparen != -1:
                state = content[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except OSError:
            pass
    return True


def get_pid_metrics(pid: Optional[int]) -> Dict[str, Any]:
    if not pid or not is_pid_alive(pid):
        return {"rss_mb": 0.0, "uptime_sec": 0.0}
    if HAS_PSUTIL:
        try:
            p = psutil.Process(pid)
            rss = round(p.memory_info().rss / (1024 * 1024), 1)
            uptime = round(max(0.0, time.time() - p.create_time()), 1)
            return {"rss_mb": rss, "uptime_sec": uptime}
        except Exception:
            return {"rss_mb": 0.0, "uptime_sec": 0.0}
    # Stdlib Linux /proc fallback
    rss_mb = 0.0
    status_file = Path(f"/proc/{pid}/status")
    if status_file.is_file():
        try:
            for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    rss_mb = round(kb / 1024.0, 1)
                    break
        except Exception:
            pass
    return {"rss_mb": rss_mb, "uptime_sec": 0.0}


class ProcessController:
    """Manages lifecycle of FIXpraja services using process groups and PID registry."""

    def __init__(self, paths: Optional[FixprajaPaths] = None, config: Optional[FixprajaConfig] = None) -> None:
        self.paths: FixprajaPaths = paths or get_paths()
        self.config: FixprajaConfig = config or get_config(self.paths)
        self.paths.ensure_runtime_dirs()
        self.logger = get_logger("launcher", log_file=self.paths.launcher_log, paths=self.paths)

    def _service_port(self, spec: ServiceSpec) -> int:
        if spec.key == "tunnel":
            if self.config.get("TUNNEL_PROVIDER", "none").lower() == "ngrok":
                return self.config.get_int("NGROK_API_PORT", 4040)
            return 0
        if spec.port_env:
            return self.config.get_int(spec.port_env, spec.default_port)
        return spec.default_port

    def use_go_engine(self) -> bool:
        """Return True when FIXPRAJA_ENGINE=go, static bin/fixpraja-core exists, and profile is not 'full'."""
        eng = self.config.get("FIXPRAJA_ENGINE", "go").strip().lower()
        mcp_prof = self.config.get("MCP_TOOL_PROFILE", "lean").strip().lower()
        go_bin = self.paths.root / "bin" / "fixpraja-core"
        return eng == "go" and mcp_prof != "full" and go_bin.is_file() and os.access(go_bin, os.X_OK)

    def _registry_lock_path(self) -> Path:
        return self.paths.pids_dir / "registry.lock"

    def _load_registry(self) -> Dict[str, Any]:
        if not self.paths.pid_registry_file.is_file():
            return {}
        lf = None
        try:
            if fcntl is not None:
                self.paths.pids_dir.mkdir(parents=True, exist_ok=True)
                lf = self._registry_lock_path().open("a+")
                fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
            return json.loads(self.paths.pid_registry_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
        finally:
            if lf is not None:
                try:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                    lf.close()
                except Exception:
                    pass

    def _save_registry(self, data: Dict[str, Any]) -> None:
        self.paths.pids_dir.mkdir(parents=True, exist_ok=True)
        lf = None
        try:
            if fcntl is not None:
                lf = self._registry_lock_path().open("a+")
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            tmp = self.paths.pid_registry_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self.paths.pid_registry_file)
        finally:
            if lf is not None:
                try:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                    lf.close()
                except Exception:
                    pass

    def build_command(self, service: str) -> Tuple[Optional[List[str]], Path, Dict[str, str], Optional[str]]:
        if service not in SERVICE_SPECS:
            return None, self.paths.root, {}, f"Unknown service: {service}"

        spec = SERVICE_SPECS[service]
        go_mode = self.use_go_engine()
        if go_mode and service == "server":
            go_bin = self.paths.root / "bin" / "fixpraja-core"
            bind_h = self.config.bind_host
            web_p = self.config.get_int("HEXSTRIKE_SERVER_PORT", 8888)
            oauth_p = self.config.get_int("OAUTH_PROXY_PORT", 8890)
            mcp_p = self.config.get_int("HEXSTRIKE_MCP_PORT", 8889)
            worker_p = self.config.get_int("PY_WORKER_PORT", self.config.get_int("WAF_BRIDGE_PORT", 8899))
            env = os.environ.copy()
            env["FIXPRAJA_HOME"] = str(self.paths.root)
            cmd = [
                str(go_bin), "serve",
                "--bind", bind_h,
                "--web-port", str(web_p),
                "--oauth-port", str(oauth_p),
                "--mcp-port", str(mcp_p),
                "--worker-port", str(worker_p),
            ]
            return cmd, self.paths.root, env, None

        if go_mode and service == "waf_bridge":
            worker_py = self.paths.root / "modules" / "worker" / "py_worker.py"
            if worker_py.is_file():
                py = self.paths.venv_python("waf", fallback_system=True)
                bind_h = self.config.bind_host
                worker_p = self.config.get_int("PY_WORKER_PORT", self.config.get_int("WAF_BRIDGE_PORT", 8899))
                env = os.environ.copy()
                env["FIXPRAJA_HOME"] = str(self.paths.root)
                env["PYTHONPATH"] = str(self.paths.root) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
                env["PYTHONUNBUFFERED"] = "1"
                return [str(py), str(worker_py), "--host", bind_h, "--port", str(worker_p)], self.paths.root, env, None

        entry = self.paths.root / spec.entrypoint_rel
        if not entry.is_file():
            return None, self.paths.root, {}, f"Module entrypoint not found: {spec.entrypoint_rel}"

        env = os.environ.copy()
        env["FIXPRAJA_HOME"] = str(self.paths.root)
        env["PYTHONPATH"] = str(self.paths.root) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        bind_h = self.config.bind_host
        env["MCP_HTTP_HOST"] = bind_h
        env["MCP_HTTP_PORT"] = str(self.config.get_int("FAST_CDP_PORT", 3100))
        env["CDP_HOST"] = bind_h
        env["CDP_PORT"] = str(self.config.get_int("CHROME_CDP_PORT", 9222))
        env["PG_HOST"] = bind_h
        env["PG_PORT"] = str(self.config.get_int("FAST_CDP_PG_PORT", 5432))
        env["HEXSTRIKE_HOST"] = bind_h
        env["BARRIER_HOST"] = self.config.get("BARRIER_HOST", bind_h)

        if spec.runtime == "venv-core":
            py = self.paths.venv_python("core", fallback_system=True)
            cmd = [str(py), str(entry), *spec.args]
            return cmd, self.paths.root, env, None

        if spec.runtime == "venv-waf":
            py = self.paths.venv_python("waf", fallback_system=True)
            cmd = [str(py), str(entry), *spec.args]
            return cmd, self.paths.root, env, None

        if spec.runtime == "node":
            node_p = self.paths.bin_path("node", prefer_native=True)
            if not node_p:
                return None, entry.parent, env, "Native Linux Node.js runtime ('node') not found in PATH"
            if service == "barrier" and not self.config.get("BARRIER_INTERNAL_KEY", ""):
                import secrets as _sec
                new_bkey = _sec.token_hex(32)
                write_env_updates(self.paths.env_file, {"BARRIER_INTERNAL_KEY": new_bkey}, template_file=self.paths.env_example)
                self.config.reload()
                env["BARRIER_INTERNAL_KEY"] = new_bkey
            cmd = [str(node_p), str(entry), *spec.args]
            return cmd, entry.parent.parent if entry.parent.name in ("dist", "src") else entry.parent, env, None

        return None, self.paths.root, env, f"Unsupported runtime: {spec.runtime}"

    def start_service(self, service: str, wait: bool = True) -> Dict[str, Any]:
        if service not in SERVICE_SPECS:
            return {"ok": False, "service": service, "error": f"Unknown service '{service}'"}

        if service == "tunnel" and self.config.get("TUNNEL_PROVIDER", "none").lower() == "none":
            return {"ok": True, "service": service, "skipped": True, "reason": "TUNNEL_PROVIDER=none"}

        if self.use_go_engine() and service in ("mcp", "oauth"):
            srv_res = self.start_service("server", wait=wait)
            return {
                "ok": bool(srv_res.get("ok")),
                "service": service,
                "hosted_by": "server (fixpraja-core)",
                "pid": srv_res.get("pid"),
                "port": self._service_port(SERVICE_SPECS[service]),
            }

        spec = SERVICE_SPECS[service]
        port = self._service_port(spec)
        host = self.config.bind_host
        reg = self._load_registry()

        existing = reg.get(service, {})
        existing_pid = existing.get("pid")
        if existing_pid and is_pid_alive(existing_pid):
            return {"ok": True, "service": service, "already_running": True, "pid": existing_pid, "port": port}

        if port > 0 and check_tcp(host, port, timeout=0.35):
            return {
                "ok": False,
                "service": service,
                "port": port,
                "error": f"Port {host}:{port} is already in use by an external process",
            }

        if service == "fast_cdp" and self.config.get_bool("FAST_CDP_USE_DOCKER_PG", True):
            pg_port = self.config.get_int("FAST_CDP_PG_PORT", 5432)
            if not check_tcp(host, pg_port, timeout=0.35):
                try:
                    from modules.fast_cdp.state_store.pg_manager import ensure_postgres
                    ensure_postgres(paths=self.paths, config=self.config)
                except Exception as exc:
                    self.logger.warning("Fast-CDP Postgres pre-start skipped: %s", exc)

        cmd, cwd, env, err = self.build_command(service)
        if err or not cmd:
            return {"ok": False, "service": service, "error": err or "Failed to build command"}

        log_path = self.paths.service_log(service)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        log_fp = log_path.open("a", encoding="utf-8", errors="replace")
        log_fp.write(f"\n[{ts}] [SUPERVISOR] Starting {service}: {' '.join(cmd)}\n")
        log_fp.flush()

        popen_kwargs: Dict[str, Any] = {
            "cwd": str(cwd),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": log_fp,
            "stderr": subprocess.STDOUT,
            "close_fds": True,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = 0x08000000 | 0x00000008

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as exc:
            log_fp.close()
            return {"ok": False, "service": service, "error": str(exc)}
        finally:
            log_fp.close()

        pgid = proc.pid
        if os.name == "posix":
            try:
                pgid = os.getpgid(proc.pid)
            except OSError:
                pgid = proc.pid

        reg[service] = {
            "pid": proc.pid,
            "pgid": pgid,
            "port": port,
            "started_at": time.time(),
            "cmd": " ".join(cmd),
        }
        self._save_registry(reg)
        self.logger.info("Started service=%s pid=%s pgid=%s port=%s", service, proc.pid, pgid, port)

        ready = True
        if wait and port > 0:
            ready = wait_for_port(host, port, timeout=spec.ready_timeout)
            if not ready and not is_pid_alive(proc.pid):
                return {
                    "ok": False,
                    "service": service,
                    "pid": proc.pid,
                    "port": port,
                    "error": f"Process exited before opening port {port}. Check {log_path}",
                }

        return {"ok": True, "service": service, "pid": proc.pid, "port": port, "ready": ready}

    def stop_service(self, service: str, timeout: float = 6.0) -> Dict[str, Any]:
        if service not in SERVICE_SPECS:
            return {"ok": False, "service": service, "error": f"Unknown service '{service}'"}

        reg = self._load_registry()
        entry = reg.get(service)
        if not entry:
            return {"ok": True, "service": service, "was_running": False}

        pid = entry.get("pid")
        pgid = entry.get("pgid") or pid
        was_running = is_pid_alive(pid)

        if was_running:
            self._terminate_tree(pid, pgid, timeout=timeout)
            self.logger.info("Stopped service=%s pid=%s", service, pid)

        reg.pop(service, None)
        self._save_registry(reg)
        return {"ok": True, "service": service, "was_running": was_running, "pid": pid}

    def _terminate_tree(self, pid: int, pgid: Optional[int], timeout: float = 6.0) -> None:
        if os.name == "posix" and pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                return
            except PermissionError:
                pass
        elif HAS_PSUTIL:
            try:
                parent = psutil.Process(pid)
                for child in parent.children(recursive=True):
                    child.terminate()
                parent.terminate()
            except Exception:
                return
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not is_pid_alive(pid):
                return
            time.sleep(0.2)

        # Escalate to SIGKILL
        if os.name == "posix" and pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        elif HAS_PSUTIL:
            try:
                parent = psutil.Process(pid)
                for child in parent.children(recursive=True):
                    child.kill()
                parent.kill()
            except Exception:
                pass
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def restart_service(self, service: str) -> Dict[str, Any]:
        self.stop_service(service)
        time.sleep(0.3)
        return self.start_service(service)

    def start_profile(self, profile_name: Optional[str] = None) -> Dict[str, Any]:
        profile = self.config.load_profile(profile_name)
        requested = profile.get("services", [])
        ordered = [s for s in START_ORDER if s in requested] + [s for s in requested if s not in START_ORDER]

        if self.paths.shutdown_flag.exists():
            try:
                self.paths.shutdown_flag.unlink()
            except OSError:
                pass

        go_mode = self.use_go_engine()
        results: Dict[str, Any] = {}
        for svc in ordered:
            if go_mode and svc in ("burp_mcp", "waf_mcp"):
                results[svc] = {"ok": True, "service": svc, "skipped": True, "reason": "Consolidated into fixpraja-core (Go lean mode)"}
                continue
            results[svc] = self.start_service(svc, wait=True)
        return {"profile": profile.get("name"), "engine": "go" if go_mode else "python", "results": results}

    def stop_all(self) -> Dict[str, Any]:
        self.paths.shutdown_flag.write_text("1\n", encoding="utf-8")
        reg = self._load_registry()
        targets = [s for s in reversed(START_ORDER) if s in reg] + [s for s in reg if s not in START_ORDER]
        results: Dict[str, Any] = {}
        for svc in targets:
            results[svc] = self.stop_service(svc)
        try:
            self.paths.shutdown_flag.unlink(missing_ok=True)
        except OSError:
            pass
        return {"stopped": results}

    def status_all(self) -> Dict[str, Dict[str, Any]]:
        reg = self._load_registry()
        host = self.config.bind_host
        stale_keys: List[str] = []
        out: Dict[str, Dict[str, Any]] = {}

        go_mode = self.use_go_engine()
        srv_entry = reg.get("server", {})
        srv_pid = srv_entry.get("pid")
        srv_alive = is_pid_alive(srv_pid) if srv_pid else False

        for key in START_ORDER:
            spec = SERVICE_SPECS[key]
            port = self._service_port(spec)
            entry = reg.get(key, {})
            pid = entry.get("pid")
            pid_alive = is_pid_alive(pid) if pid else False
            if pid and not pid_alive:
                stale_keys.append(key)
            tcp_open = check_tcp(host, port, timeout=0.3) if port > 0 else False

            hosted_in_go = go_mode and key in ("mcp", "oauth") and srv_alive and tcp_open
            if hosted_in_go:
                pid_alive = True
                pid = srv_pid

            running = pid_alive or tcp_open
            metrics = (
                {"rss_mb": 0.0, "uptime_sec": get_pid_metrics(pid)["uptime_sec"]}
                if hosted_in_go
                else (get_pid_metrics(pid) if pid_alive else {"rss_mb": 0.0, "uptime_sec": 0.0})
            )
            if go_mode and key in ("server", "mcp", "oauth"):
                entry_exists = (self.paths.root / "bin" / "fixpraja-core").is_file()
            elif go_mode and key == "waf_bridge":
                entry_exists = (self.paths.root / "modules" / "worker" / "py_worker.py").is_file()
            else:
                entry_exists = (self.paths.root / spec.entrypoint_rel).is_file()
            endpoint = f"http://{host}:{port}{spec.endpoint_suffix}" if port > 0 else ""

            disp_name = spec.name
            if go_mode:
                if key == "server":
                    disp_name = "FIXpraja Go Core (Web :8888 + MCP :8889/:8890)"
                elif key in ("mcp", "oauth"):
                    disp_name = f"{spec.name} (embedded in Go Core)"
                elif key == "waf_bridge":
                    disp_name = "Unified Python Worker (py_exec + WAF)"
            out[key] = {
                "key": key,
                "name": disp_name,
                "port": port,
                "running": running,
                "managed_alive": pid_alive,
                "hosted_in_go": hosted_in_go,
                "tcp_open": tcp_open,
                "pid": pid if pid_alive else None,
                "rss_mb": metrics["rss_mb"],
                "uptime_sec": metrics["uptime_sec"],
                "entrypoint_ready": entry_exists,
                "endpoint": endpoint,
            }

        if stale_keys:
            for k in stale_keys:
                reg.pop(k, None)
            self._save_registry(reg)

        return out
