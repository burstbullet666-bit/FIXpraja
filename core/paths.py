"""Dynamic cross-OS path resolver for FIXpraja (zero hardcoded paths)."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Dict, Optional


def resolve_home() -> Path:
    """Resolve FIXPRAJA_HOME from environment or repository root."""
    env_home = os.environ.get("FIXPRAJA_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path(__file__).resolve().parent.parent


class FixprajaPaths:
    """Centralized directory and file path registry."""

    def __init__(self, root: Optional[Path] = None) -> None:
        self.root: Path = (root or resolve_home()).resolve()

        # Static repository directories
        self.core_dir: Path = self.root / "core"
        self.modules_dir: Path = self.root / "modules"
        self.installers_dir: Path = self.root / "installers"
        self.config_dir: Path = self.root / "config"
        self.profiles_dir: Path = self.config_dir / "profiles"
        self.requirements_dir: Path = self.root / "requirements"

        # Config files
        self.env_file: Path = self.config_dir / "fixpraja.env"
        self.env_example: Path = self.config_dir / "fixpraja.env.example"

        # Runtime & downloaded data (gitignored)
        self.data_dir: Path = self.root / "data"
        self.api_key_file: Path = self.data_dir / "api_key.txt"
        self.burp_dir: Path = self.data_dir / "burp"
        self.chrome_profile_dir: Path = self.data_dir / "chrome-profile"
        self.captures_dir: Path = self.data_dir / "captures"
        self.waf_results_dir: Path = self.data_dir / "waf_results"
        self.extensions_dir: Path = self.data_dir / "extensions"
        self.models_dir: Path = self.data_dir / "models"
        self.bin_dir: Path = self.data_dir / "bin"
        self.state_dir: Path = self.data_dir / "state"
        self.checkpoints_file: Path = self.state_dir / "install_checkpoints.json"

        # Logs & process runtime (gitignored)
        self.logs_dir: Path = self.root / "logs"
        self.service_logs_dir: Path = self.logs_dir / "services"
        self.launcher_log: Path = self.logs_dir / "launcher.log"
        self.audit_log: Path = self.logs_dir / "audit_commands.jsonl"

        self.runtime_dir: Path = self.root / "runtime"
        self.pids_dir: Path = self.runtime_dir / "pids"
        self.pid_registry_file: Path = self.pids_dir / "registry.json"
        self.shutdown_flag: Path = self.runtime_dir / "shutdown.flag"

        # Isolated virtual environments (gitignored)
        self.venv_core_dir: Path = self.root / ".venv-core"
        self.venv_waf_dir: Path = self.root / ".venv-waf"

    def ensure_runtime_dirs(self) -> None:
        """Create all runtime, data, and log directories if missing."""
        dirs = [
            self.data_dir,
            self.burp_dir,
            self.chrome_profile_dir,
            self.captures_dir,
            self.waf_results_dir,
            self.extensions_dir,
            self.models_dir,
            self.bin_dir,
            self.state_dir,
            self.logs_dir,
            self.service_logs_dir,
            self.runtime_dir,
            self.pids_dir,
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)

    def venv_python(self, env_name: str = "core", fallback_system: bool = True) -> Optional[Path]:
        """Return Python executable inside .venv-core or .venv-waf."""
        venv_dir = self.venv_core_dir if env_name == "core" else self.venv_waf_dir
        candidates = [
            venv_dir / "bin" / "python",
            venv_dir / "bin" / "python3",
            venv_dir / "Scripts" / "python.exe",
        ]
        for cand in candidates:
            if cand.is_file():
                return cand
        if fallback_system:
            return Path(sys.executable)
        return None

    @staticmethod
    def native_linux_path() -> str:
        """Return PATH excluding slow WSL /mnt/* Windows interop mounts."""
        raw = os.environ.get("PATH", "")
        parts = [p for p in raw.split(os.pathsep) if p and not p.startswith("/mnt/")]
        return os.pathsep.join(parts)

    def bin_path(self, binary_name: str, prefer_native: bool = True) -> Optional[Path]:
        """Find binary inside data/bin first, then native Linux PATH."""
        local = self.bin_dir / binary_name
        if local.is_file() and os.access(local, os.X_OK):
            return local
        search_path = self.native_linux_path() if (prefer_native and os.name == "posix") else None
        found = shutil.which(binary_name, path=search_path) if search_path else shutil.which(binary_name)
        return Path(found) if found else None

    def module_path(self, *parts: str) -> Path:
        return self.modules_dir.joinpath(*parts)

    def service_log(self, service_name: str) -> Path:
        return self.service_logs_dir / f"{service_name}.log"

    def to_dict(self) -> Dict[str, str]:
        return {
            "root": str(self.root),
            "config_dir": str(self.config_dir),
            "env_file": str(self.env_file),
            "data_dir": str(self.data_dir),
            "burp_dir": str(self.burp_dir),
            "logs_dir": str(self.logs_dir),
            "runtime_dir": str(self.runtime_dir),
            "venv_core": str(self.venv_core_dir),
            "venv_waf": str(self.venv_waf_dir),
        }


_DEFAULT_PATHS: Optional[FixprajaPaths] = None


def get_paths(root: Optional[Path] = None) -> FixprajaPaths:
    global _DEFAULT_PATHS
    if root is not None:
        return FixprajaPaths(root=root)
    if _DEFAULT_PATHS is None:
        _DEFAULT_PATHS = FixprajaPaths()
    return _DEFAULT_PATHS
