"""Unified .env, profile, and secret configuration loader for FIXpraja."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.paths import FixprajaPaths, get_paths

SECRET_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD")


def parse_env_file(path: Path) -> Dict[str, str]:
    """Parse KEY=VALUE lines from an env file without external dependencies."""
    values: Dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        raw_text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return values
    for raw in raw_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def write_env_updates(env_file: Path, updates: Dict[str, str], template_file: Optional[Path] = None) -> None:
    """Update or append keys in config/fixpraja.env while preserving comments."""
    env_file.parent.mkdir(parents=True, exist_ok=True)
    if env_file.is_file():
        lines = env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    elif template_file and template_file.is_file():
        lines = template_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    else:
        lines = []

    remaining = dict(updates)
    out_lines: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in remaining:
                val = remaining.pop(k)
                out_lines.append(f"{k}={val}")
                continue
        out_lines.append(line)

    if remaining:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        for k, val in remaining.items():
            out_lines.append(f"{k}={val}")

    tmp = env_file.with_suffix(".env.tmp")
    tmp.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, env_file)


def mask_secret(value: str) -> str:
    """Return masked representation of a secret value."""
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}****{value[-4:]}"


class FixprajaConfig:
    """Single source of truth for FIXpraja runtime configuration."""

    def __init__(self, paths: Optional[FixprajaPaths] = None) -> None:
        self.paths: FixprajaPaths = paths or get_paths()
        self._values: Dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        merged: Dict[str, str] = {}
        merged.update(parse_env_file(self.paths.env_example))
        merged.update(parse_env_file(self.paths.env_file))
        for k in list(merged.keys()):
            if k in os.environ and os.environ[k] != "":
                merged[k] = os.environ[k]
        # Also pick up numbered failover keys from fixpraja.env or os.environ
        for k, v in os.environ.items():
            if k.startswith(("FIXPRAJA_", "HEXSTRIKE_", "BURP_", "WAF_", "FAST_CDP_", "CHROME_", "BARRIER_", "CF_", "NGROK_", "ZENROWS_", "SCRAPFLY_", "SCRAPERAPI_", "CRAWLBASE_", "BRIGHTDATA_")):
                merged[k] = v
        self._values = merged

    def get(self, key: str, default: str = "") -> str:
        val = self._values.get(key)
        return default if val is None or val == "" else val

    def get_int(self, key: str, default: int) -> int:
        raw = self.get(key, "")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    def get_bool(self, key: str, default: bool = False) -> bool:
        raw = self.get(key, "").strip().lower()
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
        return default

    def get_list(self, key: str, default: Optional[List[str]] = None) -> List[str]:
        raw = self.get(key, "")
        if not raw:
            return list(default or [])
        return [item.strip() for item in raw.split(",") if item.strip()]

    def get_provider_keys(self, base_key: str) -> List[str]:
        """Collect multi-key failover pool from comma list and _1, _2... suffixes."""
        keys: List[str] = []
        primary = self.get(base_key, "")
        if primary:
            keys.extend([k.strip() for k in primary.split(",") if k.strip()])
        idx = 1
        while True:
            val = self._values.get(f"{base_key}_{idx}", "").strip()
            if not val:
                break
            if val not in keys:
                keys.append(val)
            idx += 1
        return keys

    @property
    def bind_host(self) -> str:
        return self.get("FIXPRAJA_BIND_HOST", "127.0.0.1")

    @property
    def profile_name(self) -> str:
        return self.get("FIXPRAJA_PROFILE", "core")

    def is_headless(self) -> bool:
        mode = self.get("FIXPRAJA_HEADLESS", "auto").strip().lower()
        if mode in ("true", "1", "yes"):
            return True
        if mode in ("false", "0", "no"):
            return False
        return not bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

    def get_api_key(self, auto_create: bool = True) -> str:
        """Return internal HexStrike X-API-Key, auto-generating if missing."""
        env_key = os.environ.get("HEXSTRIKE_API_KEY", "").strip()
        if env_key:
            return env_key

        rel_path = self.get("HEXSTRIKE_API_KEY_FILE", "data/api_key.txt")
        key_path = Path(rel_path)
        if not key_path.is_absolute():
            key_path = self.paths.root / key_path

        if key_path.is_file():
            existing = key_path.read_text(encoding="utf-8", errors="ignore").strip()
            if existing:
                return existing

        if not auto_create:
            return ""

        key_path.parent.mkdir(parents=True, exist_ok=True)
        new_key = secrets.token_hex(32)
        key_path.write_text(new_key + "\n", encoding="utf-8")
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return new_key

    def list_profiles(self) -> Dict[str, Dict[str, Any]]:
        profiles: Dict[str, Dict[str, Any]] = {}
        if not self.paths.profiles_dir.is_dir():
            return profiles
        for pfile in sorted(self.paths.profiles_dir.glob("*.json")):
            try:
                data = json.loads(pfile.read_text(encoding="utf-8"))
                name = str(data.get("name") or pfile.stem)
                profiles[name] = data
            except Exception:
                continue
        return profiles

    def load_profile(self, name: Optional[str] = None) -> Dict[str, Any]:
        target = name or self.profile_name
        profiles = self.list_profiles()
        if target not in profiles:
            raise KeyError(f"Unknown profile '{target}'. Available: {', '.join(sorted(profiles.keys()))}")
        return profiles[target]

    def masked_summary(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, v in sorted(self._values.items()):
            upper = k.upper()
            if any(m in upper for m in SECRET_MARKERS) and not upper.endswith("_FILE") and not upper.endswith("_NAME"):
                out[k] = mask_secret(v) if v else "<unset>"
            else:
                out[k] = v
        return out


_DEFAULT_CONFIG: Optional[FixprajaConfig] = None


def get_config(paths: Optional[FixprajaPaths] = None) -> FixprajaConfig:
    global _DEFAULT_CONFIG
    if paths is not None:
        return FixprajaConfig(paths=paths)
    if _DEFAULT_CONFIG is None:
        _DEFAULT_CONFIG = FixprajaConfig()
    return _DEFAULT_CONFIG
