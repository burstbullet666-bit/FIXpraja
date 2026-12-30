"""Single startup license gatekeeper hook for FIXpraja."""

from __future__ import annotations

from typing import Dict, Optional

from core.config import FixprajaConfig, get_config
from modules.license.key_validator import validate_license_key
from modules.license.machine_binding import get_machine_fingerprint


def verify_license(config: Optional[FixprajaConfig] = None) -> Dict[str, object]:
    """Startup hook invoked by fixpraja.py before running operational commands.

    During Stage 1 (All-Linux Portable development), FIXPRAJA_LICENSE_MODE defaults
    to 'disabled' so all modules can be built and tested cleanly.
    """
    cfg = config or get_config()
    mode = cfg.get("FIXPRAJA_LICENSE_MODE", "disabled").strip().lower()
    machine_id = get_machine_fingerprint()

    if mode in ("disabled", "off", "dev", ""):
        return {"allowed": True, "mode": "disabled", "machine_id": machine_id}

    key = cfg.get("FIXPRAJA_LICENSE_KEY", "")
    res = validate_license_key(key, machine_id)
    return {
        "allowed": bool(res.get("valid")),
        "mode": mode,
        "machine_id": machine_id,
        "detail": res,
    }
