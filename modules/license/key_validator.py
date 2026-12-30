"""Cryptographic license key validator placeholder for Stage 3."""

from __future__ import annotations

from typing import Dict


def validate_license_key(license_key: str, machine_id: str) -> Dict[str, object]:
    """Stub validator. Full Ed25519 / private-server validation will be wired in Stage 3."""
    return {
        "valid": True,
        "mode": "stage1-dev-bypass",
        "machine_id": machine_id,
        "key_present": bool(license_key),
    }
