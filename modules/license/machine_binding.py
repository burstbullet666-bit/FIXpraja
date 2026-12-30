"""Hardware/machine fingerprint placeholder for Stage 3 Private License."""

from __future__ import annotations

import hashlib
import platform
from pathlib import Path


def get_machine_fingerprint() -> str:
    """Generate a stable non-invasive Linux machine fingerprint."""
    parts = [platform.system(), platform.machine()]
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        if candidate.is_file():
            mid = candidate.read_text(encoding="utf-8", errors="ignore").strip()
            if mid:
                parts.append(mid)
                break
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]
