"""
Hot-Socket Stealth Sidecar: Camoufox Persistent WebSocket Server (Hardened 2026 Config)
Menjalankan Camoufox sekali di port 9333 agar MCP server Node.js bisa attach cepat via firefox.connect().
Dilengkapi:
- os="windows" (konsisten dengan GPU & font host Windows)
- humanize=True (C++ HumanCursor trajectories)
- disable_coop=True (izinkan interaksi lintas iframe seperti Turnstile)
- window=(1366, 768) (resolusi desktop wajar, hindari 800x600)
"""
import os
import sys
from camoufox.server import launch_server


def main() -> None:
    port = int(os.getenv("CAMOUFOX_PORT", "9333"))
    ws_path = os.getenv("CAMOUFOX_WS_PATH", "camoufox")
    headless = os.getenv("CAMOUFOX_HEADLESS", "false").lower() == "true"
    use_geoip = os.getenv("CAMOUFOX_GEOIP", "true").lower() == "true"

    sys.stderr.write(
        f"[CAMOUFOX] Starting Hardened Stealth Server on ws://[::1]:{port}/{ws_path} "
        f"(headless={headless}, humanize=True, os=windows, disable_coop=True, geoip={use_geoip})\n"
    )
    sys.stderr.flush()

    kwargs = dict(
        port=port,
        ws_path=ws_path,
        headless=headless,
        os="windows",
        humanize=True,
        disable_coop=True,
        window=(1366, 768),
        locale="en-US",
    )
    if use_geoip:
        kwargs["geoip"] = True

    launch_server(**kwargs)


if __name__ == "__main__":
    main()
