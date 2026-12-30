#!/usr/bin/env bash
# FIXpraja Clean Linux Evidence Screenshot Utility (Module 7.3)
# Supports Wayland (grim), X11 (maim / scrot / ImageMagick import), and headless log capture fallback.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXPRAJA_HOME="${FIXPRAJA_HOME:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
OUT_DIR="${FIXPRAJA_SHOT_DIR:-$FIXPRAJA_HOME/data/captures/evidence}"
mkdir -p "$OUT_DIR"

NAME="${1:-evidence_$(date +%Y%m%d_%H%M%S).png}"
shift || true
CMD_STR="${*:-}"
OUT_PATH="$OUT_DIR/$NAME"

if [ -n "$CMD_STR" ]; then
  echo "$ $CMD_STR"
  bash -lc "$CMD_STR" 2>&1 | tee "${OUT_PATH%.png}.log" || true
  sleep 0.3
fi

if [ -n "${WAYLAND_DISPLAY:-}" ] && command -v grim >/dev/null 2>&1; then
  grim "$OUT_PATH"
  echo "[OK] Wayland screenshot saved: $OUT_PATH"
  exit 0
fi

if [ -n "${DISPLAY:-}" ]; then
  if command -v maim >/dev/null 2>&1; then
    WIN_ID="$(xdotool getactivewindow 2>/dev/null || true)"
    if [ -n "$WIN_ID" ]; then
      maim -i "$WIN_ID" "$OUT_PATH"
    else
      maim "$OUT_PATH"
    fi
    echo "[OK] X11 screenshot (maim) saved: $OUT_PATH"
    exit 0
  elif command -v scrot >/dev/null 2>&1; then
    scrot -u "$OUT_PATH" || scrot "$OUT_PATH"
    echo "[OK] X11 screenshot (scrot) saved: $OUT_PATH"
    exit 0
  elif command -v import >/dev/null 2>&1; then
    import -window root "$OUT_PATH"
    echo "[OK] X11 screenshot (import) saved: $OUT_PATH"
    exit 0
  fi
fi

LOG_SRC="${OUT_PATH%.png}.log"
if [ -f "$LOG_SRC" ]; then
  PY="$FIXPRAJA_HOME/.venv-waf/bin/python"
  [ -x "$PY" ] || PY="$FIXPRAJA_HOME/.venv-core/bin/python"
  [ -x "$PY" ] || PY="python3"
  "$PY" - "$LOG_SRC" "$OUT_PATH" << 'PY' || true
import sys
try:
    from PIL import Image, ImageDraw
except Exception:
    sys.exit(0)
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
lines = text.splitlines()[:120] or ["(empty output)"]
w = min(1400, max(720, max(len(l) for l in lines) * 8 + 40))
h = max(240, len(lines) * 16 + 40)
img = Image.new("RGB", (w, h), (18, 18, 22))
draw = ImageDraw.Draw(img)
y = 20
for line in lines:
    draw.text((20, y), line[:170], fill=(225, 232, 240))
    y += 16
img.save(sys.argv[2], "PNG")
print(f"[OK] Headless terminal PNG rendered: {sys.argv[2]}")
PY
fi
