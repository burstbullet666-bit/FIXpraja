import json
import os
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

import av
import numpy as np
from faster_whisper import WhisperModel

import sys as _fp_sys
from pathlib import Path as _fp_Path

_FP_ROOT = _fp_Path(__file__).resolve().parent.parent.parent
if str(_FP_ROOT) not in _fp_sys.path:
    _fp_sys.path.insert(0, str(_FP_ROOT))

from core.config import get_config as _fp_get_config
from core.paths import get_paths as _fp_get_paths

_FP_PATHS = _fp_get_paths()
_FP_PATHS.ensure_runtime_dirs()
_FP_CFG = _fp_get_config(_FP_PATHS)

MODEL_DIR = _FP_PATHS.models_dir / "whisper"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

_MODEL = None
_MODEL_LOCK = threading.Lock()


def get_model():
    global _MODEL
    if _MODEL is None:
        with _MODEL_LOCK:
            if _MODEL is None:
                _MODEL = WhisperModel(
                    "tiny.en",
                    device="cpu",
                    compute_type="int8",
                    download_root=str(MODEL_DIR),
                )
    return _MODEL


def _decode_audio_16k_mono(path: str, sr: int = 16000) -> np.ndarray:
    """Decode any audio file (wav/mp3/ogg/m4a) via PyAV 19+ into float32 16kHz mono ndarray (bypasses faster-whisper metadata_errors bug)."""
    resampler = av.AudioResampler(format="fltp", layout="mono", rate=sr)
    chunks: list[np.ndarray] = []
    with av.open(path) as container:
        for frame in container.decode(audio=0):
            for out_frame in resampler.resample(frame):
                chunks.append(out_frame.to_ndarray().reshape(-1))
        for out_frame in resampler.resample(None):
            chunks.append(out_frame.to_ndarray().reshape(-1))
    if not chunks:
        return np.zeros(0, dtype=np.float32)
    return np.concatenate(chunks).astype(np.float32)


def transcribe_source(source: str) -> dict:
    model = get_model()
    tmp_file = None
    try:
        if source.startswith("http://") or source.startswith("https://"):
            fd, tmp_path = tempfile.mkstemp(suffix=".mp3")
            os.close(fd)
            tmp_file = Path(tmp_path)
            req = urllib.request.Request(source, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp, open(tmp_file, "wb") as out:
                out.write(resp.read())
            audio_path = str(tmp_file)
        else:
            audio_path = source

        audio_np = _decode_audio_16k_mono(audio_path, sr=16000)
        if audio_np.size == 0:
            return {"ok": False, "error": "Decoded audio is empty"}

        segments, info = model.transcribe(audio_np, beam_size=5, vad_filter=True)
        text = " ".join(seg.text.strip() for seg in segments).strip()
        return {
            "ok": True,
            "text": text,
            "language": info.language,
            "duration": round(info.duration, 2),
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        if tmp_file and tmp_file.exists():
            try:
                tmp_file.unlink()
            except Exception:
                pass


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: audio_whisper_helper.py <path_or_url>"}))
        sys.exit(1)
    print(json.dumps(transcribe_source(sys.argv[1]), ensure_ascii=False))
