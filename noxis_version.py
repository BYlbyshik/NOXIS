from __future__ import annotations
import platform
import json
from pathlib import Path
import sys
import os
VERSION = "0.11.5"
BUILD_ID = "20261224.1"
def build_info():
    android = bool(os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_PRIVATE")) or hasattr(sys, "getandroidapilevel")
    try:
        digest = json.loads((Path(__file__).resolve().parent / "noxis_build_manifest.json").read_text(encoding="utf-8"))["source_sha256"]
    except (OSError, ValueError, KeyError):
        digest = "development"
    return {"source_sha256": digest, "version": VERSION, "build": BUILD_ID, "platform": "Android" if android else platform.system(), "architecture": platform.machine(), "python": platform.python_version(), "packaged": bool(getattr(sys, "frozen", False)) or android}
