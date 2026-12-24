from __future__ import annotations

from pathlib import Path

from tools.apply_v052_build_config import patch_buildozer, project_version
from noxis_version import VERSION

ROOT = Path(__file__).resolve().parents[1]


def test_project_version_is_authoritative_v0611():
    assert project_version(ROOT) == VERSION


def test_build_patcher_preserves_current_release_version(tmp_path):
    source = (ROOT / "buildozer.spec").read_text(encoding="utf-8")
    spec = tmp_path / "buildozer.spec"
    spec.write_text(source.replace("version = " + VERSION, "version = 0.6.10", 1), encoding="utf-8")

    changed = patch_buildozer(spec, version=VERSION)
    patched = spec.read_text(encoding="utf-8")

    assert changed is True
    assert "version = " + VERSION in patched
    assert "version = 0.6.10" not in patched


def test_build_patcher_is_idempotent_for_current_release(tmp_path):
    spec = tmp_path / "buildozer.spec"
    spec.write_text((ROOT / "buildozer.spec").read_text(encoding="utf-8"), encoding="utf-8")

    assert patch_buildozer(spec, version=VERSION) is False
    assert patch_buildozer(spec, version=VERSION) is False
