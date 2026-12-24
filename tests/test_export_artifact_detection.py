from pathlib import Path

from export_runner import _export_root_snapshot, _new_export_artifacts
from tgexport_core import export_api
from tgexport_core.models import ExportRequest


def test_export_artifact_detection_rejects_empty_crash_remnants(tmp_path: Path) -> None:
    before = _export_root_snapshot(tmp_path)
    (tmp_path / "tg_manager.db").write_bytes(b"sqlite")
    (tmp_path / "broken export" / "media").mkdir(parents=True)

    assert _new_export_artifacts(tmp_path, before) == []


def test_export_artifact_detection_accepts_real_html_export(tmp_path: Path) -> None:
    before = _export_root_snapshot(tmp_path)
    export_dir = tmp_path / "me - target"
    export_dir.mkdir()
    (export_dir / "index.html").write_text("<html>ok</html>", encoding="utf-8")

    artifacts = _new_export_artifacts(tmp_path, before)
    assert artifacts == [export_dir.resolve()]


def test_export_api_propagates_output_paths(monkeypatch, tmp_path: Path) -> None:
    out = tmp_path / "export.txt"
    out.write_text("ok", encoding="utf-8")

    import legacy_backend.tgexport_legacy_adapter as adapter

    monkeypatch.setattr(
        adapter,
        "run_legacy_export",
        lambda *args, **kwargs: {"output_paths": [str(out)], "export_root": str(tmp_path), "warnings": []},
    )
    result = export_api.run_export(ExportRequest(session="demo", target="@target"))

    assert result.ok is True
    assert result.output_path == str(out)
    assert result.details["output_paths"] == [str(out)]


def test_export_api_rejects_success_without_artifact(monkeypatch) -> None:
    import legacy_backend.tgexport_legacy_adapter as adapter

    monkeypatch.setattr(adapter, "run_legacy_export", lambda *args, **kwargs: {"output_paths": []})
    result = export_api.run_export(ExportRequest(session="demo", target="@target"))

    assert result.ok is False
    assert "без выходного файла" in result.error


def test_run_export_async_turns_early_backend_return_into_error(monkeypatch, tmp_path: Path) -> None:
    import asyncio
    from types import SimpleNamespace
    import export_runner

    fake = SimpleNamespace()

    async def main_async():
        fake.tqdm_write("Сессия 'demo' не авторизована.")
        return None

    fake.main_async = main_async
    monkeypatch.setattr(export_runner, "_import_backend_module", lambda _root: fake)
    monkeypatch.setattr(export_runner, "resolve_storage_export_root", lambda _cfg, create=True: tmp_path)

    try:
        asyncio.run(export_runner._run_export_async(export_runner.ExportPlan(session_name="demo", manual_target="@target"), tmp_path))
    except RuntimeError as exc:
        assert "без созданного результата" in str(exc)
        assert "не авторизована" in str(exc)
    else:
        raise AssertionError("early backend return must not be reported as success")


def test_run_export_async_reports_created_artifact(monkeypatch, tmp_path: Path) -> None:
    import asyncio
    from types import SimpleNamespace
    import export_runner

    fake = SimpleNamespace()

    async def main_async():
        out = Path(fake.EXPORT_ROOT) / "me - target"
        out.mkdir(parents=True)
        (out / "index.html").write_text("<html>ok</html>", encoding="utf-8")
        fake.tqdm_write("Экспорт завершён для всех выбранных целей.")
        return None

    fake.main_async = main_async
    monkeypatch.setattr(export_runner, "_import_backend_module", lambda _root: fake)
    monkeypatch.setattr(export_runner, "resolve_storage_export_root", lambda _cfg, create=True: tmp_path)

    result = asyncio.run(export_runner._run_export_async(export_runner.ExportPlan(session_name="demo", manual_target="@target"), tmp_path))
    assert result["output_paths"] == [str((tmp_path / "me - target").resolve())]
