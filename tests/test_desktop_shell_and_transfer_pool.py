from __future__ import annotations

import asyncio
from pathlib import Path

from tgexport_core.transfer_pool import TelegramTransferPool


def test_windows_desktop_shell_prefers_chromium_app_mode() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "noxis_webview_entry.py").read_text(encoding="utf-8")
    assert "--app={url}" in source
    assert "chromium_app_profile" in source
    assert 'if os.name == "nt" and not embedded:' in source
    assert '--embedded' in source
    # pywebview must not be imported at module scope where pythonnet/WinForms
    # would be initialized for every frozen launch. Imports inside legacy bridge
    # methods are allowed because they execute only in --embedded mode.
    top_level_imports = [line for line in source.splitlines() if line.startswith("import ") or line.startswith("from ")]
    assert all("webview" not in line for line in top_level_imports)


def test_frontend_has_periodic_lifecycle_heartbeat_and_native_folder_fallback() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert "lifecycleHeartbeatTimer" in source
    assert "/api/noxis/desktop/pick-folder" in source


def test_transfer_pool_uses_independent_clients_per_stripe(tmp_path: Path) -> None:
    payload = bytes((i * 31 + 7) % 256 for i in range(1024 * 1024 + 19))
    request_size = 512 * 1024
    seen_client_ids: set[int] = set()

    class Client:
        def __init__(self, ident: int) -> None:
            self.ident = ident

        def iter_download(self, _msg, *, offset, stride, chunk_size, request_size: int, file_size):
            assert chunk_size == request_size
            assert file_size == len(payload)
            seen_client_ids.add(self.ident)

            async def gen():
                pos = int(offset)
                while pos < len(payload):
                    yield payload[pos:min(pos + request_size, len(payload))]
                    pos += int(stride)

            return gen()

    async def run() -> None:
        pool = TelegramTransferPool(object(), max_connections=3)
        pool._clients = [Client(1), Client(2), Client(3)]
        for idx in range(3):
            pool._available.put_nowait(idx)
        out = tmp_path / "parallel.part"
        await pool.download_striped(
            object(), out, file_size=len(payload), streams=3,
            progress_callback=lambda _cur, _total: None,
            request_size=request_size,
        )
        assert out.read_bytes() == payload

    asyncio.run(run())
    assert seen_client_ids == {1, 2, 3}


def test_windows_production_build_excludes_embedded_managed_stack() -> None:
    root = Path(__file__).resolve().parents[1]
    req_lines = [
        line.strip().lower()
        for line in (root / "build" / "windows" / "requirements-build.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert not any(line.startswith("pywebview") for line in req_lines)
    assert not any(line.startswith("pythonnet") for line in req_lines)
    spec = (root / "build" / "windows" / "Noxis_Windows.spec").read_text(encoding="utf-8")
    assert '"webview.platforms.winforms"' not in spec
    assert '"webview.platforms.edgechromium"' not in spec
    for required_exclude in ('"webview"', '"clr"', '"clr_loader"', '"pythonnet"'):
        assert required_exclude in spec


def test_transfer_pool_can_grow_after_native_first_call() -> None:
    from tgexport_core.transfer_pool import get_transfer_pool

    class Primary:
        pass

    primary = Primary()
    first = get_transfer_pool(primary, max_connections=1)
    assert first.max_connections == 1
    second = get_transfer_pool(primary, max_connections=6)
    assert second is first
    assert second.max_connections == 6
