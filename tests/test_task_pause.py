from __future__ import annotations

import asyncio
import threading
import time

from tgexport_core.incremental_export import _wait_if_paused
from tgexport_core.server_dashboard import DashboardState


class _FakeRepo:
    def __init__(self) -> None:
        self.logs: list[tuple[str, str]] = []

    def service_log(self, name: str, message: str, level: str = "info") -> None:
        self.logs.append((name, message))


def _bare_state() -> DashboardState:
    state = DashboardState.__new__(DashboardState)
    state.export_lock = threading.Lock()
    state.export_jobs = {
        "full-1": {
            "id": "full-1",
            "status": "running",
            "stage": "indexing",
            "paused": False,
            "last_message": "running",
        }
    }
    state.incremental_jobs = {
        "inc-1": {
            "id": "inc-1",
            "status": "running",
            "stage": "indexing",
            "paused": False,
            "last_message": "running",
        }
    }
    state.job_pause_events = {}
    state.repo = _FakeRepo()
    return state


def test_dashboard_job_pause_and_resume_for_full_export() -> None:
    state = _bare_state()
    paused = state.control_job("full-1", "pause")["job"]
    assert paused["status"] == "paused"
    assert paused["paused"] is True
    assert paused["stage"] == "manual_pause"
    assert state.job_pause_events["full-1"].is_set()

    resumed = state.control_job("full-1", "resume")["job"]
    assert resumed["status"] == "running"
    assert resumed["paused"] is False
    assert resumed["stage"] == "resuming"
    assert not state.job_pause_events["full-1"].is_set()
    assert any(name == "tasks" and "resume" in message for name, message in state.repo.logs)


def test_dashboard_job_pause_and_resume_for_incremental() -> None:
    state = _bare_state()
    assert state.control_job("inc-1", "pause")["job"]["status"] == "paused"
    assert state.job_pause_events["inc-1"].is_set()
    assert state.control_job("inc-1", "resume")["job"]["status"] == "running"
    assert not state.job_pause_events["inc-1"].is_set()


def test_incremental_pause_waits_without_losing_operation() -> None:
    paused = True
    log: list[str] = []

    async def scenario() -> float:
        nonlocal paused

        async def release() -> None:
            nonlocal paused
            await asyncio.sleep(0.08)
            paused = False

        asyncio.create_task(release())
        started = time.monotonic()
        await _wait_if_paused(lambda: paused, log.append, "Тест")
        return time.monotonic() - started

    elapsed = asyncio.run(scenario())
    assert elapsed >= 0.05
    assert any("пауз" in line.lower() for line in log)
    assert any("продолж" in line.lower() for line in log)
