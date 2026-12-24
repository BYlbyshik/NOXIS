from __future__ import annotations

from pathlib import Path

from tgexport_core.chat_scanner import ScannerOptions


ROOT = Path(__file__).resolve().parents[1]


def test_scanner_gifts_are_opt_in_and_have_independent_hard_limits() -> None:
    opts = ScannerOptions(session_name="s", start_target="@root")
    assert opts.scan_gifts is False
    assert opts.gift_depth == 1
    assert opts.gift_max_results == 100
    assert opts.gift_max_users == 500

    src = (ROOT / "tgexport_core" / "chat_scanner.py").read_text(encoding="utf-8")
    main_loop = src.index("while queue and new_count < wanted_new")
    gift_phase = src.index("Optional bounded second phase")
    gift_loop = src.index("while gift_queue and gift_new_count < gift_wanted_new and gift_users_scanned < gift_user_budget")
    assert main_loop < gift_phase < gift_loop
    assert "gift_user_budget = max(1, min(10000" in src
    assert 'mode=PUBLIC_LOOKUP' in src


def test_gift_user_budget_is_forwarded_through_task_and_legacy_api() -> None:
    tasks = (ROOT / "tgexport_core" / "osint_tasks.py").read_text(encoding="utf-8")
    server = (ROOT / "tgexport_core" / "server_dashboard.py").read_text(encoding="utf-8")
    assert 'gift_max_users=int(params.get("gift_max_users") or 500)' in tasks
    assert 'gift_max_users=_safe_int(data.get("gift_max_users"), 500, 1, 10000)' in server


def test_frontend_exposes_database_recon_deep_focus_exclusion_and_gift_phase_limits() -> None:
    app = (ROOT / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    css = (ROOT / "noxis_frontend" / "styles.css").read_text(encoding="utf-8")

    assert "Общая база" in app
    assert "Разведка" in app
    assert "NOXIS_OSINT_RECON" in app
    assert "function osintStructuredLayout" in app
    assert "function osintAddExclusion" in app
    assert "function osintBranchSet" in app
    assert "['authored_in','gift_sent'].includes(r)" in app
    assert "function osintReachableSet" in app
    assert 'max="1200"' in app
    assert "osintFocusDepth" in app
    assert "osintExclusions" in app
    assert "scanGiftUsers" in app
    assert "osintQuickGiftUsers" in app
    assert "gift_max_users" in app
    assert '<input id="scanGifts" type="checkbox">' in app
    assert '<input id="scanGifts" type="checkbox" checked>' not in app
    assert ".osint-mode-toolbar" in css
    assert ".osint-exclusion-chip" in css
    assert ".osint-cluster" in css


def test_structured_layout_uses_roomy_grid_not_old_dense_spacing() -> None:
    app = (ROOT / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    assert "xStep=264,yStep=64" in app
    assert "xStep=236,yStep=56" in app
    assert ".slice(0,28)" in app
    # The large-component BFS uses O(1) set membership rather than repeatedly
    # scanning the whole component for every adjacent node.
    assert "const compSet=new Set(comp)" in app
    assert "if(!compSet.has(n)||dist.has(n))continue" in app


def test_focused_graph_traverses_beyond_overview_slice(tmp_path: Path) -> None:
    from tgexport_core.db_repository import repository
    from tgexport_core.osint_store import OsintStore

    store = OsintStore(repository(tmp_path / "state.db"))
    for i in range(1, 16):
        store.upsert_entity(session_name="s", key=f"user:{i}", peer_id=i, kind="user", title=f"U{i}")
    for i in range(1, 15):
        store.add_edge(
            session_name="s", source_key=f"user:{i}", target_key=f"user:{i+1}",
            relation="referenced", evidence_type="test", evidence_ref=f"e{i}",
        )

    overview = store.graph(session_name="s", limit_nodes=5, limit_edges=5, repair=False)
    assert len(overview["nodes"]) <= 5

    focused = store.focused_graph(
        session_name="s", root_key="user:1", max_depth=12,
        limit_nodes=100, limit_edges=100, repair=False,
    )
    keys = {n["entity_key"] for n in focused["nodes"]}
    assert "user:13" in keys
    assert "user:14" not in keys
    assert focused["meta"]["focus_depth"] == 12
    assert focused["meta"]["truncated"] is False
    assert len(focused["edges"]) == 12


def test_frontend_requests_server_side_deep_focus_graph() -> None:
    app = (ROOT / "noxis_frontend" / "app.js").read_text(encoding="utf-8")
    server = (ROOT / "noxis_core" / "server.py").read_text(encoding="utf-8")
    assert "async function loadOsintFocusGraph" in app
    assert "&root=${encodeURIComponent(key)}&depth=${depth}&nodes=20000&edges=100000" in app
    assert "state.osintFocusedGraph" in app
    assert "mobile?5000:20000" in app
    assert "denseLabels=nodes.length>2200" in app
    assert "OsintStore().focused_graph" in server
    assert "focus_depth = legacy._safe_int" in server
