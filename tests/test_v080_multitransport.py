from __future__ import annotations

import base64
import os
import sqlite3
from pathlib import Path

import pytest

from noxis_auth_crypto import (
    load_or_create_server_key,
    open_credentials,
    open_session_for_identity,
    seal_credentials,
    seal_session_for_device,
)
from noxis_bridge_crypto import BridgeIdentity, public_from_private
from server_linux.noxis_bridge_server import Store
from server_linux.noxis_identity_v2 import AccountManager


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _identity(name: str = "device") -> BridgeIdentity:
    private = os.urandom(32)
    public = public_from_private(private)
    return BridgeIdentity(
        local_uid=f"local-{name}",
        device_id=f"nxdev-{name}-12345678",
        display_name=name,
        private_key_b64=_b64(private),
        public_key_b64=_b64(public),
        created_at=1,
    )


def _manager(tmp_path: Path) -> tuple[Store, AccountManager, Path]:
    db = tmp_path / "bridge.db"
    store = Store(db)
    accounts = AccountManager(db)
    return store, accounts, db


def test_auth_bootstrap_seals_credentials_and_device_session(tmp_path: Path) -> None:
    pair = load_or_create_server_key(tmp_path / "auth_x25519.json")
    sealed = seal_credentials(pair.public_key_b64, login="alpha.user", password="correct horse battery")
    assert "correct horse battery" not in repr(sealed)
    opened = open_credentials(pair, sealed)
    assert opened["login"] == "alpha.user"
    assert opened["password"] == "correct horse battery"

    device = _identity("alpha")
    box = seal_session_for_device(device.public_key_b64, {"device_token": "secret-device-token", "user_id": "NX-1"})
    assert "secret-device-token" not in repr(box)
    session = open_session_for_identity(device, box)
    assert session == {"device_token": "secret-device-token", "user_id": "NX-1"}


def test_account_register_login_hashing_duplicate_and_revoke(tmp_path: Path) -> None:
    _store, accounts, db = _manager(tmp_path)
    first = _identity("first")
    created = accounts.create_account(
        login="alice.noxis", password="A-strong-password-123", display_name="Alice",
        device_id=first.device_id, public_key_b64=first.public_key_b64,
        platform="windows", client_version="2.0.0", route_transport="telegram", route_peer_id="1001",
    )
    assert created["user_id"].startswith("NX-")
    assert created["device_token"]

    with sqlite3.connect(db) as con:
        row = con.execute("SELECT device_token,device_token_hash FROM devices WHERE device_id=?", (first.device_id,)).fetchone()
    assert row is not None
    assert created["device_token"] not in str(row[0])
    assert created["device_token"] not in str(row[1])
    assert str(row[0]).startswith("sha256:")
    assert len(str(row[1])) == 64

    with pytest.raises(ValueError):
        accounts.create_account(
            login="ALICE.NOXIS", password="Another-password-123", display_name="Duplicate",
            device_id=_identity("dup").device_id, public_key_b64=_identity("dup2").public_key_b64,
            platform="windows", client_version="2.0.0", route_transport="telegram", route_peer_id="1002",
        )
    with pytest.raises(PermissionError):
        accounts.login_account(
            login="alice.noxis", password="wrong-password", device_id=_identity("wrong").device_id,
            public_key_b64=_identity("wrong2").public_key_b64, platform="android", client_version="2.0.0",
            route_transport="telegram", route_peer_id="2002",
        )

    second = _identity("second")
    logged = accounts.login_account(
        login="alice.noxis", password="A-strong-password-123", device_id=second.device_id,
        public_key_b64=second.public_key_b64, platform="android", client_version="2.0.0",
        route_transport="telegram", route_peer_id="2002",
    )
    auth = accounts.authenticate(
        {"user_id": logged["user_id"], "device_id": second.device_id, "device_token": logged["device_token"]},
        route_transport="telegram", route_peer_id="2002",
    )
    assert auth["user_id"] == created["user_id"]
    assert accounts.revoke_device(created["user_id"], second.device_id) is True
    with pytest.raises(PermissionError):
        accounts.authenticate({"user_id": logged["user_id"], "device_id": second.device_id, "device_token": logged["device_token"]})


def test_logout_revokes_device_session_but_preserves_transport_login_binding(tmp_path: Path) -> None:
    _store, accounts, _db = _manager(tmp_path)
    device = _identity("route-logout")
    created = accounts.create_route_account(
        password="Route-Logout-Pass-123!", display_name="Route Logout",
        device_id=device.device_id, public_key_b64=device.public_key_b64,
        platform="windows", client_version="2.0.0",
        route_transport="telegram", route_peer_id="770077",
    )
    uid = created["user_id"]
    assert accounts.route_account("telegram", "770077")["user_id"] == uid

    assert accounts.revoke_device(uid, device.device_id) is True
    with pytest.raises(PermissionError):
        accounts.authenticate({
            "user_id": uid, "device_id": device.device_id,
            "device_token": created["device_token"],
        })

    # The external TG/VK identity is the account locator. Logging out must not
    # unlink it, otherwise the next password-only login becomes impossible.
    route = accounts.route_account("telegram", "770077")
    assert route is not None and route["user_id"] == uid
    assert route["password_configured"] is True

    relog = _identity("route-logout-new-device")
    logged = accounts.login_route_account(
        password="Route-Logout-Pass-123!", device_id=relog.device_id,
        public_key_b64=relog.public_key_b64, platform="windows", client_version="2.0.0",
        route_transport="telegram", route_peer_id="770077",
    )
    assert logged["user_id"] == uid
    assert logged["device_token"]


def test_legacy_migration_replaces_plaintext_device_token_without_breaking_auth(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    store = Store(db)
    identity = _identity("legacy")
    original_token = "legacy-device-token-that-must-not-remain-in-db"
    with store.connect() as con:
        con.execute(
            "INSERT INTO users(user_id,tg_user_id,display_name,invite_code,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            ("NX-LEGACY-1", 778899, "Legacy", "LEGACY0001", 1, 1),
        )
        con.execute(
            "INSERT INTO devices(device_id,user_id,public_key_b64,device_token,platform,client_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (identity.device_id, "NX-LEGACY-1", identity.public_key_b64, original_token, "windows", "1.6.1", 1, 1),
        )

    accounts = AccountManager(db)
    with sqlite3.connect(db) as con:
        row = con.execute("SELECT device_token,device_token_hash FROM devices WHERE device_id=?", (identity.device_id,)).fetchone()
    assert row is not None
    assert original_token not in str(row[0])
    assert str(row[0]).startswith("sha256:")
    assert len(str(row[1])) == 64

    legacy = store.auth(778899, {"user_id": "NX-LEGACY-1", "device_id": identity.device_id, "device_token": original_token})
    assert legacy["user_id"] == "NX-LEGACY-1"
    v2 = accounts.authenticate(
        {"user_id": "NX-LEGACY-1", "device_id": identity.device_id, "device_token": original_token},
        route_transport="telegram", route_peer_id="778899",
    )
    assert v2["user_id"] == "NX-LEGACY-1"
















def _write_server_cfg(tmp_path: Path, *, vk_token: str = "", vk_group_id: int = 0):
    import json
    from server_linux import noxis_bridge_server as srv

    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "server_config.json"
    payload = {
        "bot_token": "123456:" + "A" * 32,
        "bind_host": "127.0.0.1",
        "bind_port": 8787,
        "data_dir": "./data",
        "admin_username": "admin",
        "admin_password_hash": "pbkdf2_sha256$260000$unused$unused",
        "admin_secret": "s" * 64,
        "telegram_api_base": "https://api.telegram.org",
        "telegram_part_mb": 40,
        "vk_group_token": vk_token,
        "vk_group_id": int(vk_group_id),
        "vk_api_version": "5.199",
        "preserve_me": "yes",
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path, srv.load_config(path)






def test_transport_identity_login_has_no_textual_login_and_supports_many_bindings(tmp_path: Path) -> None:
    _store, accounts, _db = _manager(tmp_path)
    first = _identity("route-owner")
    created = accounts.create_route_account(
        password="Route-Password-123!",
        display_name="Route Owner",
        device_id=first.device_id,
        public_key_b64=first.public_key_b64,
        platform="windows",
        client_version="2.0.0",
        route_transport="telegram",
        route_peer_id="700001",
    )
    uid = created["user_id"]
    assert created.get("login", "") == ""
    info = accounts.route_account("telegram", "700001")
    assert info and info["user_id"] == uid and info["password_configured"] is True

    second = _identity("route-second-device")
    logged = accounts.login_route_account(
        password="Route-Password-123!",
        device_id=second.device_id,
        public_key_b64=second.public_key_b64,
        platform="android",
        client_version="2.0.0",
        route_transport="telegram",
        route_peer_id="800001",
    ) if accounts.route_account("telegram", "800001") else None
    # A new external route is linked explicitly from an already authenticated
    # NØXIS device, not by inventing another textual login.
    accounts.bind_transport(uid, first.device_id, "telegram", "800001")
    for index in range(2, 102):
        transport = "telegram" if index % 2 == 0 else "telegram"
        peer = f"many-{index:03d}"
        accounts.bind_transport(uid, first.device_id, transport, peer)
        assert accounts.route_account(transport, peer)["user_id"] == uid
    assert accounts.route_account("telegram", "800001")["user_id"] == uid
    assert len(accounts.bound_routes(uid)) >= 102
    assert logged is None


def test_same_external_transport_identity_cannot_bind_to_two_noxis_accounts(tmp_path: Path) -> None:
    _store, accounts, _db = _manager(tmp_path)
    a = _identity("route-a")
    b = _identity("route-b")
    first = accounts.create_route_account(
        password="First-Pass-123!", display_name="First", device_id=a.device_id,
        public_key_b64=a.public_key_b64, platform="windows", client_version="2.0.0",
        route_transport="telegram", route_peer_id="919191",
    )
    second = accounts.create_route_account(
        password="Second-Pass-123!", display_name="Second", device_id=b.device_id,
        public_key_b64=b.public_key_b64, platform="windows", client_version="2.0.0",
        route_transport="telegram", route_peer_id="828282",
    )
    assert first["user_id"] != second["user_id"]
    with pytest.raises(PermissionError):
        accounts.bind_transport(second["user_id"], b.device_id, "telegram", "919191")




def test_legacy_route_migration_sets_password_without_new_login(tmp_path: Path) -> None:
    db = tmp_path / "legacy-route.db"
    store = Store(db)
    old = _identity("legacy-route")
    with store.connect() as con:
        con.execute(
            "INSERT INTO users(user_id,tg_user_id,display_name,invite_code,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            ("NX-LEGACY-ROUTE", 44556677, "Old Name", "LEGACYR001", 1, 1),
        )
        con.execute(
            "INSERT INTO devices(device_id,user_id,public_key_b64,device_token,platform,client_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (old.device_id, "NX-LEGACY-ROUTE", old.public_key_b64, "old-token", "windows", "0.7.2", 1, 1),
        )
    accounts = AccountManager(db)
    before = accounts.route_account("telegram", "44556677")
    assert before and before["legacy"] is True and before["password_configured"] is False
    fresh = _identity("legacy-route-fresh")
    migrated = accounts.setup_route_password(
        password="Migrated-Pass-123!", display_name="Migrated", device_id=fresh.device_id,
        public_key_b64=fresh.public_key_b64, platform="windows", client_version="2.0.0",
        route_transport="telegram", route_peer_id="44556677",
    )
    assert migrated["user_id"] == "NX-LEGACY-ROUTE"
    assert migrated.get("login", "") == ""
    again = accounts.login_route_account(
        password="Migrated-Pass-123!", device_id=fresh.device_id, public_key_b64=fresh.public_key_b64,
        platform="windows", client_version="2.0.0", route_transport="telegram", route_peer_id="44556677",
    )
    assert again["user_id"] == "NX-LEGACY-ROUTE"




def test_telegram_code_delivery_metadata_supports_multiple_official_methods() -> None:
    from tgexport_core.session_manager import _sent_code_delivery

    SentCodeTypeSms = type("SentCodeTypeSms", (), {})
    SentCodeTypeApp = type("SentCodeTypeApp", (), {})
    SentCodeTypeEmailCode = type("SentCodeTypeEmailCode", (), {})
    Sent = type("Sent", (), {})
    sent = Sent()
    sent.type = SentCodeTypeSms()
    sent.next_type = SentCodeTypeApp()
    assert _sent_code_delivery(sent) == ("SMS", "Приложение Telegram")
    sent.type = SentCodeTypeEmailCode()
    sent.next_type = None
    assert _sent_code_delivery(sent)[0] == "E-mail"









def test_explicit_telegram_binding_uses_exact_session_adapter() -> None:
    root = Path(__file__).resolve().parents[1]
    text = (root / "noxis_telegram_transport.py").read_text(encoding="utf-8")
    assert "_telegram_client_exact(self.session_name)" in text


def test_authenticated_rpc_does_not_silently_bind_a_new_transport_route() -> None:
    root = Path(__file__).resolve().parents[1]
    server = (root / "server_linux/noxis_bridge_server.py").read_text(encoding="utf-8")
    assert "bind_route=False" in server
    assert 'if ptype != "transport.bind"' in server
    assert "this Telegram session is not linked to the active NØXIS account" in server




def test_transport_health_checks_the_explicit_selected_telegram_session() -> None:
    root = Path(__file__).resolve().parents[1]
    client = (root / "noxis_bridge_client.py").read_text(encoding="utf-8")
    assert "await _telegram_client_exact(selected_session)" in client


def test_v080_messenger_login_shows_route_account_and_does_not_resync_on_live_hint() -> None:
    root = Path(__file__).resolve().parents[1]
    frontend = (root / "noxis_frontend/noxis_bridge.js").read_text(encoding="utf-8")
    assert "Вы входите в NØXIS-аккаунт" in frontend
    assert "Войти в Messenger" in frontend
    assert "Сменить аккаунт" in frontend
    assert "classList.toggle('auth-required', !state.status.registered)" in frontend
    css = (root / "noxis_frontend/noxis_bridge.css").read_text(encoding="utf-8")
    assert ".nx-messenger-shell.auth-required" in css
    start = frontend.index("async function handleSharedLiveEvent")
    end = frontend.index("window.addEventListener('noxis-live-event'", start)
    handler = frontend[start:end]
    assert "refreshMessenger(false)" not in handler


def test_v080_live_hints_are_coalesced_per_peer() -> None:
    root = Path(__file__).resolve().parents[1]
    live = (root / "noxis_messenger_live.py").read_text(encoding="utf-8")
    assert "_pending_peer_hints" in live
    assert "__hint_batch__" in live
    assert "time.sleep(0.25)" in live
    assert "coalesced_hints" in live


def test_v080_has_no_active_second_messenger_password_api() -> None:
    root = Path(__file__).resolve().parents[1]
    server = (root / "noxis_core/server.py").read_text(encoding="utf-8")
    block_start = server.index('if path in {"/api/noxis/bridge/auth/setup", "/api/noxis/bridge/auth/unlock"}')
    block_end = server.index('if path == "/api/noxis/bridge/auth/lock"', block_start)
    block = server[block_start:block_end]
    assert '"deprecated": True' in block
    assert "set_messenger_password" not in block
    assert "verify_messenger_password" not in block
    assert "пароль NØXIS" in block


































