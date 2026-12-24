from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import noxis_bridge_client as bridge
import noxis_bridge_crypto as crypto
from noxis_core import server as core_server
from server_linux import noxis_bridge_server as bridge_server

ROOT = Path(__file__).resolve().parents[1]


def _identity(*, server_uid: str, device_id: str, token: str = "token") -> crypto.BridgeIdentity:
    private = crypto._clamp_scalar(os.urandom(32))
    public = crypto.public_from_private(private)
    return crypto.BridgeIdentity(
        local_uid="local-" + device_id,
        device_id=device_id,
        display_name="Tester",
        private_key_b64=crypto._b64(private),
        public_key_b64=crypto._b64(public),
        created_at=1,
        server_user_id=server_uid,
        invite_code="INVITE",
        device_token=token,
        telegram_account_id="100",
    )


def test_attachment_crypto_roundtrip_and_integrity():
    key = crypto.new_content_key()
    payload = b"\x00NOXIS-image-or-file\xff" * 300
    encrypted = crypto.encrypt_attachment_payload(payload, key, "nxmsg_" + "a" * 32, 0, "photo.jpg")
    assert crypto.decrypt_attachment_payload(encrypted, key, "nxmsg_" + "a" * 32, 0, "photo.jpg") == payload

    tampered = dict(encrypted)
    tampered["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="integrity"):
        crypto.decrypt_attachment_payload(tampered, key, "nxmsg_" + "a" * 32, 0, "photo.jpg")


def test_server_registers_all_own_devices_and_can_rekey_old_outgoing(tmp_path):
    store = bridge_server.Store(tmp_path / "bridge.db")
    desktop = _identity(server_uid="pending", device_id="nxdev_desktop")
    phone = _identity(server_uid="pending", device_id="nxdev_phone")
    peer = _identity(server_uid="pending", device_id="nxdev_peer")

    first = store.register_device(100, {
        "device_id": desktop.device_id,
        "public_key_b64": desktop.public_key_b64,
        "display_name": "Owner",
        "platform": "windows",
        "client_version": "0.6.11",
    })
    second = store.register_device(100, {
        "device_id": phone.device_id,
        "public_key_b64": phone.public_key_b64,
        "display_name": "Owner",
        "platform": "android",
        "client_version": "0.6.11",
    })
    owner_uid = str(first["user_id"])
    assert owner_uid == str(second["user_id"])
    assert {x["device_id"] for x in second["public_keys"]} == {desktop.device_id, phone.device_id}

    peer_reg = store.register_device(200, {
        "device_id": peer.device_id,
        "public_key_b64": peer.public_key_b64,
        "display_name": "Peer",
        "platform": "android",
        "client_version": "0.6.11",
    })
    peer_uid = str(peer_reg["user_id"])
    store.add_contact(owner_uid, str(peer_reg["invite_code"]))

    # Auth executes the SQL path that had a duplicated SELECT during development.
    auth = store.auth(100, {
        "user_id": owner_uid,
        "device_id": desktop.device_id,
        "device_token": first["device_token"],
    })
    assert str(auth["user_id"]) == owner_uid

    object_id = "nxmsg_" + "1" * 32
    cursor = store.store_message(owner_uid, peer_uid, {
        "object_id": object_id,
        "payload": {"alg": "test"},
        "key_packets": {
            f"{owner_uid}:{desktop.device_id}": {"sealed": "desktop"},
            f"{peer_uid}:{peer.device_id}": {"sealed": "peer"},
        },
        "created_at": 1,
    })
    before = store.message_public(cursor, owner_uid)
    assert before is not None
    assert f"{owner_uid}:{phone.device_id}" not in before["key_packets"]

    added = store.merge_message_key_packets(owner_uid, object_id, {
        f"{owner_uid}:{phone.device_id}": {"sealed": "phone"},
    })
    assert added == 1
    after = store.message_public(cursor, owner_uid)
    assert after is not None
    assert after["key_packets"][f"{owner_uid}:{phone.device_id}"]["sealed"] == "phone"


def test_second_device_can_decrypt_own_outgoing_message_and_attachment(tmp_path, monkeypatch):
    owner_uid = "NXUOWNER"
    desktop = _identity(server_uid=owner_uid, device_id="nxdev_desktop")
    phone = _identity(server_uid=owner_uid, device_id="nxdev_phone")
    peer_uid = "NXUPEER"
    object_id = "nxmsg_" + "2" * 32
    content_key = crypto.new_content_key()
    key_payload = {
        "content_key_b64": crypto.b64_content_key(content_key),
        "sender_uid": owner_uid,
        "object_id": object_id,
        "created_at": 10,
    }
    file_data = b"attachment-data" * 128
    enc_file = crypto.encrypt_attachment_payload(file_data, content_key, object_id, 0, "proof.bin")
    obj = {
        "cursor": 7,
        "object_id": object_id,
        "sender_uid": owner_uid,
        "target_uid": peer_uid,
        "created_at": 10,
        "payload": {
            **crypto.encrypt_text_payload("sent from PC", content_key, object_id),
            "attachments": [{**enc_file, "name": "proof.bin", "mime": "application/octet-stream", "size": len(file_data)}],
        },
        "key_packets": {
            f"{owner_uid}:{desktop.device_id}": crypto.seal_json_for_public_key(desktop.public_key_b64, key_payload),
            f"{owner_uid}:{phone.device_id}": crypto.seal_json_for_public_key(phone.public_key_b64, key_payload),
        },
    }

    data_root = tmp_path / "runtime"
    downloads = tmp_path / "downloads"
    data_root.mkdir(parents=True, exist_ok=True)
    downloads.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(bridge, "_root", lambda: data_root)
    monkeypatch.setattr(bridge, "_downloads_root", lambda: downloads)
    monkeypatch.setattr(bridge, "load_identity", lambda: phone)

    bridge._init_db()
    assert bridge._process_object(obj, phone) is True
    rows = bridge.history(peer_uid, 10)
    assert rows and rows[-1]["direction"] == "out"
    assert rows[-1]["text"] == "sent from PC"
    assert rows[-1]["attachments"][0]["available"] is True
    path, meta = bridge.attachment_file(object_id, 0)
    assert meta["name"] == "proof.bin"
    assert path.read_bytes() == file_data


def test_biometric_ticket_is_one_time_and_pin_fallback_contract(monkeypatch):
    state = {"noxis_biometric_enabled": False, "noxis_biometric_secret_hash": ""}
    monkeypatch.setattr(core_server, "load_config", lambda: SimpleNamespace(raw=dict(state)))

    def save(values):
        state.update(values)

    monkeypatch.setattr(core_server, "write_config_values", save)
    core_server._BIOMETRIC_TICKETS.clear()
    ticket = core_server._biometric_ticket_create()
    secret = core_server._biometric_ticket_secret(ticket)
    assert secret
    assert core_server._biometric_ticket_confirm(ticket, secret) is True
    assert core_server._biometric_ticket_secret(ticket) == ""
    assert core_server._biometric_verify(secret) is True
    assert core_server._biometric_verify(secret + "x") is False

    setup = (ROOT / "noxis_frontend/setup.html").read_text(encoding="utf-8")
    auth = (ROOT / "noxis_frontend/auth.js").read_text(encoding="utf-8")
    java = (ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java").read_text(encoding="utf-8")
    assert "biometric_enabled" in setup
    assert "biometric-unlock" in auth
    for token in ("BiometricPrompt", "AndroidKeyStore", "KeyPermanentlyInvalidatedException", "Использовать PIN"):
        assert token in java
    assert "BIOMETRIC_ERROR_NEGATIVE_BUTTON" not in java
    assert "BIOMETRIC_ERROR_USER_CANCELED" in java
    assert "BIOMETRIC_ERROR_CANCELED" in java
    assert "isExpectedBiometricDismissal" in java
    assert '"Set-Cookie".equalsIgnoreCase(name)' in java
    app = (ROOT / "noxis_frontend/app.js").read_text(encoding="utf-8")
    assert "configureAndroidBiometric" in app
    assert "disableAndroidBiometric" in app


def test_noxis_messenger_frontend_has_files_images_and_upload_bridge():
    app = (ROOT / "noxis_frontend/app.js").read_text(encoding="utf-8")
    frontend = (ROOT / "noxis_frontend/noxis_bridge.js").read_text(encoding="utf-8")
    backend = (ROOT / "noxis_core/server.py").read_text(encoding="utf-8")
    assert "window.uploadFile=uploadFile" in app
    for token in ("nx-m-file", "nx-m-image", "bridge_attachment", "pendingAttachments", "attachments"):
        assert token in frontend
    assert "/api/noxis/bridge/attachment" in backend
    assert "noxis_bridge_client.send_message" in backend


def test_global_sync_cursor_stays_before_undecryptable_gap(monkeypatch):
    identity = _identity(server_uid="NXUOWNER", device_id="nxdev_phone")
    state = {"server_cursor": 0, "sync_gap_cursor": 0}
    monkeypatch.setattr(bridge, "load_identity", lambda: identity)
    monkeypatch.setattr(bridge, "_state_get", lambda key, default=None: state.get(key, default))
    monkeypatch.setattr(bridge, "_state_set", lambda key, value: state.__setitem__(key, value))

    async def bot_entity(_client):
        return object()

    async def sync_request(_client, _bot, _identity, **kwargs):
        # Mimic _process_packet discovering an old own message without a key
        # envelope for this newly registered phone.
        state["sync_gap_cursor"] = 5
        return {"objects": [{"cursor": 5}], "cursor": 50, "self_public_keys": []}

    async def repair(*_args, **_kwargs):
        return 0

    monkeypatch.setattr(bridge, "_bot_entity", bot_entity)
    monkeypatch.setattr(bridge, "_sync_request", sync_request)
    monkeypatch.setattr(bridge, "_remember_self_public_keys", lambda raw: [])
    monkeypatch.setattr(bridge, "_repair_own_key_packets", repair)
    monkeypatch.setattr(bridge, "list_contacts_local", lambda: [])

    import asyncio
    result = asyncio.run(bridge.refresh_on_client(object()))
    assert result["cursor"] == 4
    assert state["server_cursor"] == 4


def test_reading_self_key_cache_does_not_refresh_its_age(monkeypatch):
    identity = _identity(server_uid="NXUOWNER", device_id="nxdev_phone")
    state = {
        "self_public_keys": [{"device_id": "nxdev_desktop", "public_key_b64": "A" * 43}],
        "self_public_keys_ts": 123,
    }
    writes = []
    monkeypatch.setattr(bridge, "_state_get", lambda key, default=None: state.get(key, default))
    monkeypatch.setattr(bridge, "_state_set", lambda key, value: writes.append((key, value)))
    items = bridge._cached_self_public_keys(identity)
    assert any(x["device_id"] == identity.device_id for x in items)
    assert writes == []
    assert state["self_public_keys_ts"] == 123


def test_request_waiter_does_not_delete_later_multidevice_hint(monkeypatch):
    import asyncio

    ack = {"type": "ack", "request_id": "r1"}
    hint = {"type": "messenger_changed", "object_id": "nxmsg_" + "3" * 32, "own_outgoing": True}

    async def collect(*_args, **_kwargs):
        return [(101, ack, object()), (102, hint, object())], 102, [101, 102]

    deleted = []

    async def delete(_client, _bot, ids):
        deleted.extend(sorted(int(x) for x in ids))

    monkeypatch.setattr(bridge, "_collect_packets", collect)
    monkeypatch.setattr(bridge, "_delete_messages", delete)
    monkeypatch.setattr(bridge, "_process_packet", lambda *_args, **_kwargs: None)

    result = asyncio.run(bridge._wait_for(object(), object(), lambda p: p.get("type") == "ack", min_id=100, timeout=1))
    assert result["type"] == "ack"
    assert 101 in deleted
    assert 102 not in deleted


def test_sender_live_hint_is_preserved_for_other_devices():
    server = (ROOT / "server_linux/noxis_bridge_server.py").read_text(encoding="utf-8")
    telegram_live = (ROOT / "tgexport_core/telegram_live.py").read_text(encoding="utf-8")
    messenger_live = (ROOT / "noxis_messenger_live.py").read_text(encoding="utf-8")
    assert '"own_outgoing": True' in server
    assert 'own_outgoing=bool(packet.get("own_outgoing"))' in telegram_live
    assert "telegram_message_ids" in messenger_live
    assert "own_outgoing" in messenger_live


def test_device_key_change_wakeup_is_wired_and_new_device_skips_backfill(monkeypatch):
    import noxis_messenger_live as messenger_live_module

    server = (ROOT / "server_linux/noxis_bridge_server.py").read_text(encoding="utf-8")
    telegram_live = (ROOT / "tgexport_core/telegram_live.py").read_text(encoding="utf-8")
    messenger_live = (ROOT / "noxis_messenger_live.py").read_text(encoding="utf-8")
    assert '"device_keys_changed"' in server
    assert '"noxis_messenger_device_change"' in telegram_live
    assert "backfill_own_key_packets_on_client" in messenger_live

    current_device = "nxdev_new_phone"
    monkeypatch.setattr(bridge, "load_identity", lambda: SimpleNamespace(device_id=current_device))

    calls = []

    def should_not_run(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("newly registered device must not run historical sender backfill")

    monkeypatch.setattr(messenger_live_module.telegram_live_manager(), "run_with_client", should_not_run)
    coordinator = messenger_live_module.NoxisMessengerLiveCoordinator()
    coordinator._handle_device_change({"session": "s", "device_id": current_device})
    assert calls == []


def test_refresh_detects_new_own_device_keys_and_starts_sender_backfill(monkeypatch):
    import asyncio

    identity = _identity(server_uid="NXUOWNER", device_id="nxdev_desktop")
    state = {"server_cursor": 0, "sync_gap_cursor": 0}
    old_keys = [{"device_id": identity.device_id, "public_key_b64": identity.public_key_b64}]
    new_keys = old_keys + [{"device_id": "nxdev_phone", "public_key_b64": "B" * 43}]
    backfill_calls = []

    monkeypatch.setattr(bridge, "load_identity", lambda: identity)
    monkeypatch.setattr(bridge, "_state_get", lambda key, default=None: state.get(key, default))
    monkeypatch.setattr(bridge, "_state_set", lambda key, value: state.__setitem__(key, value))
    monkeypatch.setattr(bridge, "_cached_self_public_keys", lambda _identity: list(old_keys))
    monkeypatch.setattr(bridge, "_remember_self_public_keys", lambda raw: list(raw or []))

    async def bot_entity(_client):
        return object()

    async def sync_request(_client, _bot, _identity, **_kwargs):
        return {"objects": [], "cursor": 0, "self_public_keys": list(new_keys)}

    async def repair(*_args, **_kwargs):
        return 0

    async def backfill(_client, **_kwargs):
        backfill_calls.append(True)
        return {"scanned": 12, "repaired": 3, "pages": 1}

    monkeypatch.setattr(bridge, "_bot_entity", bot_entity)
    monkeypatch.setattr(bridge, "_sync_request", sync_request)
    monkeypatch.setattr(bridge, "_repair_own_key_packets", repair)
    monkeypatch.setattr(bridge, "backfill_own_key_packets_on_client", backfill)
    monkeypatch.setattr(bridge, "list_contacts_local", lambda: [])

    result = asyncio.run(bridge.refresh_on_client(object()))
    assert backfill_calls == [True]
    assert result["key_backfill"] == {"scanned": 12, "repaired": 3, "pages": 1}
