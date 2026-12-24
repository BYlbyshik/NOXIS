from __future__ import annotations

import base64
import json
import time
import uuid
import zlib
from typing import Any, Dict, Iterable, Optional

PROTOCOL_PREFIX = "NXMB1:"
CHUNK_PREFIX = "NXMB1C:"
TELEGRAM_TEXT_LIMIT = 4096
DEFAULT_FRAGMENT_PAYLOAD = 3500


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64u(text: str) -> bytes:
    raw = str(text or "").strip()
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return base64.urlsafe_b64decode(raw.encode("ascii"))


def request_id(prefix: str = "req") -> str:
    safe = "".join(ch for ch in str(prefix or "req") if ch.isalnum() or ch in "-_")[:24] or "req"
    return f"{safe}_{uuid.uuid4().hex}"


def encode_packet(packet: Dict[str, Any]) -> str:
    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    body = json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return PROTOCOL_PREFIX + _b64u(body)


def decode_packet(text: str) -> Optional[Dict[str, Any]]:
    raw = str(text or "").strip()
    if not raw.startswith(PROTOCOL_PREFIX):
        return None
    try:
        value = json.loads(_unb64u(raw[len(PROTOCOL_PREFIX):]).decode("utf-8"))
    except Exception:
        return None
    return value if isinstance(value, dict) else None


def encode_packet_messages(packet: Dict[str, Any], *, fragment_payload: int = DEFAULT_FRAGMENT_PAYLOAD) -> list[str]:
    encoded = encode_packet(packet)
    if len(encoded) <= TELEGRAM_TEXT_LIMIT:
        return [encoded]
    payload = encoded[len(PROTOCOL_PREFIX):]
    max_payload = max(512, min(int(fragment_payload or DEFAULT_FRAGMENT_PAYLOAD), 3800))
    parts = [payload[index:index + max_payload] for index in range(0, len(payload), max_payload)]
    packet_id = uuid.uuid4().hex[:20]
    total = len(parts)
    if total > 4096:
        raise ValueError("protocol packet is too large")
    out = [f"{CHUNK_PREFIX}{packet_id}:{index}:{total}:{part}" for index, part in enumerate(parts)]
    if any(len(item) > TELEGRAM_TEXT_LIMIT for item in out):
        raise ValueError("protocol fragment exceeds Telegram message limit")
    return out


def decode_chunk(text: str) -> Optional[Dict[str, Any]]:
    raw = str(text or "").strip()
    if not raw.startswith(CHUNK_PREFIX):
        return None
    try:
        packet_id, index_text, total_text, payload = raw[len(CHUNK_PREFIX):].split(":", 3)
        index = int(index_text)
        total = int(total_text)
    except Exception:
        return None
    if not packet_id or not payload or total < 2 or total > 4096 or index < 0 or index >= total:
        return None
    return {"packet_id": packet_id, "index": index, "total": total, "payload": payload}


class PacketReassembler:
    def __init__(self, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = max(30, int(ttl_seconds or 300))
        self._buffers: dict[str, dict[str, Any]] = {}

    @property
    def has_pending(self) -> bool:
        return bool(self._buffers)

    def clear(self) -> None:
        self._buffers.clear()

    def _prune(self) -> None:
        cutoff = time.monotonic() - self.ttl_seconds
        for key in list(self._buffers):
            if float(self._buffers[key].get("updated") or 0.0) < cutoff:
                self._buffers.pop(key, None)

    def feed(self, text: str) -> Optional[Dict[str, Any]]:
        packet = decode_packet(text)
        if packet is not None:
            return packet
        chunk = decode_chunk(text)
        if chunk is None:
            return None
        self._prune()
        packet_id = str(chunk["packet_id"])
        total = int(chunk["total"])
        entry = self._buffers.get(packet_id)
        if entry is None or int(entry.get("total") or 0) != total:
            entry = {"total": total, "parts": {}, "updated": time.monotonic()}
            self._buffers[packet_id] = entry
        entry["parts"][int(chunk["index"])] = str(chunk["payload"])
        entry["updated"] = time.monotonic()
        if len(entry["parts"]) != total:
            return None
        try:
            payload = "".join(entry["parts"][index] for index in range(total))
        except KeyError:
            return None
        self._buffers.pop(packet_id, None)
        return decode_packet(PROTOCOL_PREFIX + payload)


def first_packet(messages: Iterable[str]) -> Optional[Dict[str, Any]]:
    reassembler = PacketReassembler()
    for message in messages:
        packet = reassembler.feed(str(message or ""))
        if packet is not None:
            return packet
    return None

# Binary packet envelope used for encrypted Messenger payload files and compact
# sync batches.  Telegram documents avoid splitting larger encrypted objects
# into many text messages while keeping the existing text protocol for short
# control commands and acknowledgements.
FILE_MAGIC = b"NXMBF1\n"
FILE_CAPTION = "NXMBF1"
MAX_FILE_PACKET_BYTES = 16 * 1024 * 1024


def encode_file_packet(packet: Dict[str, Any]) -> bytes:
    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    body = json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FILE_PACKET_BYTES:
        raise ValueError("binary protocol packet is too large")
    # Fast compression is useful even for ciphertext represented as base64: it
    # removes most of the base64/JSON overhead while keeping CPU cost very low
    # on phones.  The one-byte codec marker also leaves legacy raw NXMBF1 files
    # readable by the decoder below.
    packed = zlib.compress(body, level=3)
    if len(packed) + 1 < len(body):
        return FILE_MAGIC + b"Z" + packed
    return FILE_MAGIC + b"J" + body


def _safe_zlib_decode(payload: bytes) -> Optional[bytes]:
    try:
        decoder = zlib.decompressobj()
        body = decoder.decompress(payload, MAX_FILE_PACKET_BYTES + 1)
        if len(body) > MAX_FILE_PACKET_BYTES or decoder.unconsumed_tail or decoder.unused_data or not decoder.eof:
            return None
        tail = decoder.flush()
        if len(body) + len(tail) > MAX_FILE_PACKET_BYTES:
            return None
        return body + tail
    except Exception:
        return None


def decode_file_packet(data: bytes) -> Optional[Dict[str, Any]]:
    raw = bytes(data or b"")
    if not raw.startswith(FILE_MAGIC) or len(raw) > MAX_FILE_PACKET_BYTES + len(FILE_MAGIC) + 1:
        return None
    payload = raw[len(FILE_MAGIC):]
    if payload.startswith(b"Z"):
        body = _safe_zlib_decode(payload[1:])
        if body is None:
            return None
    elif payload.startswith(b"J"):
        body = payload[1:]
    else:
        # Backward compatibility with the first NXMBF1 revision, which stored
        # raw JSON immediately after FILE_MAGIC.
        body = payload
    if len(body) > MAX_FILE_PACKET_BYTES:
        return None
    try:
        value = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    return value if isinstance(value, dict) else None
