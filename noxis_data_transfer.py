from __future__ import annotations

"""NØXIS portable data transfer (schema v1).

The encrypted .noxispack is a ZIP stream protected by per-frame
ChaCha20-Poly1305 and a final authenticated frame. Android uses the existing
NØXIS AEAD compatibility implementation; no new p4a recipe is needed.

Restores are staged and applied BEFORE the next backend starts, so live SQLite
connections and user sessions are never overwritten by a running instance.
"""

import contextlib
import hashlib
import io
import json
import threading
import os
import re
import secrets
import shutil
import sqlite3
import struct
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from noxis_crypto_aead import ChaCha20Poly1305

MAGIC = b"NXPACK01"
VERSION = 1
FRAME_SIZE = 1024 * 1024
MAX_HEADER = 4096
MAX_UPLOAD = 8 * 1024**3
MAX_RESTORE_UNCOMPRESSED = 16 * 1024**3
MAX_FILES = 200000
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
_EXCLUDED_DIRS = frozenset({
    "downloads", "cache", "logs", "runtime", "tmp", "temp", "__pycache__",
    "transfer_out", ".noxis_transfer_pending", ".noxis_transfer_rollback",
    "uploads", "models", "vk_web_profile", "webenginecache", "httpcache",
    "code cache", "gpu cache", "gpucache", "crashpad", ".git", ".venv",
})
_MEDIA_EXT = frozenset({
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff",
    ".heic", ".avif", ".svg", ".mp3", ".m4a", ".ogg", ".opus",
    ".aac", ".wav", ".flac", ".mp4", ".mkv", ".mov", ".avi",
    ".webm", ".3gp", ".mpeg", ".mpg", ".pdf", ".epub",
    ".apk", ".aab", ".exe", ".dll", ".so", ".dylib", ".deb",
    ".rpm", ".msi", ".msix", ".iso", ".img", ".zip", ".rar",
    ".7z", ".tar", ".gz", ".tgz", ".zst", ".noxispack", ".part", ".tmp",
})
_NO_RESTORE_EXT = frozenset({".py", ".pyc", ".pyo", ".sh", ".bat", ".ps1", ".cmd", ".jar"})
_DB_EXT = frozenset({".db", ".sqlite", ".sqlite3", ".session"})


class TransferError(ValueError):
    pass


def _pin_key(pin: str, salt: bytes, mode: str = "scrypt") -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9]{6}", pin or ""):
        raise TransferError("PIN переноса должен содержать ровно 6 латинских букв или цифр.")
    if mode == "scrypt":
        return hashlib.scrypt(pin.encode("ascii"), salt=salt, n=2**14, r=8, p=1, dklen=32, maxmem=64 * 1024**2)
    raise TransferError("Неподдерживаемый алгоритм защиты переноса.")


def new_pin() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(6))


class _EncryptWriter:
    def __init__(self, fp: Any, key: bytes, prefix: bytes, header_bytes: bytes) -> None:
        self.fp = fp
        self.box = ChaCha20Poly1305(key)
        self.prefix = prefix
        self.header_hash = hashlib.sha256(header_bytes).digest()
        self.pending = bytearray()
        self.sequence = 0
        self.digest = hashlib.sha256()
        self.closed = False

    def writable(self) -> bool:
        return True

    def flush(self) -> None:
        self.fp.flush()

    def write(self, data: bytes) -> int:
        if self.closed:
            raise ValueError("Encrypted transfer stream closed")
        if not data:
            return 0
        length = len(data)
        view = memoryview(data)
        offset = 0
        while offset < length:
            take = min(FRAME_SIZE - len(self.pending), length - offset)
            self.pending.extend(view[offset:offset + take])
            offset += take
            if len(self.pending) == FRAME_SIZE:
                self._frame(bytes(self.pending))
                self.pending.clear()
        return length

    def _frame(self, data: bytes) -> None:
        if self.sequence >= 2**32 - 1:
            raise TransferError("Слишком большой архив переноса.")
        seq = self.sequence.to_bytes(4, "big")
        ciphertext = self.box.encrypt(self.prefix + seq, data, self.header_hash + seq)
        frame = struct.pack(">I", len(ciphertext)) + ciphertext
        self.fp.write(frame)
        self.digest.update(frame)
        self.sequence += 1

    def finish(self) -> None:
        if self.closed:
            return
        if self.pending:
            self._frame(bytes(self.pending))
            self.pending.clear()
        seq = self.sequence.to_bytes(4, "big")
        tag = self.box.encrypt(self.prefix + seq, b"", b"NX-END" + self.header_hash + seq + self.digest.digest())
        self.fp.write(struct.pack(">I", 0) + tag)
        self.closed = True


def _read_exact(fp: Any, count: int) -> bytes:
    data = fp.read(count)
    if len(data) != count:
        raise TransferError("Архив повреждён или передан не полностью.")
    return data


def _decrypt_archive(encrypted: Path, destination: Path, pin: str) -> None:
    with encrypted.open("rb") as inp:
        if _read_exact(inp, len(MAGIC)) != MAGIC:
            raise TransferError("Это не архив переноса NØXIS (.noxispack).")
        size = struct.unpack(">H", _read_exact(inp, 2))[0]
        if not 32 <= size <= MAX_HEADER:
            raise TransferError("Повреждён заголовок архива.")
        header_bytes = _read_exact(inp, size)
        try:
            header = json.loads(header_bytes)
            if int(header["version"]) != VERSION or header["cipher"] != "chacha20poly1305" or header["kdf"] != "scrypt":
                raise ValueError("unsupported version")
            salt = bytes.fromhex(header["salt"])
            prefix = bytes.fromhex(header["nonce_prefix"])
            if len(salt) != 16 or len(prefix) != 8 or int(header["frame_size"]) != FRAME_SIZE:
                raise ValueError("invalid params")
        except (ValueError, KeyError, TypeError) as exc:
            raise TransferError("Неизвестный формат или повреждён заголовок архива.") from exc
        box = ChaCha20Poly1305(_pin_key(pin, salt))
        header_hash = hashlib.sha256(header_bytes).digest()
        digest = hashlib.sha256()
        sequence = 0
        total = 0
        with destination.open("wb") as out:
            while True:
                size_bytes = _read_exact(inp, 4)
                frame_len = struct.unpack(">I", size_bytes)[0]
                if frame_len == 0:
                    tag = _read_exact(inp, 16)
                    seq = sequence.to_bytes(4, "big")
                    try:
                        box.decrypt(prefix + seq, tag, b"NX-END" + header_hash + seq + digest.digest())
                    except Exception as exc:
                        raise TransferError("Неверный PIN или архив повреждён.") from exc
                    if inp.read(1):
                        raise TransferError("После конца архива обнаружены лишние данные.")
                    break
                if not 16 <= frame_len <= FRAME_SIZE + 16:
                    raise TransferError("Недопустимый размер блока архива.")
                if sequence >= 2**32 - 1:
                    raise TransferError("Превышен лимит блоков.")
                frame = _read_exact(inp, frame_len)
                seq = sequence.to_bytes(4, "big")
                try:
                    plain = box.decrypt(prefix + seq, frame, header_hash + seq)
                except Exception as exc:
                    raise TransferError("Неверный PIN или архив повреждён.") from exc
                out.write(plain)
                digest.update(size_bytes + frame)
                total += len(plain)
                if total > MAX_RESTORE_UNCOMPRESSED:
                    raise TransferError("Слишком большой распакованный архив.")
                sequence += 1


def _allowed_file(rel: Path) -> bool:
    if not rel.parts:
        return False
    if rel.parts[0].lower()=="noxis_cloud":
        return len(rel.parts)==2 and (rel.name=="key-history.json" or bool(re.fullmatch(r"vault-[a-f0-9]{32}(?:\.recovery)?\.json",rel.name)))
    if any(part.lower() in _EXCLUDED_DIRS for part in rel.parts[:-1]):
        return False
    name = rel.name.lower()
    if name in {".ds_store", "thumbs.db"} or name.endswith(("-wal", "-shm", "-journal")):
        return False
    if name.startswith(".noxis_transfer_"):
        return False
    return rel.suffix.lower() not in (_MEDIA_EXT | _NO_RESTORE_EXT)


def _config_path(raw: str, root: Path) -> Path | None:
    value = str(raw or "").strip()
    if not value:
        return None
    path = Path(value).expanduser()
    return (path if path.is_absolute() else root / path).resolve()


def _source_roots(root: Path, config: dict[str, Any]) -> list[tuple[str, Path]]:
    sources = [("data", root)]
    raw_storage = str(config.get("storage_root") or config.get("big_storage_root") or "").strip()
    raw_exports = str(config.get("export_root") or config.get("exports_root") or "").strip()
    storage = _config_path(raw_storage, root)
    exports = _config_path(raw_exports, root)
    # External roots are opt-in only when the configured path is real and local.
    # Never traverse SMB shares implicitly when the user hasn't configured them.
    if storage and storage.is_dir() and storage != root and root not in storage.parents and storage not in root.parents:
        sources.append(("external", storage))
    if exports and exports.is_dir() and exports != root / "exports":
        if not any(exports == path or path in exports.parents for _name, path in sources):
            sources.append(("external_exports", exports))
    return sources


def _files_for_transfer(root: Path, config: dict[str, Any]):
    seen: set[str] = set()
    excluded = 0
    for scope, source in _source_roots(root, config):
        if not source.is_dir():
            continue
        for base, dirs, files in os.walk(source, followlinks=False):
            base_path = Path(base)
            dirs[:] = sorted(d for d in dirs if d.lower() not in _EXCLUDED_DIRS and not (base_path / d).is_symlink())
            for name in sorted(files):
                path = base_path / name
                if path.is_symlink() or not path.is_file():
                    excluded += 1
                    continue
                rel = path.relative_to(source)
                if not _allowed_file(rel):
                    excluded += 1
                    continue
                arc = f"{scope}/{rel.as_posix()}"
                if arc in seen:
                    continue
                seen.add(arc)
                yield arc, path
    # "excluded" is informational only; no archive metadata should disclose paths.


def _read_config(root: Path) -> dict[str, Any]:
    cfg = root / "config.yaml"
    try:
        import yaml
        value = yaml.safe_load(cfg.read_text(encoding="utf-8")) if cfg.exists() else {}
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def _is_sqlite(path: Path) -> bool:
    if path.suffix.lower() not in _DB_EXT:
        return False
    with path.open("rb") as fp:
        return fp.read(16) == b"SQLite format 3\x00"


def _sqlite_snapshot(path: Path, destination: Path, progress: Callable[[int, int, int], None]) -> None:
    # A pinned read transaction prevents sqlite3_backup restarting on every
    # commit by a live recorder or Messenger connection. In WAL mode writers
    # continue normally while this connection keeps a consistent generation.
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as source:
        source.execute("BEGIN")
        source.execute("SELECT count(*) FROM sqlite_master").fetchone()
        try:
            with contextlib.closing(sqlite3.connect(str(destination), timeout=5)) as target:
                # Only this disposable staging DB has durability disabled.
                # The completed encrypted archive is fsynced before publication.
                target.execute("PRAGMA journal_mode=OFF")
                target.execute("PRAGMA synchronous=OFF")
                source.backup(target, pages=512, progress=progress, sleep=0.05)
        finally:
            source.rollback()


def create_archive(
    root: Path, *, output_dir: Path | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    cancel_cb: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Create a streaming encrypted portable archive with bounded SQLite snapshots.

    Level-1 deflate is intentional: most NØXIS data are text/SQLite and a
    transport backup must not spend minutes chasing a few additional percent.
    A progress callback is optional and never carries the generated PIN.
    """
    root = Path(root).resolve()
    if not root.is_dir():
        raise TransferError("Папка данных NØXIS не найдена.")
    output = Path(output_dir).resolve() if output_dir else root / "transfer_out"
    output.mkdir(parents=True, exist_ok=True)
    pin = new_pin()
    salt, nonce_prefix = secrets.token_bytes(16), secrets.token_bytes(8)
    header = {"version": VERSION, "cipher": "chacha20poly1305", "kdf": "scrypt", "salt": salt.hex(), "nonce_prefix": nonce_prefix.hex(), "frame_size": FRAME_SIZE}
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    name = f"NOXIS_transfer_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}.noxispack"
    dest = output / name
    temp = output / (name + ".tmp")
    files_count, logical_bytes, done_bytes = 0, 0, 0
    work_done, work_total = 0, 0
    started_at = time.monotonic()
    config = _read_config(root)
    manifest = {"format": "noxis-transfer", "version": VERSION, "created_at": int(time.time()), "origin_root": str(root), "includes": ["settings", "sessions", "databases", "osint", "contacts", "statistics", "messages"], "excludes": ["downloaded media", "caches", "browser profiles", "native biometric credentials"]}
    last_report = 0.0
    summary: dict[str, Any] = {"stage": "scan", "files_done": 0, "files_total": 0, "bytes_done": 0, "bytes_total": 0, "percent": 0, "current_file": "", "db_pages_done": 0, "db_pages_total": 0}

    def check_cancel() -> None:
        if cancel_cb is not None and cancel_cb():
            raise TransferError("Упаковка отменена пользователем.")

    def report(stage: str, *, force: bool = False, **updates: Any) -> None:
        nonlocal last_report
        summary.update(updates)
        summary["stage"] = stage
        summary["files_done"] = files_count
        summary["bytes_done"] = done_bytes
        summary["percent"] = 100 if stage == "done" else max(int(summary["percent"]), min(99, int(work_done * 100 / max(1, work_total))))
        summary["bytes_total"] = logical_bytes
        summary["elapsed_seconds"] = round(time.monotonic() - started_at, 1)
        now = time.monotonic()
        if progress_cb is not None and (force or now - last_report >= 0.3):
            progress_cb(dict(summary))
            last_report = now

    try:
        # Preflight inventory avoids a mysterious 0% for thousands of files and
        # reports a true byte estimate before the CPU-intensive work begins.
        inventory: list[tuple[str, Path, int, bool]] = []
        report("scan", force=True)
        for arc, path in _files_for_transfer(root, config):
            check_cancel()
            if output == path.parent or output in path.parents:
                continue
            size = path.stat().st_size
            if logical_bytes + size > MAX_RESTORE_UNCOMPRESSED:
                raise TransferError("Слишком много данных для одного архива.")
            if len(inventory) >= MAX_FILES:
                raise TransferError("Превышен лимит количества файлов.")
            is_database = _is_sqlite(path)
            inventory.append((arc, path, size, is_database))
            logical_bytes += size
            work_total += size * (2 if is_database else 1)
            report("scan", scanned=len(inventory), current_file=arc)
        summary["files_total"] = len(inventory)
        summary["bytes_total"] = logical_bytes
        report("packing", force=True, current_file="")
        if not inventory:
            raise TransferError("Нет подходящих данных для переноса.")
        with temp.open("wb") as fp:
            with contextlib.suppress(OSError):
                os.chmod(temp, 0o600)
            fp.write(MAGIC)
            fp.write(struct.pack(">H", len(header_bytes)))
            fp.write(header_bytes)
            writer = _EncryptWriter(fp, _pin_key(pin, salt), nonce_prefix, header_bytes)
            # ZIP_STORED wastes archive size on SQLite/JSON. Level 1 delivers
            # reasonable compression while being significantly faster than 6.
            with zipfile.ZipFile(writer, mode="w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=1, allowZip64=True) as archive:
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, separators=(",", ":")))
                with tempfile.TemporaryDirectory(prefix="noxis_snap_", dir=str(output)) as tmp:
                    for arc, path, source_size, is_database in inventory:
                        check_cancel()
                        src = path
                        if is_database:
                            src = Path(tmp) / f"db_{files_count}.sqlite"
                            last_progress = time.monotonic()
                            last_remaining: int | None = None
                            snapshot_base = work_done
                            def db_progress(status: int, remaining: int, total: int) -> None:
                                nonlocal last_progress, last_remaining, work_done
                                check_cancel()
                                now = time.monotonic()
                                if last_remaining is None or remaining < last_remaining:
                                    last_progress = now
                                last_remaining = remaining
                                if now - last_progress > 45.0:
                                    raise TransferError("SQLite-база слишком долго заблокирована. Закройте записывающие задачи и повторите экспорт.")
                                work_done = snapshot_base + int(source_size * max(0, total - remaining) / max(1, total))
                                report("snapshot", current_file=arc,
                                       db_pages_done=max(0, total - remaining), db_pages_total=total)
                            report("snapshot", force=True, current_file=arc, db_pages_done=0, db_pages_total=0)
                            _sqlite_snapshot(path, src, db_progress)
                            work_done = snapshot_base + source_size
                        try:
                            actual_size = src.stat().st_size
                            logical_bytes += actual_size - source_size
                            work_total += actual_size - source_size
                            info = zipfile.ZipInfo.from_file(src, arc)
                            info.compress_type = zipfile.ZIP_DEFLATED
                            info._compresslevel = 1
                            report("packing", force=True, current_file=arc, db_pages_done=0, db_pages_total=0)
                            with src.open("rb") as source, archive.open(info, mode="w", force_zip64=True) as member:
                                while True:
                                    check_cancel()
                                    block = source.read(1024 * 1024)
                                    if not block:
                                        break
                                    member.write(block)
                                    # Source bytes are estimates: backups may be
                                    # smaller/larger than WAL-enabled DB files.
                                    done_bytes += len(block)
                                    work_done += len(block)
                                    report("packing", current_file=arc)
                            files_count += 1
                            # Keep the estimate correct if a live SQLite snapshot
                            # shrank substantially or source changed during scan.
                            done_bytes = min(logical_bytes, max(0, done_bytes))
                            report("packing", current_file=arc, force=True)
                        finally:
                            if src != path:
                                src.unlink(missing_ok=True)
            check_cancel()
            writer.finish()
            report("finalizing", force=True, current_file="")
            fp.flush()
            os.fsync(fp.fileno())
        check_cancel()
        os.replace(temp, dest)
        done_bytes = logical_bytes
        report("done", force=True, current_file="")
        return {"ok": True, "path": str(dest), "filename": name, "pin": pin,
                "files": files_count, "source_bytes": logical_bytes, "archive_bytes": dest.stat().st_size}
    except Exception:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise


def _safe_name(name: str) -> Path:
    pure = PurePosixPath(str(name))
    if (not name or name.startswith(("/", "\\")) or "\\" in name or
        len(name) > 1024 or any(x in {"", ".", ".."} for x in pure.parts) or
        any(":" in x or "\x00" in x for x in pure.parts)):
        raise TransferError("Недопустимый путь внутри архива.")
    parts = pure.parts
    if len(parts) < 2 or parts[0] not in {"data", "external", "external_exports"}:
        raise TransferError("Неизвестная область данных архива.")
    rel = Path(*parts[1:])
    if not _allowed_file(rel):
        raise TransferError("Архив содержит запрещённый тип файла или служебную папку.")
    if parts[0] == "external_exports":
        return Path("exports") / rel
    if parts[0] == "external":
        return Path("device_storage") / rel
    return rel


def _prepare_config(stage_root: Path, dest_root: Path, origin_root: str) -> None:
    cfg = stage_root / "config.yaml"
    if not cfg.exists():
        return
    try:
        import yaml
        raw = yaml.safe_load(cfg.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("config is not a mapping")
        old_root = Path(origin_root).expanduser().resolve() if origin_root else None
        raw_storage = str(raw.get("storage_root") or raw.get("big_storage_root") or "").strip()
        raw_exports = str(raw.get("export_root") or raw.get("exports_root") or "").strip()
        src_storage = _config_path(raw_storage, old_root) if old_root else None
        src_exports = _config_path(raw_exports, old_root) if old_root else None

        def internal_path(src: Path | None) -> Path | None:
            if not src or old_root is None:
                return None
            if src == old_root or old_root in src.parents:
                return dest_root / src.relative_to(old_root)
            return None

        # A blank storage_root is the default in NOXIS: its data are kept under
        # PROJECT_ROOT. Preserve that default instead of relocating them.
        if src_storage is None:
            dst_storage = None
            raw["storage_root"] = ""
        else:
            dst_storage = internal_path(src_storage)
            if dst_storage is None:
                dst_storage = dest_root / "device_storage"
            raw["storage_root"] = str(dst_storage)

        if src_exports is None:
            raw["export_root"] = ""
        else:
            dst_exports = internal_path(src_exports)
            if dst_exports is None and src_storage and dst_storage and (
                src_exports == src_storage or src_storage in src_exports.parents
            ):
                dst_exports = dst_storage / src_exports.relative_to(src_storage)
            if dst_exports is None:
                dst_exports = dest_root / "exports"
            raw["export_root"] = str(dst_exports)

        # Reset native-device-only login state. VK WebView cookies and Android
        # Keystore identities intentionally cannot migrate by copying paths.
        raw["big_storage_root"] = ""
        raw["exports_root"] = ""
        raw["noxis_vk_profile_dir"] = ""
        raw["noxis_biometric_enabled"] = False
        raw["noxis_biometric_requested"] = False
        raw["noxis_biometric_secret_hash"] = ""
        cfg.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
    except Exception as exc:
        raise TransferError("Не удалось адаптировать настройки для нового устройства.") from exc


def stage_restore(encrypted: Path, pin: str, root: Path) -> dict[str, Any]:
    """Validate/decrypt now, apply at next app start. Existing data remain untouched."""
    root = Path(root).resolve()
    encrypted = Path(encrypted).resolve()
    if not encrypted.is_file() or encrypted.stat().st_size > MAX_UPLOAD:
        raise TransferError("Архив отсутствует или превышает ограничение размера.")
    if (root / ".noxis_transfer_pending" / "ready.json").exists():
        raise TransferError("Уже подготовлен один перенос. Перезапустите приложение прежде, чем импортировать другой.")
    work = root / ".noxis_transfer_pending"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=False)
    stage = work / "payload"
    stage.mkdir()
    zip_path = work / "decrypted.zip"
    count = 0
    total = 0
    try:
        _decrypt_archive(encrypted, zip_path, pin)
        with zipfile.ZipFile(zip_path, "r") as archive:
            try:
                manifest_info = archive.getinfo("manifest.json")
                if manifest_info.file_size > 64 * 1024:
                    raise TransferError("Недопустимо большой манифест архива.")
                manifest = json.loads(archive.read("manifest.json"))
            except (KeyError, ValueError, RuntimeError) as exc:
                raise TransferError("В архиве отсутствует корректный манифест NØXIS.") from exc
            if not isinstance(manifest, dict) or manifest.get("format") != "noxis-transfer" or manifest.get("version") != VERSION:
                raise TransferError("Несовместимый формат переноса.")
            infos = archive.infolist()
            targets: set[str] = set()
            if len(infos) > MAX_FILES + 1:
                raise TransferError("Слишком много файлов в архиве.")
            for info in infos:
                if info.filename == "manifest.json":
                    continue
                if info.is_dir():
                    continue
                if info.flag_bits & 1 or (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise TransferError("Недопустимая ссылка или зашифрованный файл внутри архива.")
                rel = _safe_name(info.filename)
                target_key = rel.as_posix().casefold()
                if target_key in targets:
                    raise TransferError("Архив содержит несколько файлов с одинаковым адресом назначения.")
                targets.add(target_key)
                if info.file_size > MAX_RESTORE_UNCOMPRESSED - total:
                    raise TransferError("Превышен максимальный объём распаковки.")
                total += info.file_size
                target = stage / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                count += 1
        _prepare_config(stage, root, str(manifest.get("origin_root") or ""))
        zip_path.unlink(missing_ok=True)
        marker = {"version": VERSION, "created_at": int(time.time()), "files": count, "bytes": total}
        temp_marker = work / "ready.tmp"
        temp_marker.write_text(json.dumps(marker, separators=(",", ":")), encoding="utf-8")
        os.replace(temp_marker, work / "ready.json")
        return {"ok": True, "staged": True, "files": count, "bytes": total, "restart_required": True}
    except Exception:
        with contextlib.suppress(OSError):
            shutil.rmtree(work)
        raise


def _prepare_device_identities(stage: Path) -> None:
    # E2EE keys are portable, device bearer sessions are not: sharing a device
    # id lets a login on the destination invalidate the original installation.
    identities = stage / "noxis_messenger"
    paths = [identities / "identity.json", *sorted((identities / "account_identities").glob("identity-*.json")),
             *sorted((identities / "noxis_account_identities").glob("identity-*.json"))]
    mapping: dict[str, str] = {}
    for path in paths:
        for component in (path, *path.parents):
            if component.is_symlink():
                raise TransferError("Обнаружена недопустимая ссылка в подготовленном переносе.")
            if component == stage:
                break
        if not path.is_file():
            continue
        raw = json.loads(path.read_text("utf-8"))
        if not isinstance(raw, dict) or raw.get("format") != "noxis-messenger-identity-v1":
            continue
        old = str(raw.get("device_id") or "")
        raw["device_id"] = mapping.setdefault(old, "nxdev_" + secrets.token_hex(16))
        raw["device_token"] = ""
        path.write_text(json.dumps(raw, ensure_ascii=False, separators=(",", ":")), "utf-8")


def apply_pending_restore(root: Path) -> dict[str, Any]:
    """Call once, before the database/HTTP service is constructed on startup."""
    root = Path(root).resolve()
    work = root / ".noxis_transfer_pending"
    marker = work / "ready.json"
    if not marker.is_file():
        return {"applied": False}
    stage = work / "payload"
    if not stage.is_dir():
        raise TransferError("Подготовленный архив переноса повреждён.")
    _prepare_device_identities(stage)
    # Do not traverse symlinks in the staged tree, even if the directory was
    # edited between the upload and restart.
    files = sorted(p for p in stage.rglob("*") if p.is_file())
    rollback = root / ".noxis_transfer_rollback"
    if rollback.exists():
        raise TransferError("Незавершённое восстановление: обнаружен каталог отката. Не перезаписывайте данные.")
    rollback.mkdir(parents=True)
    processed: list[tuple[Path, Path, Path | None]] = []
    sidecar_backups: list[tuple[Path, Path]] = []
    try:
        for staged in files:
            if staged.is_symlink():
                raise TransferError("Обнаружена недопустимая ссылка в подготовленном переносе.")
            rel = staged.relative_to(stage)
            if not _allowed_file(rel):
                raise TransferError("Недопустимый файл в подготовленном переносе.")
            dest = root / rel
            for parent in [dest, *dest.parents]:
                if parent == root.parent:
                    break
                if parent.is_symlink():
                    raise TransferError("Обнаружена ссылка в пути назначения.")
            dest.parent.mkdir(parents=True, exist_ok=True)
            # An old crash may leave WAL/journal files even after the DB is
            # closed. Never attach these journals to a freshly restored DB.
            if dest.suffix.lower() in _DB_EXT:
                for suffix in ("-wal", "-shm", "-journal"):
                    sidecar = Path(str(dest) + suffix)
                    if sidecar.is_symlink():
                        raise TransferError("Обнаружена недопустимая ссылка у SQLite-журнала.")
                    if sidecar.exists():
                        journal_backup = rollback / rel.parent / (rel.name + suffix)
                        journal_backup.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(sidecar, journal_backup)
                        sidecar_backups.append((sidecar, journal_backup))
            backup = None
            if dest.exists():
                backup = rollback / rel
                backup.parent.mkdir(parents=True, exist_ok=True)
                os.replace(dest, backup)
            try:
                os.replace(staged, dest)
            except Exception:
                if backup is not None:
                    os.replace(backup, dest)
                raise
            processed.append((staged, dest, backup))
        shutil.rmtree(work)
        shutil.rmtree(rollback)
        return {"applied": True, "files": len(processed)}
    except Exception:
        for staged, dest, backup in reversed(processed):
            with contextlib.suppress(OSError):
                staged.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists():
                    os.replace(dest, staged)
                if backup is not None:
                    os.replace(backup, dest)
        for sidecar, journal_backup in reversed(sidecar_backups):
            with contextlib.suppress(OSError):
                if journal_backup.exists():
                    os.replace(journal_backup, sidecar)
        with contextlib.suppress(OSError):
            shutil.rmtree(rollback)
        raise


def receive_upload(stream: Any, length: int, dest: Path) -> Path:
    if not 0 < length <= MAX_UPLOAD:
        raise TransferError("Неверный размер передаваемого архива (максимум 8 ГиБ).")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as output:
        remaining = length
        while remaining:
            chunk = stream.read(min(1024 * 1024, remaining))
            if not chunk:
                raise TransferError("Загрузка архива оборвалась.")
            output.write(chunk)
            remaining -= len(chunk)
    return dest


# Transfer tickets are ephemeral; PINs are not written to application logs or
# the data directory. Downloading a finished archive requires local UI auth.

_TRANSFER_LOCK = threading.Lock()
_TRANSFER_JOBS: dict[str, dict[str, Any]] = {}
_TRANSFER_DOWNLOADS: dict[str, tuple[Path, float]] = {}
_TRANSFER_CANCEL: dict[str, threading.Event] = {}


def start_create_job(root: Path) -> str:
    root = Path(root).resolve()
    with _TRANSFER_LOCK:
        if any(row.get("state") in {"running", "cancelling"} for row in _TRANSFER_JOBS.values()):
            raise TransferError("Экспорт уже выполняется. Дождитесь завершения текущей упаковки.")
        job_id = secrets.token_urlsafe(18)
        _TRANSFER_JOBS[job_id] = {"state": "running", "started_at": time.time(),
                                  "stage": "scan", "files_done": 0, "percent": 0}
        cancel_event = threading.Event()
        _TRANSFER_CANCEL[job_id] = cancel_event

    def progress(snapshot: dict[str, Any]) -> None:
        with _TRANSFER_LOCK:
            if job_id in _TRANSFER_JOBS:
                _TRANSFER_JOBS[job_id].update(snapshot)

    def work() -> None:
        try:
            result = create_archive(root, progress_cb=progress, cancel_cb=cancel_event.is_set)
            ticket = secrets.token_urlsafe(24)
            with _TRANSFER_LOCK:
                _TRANSFER_DOWNLOADS[ticket] = (Path(result.pop("path")), time.time())
                _TRANSFER_JOBS[job_id] = {"state": "done", "ticket": ticket, **result}
        except Exception as exc:
            with _TRANSFER_LOCK:
                _TRANSFER_JOBS[job_id] = {"state": "cancelled" if cancel_event.is_set() else "error",
                                          "error": f"{type(exc).__name__}: {exc}"}
        finally:
            with _TRANSFER_LOCK:
                _TRANSFER_CANCEL.pop(job_id, None)

    threading.Thread(target=work, name="noxis-data-transfer-export", daemon=True).start()
    return job_id


def cancel_create_job(job_id: str) -> dict[str, Any]:
    with _TRANSFER_LOCK:
        job = _TRANSFER_JOBS.get(str(job_id))
        if job is None:
            raise TransferError("Задание не найдено.")
        if job.get("state") not in {"running", "cancelling"}:
            return dict(job)
        event = _TRANSFER_CANCEL.get(str(job_id))
        if event is not None:
            event.set()
        job["state"] = "cancelling"
        return dict(job)


def transfer_job_status(job_id: str) -> dict[str, Any]:
    with _TRANSFER_LOCK:
        result = _TRANSFER_JOBS.get(str(job_id))
        if result is None:
            raise TransferError("Операция переноса не найдена (возможно, приложение перезапущено).")
        return dict(result)


def transfer_download_path(ticket: str) -> Path:
    with _TRANSFER_LOCK:
        value = _TRANSFER_DOWNLOADS.get(str(ticket))
    if value is None or time.time() - value[1] > 6 * 3600 or not value[0].is_file():
        raise TransferError("Ссылка на архив недействительна. Выполните экспорт заново.")
    return value[0]
