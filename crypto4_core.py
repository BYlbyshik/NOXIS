from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import mimetypes
import os
import shutil
import struct
import tempfile
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from noxis_crypto_aead import ChaCha20Poly1305, CRYPTO_BACKEND
from noxis_key_utils import gen_key as _gen_key, normalize_key as _normalize_key, validate_key as _validate_key

try:
    from PIL import Image, ExifTags
except Exception:  # pragma: no cover - optional dep
    Image = None
    ExifTags = None


# ================= ORIGINAL CRYPTO4 LOGIC =================


def gen_key() -> str:
    return _gen_key()



def kdf(key_hex: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        bytes.fromhex(key_hex),
        salt,
        200000,
        32,
    )



def chaos_fwd(data: bytes, key: bytes) -> bytes:
    d = bytearray(data)
    seed = int.from_bytes(key[:4], "big")

    for i in range(len(d)):
        d[i] ^= (key[i % len(key)] + seed) & 0xFF

    for i in range(len(d)):
        j = (i * 31 + seed) % len(d)
        d[i], d[j] = d[j], d[i]

    return bytes(d)



def chaos_rev(data: bytes, key: bytes) -> bytes:
    d = bytearray(data)
    seed = int.from_bytes(key[:4], "big")

    for i in reversed(range(len(d))):
        j = (i * 31 + seed) % len(d)
        d[i], d[j] = d[j], d[i]

    for i in range(len(d)):
        d[i] ^= (key[i % len(key)] + seed) & 0xFF

    return bytes(d)



def pack(salt: bytes, nonce: bytes, tag: bytes, ct: bytes) -> str:
    return base64.b64encode(salt + nonce + tag + ct).decode()



def unpack(blob: str) -> Tuple[bytes, bytes, bytes, bytes]:
    raw = base64.b64decode(blob.encode())
    return raw[:16], raw[16:28], raw[28:44], raw[44:]



def encrypt(text: str, key_hex: str) -> str:
    print("[ENC] start")

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = kdf(key_hex, salt)
    cipher = ChaCha20Poly1305(key)

    print("[ENC] chaos forward")
    pre = chaos_fwd(text.encode(), key)

    print("[ENC] AEAD encrypt")
    ct = cipher.encrypt(nonce, pre, None)

    tag = ct[-16:]
    ct = ct[:-16]

    print("[ENC] done")
    return pack(salt, nonce, tag, ct)



def decrypt(blob: str, key_hex: str) -> str:
    print("[DEC] start")

    try:
        salt, nonce, tag, ct = unpack(blob)
    except Exception:
        return "BROKEN DATA"

    key = kdf(key_hex, salt)
    cipher = ChaCha20Poly1305(key)

    try:
        print("[DEC] AEAD decrypt")
        pre = cipher.decrypt(nonce, ct + tag, None)
    except Exception:
        return "WRONG KEY OR CORRUPTED DATA"

    print("[DEC] chaos reverse")
    return chaos_rev(pre, key).decode(errors="ignore")


def encrypt_bytes_blob(data: bytes, key_hex: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = kdf(normalize_key(key_hex), salt)
    cipher = ChaCha20Poly1305(key)
    pre = chaos_fwd(bytes(data), key)
    return salt + nonce + cipher.encrypt(nonce, pre, None)


def decrypt_bytes_blob(blob: bytes, key_hex: str) -> bytes:
    if len(blob) < 16 + 12 + 16:
        raise ValueError("Скрытый блок слишком короткий.")
    salt = blob[:16]
    nonce = blob[16:28]
    ct = blob[28:]
    key = kdf(normalize_key(key_hex), salt)
    cipher = ChaCha20Poly1305(key)
    pre = cipher.decrypt(nonce, ct, None)
    return chaos_rev(pre, key)


# ================= GUI HELPERS =================

HEX_KEY_LEN = 64
MAGIC = "ZEROTRACE3"
MAGIC4 = "ZEROTRACE4"
ENCODING = "utf-8"
APP_TEMP_DIRNAME = "zerotrace_temp"
MAX_WORKERS = 512

HIDDEN_MAGIC = b"ZTSTEG1!"
HIDDEN_VERSION = 1
HIDDEN_FOOTER_STRUCT = struct.Struct(">QQ")
HIDDEN_FOOTER_SIZE = len(HIDDEN_MAGIC) + HIDDEN_FOOTER_STRUCT.size
COPY_BUF_SIZE = 1024 * 1024

LogCb = Optional[Callable[[str], None]]
ProgressCb = Optional[Callable[[int, int, str], None]]
CancelCb = Optional[Callable[[], bool]]


@dataclass(frozen=True)
class OperationResult:
    ok: bool
    value: str
    logs: str
    error: str = ""


@dataclass(frozen=True)
class FileOperationResult:
    ok: bool
    cancelled: bool
    output_path: str
    error: str = ""


@dataclass(frozen=True)
class HiddenExtractResult:
    ok: bool
    mode: str
    text: str
    output_path: str
    tag: str
    logs: str
    error: str = ""


@dataclass(frozen=True)
class HiddenRecordInfo:
    start: int
    end: int
    meta_len: int
    payload_len: int
    meta: Dict[str, Any]


@dataclass(frozen=True)
class HiddenScanResult:
    ok: bool
    text: str
    count: int
    error: str = ""


@dataclass(frozen=True)
class HiddenListResult:
    ok: bool
    records: List[Dict[str, Any]]
    error: str = ""



def normalize_key(key_hex: str) -> str:
    return _normalize_key(key_hex)


def validate_key(key_hex: str) -> Tuple[bool, str]:
    return _validate_key(key_hex)


def _capture_logs(fn: Callable[..., str], *args) -> Tuple[str, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        value = fn(*args)
    return value, buf.getvalue().strip()



def encrypt_with_logs(text: str, key_hex: str) -> OperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return OperationResult(False, "", "", err)
    value, logs = _capture_logs(encrypt, text, normalize_key(key_hex))
    # Text-mode ZeroTrace values are self-identifying from v0.6.4 onward.
    # Low-level encrypt() remains unchanged because file containers use it.
    if not value.startswith("ZTMSG5:"):
        value = "ZTMSG5:" + value
    return OperationResult(True, value, logs)



def decrypt_with_logs(blob: str, key_hex: str) -> OperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return OperationResult(False, "", "", err)
    raw = blob.strip()
    if raw.startswith("ZTMSG5:"):
        raw = raw[len("ZTMSG5:"):]
    value, logs = _capture_logs(decrypt, raw, normalize_key(key_hex))
    ok = value not in {"BROKEN DATA", "WRONG KEY OR CORRUPTED DATA"}
    return OperationResult(ok, value, logs, "" if ok else value)



def _call_log(log_cb: LogCb, message: str) -> None:
    if log_cb:
        try:
            log_cb(str(message))
        except Exception:
            pass



def _call_progress(progress_cb: ProgressCb, done: int, total: int, stage: str) -> None:
    if progress_cb:
        try:
            progress_cb(int(done), int(total), str(stage))
        except Exception:
            pass



def _is_cancelled(cancel_cb: CancelCb) -> bool:
    if not cancel_cb:
        return False
    try:
        return bool(cancel_cb())
    except Exception:
        return False



def _safe_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except Exception:
        num = default
    return max(low, min(high, num))



def chunk_hint_text(chunk_kb: int, workers: int) -> str:
    ck = _safe_int(chunk_kb, 1024, 128, 1024 * 1024)
    wk = _safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS)
    # Rough upper bound: bytes, base64 text, encrypted text, futures/queues, plus slack.
    peak_bytes = ck * 1024 * (wk * 4 + 3) + 12 * 1024 * 1024
    peak_mb = max(16, int((peak_bytes + 1024 * 1024 - 1) / (1024 * 1024)))
    cpu = max(1, os.cpu_count() or 1)
    if peak_mb <= 96:
        tier = "обычно подходит даже слабым устройствам"
    elif peak_mb <= 256:
        tier = "нормально для 4-6 ГБ RAM"
    elif peak_mb <= 512:
        tier = "лучше для 8+ ГБ RAM"
    else:
        tier = "желательно 12-16+ ГБ RAM"
    perf = "потоков больше числа ядер обычно почти не ускоряют" if wk > cpu else "можно поднять потоки для лучшей загрузки CPU"
    return f"Пик RAM примерно {peak_mb} МБ. Ядер CPU: {cpu}, {tier}; {perf}."



def _default_temp_dir(temp_dir: str | None = None) -> Path:
    raw = (temp_dir or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path(tempfile.gettempdir()).resolve() / APP_TEMP_DIRNAME



def cleanup_temp_artifacts(temp_dir: str | None = None, log_cb: LogCb = None) -> int:
    root = _default_temp_dir(temp_dir)
    if not root.exists():
        return 0
    removed = 0
    for child in list(root.iterdir()):
        try:
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=False)
            else:
                child.unlink(missing_ok=True)
            removed += 1
        except Exception as e:
            _call_log(log_cb, f"Не удалось удалить {child}: {e}")
    _call_log(log_cb, f"Очистка temp завершена: удалено {removed} объектов.")
    return removed



def _unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    parent = path.parent
    idx = 2
    while True:
        cand = parent / f"{stem} ({idx}){suffix}"
        if not cand.exists():
            return cand
        idx += 1



def _is_readable_regular_file(path: Path, log_cb: LogCb = None) -> bool:
    try:
        if not path.is_file():
            return False
        # Some Windows reparse/symlink-like entries may report as files but fail
        # with WinError 1920 when opened.  Touch the file here so the caller can
        # skip it instead of aborting the whole archive update.
        with path.open("rb") as fp:
            fp.read(1)
        return True
    except Exception as exc:
        _call_log(log_cb, f"Пропущен недоступный файл: {path} ({exc})")
        return False


def _iter_source_files(source: Path, recursive: bool, log_cb: LogCb = None) -> list[Path]:
    files: list[Path] = []
    if _is_readable_regular_file(source, log_cb):
        return [source]
    if not source.exists() or not source.is_dir():
        return []
    try:
        iterator = source.rglob("*") if recursive else source.iterdir()
        for p in iterator:
            if _is_readable_regular_file(p, log_cb):
                files.append(p)
    except Exception as exc:
        _call_log(log_cb, f"Пропущена часть каталога: {source} ({exc})")
    files.sort(key=lambda p: str(p).lower())
    return files



def _human_name_for_container(source: Path) -> str:
    if source.is_dir():
        return f"{source.name}.zerotrace"
    return f"{source.stem}.zerotrace"



def _guess_mime(path: Path) -> str:
    mime, _enc = mimetypes.guess_type(str(path))
    return mime or "application/octet-stream"



def _extract_metadata(path: Path) -> Dict[str, Any]:
    stat = path.stat()
    meta: Dict[str, Any] = {
        "name": path.name,
        "suffix": path.suffix,
        "size": int(stat.st_size),
        "mtime": int(stat.st_mtime),
        "mime": _guess_mime(path),
    }
    if Image is None:
        return meta
    try:
        with Image.open(path) as img:
            meta["image"] = {"format": img.format or "", "size": list(img.size), "mode": img.mode or ""}
            exif_raw = getattr(img, "getexif", lambda: None)()
            if exif_raw:
                tags: Dict[str, Any] = {}
                tag_names = getattr(ExifTags, "TAGS", {}) if ExifTags is not None else {}
                for key, value in exif_raw.items():
                    name = str(tag_names.get(key, key))
                    sval = value if isinstance(value, (int, float, str, bool)) else str(value)
                    if isinstance(sval, str) and len(sval) > 200:
                        sval = sval[:200] + "…"
                    tags[name] = sval
                if tags:
                    meta["exif"] = tags
    except Exception:
        pass
    return meta



def _sanitize_image_to_temp(source: Path, temp_root: Path, log_cb: LogCb = None) -> Optional[Path]:
    if Image is None:
        _call_log(log_cb, "Pillow не найден — удалить метаданные без перекодирования не получится.")
        return None
    suffix = source.suffix.lower()
    if suffix not in {".jpg", ".jpeg", ".png", ".webp", ".bmp"}:
        return None
    temp_root.mkdir(parents=True, exist_ok=True)
    out = temp_root / f"sanitized_{time.time_ns()}{suffix}"
    try:
        with Image.open(source) as img:
            save_kwargs: Dict[str, Any] = {}
            fmt = (img.format or suffix.lstrip(".")).upper()
            if fmt in {"JPEG", "JPG"}:
                fmt = "JPEG"
                save_kwargs["quality"] = 95
                save_kwargs["optimize"] = True
            img.save(out, format=fmt, **save_kwargs)
        _call_log(log_cb, f"Метаданные удалены через пересохранение: {source.name}")
        return out
    except Exception as e:
        _call_log(log_cb, f"Не удалось удалить метаданные у {source.name}: {e}")
        with contextlib.suppress(Exception):
            out.unlink(missing_ok=True)
        return None



def _encrypt_chunk_text(chunk: bytes, key_hex: str) -> str:
    return encrypt(base64.b64encode(chunk).decode("ascii"), key_hex)



def _decrypt_chunk_text(blob: str, key_hex: str) -> bytes:
    value = decrypt(blob, key_hex)
    if value in {"BROKEN DATA", "WRONG KEY OR CORRUPTED DATA"}:
        raise ValueError(value)
    return base64.b64decode(value.encode("ascii"))



def _write_encrypted_stream(
    src_path: Path,
    out_fp,
    key_hex: str,
    chunk_kb: int,
    workers: int,
    total_done_ref: list[int],
    total_bytes: int,
    stage_prefix: str,
    progress_cb: ProgressCb,
    cancel_cb: CancelCb,
) -> None:
    chunk_size = _safe_int(chunk_kb, 1024, 128, 1024 * 1024) * 1024
    worker_count = _safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS)

    next_read = 0
    next_write = 0
    eof = False
    pending: Dict[int, tuple[Future[str], int]] = {}

    with src_path.open("rb") as f, ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="zt-enc") as pool:
        while not eof or pending:
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")

            while not eof and len(pending) < worker_count:
                chunk = f.read(chunk_size)
                if not chunk:
                    eof = True
                    break
                pending[next_read] = (pool.submit(_encrypt_chunk_text, chunk, key_hex), len(chunk))
                next_read += 1

            slot = pending.get(next_write)
            if slot is None:
                if pending:
                    wait([f for f, _n in pending.values()], return_when=FIRST_COMPLETED)
                continue
            fut, chunk_len = slot
            if not fut.done():
                wait([fut], return_when=FIRST_COMPLETED)
                continue

            enc_line = fut.result()
            pending.pop(next_write)
            next_write += 1
            out_fp.write("CHUNK ")
            out_fp.write(enc_line)
            out_fp.write("\n")
            total_done_ref[0] += chunk_len
            _call_progress(progress_cb, total_done_ref[0], total_bytes, stage_prefix)



def _read_encrypted_stream(
    in_fp,
    out_fp,
    key_hex: str,
    workers: int,
    total_done_ref: list[int],
    total_bytes: int,
    stage_prefix: str,
    progress_cb: ProgressCb,
    cancel_cb: CancelCb,
) -> str:
    worker_count = _safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS)
    next_read = 0
    next_write = 0
    pending: Dict[int, Future[bytes]] = {}

    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="zt-dec") as pool:
        while True:
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")

            while len(pending) < worker_count:
                pos = in_fp.tell()
                raw = in_fp.readline()
                if not raw:
                    raise ValueError("Контейнер повреждён: отсутствует ENDENTRY.")
                line = raw.rstrip("\n")
                if line == "ENDENTRY":
                    # flush pending and finish
                    while pending:
                        fut = pending.get(next_write)
                        if fut is None:
                            wait(list(pending.values()), return_when=FIRST_COMPLETED)
                            continue
                        if not fut.done():
                            wait([fut], return_when=FIRST_COMPLETED)
                            continue
                        data = fut.result()
                        pending.pop(next_write)
                        next_write += 1
                        out_fp.write(data)
                        total_done_ref[0] += len(data)
                        _call_progress(progress_cb, total_done_ref[0], total_bytes, stage_prefix)
                    return line
                if not line.startswith("CHUNK "):
                    raise ValueError(f"Контейнер повреждён рядом с позицией {pos}: ожидался CHUNK/ENDENTRY")
                pending[next_read] = pool.submit(_decrypt_chunk_text, line[6:], key_hex)
                next_read += 1

            fut = pending.get(next_write)
            if fut is None:
                if pending:
                    wait(list(pending.values()), return_when=FIRST_COMPLETED)
                continue
            if not fut.done():
                wait([fut], return_when=FIRST_COMPLETED)
                continue
            data = fut.result()
            pending.pop(next_write)
            next_write += 1
            out_fp.write(data)
            total_done_ref[0] += len(data)
            _call_progress(progress_cb, total_done_ref[0], total_bytes, stage_prefix)



def _manifest_header(source: Path, files: list[Path], recursive: bool, total_bytes: int, metadata_mode: str, chunk_kb: int) -> Dict[str, Any]:
    return {
        "version": 3,
        "kind": "folder" if source.is_dir() else "file",
        "root_name": source.name,
        "source_name": source.name,
        "file_count": len(files),
        "total_bytes": int(total_bytes),
        "recursive": bool(recursive),
        "metadata_mode": metadata_mode,
        "chunk_kb": int(chunk_kb),
        "created_ts": int(time.time()),
    }



def encrypt_path_to_container(
    source_path: str,
    output_dir: str,
    key_hex: str,
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    """Create a ZeroTrace container.

    New containers are written as ZEROTRACE4: the visible file contains only a
    small public header and anonymous file records.  Names, relative paths,
    sizes, MIME types and optional metadata are kept inside an encrypted
    manifest, so Explorer listing also requires the key.  ZEROTRACE3 remains
    readable for backward compatibility.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)

    source = Path(source_path).expanduser().resolve()
    if not source.exists():
        return FileOperationResult(False, False, "", "Источник не найден.")

    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)

    files = _iter_source_files(source, recursive, log_cb=log_cb)
    if not files:
        return FileOperationResult(False, False, "", "Нет доступных файлов для упаковки.")

    sanitized_map: Dict[Path, Path] = {}
    temp_workspace = temp_root / f"enc_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    part_path = temp_workspace / f"{_human_name_for_container(source)}.part"
    final_path = _unique_path(output_root / _human_name_for_container(source))

    try:
        total_bytes = 0
        manifest_entries: List[Dict[str, Any]] = []
        packed_files: List[Path] = []
        for fp in files:
            try:
                use_path = fp
                if metadata_mode == "delete":
                    sanitized = _sanitize_image_to_temp(fp, temp_workspace, log_cb=log_cb)
                    if sanitized is not None:
                        use_path = sanitized
                        sanitized_map[fp] = sanitized
                stat = use_path.stat()
                size = int(stat.st_size)
                rel_path = fp.name if source.is_file() else str(fp.relative_to(source)).replace("\\", "/")
                entry: Dict[str, Any] = {
                    "id": f"f{len(packed_files):08d}",
                    "rel_path": rel_path,
                    "name": fp.name,
                    "size": size,
                    "mtime": int(fp.stat().st_mtime),
                    "mime": _guess_mime(fp),
                }
                if metadata_mode == "encrypt":
                    try:
                        meta = _extract_metadata(fp)
                    except Exception as exc:
                        meta = {}
                        _call_log(log_cb, f"Метаданные пропущены для {fp}: {exc}")
                    if meta:
                        entry["meta"] = meta
                total_bytes += size
                packed_files.append(fp)
                manifest_entries.append(entry)
            except Exception as exc:
                _call_log(log_cb, f"Пропущен файл при подготовке: {fp} ({exc})")

        files = packed_files
        if not files:
            return FileOperationResult(False, False, "", "Все файлы оказались недоступны для упаковки.")

        manifest = _manifest_header(source, files, recursive, total_bytes, metadata_mode, chunk_kb)
        manifest["version"] = 4
        manifest["manifest_encrypted"] = True
        manifest["entries"] = manifest_entries
        public_header = {
            "version": 4,
            "created_ts": int(manifest.get("created_ts") or time.time()),
            "format": "encrypted-manifest",
        }
        total_done = [0]
        _call_progress(progress_cb, 0, total_bytes, "Подготовка контейнера")
        _call_log(log_cb, f"Создаю контейнер: {final_path.name}")
        _call_log(log_cb, f"Файлов: {len(files)}, байт: {total_bytes}")
        _call_log(log_cb, "Формат: ZEROTRACE4, имена/размеры/метаданные в зашифрованном manifest.")

        with part_path.open("w", encoding=ENCODING, newline="\n") as out_fp:
            out_fp.write(MAGIC4 + "\n")
            out_fp.write(json.dumps(public_header, ensure_ascii=False, separators=(",", ":")) + "\n")
            manifest_blob = encrypt(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")), key_hex)
            out_fp.write("MANIFEST " + manifest_blob + "\n")

            for idx, fp in enumerate(files, 1):
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                use_path = sanitized_map.get(fp, fp)
                entry = manifest_entries[idx - 1]
                rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}")
                out_fp.write("FILE " + str(entry["id"]) + "\n")
                stage = f"Шифрование {idx}/{len(files)}: {rel_path}"
                _call_log(log_cb, stage)
                try:
                    _write_encrypted_stream(
                        use_path,
                        out_fp,
                        key_hex,
                        chunk_kb,
                        workers,
                        total_done,
                        total_bytes,
                        stage,
                        progress_cb,
                        cancel_cb,
                    )
                except Exception as exc:
                    raise RuntimeError(f"Не удалось зашифровать уже подготовленный файл {fp}: {exc}") from exc
                out_fp.write("ENDENTRY\n")

            out_fp.write("END\n")

        final_path.parent.mkdir(parents=True, exist_ok=True)
        os.replace(part_path, final_path)
        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Контейнер сохранён: {final_path}")
        return FileOperationResult(True, False, str(final_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as e:
        _call_log(log_cb, f"Ошибка: {e}")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(e))
    finally:
        for tmp in sanitized_map.values():
            with contextlib.suppress(Exception):
                tmp.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)


def _move_tree_contents(src_root: Path, dst_root: Path) -> None:
    dst_root.mkdir(parents=True, exist_ok=True)
    for child in src_root.rglob("*"):
        rel = child.relative_to(src_root)
        target = dst_root / rel
        if child.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(child, target)



def decrypt_container_to_path(
    container_path: str,
    output_dir: str,
    key_hex: str,
    chunk_kb: int = 1024,
    workers: int = 1,
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)

    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")

    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_workspace = temp_root / f"dec_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)

    try:
        with container.open("r", encoding=ENCODING, newline="") as in_fp:
            magic = in_fp.readline().rstrip("\n")
            if magic not in {MAGIC, MAGIC4}:
                raise ValueError("Неподдерживаемый формат контейнера.")
            header_line = in_fp.readline()
            if not header_line:
                raise ValueError("Пустой заголовок контейнера.")
            header = json.loads(header_line)

            if magic == MAGIC4:
                manifest = _read_v4_manifest(in_fp, key_hex)
                header = manifest
                entries = list(manifest.get("entries") or [])
                entry_by_id = {str(e.get("id") or f"f{i:08d}"): e for i, e in enumerate(entries)}
                ordered_entries = iter(entries)
            else:
                entries = []
                entry_by_id = {}
                ordered_entries = iter(())

            total_bytes = max(1, int(header.get("total_bytes", 1) or 1))
            kind = str(header.get("kind", "file") or "file")
            root_name = str(header.get("root_name", "restored") or "restored")
            _call_log(log_cb, f"Открыт контейнер: {container.name}")
            _call_log(log_cb, f"Тип: {kind}, файлов: {header.get('file_count', '?')}")
            if magic == MAGIC4:
                _call_log(log_cb, "Manifest расшифрован: имена/размеры/метаданные защищены.")
            _call_progress(progress_cb, 0, total_bytes, "Подготовка восстановления")

            total_done = [0]
            file_index = 0
            first_rel_name = "restored.bin"
            while True:
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                raw = in_fp.readline()
                if not raw:
                    raise ValueError("Контейнер повреждён: нет END.")
                line = raw.rstrip("\n")
                if line == "END":
                    break
                if not line:
                    continue

                if magic == MAGIC4:
                    if not line.startswith("FILE "):
                        raise ValueError("Контейнер повреждён: ожидался FILE.")
                    file_id = line[5:].strip()
                    entry = entry_by_id.get(file_id)
                    if entry is None:
                        try:
                            entry = next(ordered_entries)
                        except StopIteration:
                            raise ValueError(f"Нет записи manifest для FILE {file_id}.")
                    rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}")
                else:
                    if not line.startswith("ENTRY "):
                        raise ValueError("Контейнер повреждён: ожидался ENTRY.")
                    entry = json.loads(line[6:])
                    rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}")
                    pos = in_fp.tell()
                    next_line = in_fp.readline()
                    if not next_line:
                        raise ValueError("Контейнер повреждён после ENTRY.")
                    stripped = next_line.rstrip("\n")
                    if stripped.startswith("META "):
                        try:
                            _ = decrypt(stripped[5:], key_hex)
                            _call_log(log_cb, f"Метаданные найдены для {rel_path}")
                        except Exception:
                            _call_log(log_cb, f"Не удалось прочитать шифрованные метаданные для {rel_path}")
                    else:
                        in_fp.seek(pos)

                safe_rel = Path(str(rel_path).replace("\\", "/"))
                if safe_rel.is_absolute() or ".." in safe_rel.parts:
                    raise ValueError(f"Небезопасный путь в контейнере: {rel_path}")
                if file_index == 0:
                    first_rel_name = safe_rel.name
                file_index += 1
                target_temp = temp_workspace / (root_name if kind == "folder" else "") / safe_rel
                part_target = target_temp.with_suffix(target_temp.suffix + ".part")
                part_target.parent.mkdir(parents=True, exist_ok=True)
                stage = f"Расшифрование {file_index}: {rel_path}"
                _call_log(log_cb, stage)
                with part_target.open("wb") as out_fp:
                    _read_encrypted_stream(
                        in_fp,
                        out_fp,
                        key_hex,
                        workers,
                        total_done,
                        total_bytes,
                        stage,
                        progress_cb,
                        cancel_cb,
                    )
                os.replace(part_target, target_temp)

        if kind == "folder":
            extracted_root = temp_workspace / root_name
            final_root = _unique_path(output_root / root_name)
            final_root.parent.mkdir(parents=True, exist_ok=True)
            os.replace(extracted_root, final_root)
            out_path = final_root
        else:
            temp_files = [p for p in temp_workspace.rglob("*") if p.is_file()]
            if not temp_files:
                raise ValueError("В контейнере не найдено файлов.")
            src_file = temp_files[0]
            final_file = _unique_path(output_root / first_rel_name)
            final_file.parent.mkdir(parents=True, exist_ok=True)
            os.replace(src_file, final_file)
            out_path = final_file

        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Восстановлено: {out_path}")
        return FileOperationResult(True, False, str(out_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as e:
        _call_log(log_cb, f"Ошибка: {e}")
        return FileOperationResult(False, False, "", str(e))
    finally:
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)


def _normalize_hidden_tag(tag: str) -> str:
    return " ".join((tag or "").strip().split())[:80]



def _match_hidden_tag(meta: Dict[str, Any], wanted_tag: str) -> bool:
    wanted = _normalize_hidden_tag(wanted_tag).lower()
    have = _normalize_hidden_tag(str(meta.get("tag") or "")).lower()
    if not wanted:
        return True
    return have == wanted


def _format_hidden_ts(value: Any) -> str:
    try:
        ts = int(value or 0)
    except Exception:
        ts = 0
    if ts <= 0:
        return "-"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    except Exception:
        return str(ts)



def _hidden_meta_bytes(meta: Dict[str, Any]) -> bytes:
    return json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode(ENCODING)



def _append_hidden_record(carrier: Path, meta: Dict[str, Any], enc_payload: bytes) -> None:
    meta_bytes = _hidden_meta_bytes(meta)
    footer = HIDDEN_MAGIC + HIDDEN_FOOTER_STRUCT.pack(len(meta_bytes), len(enc_payload))
    with carrier.open("ab") as fp:
        fp.write(meta_bytes)
        fp.write(enc_payload)
        fp.write(footer)



def _scan_hidden_records(carrier: Path) -> Tuple[int, List[HiddenRecordInfo]]:
    size = int(carrier.stat().st_size)
    pos = size
    found_rev: List[HiddenRecordInfo] = []
    with carrier.open("rb") as fp:
        while pos >= HIDDEN_FOOTER_SIZE:
            fp.seek(pos - HIDDEN_FOOTER_SIZE)
            footer = fp.read(HIDDEN_FOOTER_SIZE)
            if len(footer) != HIDDEN_FOOTER_SIZE or not footer.startswith(HIDDEN_MAGIC):
                break
            try:
                meta_len, payload_len = HIDDEN_FOOTER_STRUCT.unpack(footer[len(HIDDEN_MAGIC):])
            except Exception:
                break
            if meta_len <= 2 or payload_len <= 0:
                break
            start = pos - HIDDEN_FOOTER_SIZE - int(meta_len) - int(payload_len)
            if start < 0:
                break
            fp.seek(start)
            meta_bytes = fp.read(int(meta_len))
            if len(meta_bytes) != int(meta_len):
                break
            try:
                meta = json.loads(meta_bytes.decode(ENCODING))
            except Exception:
                break
            if not isinstance(meta, dict):
                break
            if str(meta.get("record_type") or "") != "hidden_payload":
                break
            if int(meta.get("version") or 0) != HIDDEN_VERSION:
                break
            found_rev.append(
                HiddenRecordInfo(
                    start=start,
                    end=pos,
                    meta_len=int(meta_len),
                    payload_len=int(payload_len),
                    meta=meta,
                )
            )
            pos = start
    found_rev.reverse()
    return pos, found_rev



def _copy_range(src_fp, dst_fp, start: int, end: int, buf_size: int = COPY_BUF_SIZE) -> None:
    remaining = max(0, int(end) - int(start))
    src_fp.seek(int(start))
    while remaining > 0:
        chunk = src_fp.read(min(buf_size, remaining))
        if not chunk:
            raise ValueError("Не удалось дочитать диапазон файла.")
        dst_fp.write(chunk)
        remaining -= len(chunk)


def list_embedded_payloads(carrier_path: str) -> HiddenListResult:
    carrier = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier.exists() or not carrier.is_file():
        return HiddenListResult(False, [], "Для редактора нужен существующий файл-носитель.")

    try:
        _, records = _scan_hidden_records(carrier)
    except Exception as e:
        return HiddenListResult(False, [], str(e))

    out: List[Dict[str, Any]] = []
    for idx, rec in enumerate(records, 1):
        meta = rec.meta
        out.append({
            "index": idx,
            "tag": _normalize_hidden_tag(str(meta.get("tag") or "")),
            "mode": str(meta.get("mode") or "text"),
            "payload_name": str(meta.get("payload_name") or ""),
            "payload_size": int(meta.get("payload_size") or 0),
            "payload_mime": str(meta.get("payload_mime") or ""),
            "payload_encoding": str(meta.get("payload_encoding") or ENCODING),
            "start": int(rec.start),
            "end": int(rec.end),
            "meta_len": int(rec.meta_len),
            "payload_len": int(rec.payload_len),
            "created_ts": int(meta.get("created_ts") or 0),
            "created_text": _format_hidden_ts(meta.get("created_ts")),
        })
    return HiddenListResult(True, out, "")


def scan_embedded_payloads(
    carrier_path: str,
    show_full_payload: bool = False,
    preview_chars: int = 320,
) -> HiddenScanResult:
    carrier = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier.exists() or not carrier.is_file():
        return HiddenScanResult(False, "", 0, "Для редактора нужен существующий файл-носитель.")

    try:
        _, records = _scan_hidden_records(carrier)
    except Exception as e:
        return HiddenScanResult(False, "", 0, str(e))

    if not records:
        return HiddenScanResult(False, f"Файл: {carrier.name}\nСкрытые блоки не найдены.", 0, "Скрытые блоки не найдены.")

    chars = max(48, int(preview_chars or 320))
    lines: List[str] = []
    lines.append(f"Файл: {carrier}")
    lines.append(f"Найдено блоков: {len(records)}")
    with carrier.open("rb") as fp:
        for rec_index, rec in enumerate(records, 1):
            fp.seek(rec.start + rec.meta_len)
            enc_payload = fp.read(rec.payload_len)
            payload_b64 = base64.b64encode(enc_payload).decode("ascii")
            payload_view = payload_b64 if show_full_payload else (payload_b64[:chars] + ("..." if len(payload_b64) > chars else ""))
            meta = rec.meta
            lines.append("")
            lines.append(
                f"[{rec_index}] тег={_normalize_hidden_tag(str(meta.get('tag') or '')) or '(без метки)'} | "
                f"режим={meta.get('mode') or '-'} | имя={meta.get('payload_name') or '-'}"
            )
            lines.append(
                f"    размер payload: {rec.payload_len} байт | исходный размер: {meta.get('payload_size') or '-'} | "
                f"mime: {meta.get('payload_mime') or '-'}"
            )
            lines.append(
                f"    смещение: {rec.start}..{rec.end} | meta_len={rec.meta_len} | "
                f"created={_format_hidden_ts(meta.get('created_ts'))}"
            )
            lines.append(f"    enc_payload_b64: {payload_view}")
    return HiddenScanResult(True, "\n".join(lines), len(records), "")



def _select_hidden_record(records: List[HiddenRecordInfo], wanted_tag: str = "", record_index: int = 0) -> HiddenRecordInfo:
    if not records:
        raise ValueError("Скрытые блоки не найдены.")

    idx = int(record_index or 0)
    if idx > 0:
        if idx < 1 or idx > len(records):
            raise IndexError(f"Блок №{idx} не найден. Доступно блоков: {len(records)}.")
        selected = records[idx - 1]
        if wanted_tag and not _match_hidden_tag(selected.meta, wanted_tag):
            raise ValueError("Выбранный блок не соответствует указанной метке.")
        return selected

    wanted = _normalize_hidden_tag(wanted_tag)
    for rec in reversed(records):
        if _match_hidden_tag(rec.meta, wanted):
            return rec
    if wanted:
        raise ValueError("Блок с указанной меткой не найден.")
    raise ValueError("Скрытые блоки не найдены.")


def _payload_bytes_from_inputs(payload_mode: str, payload_text: str, payload_file_path: str) -> Tuple[bytes, Dict[str, Any]]:
    mode = str(payload_mode or "text").strip().lower()
    if mode == "file":
        source = Path((payload_file_path or "").strip()).expanduser().resolve()
        if not source.exists() or not source.is_file():
            raise FileNotFoundError("Файл полезной нагрузки не найден.")
        data = source.read_bytes()
        return data, {
            "mode": "file",
            "payload_name": source.name,
            "payload_size": len(data),
            "payload_mime": _guess_mime(source),
        }
    data = (payload_text or "").encode(ENCODING)
    return data, {
        "mode": "text",
        "payload_name": "hidden.txt",
        "payload_size": len(data),
        "payload_mime": "text/plain",
        "payload_encoding": ENCODING,
    }



def embed_payload_into_path(
    carrier_path: str,
    key_hex: str,
    payload_mode: str = "text",
    payload_text: str = "",
    payload_file_path: str = "",
    tag: str = "",
    recursive: bool = True,
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)

    carrier_root = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier_root.exists():
        return FileOperationResult(False, False, "", "Носитель не найден.")

    try:
        payload_bytes, payload_meta = _payload_bytes_from_inputs(payload_mode, payload_text, payload_file_path)
    except Exception as e:
        return FileOperationResult(False, False, "", str(e))

    files = _iter_source_files(carrier_root, recursive, log_cb=log_cb)
    if not files:
        return FileOperationResult(False, False, "", "Нет файлов-носителей для внедрения.")

    payload_source = None
    if str(payload_meta.get("mode")) == "file":
        payload_source = Path((payload_file_path or "").strip()).expanduser().resolve()

    processed = 0
    skipped = 0
    total = len(files)
    tag_norm = _normalize_hidden_tag(tag)
    _call_progress(progress_cb, 0, total, "Подготовка внедрения")
    _call_log(log_cb, f"Найдено файлов-носителей: {total}")
    _call_log(log_cb, f"Режим полезной нагрузки: {payload_meta['mode']}")

    try:
        for idx, carrier in enumerate(files, 1):
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            if payload_source is not None and carrier.resolve() == payload_source:
                skipped += 1
                _call_log(log_cb, f"Пропуск {carrier.name}: совпадает с файлом полезной нагрузки")
                _call_progress(progress_cb, idx, total, f"Пропуск {idx}/{total}: {carrier.name}")
                continue
            meta = {
                "record_type": "hidden_payload",
                "version": HIDDEN_VERSION,
                "tag": tag_norm,
                "created_ts": int(time.time()),
                **payload_meta,
            }
            enc_payload = encrypt_bytes_blob(payload_bytes, key_hex)
            _append_hidden_record(carrier, meta, enc_payload)
            processed += 1
            stage = f"Внедрение {idx}/{total}: {carrier.name}"
            _call_log(log_cb, stage)
            _call_progress(progress_cb, idx, total, stage)
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as e:
        _call_log(log_cb, f"Ошибка: {e}")
        return FileOperationResult(False, False, "", str(e))

    if processed == 0:
        return FileOperationResult(False, False, "", "Ни один файл не был изменён.")
    _call_log(log_cb, f"Готово. Изменено файлов: {processed}. Пропущено: {skipped}.")
    _call_progress(progress_cb, total, total, "Готово")
    return FileOperationResult(True, False, str(carrier_root), "")



def clean_embedded_payloads_from_path(
    carrier_path: str,
    tag: str = "",
    record_index: int = 0,
    recursive: bool = True,
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    carrier_root = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier_root.exists():
        return FileOperationResult(False, False, "", "Путь для очистки не найден.")

    files = _iter_source_files(carrier_root, recursive, log_cb=log_cb)
    if not files:
        return FileOperationResult(False, False, "", "Нет файлов для очистки.")

    total = len(files)
    cleaned_files = 0
    cleaned_records = 0
    wanted_tag = _normalize_hidden_tag(tag)
    target_record_index = max(0, int(record_index or 0))
    if target_record_index and carrier_root.is_dir():
        return FileOperationResult(False, False, "", "Точечное удаление по номеру блока работает только для одного файла-носителя.")
    _call_progress(progress_cb, 0, total, "Подготовка очистки")
    _call_log(log_cb, f"Очистка метки: {wanted_tag or 'ВСЕ МЕТКИ'}")
    if target_record_index:
        _call_log(log_cb, f"Точечное удаление блока №{target_record_index}")

    try:
        for idx, carrier in enumerate(files, 1):
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            prefix_end, records = _scan_hidden_records(carrier)
            stage = f"Проверка {idx}/{total}: {carrier.name}"
            if target_record_index:
                try:
                    selected = _select_hidden_record(records, wanted_tag, target_record_index)
                    matches = [selected]
                except Exception as e:
                    return FileOperationResult(False, False, "", str(e))
            else:
                matches = [r for r in records if _match_hidden_tag(r.meta, wanted_tag)]
            if not matches:
                _call_progress(progress_cb, idx, total, stage)
                continue
            keep = [r for r in records if r not in matches]
            temp_path = carrier.with_suffix(carrier.suffix + ".ztclean.part")
            with carrier.open("rb") as src_fp, temp_path.open("wb") as dst_fp:
                _copy_range(src_fp, dst_fp, 0, prefix_end)
                for rec in keep:
                    _copy_range(src_fp, dst_fp, rec.start, rec.end)
            os.replace(temp_path, carrier)
            cleaned_files += 1
            cleaned_records += len(matches)
            stage = f"Очистка {idx}/{total}: {carrier.name} (-{len(matches)} блок.)"
            _call_log(log_cb, stage)
            _call_progress(progress_cb, idx, total, stage)
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as e:
        _call_log(log_cb, f"Ошибка: {e}")
        return FileOperationResult(False, False, "", str(e))

    if cleaned_files == 0:
        return FileOperationResult(False, False, "", "Подходящие скрытые блоки не найдены.")
    _call_log(log_cb, f"Готово. Очищено файлов: {cleaned_files}, удалено блоков: {cleaned_records}.")
    _call_progress(progress_cb, total, total, "Готово")
    return FileOperationResult(True, False, str(carrier_root), "")



def extract_embedded_payload(
    carrier_path: str,
    output_dir: str,
    key_hex: str,
    tag: str = "",
    record_index: int = 0,
) -> HiddenExtractResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return HiddenExtractResult(False, "", "", "", "", "", err)

    carrier = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier.exists() or not carrier.is_file():
        return HiddenExtractResult(False, "", "", "", "", "", "Файл-носитель не найден.")

    logs: List[str] = []
    logs.append(f"Открыт носитель: {carrier.name}")
    _, records = _scan_hidden_records(carrier)
    if not records:
        return HiddenExtractResult(False, "", "", "", "", "\n".join(logs), "Скрытые блоки не найдены.")

    wanted_tag = _normalize_hidden_tag(tag)
    try:
        selected = _select_hidden_record(records, wanted_tag, int(record_index or 0))
    except Exception as e:
        return HiddenExtractResult(False, "", "", "", wanted_tag, "\n".join(logs), str(e))

    logs.append(f"Найдена метка: {_normalize_hidden_tag(str(selected.meta.get('tag') or '')) or '(без метки)'}")
    logs.append(f"Режим: {selected.meta.get('mode')}")
    with carrier.open("rb") as fp:
        fp.seek(selected.start + selected.meta_len)
        enc_payload = fp.read(selected.payload_len)
    try:
        data = decrypt_bytes_blob(enc_payload, key_hex)
    except Exception as e:
        return HiddenExtractResult(False, "", "", "", wanted_tag, "\n".join(logs), f"Не удалось расшифровать блок: {e}")

    mode = str(selected.meta.get("mode") or "text")
    tag_out = _normalize_hidden_tag(str(selected.meta.get("tag") or ""))
    if mode == "file":
        output_root = Path((output_dir or "").strip()).expanduser().resolve()
        output_root.mkdir(parents=True, exist_ok=True)
        payload_name = str(selected.meta.get("payload_name") or "hidden_payload.bin")
        out_path = _unique_path(output_root / payload_name)
        out_path.write_bytes(data)
        logs.append(f"Файл сохранён: {out_path}")
        return HiddenExtractResult(True, mode, "", str(out_path), tag_out, "\n".join(logs), "")

    encoding = str(selected.meta.get("payload_encoding") or ENCODING)
    text_value = data.decode(encoding, errors="replace")
    logs.append(f"Текст извлечён: {len(text_value)} символов")
    return HiddenExtractResult(True, mode, text_value, "", tag_out, "\n".join(logs), "")

def self_test() -> None:
    key = gen_key()
    text = "test message 123"
    enc = encrypt(text, key)
    dec = decrypt(enc, key)
    assert dec == text, "roundtrip failed"
    wrong = decrypt(enc, gen_key())
    assert wrong == "WRONG KEY OR CORRUPTED DATA", "wrong-key handling failed"

    temp_root = Path(tempfile.gettempdir()) / f"zt_selftest_{time.time_ns()}"
    temp_root.mkdir(parents=True, exist_ok=True)
    try:
        src = temp_root / "sample.txt"
        src.write_text("hello world" * 1000, encoding="utf-8")
        out_dir = temp_root / "out"
        out_dir.mkdir()
        result = encrypt_path_to_container(str(src), str(out_dir), key, chunk_kb=256, workers=2)
        assert result.ok and Path(result.output_path).exists(), result.error
        restored_dir = temp_root / "restored"
        restored_dir.mkdir()
        result2 = decrypt_container_to_path(result.output_path, str(restored_dir), key, chunk_kb=256, workers=2)
        assert result2.ok and Path(result2.output_path).exists(), result2.error
        assert Path(result2.output_path).read_text(encoding="utf-8") == src.read_text(encoding="utf-8")

        carrier = temp_root / "carrier.bin"
        original = b"ORIGINAL-CARRIER-DATA"
        carrier.write_bytes(original)
        result3 = embed_payload_into_path(str(carrier), key, payload_mode="text", payload_text="secret payload", tag="alpha")
        assert result3.ok, result3.error
        extracted = extract_embedded_payload(str(carrier), str(out_dir), key, tag="alpha")
        assert extracted.ok and extracted.text == "secret payload", extracted.error
        result4 = clean_embedded_payloads_from_path(str(carrier), tag="alpha")
        assert result4.ok, result4.error
        assert carrier.read_bytes() == original, "carrier restore failed"

        payload_file = temp_root / "payload.bin"
        payload_file.write_bytes(b"PAYLOAD-123")
        carrier_dir = temp_root / "carriers"
        carrier_dir.mkdir()
        (carrier_dir / "a.dat").write_bytes(b"A")
        (carrier_dir / "b.dat").write_bytes(b"B")
        result5 = embed_payload_into_path(str(carrier_dir), key, payload_mode="file", payload_file_path=str(payload_file), tag="batch", recursive=True)
        assert result5.ok, result5.error
        extracted2 = extract_embedded_payload(str(carrier_dir / "a.dat"), str(out_dir), key, tag="batch")
        assert extracted2.ok and Path(extracted2.output_path).read_bytes() == b"PAYLOAD-123", extracted2.error
        result6 = clean_embedded_payloads_from_path(str(carrier_dir), tag="batch", recursive=True)
        assert result6.ok, result6.error
        assert (carrier_dir / "a.dat").read_bytes() == b"A"
        assert (carrier_dir / "b.dat").read_bytes() == b"B"
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


# ================= ZEROTRACE EXPLORER HELPERS =================

@dataclass(frozen=True)
class ContainerEntryInfo:
    rel_path: str
    name: str
    size: int
    mtime: int
    mime: str


@dataclass(frozen=True)
class ContainerListResult:
    ok: bool
    header: Dict[str, Any]
    entries: List[ContainerEntryInfo]
    error: str = ""


def _skip_encrypted_stream(in_fp) -> None:
    while True:
        raw = in_fp.readline()
        if not raw:
            raise ValueError("Контейнер повреждён: отсутствует ENDENTRY.")
        line = raw.rstrip("\n")
        if line == "ENDENTRY":
            return
        if not line.startswith("CHUNK "):
            raise ValueError("Контейнер повреждён: ожидался CHUNK/ENDENTRY.")



def _read_v4_manifest(in_fp, key_hex: str) -> Dict[str, Any]:
    valid, err = validate_key(key_hex)
    if not valid:
        raise ValueError("Для ZEROTRACE4 нужен ключ: " + err)
    raw = in_fp.readline()
    if not raw:
        raise ValueError("Контейнер повреждён: отсутствует MANIFEST.")
    line = raw.rstrip("\n")
    if not line.startswith("MANIFEST "):
        raise ValueError("Контейнер повреждён: ожидался MANIFEST.")
    value = decrypt(line[9:], key_hex)
    if value in {"BROKEN DATA", "WRONG KEY OR CORRUPTED DATA"}:
        raise ValueError("Неверный ключ или повреждённый manifest контейнера.")
    manifest = json.loads(value)
    if not isinstance(manifest, dict):
        raise ValueError("Manifest контейнера повреждён.")
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Manifest не содержит список файлов.")
    return manifest


def list_container_entries(container_path: str, key_hex: str = "") -> ContainerListResult:
    """Read a ZeroTrace container listing.

    ZEROTRACE3 exposes file names in the legacy stream and can be listed without
    a key.  ZEROTRACE4 encrypts names, sizes and metadata in the manifest, so a
    valid key is required.
    """
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return ContainerListResult(False, {}, [], "Контейнер не найден.")
    entries: List[ContainerEntryInfo] = []
    try:
        with container.open("r", encoding=ENCODING, newline="") as in_fp:
            magic = in_fp.readline().rstrip("\n")
            if magic not in {MAGIC, MAGIC4}:
                raise ValueError("Неподдерживаемый формат контейнера.")
            header_line = in_fp.readline()
            if not header_line:
                raise ValueError("Пустой заголовок контейнера.")
            public_header = json.loads(header_line)

            if magic == MAGIC4:
                manifest = _read_v4_manifest(in_fp, normalize_key(key_hex))
                for idx, entry in enumerate(manifest.get("entries") or []):
                    rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}")
                    entries.append(
                        ContainerEntryInfo(
                            rel_path=rel_path.replace("\\", "/"),
                            name=str(entry.get("name") or Path(rel_path).name),
                            size=int(entry.get("size") or 0),
                            mtime=int(entry.get("mtime") or 0),
                            mime=str(entry.get("mime") or ""),
                        )
                    )
                header = dict(manifest)
                header.pop("entries", None)
                header.setdefault("version", 4)
                return ContainerListResult(True, header, entries, "")

            header = public_header
            file_index = 0
            while True:
                raw = in_fp.readline()
                if not raw:
                    raise ValueError("Контейнер повреждён: нет END.")
                line = raw.rstrip("\n")
                if line == "END":
                    break
                if not line:
                    continue
                if not line.startswith("ENTRY "):
                    raise ValueError("Контейнер повреждён: ожидался ENTRY.")
                entry = json.loads(line[6:])
                rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}")
                entries.append(
                    ContainerEntryInfo(
                        rel_path=rel_path.replace("\\", "/"),
                        name=str(entry.get("name") or Path(rel_path).name),
                        size=int(entry.get("size") or 0),
                        mtime=int(entry.get("mtime") or 0),
                        mime=str(entry.get("mime") or ""),
                    )
                )
                file_index += 1
                pos = in_fp.tell()
                next_line = in_fp.readline()
                if not next_line:
                    raise ValueError("Контейнер повреждён после ENTRY.")
                if not next_line.rstrip("\n").startswith("META "):
                    in_fp.seek(pos)
                _skip_encrypted_stream(in_fp)
        return ContainerListResult(True, header, entries, "")
    except Exception as exc:
        return ContainerListResult(False, {}, [], str(exc))


def _is_selected_rel(rel_path: str, selected: set[str]) -> bool:
    if not selected:
        return True
    rel = rel_path.replace("\\", "/").strip("/")
    for wanted in selected:
        w = wanted.replace("\\", "/").strip("/")
        if not w:
            continue
        if rel == w or rel.startswith(w.rstrip("/") + "/"):
            return True
    return False


def extract_container_entries_to_path(
    container_path: str,
    output_dir: str,
    key_hex: str,
    selected_rel_paths: Optional[List[str]] = None,
    workers: int = 1,
    temp_dir: str = "",
    preserve_root: bool = True,
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    """Extract selected entries from a ZeroTrace container.

    selected_rel_paths may contain file paths or directory prefixes from the
    container manifest. Empty/None selection extracts all entries.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)

    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")

    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_workspace = temp_root / f"dec_selected_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    selected = {str(x).replace("\\", "/").strip("/") for x in (selected_rel_paths or []) if str(x).strip("/")}

    try:
        with container.open("r", encoding=ENCODING, newline="") as in_fp:
            magic = in_fp.readline().rstrip("\n")
            if magic not in {MAGIC, MAGIC4}:
                raise ValueError("Неподдерживаемый формат контейнера.")
            header_line = in_fp.readline()
            if not header_line:
                raise ValueError("Пустой заголовок контейнера.")
            header = json.loads(header_line)

            if magic == MAGIC4:
                manifest = _read_v4_manifest(in_fp, key_hex)
                header = manifest
                entries = list(manifest.get("entries") or [])
                entry_by_id = {str(e.get("id") or f"f{i:08d}"): e for i, e in enumerate(entries)}
                ordered_entries = iter(entries)
            else:
                entry_by_id = {}
                ordered_entries = iter(())

            total_bytes = max(1, int(header.get("total_bytes", 1) or 1))
            kind = str(header.get("kind", "file") or "file")
            root_name = str(header.get("root_name", "restored") or "restored")
            base_root = temp_workspace / root_name if (preserve_root and kind == "folder") else temp_workspace
            _call_log(log_cb, f"Открыт контейнер: {container.name}")
            _call_log(log_cb, f"Выборочное извлечение: {'всё' if not selected else len(selected)}")
            _call_progress(progress_cb, 0, total_bytes, "Подготовка выборочного восстановления")

            total_done = [0]
            extracted = 0
            file_index = 0
            first_rel_name = "restored.bin"
            while True:
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                raw = in_fp.readline()
                if not raw:
                    raise ValueError("Контейнер повреждён: нет END.")
                line = raw.rstrip("\n")
                if line == "END":
                    break
                if not line:
                    continue

                if magic == MAGIC4:
                    if not line.startswith("FILE "):
                        raise ValueError("Контейнер повреждён: ожидался FILE.")
                    file_id = line[5:].strip()
                    entry = entry_by_id.get(file_id)
                    if entry is None:
                        try:
                            entry = next(ordered_entries)
                        except StopIteration:
                            raise ValueError(f"Нет записи manifest для FILE {file_id}.")
                    rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}").replace("\\", "/").strip("/")
                else:
                    if not line.startswith("ENTRY "):
                        raise ValueError("Контейнер повреждён: ожидался ENTRY.")
                    entry = json.loads(line[6:])
                    rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}").replace("\\", "/").strip("/")
                    pos = in_fp.tell()
                    next_line = in_fp.readline()
                    if not next_line:
                        raise ValueError("Контейнер повреждён после ENTRY.")
                    stripped = next_line.rstrip("\n")
                    if stripped.startswith("META "):
                        if _is_selected_rel(rel_path, selected):
                            with contextlib.suppress(Exception):
                                _ = decrypt(stripped[5:], key_hex)
                    else:
                        in_fp.seek(pos)

                if file_index == 0:
                    first_rel_name = Path(rel_path).name
                file_index += 1

                if not _is_selected_rel(rel_path, selected):
                    _skip_encrypted_stream(in_fp)
                    continue

                safe_rel = Path(rel_path)
                if safe_rel.is_absolute() or ".." in safe_rel.parts:
                    raise ValueError(f"Небезопасный путь в контейнере: {rel_path}")
                target_temp = base_root / safe_rel
                part_target = target_temp.with_suffix(target_temp.suffix + ".part")
                part_target.parent.mkdir(parents=True, exist_ok=True)
                stage = f"Расшифрование {file_index}: {rel_path}"
                _call_log(log_cb, stage)
                with part_target.open("wb") as out_fp:
                    _read_encrypted_stream(
                        in_fp,
                        out_fp,
                        key_hex,
                        workers,
                        total_done,
                        total_bytes,
                        stage,
                        progress_cb,
                        cancel_cb,
                    )
                os.replace(part_target, target_temp)
                extracted += 1

        if extracted <= 0:
            raise ValueError("Не найдено выбранных файлов для извлечения.")

        if preserve_root and kind == "folder":
            src_root = temp_workspace / root_name
            final_root = _unique_path(output_root / root_name)
            os.replace(src_root, final_root)
            out_path = final_root
        elif extracted == 1 and kind != "folder":
            temp_files = [p for p in temp_workspace.rglob("*") if p.is_file()]
            if not temp_files:
                raise ValueError("В контейнере не найдено файлов.")
            src_file = temp_files[0]
            final_file = _unique_path(output_root / first_rel_name)
            final_file.parent.mkdir(parents=True, exist_ok=True)
            os.replace(src_file, final_file)
            out_path = final_file
        else:
            final_root = _unique_path(output_root / f"{container.stem}_extracted")
            final_root.mkdir(parents=True, exist_ok=True)
            _move_tree_contents(temp_workspace, final_root)
            out_path = final_root

        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Восстановлено: {out_path}")
        return FileOperationResult(True, False, str(out_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))
    finally:
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)


def _safe_container_relpath(raw: str) -> Path:
    rel = str(raw or "").replace("\\", "/").strip("/")
    if not rel:
        raise ValueError("Пустой путь внутри контейнера.")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Небезопасный путь внутри контейнера: {raw}")
    return p


def _copy_into_unique(src: Path, dst: Path) -> Path:
    dst = _unique_path(dst)
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dst


def modify_container_contents(
    container_path: str,
    key_hex: str,
    add_paths: Optional[List[str]] = None,
    add_items: Optional[List[Dict[str, str]]] = None,
    delete_rel_paths: Optional[List[str]] = None,
    rename_map: Optional[Dict[str, str]] = None,
    target_dir_rel: str = "",
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    """Edit a container by decrypting to a temp workspace and rebuilding it atomically.

    This is intentionally conservative: every rename/delete/add creates a new
    encrypted ZEROTRACE4 container and replaces the old file only after success.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")

    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    workspace = temp_root / f"edit_{time.time_ns()}"
    extract_dir = workspace / "extract"
    rebuild_dir = workspace / "rebuild"
    try:
        workspace.mkdir(parents=True, exist_ok=True)
        extract_dir.mkdir(parents=True, exist_ok=True)
        rebuild_dir.mkdir(parents=True, exist_ok=True)
        _call_log(log_cb, "Открываю контейнер во временной рабочей области.")
        extracted = decrypt_container_to_path(
            str(container),
            str(extract_dir),
            key_hex,
            chunk_kb=chunk_kb,
            workers=workers,
            temp_dir=str(workspace / "tmp"),
            log_cb=log_cb,
            progress_cb=progress_cb,
            cancel_cb=cancel_cb,
        )
        if not extracted.ok:
            return extracted
        work_path = Path(extracted.output_path)
        if not work_path.exists():
            raise ValueError("Не удалось подготовить рабочую область контейнера.")

        # If the old container was a single file and user adds something else, turn it into a folder.
        if work_path.is_file() and (add_paths or delete_rel_paths or rename_map):
            holder = extract_dir / container.stem
            holder.mkdir(parents=True, exist_ok=True)
            shutil.move(str(work_path), str(holder / work_path.name))
            work_path = holder

        work_root = work_path if work_path.is_dir() else work_path.parent

        for rel in delete_rel_paths or []:
            target = work_root / _safe_container_relpath(rel)
            if target.exists():
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
                _call_log(log_cb, f"Удалено из контейнера: {rel}")

        for old_rel, new_rel in (rename_map or {}).items():
            old_target = work_root / _safe_container_relpath(old_rel)
            new_target = work_root / _safe_container_relpath(new_rel)
            if not old_target.exists():
                raise FileNotFoundError(f"Не найдено для переименования: {old_rel}")
            new_target.parent.mkdir(parents=True, exist_ok=True)
            if new_target.exists():
                new_target = _unique_path(new_target)
            os.replace(old_target, new_target)
            _call_log(log_cb, f"Переименовано: {old_rel} -> {new_target.relative_to(work_root)}")

        add_base = work_root
        if target_dir_rel:
            add_base = work_root / _safe_container_relpath(target_dir_rel)
            add_base.mkdir(parents=True, exist_ok=True)
        for raw in add_paths or []:
            src = Path(raw).expanduser().resolve()
            if not src.exists():
                raise FileNotFoundError(f"Добавляемый путь не найден: {src}")
            dst = add_base / src.name
            added = _copy_into_unique(src, dst)
            _call_log(log_cb, f"Добавлено в контейнер: {added.relative_to(work_root)}")

        if not any(p.is_file() for p in work_root.rglob("*")):
            raise ValueError("В контейнере не осталось файлов. Пустой контейнер не создаётся.")

        _call_log(log_cb, "Пересобираю контейнер с зашифрованным manifest.")
        new_result = encrypt_path_to_container(
            str(work_root),
            str(rebuild_dir),
            key_hex,
            chunk_kb=chunk_kb,
            workers=workers,
            recursive=recursive,
            metadata_mode=metadata_mode,
            temp_dir=str(workspace / "tmp2"),
            log_cb=log_cb,
            progress_cb=progress_cb,
            cancel_cb=cancel_cb,
        )
        if not new_result.ok:
            return new_result
        backup = container.with_suffix(container.suffix + ".bak")
        new_path = Path(new_result.output_path)
        with contextlib.suppress(Exception):
            backup.unlink(missing_ok=True)
        os.replace(container, backup)
        try:
            os.replace(new_path, container)
        except Exception:
            with contextlib.suppress(Exception):
                os.replace(backup, container)
            raise
        with contextlib.suppress(Exception):
            backup.unlink(missing_ok=True)
        _call_progress(progress_cb, 1, 1, "Контейнер обновлён")
        _call_log(log_cb, f"Контейнер обновлён: {container}")
        return FileOperationResult(True, False, str(container), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))
    finally:
        with contextlib.suppress(Exception):
            if workspace.exists():
                shutil.rmtree(workspace)


# ================= STREAMING CONTAINER EDITS / EMPTY CONTAINERS =================


def _selected_container_name(paths: list[Path], root_name: str = "") -> str:
    raw = (root_name or "").strip()
    if raw:
        base = raw
    elif len(paths) == 1:
        base = paths[0].stem if paths[0].is_file() else paths[0].name
    else:
        base = "ZeroTrace_Selection"
    base = "".join(ch if (ch.isalnum() or ch in " ._-") else "_" for ch in base).strip(" ._-") or "ZeroTrace_Selection"
    return base if base.lower().endswith(".zerotrace") else base + ".zerotrace"


def encrypt_paths_to_container(
    source_paths: Iterable[str],
    output_dir: str,
    key_hex: str,
    root_name: str = "ZeroTrace_Selection",
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    """Encrypt several selected files/folders into one ZEROTRACE5 container.

    This is used by Windows multi-selection context menu. Unlike calling
    encrypt_path_to_container for every selected item, it keeps all selected
    roots in one encrypted container and preserves folder names recursively.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    selected: list[Path] = []
    for raw in source_paths:
        s = str(raw or "").strip().strip('"')
        if not s:
            continue
        try:
            p = Path(s).expanduser().resolve()
            if p.exists():
                selected.append(p)
            else:
                _call_log(log_cb, f"Пропущено: {p}")
        except Exception as exc:
            _call_log(log_cb, f"Пропущен некорректный путь: {raw} ({exc})")
    if not selected:
        return FileOperationResult(False, False, "", "Не выбраны доступные файлы или папки.")
    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)

    files: list[tuple[Path, str]] = []
    used_rel: set[str] = set()

    def add_rel(fp: Path, rel: str) -> None:
        rel = rel.replace('\\', '/').strip('/') or fp.name
        base = rel
        idx = 2
        while rel.lower() in used_rel:
            pp = Path(base)
            rel = str(pp.with_name(f"{pp.stem} ({idx}){pp.suffix}")).replace('\\', '/')
            idx += 1
        used_rel.add(rel.lower())
        files.append((fp, rel))

    for src in selected:
        if _is_readable_regular_file(src, log_cb):
            add_rel(src, src.name)
        elif src.is_dir():
            for fp in _iter_source_files(src, recursive, log_cb=log_cb):
                try:
                    rel = str(Path(src.name) / fp.relative_to(src)).replace('\\', '/')
                except Exception:
                    rel = str(Path(src.name) / fp.name).replace('\\', '/')
                add_rel(fp, rel)
        else:
            _call_log(log_cb, f"Пропущено: {src}")
    files.sort(key=lambda x: x[1].lower())
    if not files:
        return FileOperationResult(False, False, "", "Нет доступных файлов для упаковки.")

    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    sanitized_map: Dict[Path, Path] = {}
    temp_workspace = temp_root / f"enc5_multi_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    final_path = _unique_path(output_root / _selected_container_name(selected, root_name))
    part_path = temp_workspace / (final_path.name + ".part")
    try:
        total_bytes = 0
        entries: List[Dict[str, Any]] = []
        packed_files: List[Path] = []
        packed_rels: List[str] = []
        for fp, rel_path in files:
            try:
                use_path = fp
                if metadata_mode == "delete":
                    sanitized = _sanitize_image_to_temp(fp, temp_workspace, log_cb=log_cb)
                    if sanitized is not None:
                        use_path = sanitized
                        sanitized_map[fp] = sanitized
                if not _is_readable_regular_file(use_path, log_cb):
                    continue
                stat = use_path.stat()
                size = int(stat.st_size)
                entry: Dict[str, Any] = {
                    "id": f"f{len(packed_files):08d}",
                    "rel_path": rel_path,
                    "name": fp.name,
                    "size": size,
                    "mtime": int(fp.stat().st_mtime),
                    "mime": _guess_mime(fp),
                    "chunks": [],
                }
                if metadata_mode == "encrypt":
                    try:
                        meta = _extract_metadata(fp)
                    except Exception as exc:
                        meta = {}
                        _call_log(log_cb, f"Метаданные пропущены для {fp}: {exc}")
                    if meta:
                        entry["meta"] = meta
                total_bytes += size
                packed_files.append(fp)
                packed_rels.append(rel_path)
                entries.append(entry)
            except Exception as exc:
                _call_log(log_cb, f"Пропущен файл при подготовке: {fp} ({exc})")
        if not packed_files:
            return FileOperationResult(False, False, "", "Все файлы оказались недоступны для упаковки.")
        salt = os.urandom(16)
        public_header = _zt5_public_header(mode, level, salt)
        container_key = kdf(normalize_key(key_hex), salt)
        manifest = {
            "version": 5,
            "kind": "selection",
            "root_name": (root_name or "ZeroTrace_Selection"),
            "source_name": "multiple-selection",
            "file_count": len(packed_files),
            "total_bytes": int(total_bytes),
            "recursive": bool(recursive),
            "metadata_mode": metadata_mode,
            "chunk_kb": int(chunk_kb),
            "created_ts": int(time.time()),
            "manifest_encrypted": True,
            "entries": entries,
            "compression_mode": mode,
            "compression_level": level,
            "binary_records": True,
            "updated_ts": int(time.time()),
        }
        _call_progress(progress_cb, 0, max(1, total_bytes), "Подготовка ZEROTRACE5")
        _call_log(log_cb, f"Создаю единый контейнер: {final_path.name}")
        _call_log(log_cb, f"Выбрано корней: {len(selected)}, файлов: {len(packed_files)}, байт: {total_bytes}")
        total_done = [0]
        with part_path.open("wb") as out_fp:
            _zt5_write_public_header(out_fp, public_header)
            for idx, fp in enumerate(packed_files, 1):
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                use_path = sanitized_map.get(fp, fp)
                entry = entries[idx - 1]
                rel_path = packed_rels[idx - 1]
                _call_log(log_cb, f"Шифрование {idx}/{len(packed_files)}: {rel_path}")
                entry["chunks"] = _zt5_write_file_records(
                    out_fp, use_path, entry, container_key, chunk_kb, workers, mode, level,
                    total_done, max(1, total_bytes), f"Шифрование: {rel_path}", progress_cb, cancel_cb,
                )
            manifest_payload = _zt5_manifest_payload(manifest, container_key, mode, level)
            manifest_offset, _ = _zt5_write_record(out_fp, MANF5_TYPE, manifest_payload)
            _zt5_write_footer(out_fp, manifest_offset)
        os.replace(part_path, final_path)
        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Контейнер сохранён: {final_path}")
        return FileOperationResult(True, False, str(final_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(exc))
    finally:
        for tmp in sanitized_map.values():
            with contextlib.suppress(Exception):
                tmp.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)

def create_empty_container(
    container_path: str,
    key_hex: str,
    root_name: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
) -> FileOperationResult:
    """Create a valid empty ZEROTRACE4 container.

    This is used by Windows Explorer "New -> ZeroTrace container" workflows:
    Windows may create a zero-byte .zerotrace file first; ZeroTrace then turns it
    into a real editable encrypted container when the user opens it with a key.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    target = Path(container_path).expanduser().resolve()
    if target.exists() and target.is_dir():
        return FileOperationResult(False, False, "", "Путь контейнера указывает на папку.")
    target.parent.mkdir(parents=True, exist_ok=True)
    name = (root_name or target.stem or "ZeroTrace container").strip() or "ZeroTrace container"
    manifest = {
        "version": 4,
        "kind": "folder",
        "root_name": name,
        "source_name": name,
        "file_count": 0,
        "total_bytes": 0,
        "recursive": True,
        "metadata_mode": "encrypt",
        "chunk_kb": 1024,
        "created_ts": int(time.time()),
        "manifest_encrypted": True,
        "entries": [],
    }
    public_header = {
        "version": 4,
        "created_ts": int(manifest["created_ts"]),
        "format": "encrypted-manifest",
        "empty": True,
    }
    part = target.with_suffix(target.suffix + f".{time.time_ns()}.part")
    try:
        with part.open("w", encoding=ENCODING, newline="\n") as out_fp:
            out_fp.write(MAGIC4 + "\n")
            out_fp.write(json.dumps(public_header, ensure_ascii=False, separators=(",", ":")) + "\n")
            blob = encrypt(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")), key_hex)
            out_fp.write("MANIFEST " + blob + "\n")
            out_fp.write("END\n")
        os.replace(part, target)
        _call_log(log_cb, f"Создан пустой контейнер: {target}")
        _call_progress(progress_cb, 1, 1, "Пустой контейнер создан")
        return FileOperationResult(True, False, str(target), "")
    except Exception as exc:
        with contextlib.suppress(Exception):
            part.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(exc))


def _is_empty_container_placeholder(path: Path) -> bool:
    try:
        return path.exists() and path.is_file() and path.stat().st_size == 0 and path.suffix.lower() == ".zerotrace"
    except Exception:
        return False


def _read_container_magic(path: Path) -> str:
    if _is_empty_container_placeholder(path):
        return ""
    with path.open("r", encoding=ENCODING, newline="") as fp:
        return fp.readline().rstrip("\n")


def _copy_encrypted_stream_lines(in_fp, out_fp) -> None:
    """Copy CHUNK lines until ENDENTRY without decrypting payload data."""
    while True:
        raw = in_fp.readline()
        if not raw:
            raise ValueError("Контейнер повреждён: отсутствует ENDENTRY.")
        line = raw.rstrip("\n")
        if line == "ENDENTRY":
            out_fp.write("ENDENTRY\n")
            return
        if not line.startswith("CHUNK "):
            raise ValueError("Контейнер повреждён: ожидался CHUNK/ENDENTRY.")
        out_fp.write(line + "\n")


def _skip_v4_manifest_open(in_fp, key_hex: str) -> tuple[Dict[str, Any], Dict[str, Any]]:
    magic = in_fp.readline().rstrip("\n")
    if magic != MAGIC4:
        raise ValueError("Для потокового редактирования нужен ZEROTRACE4.")
    header_line = in_fp.readline()
    if not header_line:
        raise ValueError("Пустой заголовок контейнера.")
    public_header = json.loads(header_line)
    manifest = _read_v4_manifest(in_fp, normalize_key(key_hex))
    return public_header if isinstance(public_header, dict) else {}, manifest


def _rel_matches_any(rel_path: str, selected: set[str]) -> bool:
    return _is_selected_rel(rel_path, selected)


def _apply_rename_map_to_rel(rel_path: str, rename_map: Dict[str, str]) -> str:
    rel = str(rel_path or "").replace("\\", "/").strip("/")
    best_old = ""
    best_new = ""
    for old, new in (rename_map or {}).items():
        old_norm = str(old or "").replace("\\", "/").strip("/")
        new_norm = str(new or "").replace("\\", "/").strip("/")
        if not old_norm or not new_norm:
            continue
        if rel == old_norm or rel.startswith(old_norm.rstrip("/") + "/"):
            if len(old_norm) > len(best_old):
                best_old = old_norm
                best_new = new_norm
    if not best_old:
        return rel
    if rel == best_old:
        return best_new
    tail = rel[len(best_old):].lstrip("/")
    return (best_new.rstrip("/") + "/" + tail).strip("/")


def _safe_rel_string(raw: str) -> str:
    return str(_safe_container_relpath(str(raw))).replace("\\", "/")


def _unique_rel_path(base: str, used: set[str]) -> str:
    rel = _safe_rel_string(base)
    if rel not in used:
        used.add(rel)
        return rel
    p = Path(rel)
    parent = str(p.parent).replace("\\", "/")
    if parent == ".":
        parent = ""
    stem = p.stem
    suffix = p.suffix
    idx = 2
    while True:
        candidate_name = f"{stem} ({idx}){suffix}"
        candidate = f"{parent}/{candidate_name}" if parent else candidate_name
        if candidate not in used:
            used.add(candidate)
            return candidate
        idx += 1


def _iter_add_files_for_container(add_paths: List[str], recursive: bool, log_cb: LogCb = None) -> list[tuple[Path, str]]:
    out: list[tuple[Path, str]] = []
    for raw in add_paths or []:
        try:
            src = Path(raw).expanduser().resolve()
        except Exception as exc:
            _call_log(log_cb, f"Пропущен некорректный путь добавления: {raw} ({exc})")
            continue
        if not src.exists():
            _call_log(log_cb, f"Пропущен отсутствующий путь добавления: {src}")
            continue
        if _is_readable_regular_file(src, log_cb):
            out.append((src, src.name))
            continue
        if not src.is_dir():
            _call_log(log_cb, f"Пропущен неподдерживаемый путь добавления: {src}")
            continue
        files = _iter_source_files(src, recursive, log_cb=log_cb)
        for fp in files:
            try:
                rel = str(Path(src.name) / fp.relative_to(src)).replace("\\", "/")
                out.append((fp, rel))
            except Exception as exc:
                _call_log(log_cb, f"Пропущен файл добавления: {fp} ({exc})")
    return out


def apply_container_changes_streaming(
    container_path: str,
    key_hex: str,
    add_paths: Optional[List[str]] = None,
    add_items: Optional[List[Dict[str, str]]] = None,
    delete_rel_paths: Optional[List[str]] = None,
    rename_map: Optional[Dict[str, str]] = None,
    target_dir_rel: str = "",
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    """Apply queued container edits without decrypting unchanged file data.

    For ZEROTRACE4 the operation rewrites only the encrypted manifest and copies
    old encrypted CHUNK streams byte-for-byte. Deleted files are skipped, renamed
    files keep their encrypted payload untouched, and newly added files are
    encrypted and appended. Empty containers are valid.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")

    # Windows "New" can create a zero-byte placeholder; turn it into a real empty container.
    if _is_empty_container_placeholder(container):
        return create_empty_container(str(container), key_hex, root_name=container.stem, log_cb=log_cb, progress_cb=progress_cb)

    try:
        magic = _read_container_magic(container)
    except Exception as exc:
        return FileOperationResult(False, False, "", str(exc))
    if magic != MAGIC4:
        # Legacy V3 does not have a single encrypted manifest, so we must use the
        # compatibility editor. New save result will become ZEROTRACE4.
        _call_log(log_cb, "Legacy-контейнер: для редактирования будет использована совместимая пересборка.")
        return modify_container_contents(
            container_path=container_path,
            key_hex=key_hex,
            add_paths=add_paths or ([str(x.get("path") or "") for x in (add_items or []) if isinstance(x, dict)] if add_items else None),
            delete_rel_paths=delete_rel_paths,
            rename_map=rename_map,
            target_dir_rel=target_dir_rel,
            chunk_kb=chunk_kb,
            workers=workers,
            recursive=recursive,
            metadata_mode=metadata_mode,
            temp_dir=temp_dir,
            log_cb=log_cb,
            progress_cb=progress_cb,
            cancel_cb=cancel_cb,
        )

    delete_set = {str(x).replace("\\", "/").strip("/") for x in (delete_rel_paths or []) if str(x).strip("/")}
    clean_renames: Dict[str, str] = {}
    for old, new in (rename_map or {}).items():
        old_rel = _safe_rel_string(old)
        new_rel = _safe_rel_string(new)
        clean_renames[old_rel] = new_rel

    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    workspace = temp_root / f"stream_edit_{time.time_ns()}"
    workspace.mkdir(parents=True, exist_ok=True)
    part = workspace / (container.name + ".part")
    try:
        with container.open("r", encoding=ENCODING, newline="") as in_fp:
            public_header, manifest = _skip_v4_manifest_open(in_fp, key_hex)
            old_entries_raw = manifest.get("entries") or []
            if not isinstance(old_entries_raw, list):
                raise ValueError("Manifest не содержит список файлов.")
            old_by_id: Dict[str, Dict[str, Any]] = {}
            kept_by_id: Dict[str, Dict[str, Any]] = {}
            used_rel: set[str] = set()
            new_entries: List[Dict[str, Any]] = []
            for idx, raw_entry in enumerate(old_entries_raw):
                if not isinstance(raw_entry, dict):
                    continue
                entry = dict(raw_entry)
                file_id = str(entry.get("id") or f"f{idx:08d}")
                entry["id"] = file_id
                old_by_id[file_id] = entry
                old_rel = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}").replace("\\", "/").strip("/")
                if delete_set and _rel_matches_any(old_rel, delete_set):
                    continue
                new_rel = _apply_rename_map_to_rel(old_rel, clean_renames)
                new_rel = _unique_rel_path(new_rel, used_rel)
                entry["rel_path"] = new_rel
                entry["name"] = Path(new_rel).name
                kept_by_id[file_id] = entry
                new_entries.append(entry)

            max_id_num = -1
            for e in old_entries_raw:
                fid = str(e.get("id") if isinstance(e, dict) else "")
                if fid.startswith("f"):
                    with contextlib.suppress(Exception):
                        max_id_num = max(max_id_num, int(fid[1:]))
            total_old_kept = sum(int(e.get("size") or 0) for e in new_entries)
            add_pairs: list[tuple[Path, str]] = []
            if add_items:
                for item in add_items or []:
                    if not isinstance(item, dict):
                        continue
                    item_path = str(item.get("path") or "")
                    item_target = str(item.get("target_dir_rel") or "").replace("\\", "/").strip("/")
                    if item_target:
                        _safe_container_relpath(item_target)
                    for src, rel_from_add in _iter_add_files_for_container([item_path], recursive, log_cb=log_cb):
                        rel_clean = str(rel_from_add).replace("\\", "/").strip("/")
                        add_pairs.append((src, f"{item_target}/{rel_clean}" if item_target else rel_clean))
            else:
                base_rel = str(target_dir_rel or "").replace("\\", "/").strip("/")
                if base_rel:
                    _safe_container_relpath(base_rel)
                for src, rel_from_add in _iter_add_files_for_container(add_paths or [], recursive, log_cb=log_cb):
                    rel_clean = str(rel_from_add).replace("\\", "/").strip("/")
                    add_pairs.append((src, f"{base_rel}/{rel_clean}" if base_rel else rel_clean))
            add_entries: List[tuple[Path, Dict[str, Any]]] = []
            skipped_add = 0
            for src, rel_from_add in add_pairs:
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                try:
                    if not _is_readable_regular_file(src, log_cb):
                        skipped_add += 1
                        continue
                    stat = src.stat()
                    max_id_num += 1
                    full_rel = _unique_rel_path(str(rel_from_add).replace("\\", "/").strip("/"), used_rel)
                    entry = {
                        "id": f"f{max_id_num:08d}",
                        "rel_path": full_rel,
                        "name": Path(full_rel).name,
                        "size": int(stat.st_size),
                        "mtime": int(stat.st_mtime),
                        "mime": _guess_mime(src),
                    }
                    if metadata_mode == "encrypt":
                        try:
                            meta = _extract_metadata(src)
                        except Exception as exc:
                            meta = {}
                            _call_log(log_cb, f"Метаданные пропущены для {src}: {exc}")
                        if meta:
                            entry["meta"] = meta
                    add_entries.append((src, entry))
                    new_entries.append(entry)
                except Exception as exc:
                    skipped_add += 1
                    _call_log(log_cb, f"Пропущен файл при добавлении: {src} ({exc})")
            if skipped_add:
                _call_log(log_cb, f"Пропущено недоступных файлов при добавлении: {skipped_add}")

            total_bytes = sum(int(e.get("size") or 0) for e in new_entries)
            manifest["version"] = 4
            manifest["kind"] = "folder"
            manifest["file_count"] = len(new_entries)
            manifest["total_bytes"] = int(total_bytes)
            manifest["recursive"] = bool(recursive)
            manifest["metadata_mode"] = metadata_mode
            manifest["chunk_kb"] = int(chunk_kb)
            manifest["manifest_encrypted"] = True
            manifest["entries"] = new_entries
            manifest.setdefault("root_name", container.stem)
            manifest["updated_ts"] = int(time.time())
            public_header = {
                "version": 4,
                "created_ts": int(manifest.get("created_ts") or time.time()),
                "updated_ts": int(manifest["updated_ts"]),
                "format": "encrypted-manifest",
            }

            _call_log(log_cb, "Применяю очередь изменений без расшифрования неизменённых файлов.")
            _call_log(log_cb, f"Удалений: {len(delete_set)}, переименований: {len(clean_renames)}, добавлений: {len(add_entries)}")
            _call_progress(progress_cb, 0, max(1, total_bytes), "Подготовка manifest")
            done_bytes = [0]
            with part.open("w", encoding=ENCODING, newline="\n") as out_fp:
                out_fp.write(MAGIC4 + "\n")
                out_fp.write(json.dumps(public_header, ensure_ascii=False, separators=(",", ":")) + "\n")
                manifest_blob = encrypt(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")), key_hex)
                out_fp.write("MANIFEST " + manifest_blob + "\n")

                while True:
                    if _is_cancelled(cancel_cb):
                        raise KeyboardInterrupt("cancelled")
                    raw = in_fp.readline()
                    if not raw:
                        raise ValueError("Контейнер повреждён: отсутствует END.")
                    line = raw.rstrip("\n")
                    if line == "END":
                        break
                    if not line:
                        continue
                    if not line.startswith("FILE "):
                        raise ValueError("Контейнер повреждён: ожидался FILE.")
                    file_id = line[5:].strip()
                    old_entry = old_by_id.get(file_id, {})
                    if file_id not in kept_by_id:
                        _skip_encrypted_stream(in_fp)
                        _call_log(log_cb, f"Исключено из контейнера: {old_entry.get('rel_path') or file_id}")
                        continue
                    out_fp.write("FILE " + file_id + "\n")
                    _copy_encrypted_stream_lines(in_fp, out_fp)
                    done_bytes[0] += int(kept_by_id[file_id].get("size") or 0)
                    _call_progress(progress_cb, done_bytes[0], max(1, total_bytes), f"Копирование зашифрованных данных: {kept_by_id[file_id].get('rel_path')}")

                for idx, (src, entry) in enumerate(add_entries, 1):
                    if _is_cancelled(cancel_cb):
                        raise KeyboardInterrupt("cancelled")
                    rel = str(entry.get("rel_path") or src.name)
                    out_fp.write("FILE " + str(entry["id"]) + "\n")
                    _call_log(log_cb, f"Добавление {idx}/{len(add_entries)}: {rel}")
                    _write_encrypted_stream(
                        src,
                        out_fp,
                        key_hex,
                        chunk_kb,
                        workers,
                        done_bytes,
                        max(1, total_bytes),
                        f"Шифрование добавленного файла: {rel}",
                        progress_cb,
                        cancel_cb,
                    )
                    out_fp.write("ENDENTRY\n")

                out_fp.write("END\n")

        backup = container.with_suffix(container.suffix + ".bak")
        with contextlib.suppress(Exception):
            backup.unlink(missing_ok=True)
        os.replace(container, backup)
        try:
            os.replace(part, container)
        except Exception:
            with contextlib.suppress(Exception):
                os.replace(backup, container)
            raise
        with contextlib.suppress(Exception):
            backup.unlink(missing_ok=True)
        _call_progress(progress_cb, 1, 1, "Контейнер обновлён")
        _call_log(log_cb, f"Контейнер обновлён: {container}")
        return FileOperationResult(True, False, str(container), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))
    finally:
        with contextlib.suppress(Exception):
            if workspace.exists():
                shutil.rmtree(workspace)


def modify_embedded_payload_metadata(
    carrier_path: str,
    record_index: int,
    tag: str = "",
    payload_name: str = "",
    log_cb: LogCb = None,
) -> FileOperationResult:
    """Edit plaintext hidden-block metadata without decrypting the payload."""
    carrier = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier.exists() or not carrier.is_file():
        return FileOperationResult(False, False, "", "Файл-носитель не найден.")
    idx = int(record_index or 0)
    if idx <= 0:
        return FileOperationResult(False, False, "", "Укажите номер скрытого блока.")
    try:
        prefix_end, records = _scan_hidden_records(carrier)
        if idx > len(records):
            return FileOperationResult(False, False, "", f"Блок №{idx} не найден.")
        temp_path = carrier.with_suffix(carrier.suffix + ".ztmeta.part")
        with carrier.open("rb") as src_fp, temp_path.open("wb") as dst_fp:
            _copy_range(src_fp, dst_fp, 0, prefix_end)
            for pos, rec in enumerate(records, 1):
                meta = dict(rec.meta)
                if pos == idx:
                    if tag is not None:
                        meta["tag"] = _normalize_hidden_tag(tag)
                    if payload_name:
                        meta["payload_name"] = str(payload_name).strip()
                    _call_log(log_cb, f"Изменена metadata скрытого блока №{idx}.")
                payload_start = rec.start + rec.meta_len
                src_fp.seek(payload_start)
                payload = src_fp.read(rec.payload_len)
                meta_bytes = _hidden_meta_bytes(meta)
                footer = HIDDEN_MAGIC + HIDDEN_FOOTER_STRUCT.pack(len(meta_bytes), len(payload))
                dst_fp.write(meta_bytes)
                dst_fp.write(payload)
                dst_fp.write(footer)
        os.replace(temp_path, carrier)
        return FileOperationResult(True, False, str(carrier), "")
    except Exception as exc:
        return FileOperationResult(False, False, "", str(exc))



# ================= ZEROTRACE5 BINARY/COMPRESSED CONTAINERS =================
# Keep legacy ZEROTRACE3/4 readers available, then override the public API with
# the v5 implementation.  New containers are binary, compressed-before-encrypt,
# and editable through append-only manifests.
_legacy_encrypt_path_to_container = encrypt_path_to_container
_legacy_decrypt_container_to_path = decrypt_container_to_path
_legacy_list_container_entries = list_container_entries
_legacy_extract_container_entries_to_path = extract_container_entries_to_path
_legacy_create_empty_container = create_empty_container
_legacy_apply_container_changes_streaming = apply_container_changes_streaming
_legacy_embed_payload_into_path = embed_payload_into_path
_legacy_extract_embedded_payload = extract_embedded_payload

MAGIC5_BYTES = b"ZEROTRACE5\x00"
FOOTER5_MAGIC = b"ZT5FOOT!"
REC5_STRUCT = struct.Struct(">4sQ")
HDR5_LEN_STRUCT = struct.Struct(">Q")
DATA5_TYPE = b"DATA"
MANF5_TYPE = b"MANF"
END5_TYPE = b"END5"
HEADER5_BIN_MAGIC = b"ZT5H1\0"
RECORD5_SEALED_MAGIC = b"ZT5R1\0"
RECORD5_META_LEN_STRUCT = struct.Struct(">I")
PUBLIC_HEADER_KDF_ITERS = 200000
TEXT_COMPRESSIBLE_EXTS = {
    ".txt", ".log", ".json", ".xml", ".csv", ".html", ".htm", ".md", ".sql",
    ".py", ".js", ".css", ".ini", ".yaml", ".yml", ".toml", ".cfg", ".bat",
    ".ps1", ".sh", ".c", ".cpp", ".h", ".hpp", ".cs", ".java", ".kt", ".rs",
}
ALREADY_COMPRESSED_EXTS = {
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".mov", ".mkv", ".webm",
    ".mp3", ".ogg", ".oga", ".m4a", ".wav", ".flac", ".zip", ".7z", ".rar", ".gz",
    ".xz", ".bz2", ".zst", ".docx", ".xlsx", ".pptx", ".pdf", ".exe", ".dll",
    ".msi", ".iso", ".apk", ".jar", ".sqlite", ".db",
}


def _zt5_is_container(path: Path) -> bool:
    try:
        with path.open("rb") as fp:
            return fp.read(len(MAGIC5_BYTES)) == MAGIC5_BYTES
    except Exception:
        return False


def _zt5_json_dumps(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode(ENCODING)


def _zt5_json_loads(data: bytes) -> Dict[str, Any]:
    obj = json.loads(data.decode(ENCODING))
    if not isinstance(obj, dict):
        raise ValueError("JSON-запись контейнера повреждена.")
    return obj


def _zt5_compression_plan(mode: str, level: int) -> tuple[str, int]:
    raw = str(mode or "auto").strip().lower().replace("-", "_")
    aliases = {
        "off": "none", "no": "none", "disabled": "none", "0": "none",
        "balanced": "optimal", "normal": "optimal", "default": "auto",
        "best": "max", "maximum": "max", "fastest": "fast",
    }
    raw = aliases.get(raw, raw)
    if raw not in {"none", "auto", "fast", "optimal", "max"}:
        raw = "auto"
    try:
        lvl = int(level)
    except Exception:
        lvl = 3
    if raw == "fast":
        lvl = 1 if level in (None, "", 0) else max(1, min(3, lvl))
    elif raw == "max":
        lvl = max(10, min(19, lvl if lvl else 12))
    elif raw == "optimal":
        lvl = max(3, min(9, lvl if lvl else 5))
    else:
        lvl = max(1, min(19, lvl if lvl else 3))
    return raw, lvl


def _zt5_zstd_available() -> bool:
    try:
        import zstandard  # type: ignore
        return True
    except Exception:
        return False


def _zt5_compress_raw(data: bytes, codec: str, level: int) -> bytes:
    if codec == "zstd":
        import zstandard as zstd  # type: ignore
        return zstd.ZstdCompressor(level=max(1, min(19, int(level or 3)))).compress(data)
    if codec == "zlib":
        import zlib
        return zlib.compress(data, max(1, min(9, int(level or 3))))
    return data


def _zt5_decompress_raw(data: bytes, codec: str, expected_size: int = 0) -> bytes:
    if codec == "zstd":
        import zstandard as zstd  # type: ignore
        return zstd.ZstdDecompressor().decompress(data, max_output_size=int(expected_size or 0) or None)
    if codec == "zlib":
        import zlib
        return zlib.decompress(data)
    return data


def _zt5_should_try_compress(mode: str, path_hint: str = "", mime: str = "") -> bool:
    mode, _ = _zt5_compression_plan(mode, 3)
    if mode == "none":
        return False
    if mode in {"fast", "optimal", "max"}:
        return True
    suffix = Path(path_hint or "").suffix.lower()
    if suffix in ALREADY_COMPRESSED_EXTS:
        return False
    if suffix in TEXT_COMPRESSIBLE_EXTS:
        return True
    if str(mime or "").startswith("text/"):
        return True
    # Auto mode still performs a trial for unknown binary data; it stores the
    # compressed form only when the saving is real enough to justify CPU time.
    return True


def _zt5_maybe_compress(data: bytes, mode: str = "auto", level: int = 3, path_hint: str = "", mime: str = "") -> tuple[bytes, str]:
    mode, level = _zt5_compression_plan(mode, level)
    if not data or not _zt5_should_try_compress(mode, path_hint, mime):
        return data, "none"
    codec = "zstd" if _zt5_zstd_available() else "zlib"
    try:
        compressed = _zt5_compress_raw(data, codec, level)
    except Exception:
        return data, "none"
    # Store compressed chunks only when it really helps.  This prevents images,
    # media and already-compressed archives from growing.
    if len(compressed) + 32 < len(data) and len(compressed) <= int(len(data) * 0.97):
        return compressed, codec
    if mode in {"fast", "optimal", "max"} and len(compressed) < len(data):
        return compressed, codec
    return data, "none"


def _zt5_encrypt_with_container_key(data: bytes, container_key: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(container_key).encrypt(nonce, data, aad)
    return nonce, ct


def _zt5_decrypt_with_container_key(nonce: bytes, ciphertext: bytes, container_key: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(container_key).decrypt(nonce, ciphertext, aad)


def _zt5_record_bytes(record_type: bytes, payload: bytes) -> bytes:
    if len(record_type) != 4:
        raise ValueError("Неверный тип записи ZEROTRACE5.")
    return REC5_STRUCT.pack(record_type, len(payload)) + payload


def _zt5_write_record(fp, record_type: bytes, payload: bytes) -> tuple[int, int]:
    offset = int(fp.tell())
    data = _zt5_record_bytes(record_type, payload)
    fp.write(data)
    return offset, len(data)


def _zt5_read_record_at(fp, offset: int) -> tuple[bytes, bytes, int]:
    fp.seek(int(offset))
    raw = fp.read(REC5_STRUCT.size)
    if len(raw) != REC5_STRUCT.size:
        raise ValueError("Контейнер повреждён: не удалось прочитать заголовок записи.")
    record_type, payload_len = REC5_STRUCT.unpack(raw)
    if payload_len < 0 or payload_len > (1 << 62):
        raise ValueError("Контейнер повреждён: неверная длина записи.")
    payload = fp.read(int(payload_len))
    if len(payload) != int(payload_len):
        raise ValueError("Контейнер повреждён: запись обрезана.")
    return record_type, payload, REC5_STRUCT.size + int(payload_len)


def _zt5_pack_record_payload(header: Dict[str, Any], body: bytes) -> bytes:
    header_bytes = _zt5_json_dumps(header)
    if len(header_bytes) > 16 * 1024 * 1024:
        raise ValueError("Слишком большой заголовок записи.")
    return struct.pack(">I", len(header_bytes)) + header_bytes + body


def _zt5_unpack_record_payload(payload: bytes) -> tuple[Dict[str, Any], bytes]:
    if len(payload) < 4:
        raise ValueError("Запись контейнера повреждена.")
    hlen = struct.unpack(">I", payload[:4])[0]
    if hlen <= 0 or 4 + hlen > len(payload):
        raise ValueError("Заголовок записи контейнера повреждён.")
    header = _zt5_json_loads(payload[4:4 + hlen])
    return header, payload[4 + hlen:]


def _zt5_pack_sealed_record_payload(record_type: bytes, header: Dict[str, Any], body: bytes, container_key: bytes) -> bytes:
    """Pack a ZEROTRACE5.1 record with encrypted metadata.

    The first ZEROTRACE5 build encrypted file contents and manifest contents,
    but kept small JSON record headers in plaintext.  This sealed payload format
    hides nonce, compression, chunk index, original size and other technical
    metadata from Notepad/string scans while staying random-access friendly.
    """
    header_bytes = _zt5_json_dumps(header)
    nonce, enc_header = _zt5_encrypt_with_container_key(
        header_bytes,
        container_key,
        b"zt5-record-header:" + bytes(record_type),
    )
    return (
        RECORD5_SEALED_MAGIC
        + nonce
        + RECORD5_META_LEN_STRUCT.pack(len(enc_header))
        + enc_header
        + bytes(body)
    )


def _zt5_unpack_any_record_payload(record_type: bytes, payload: bytes, container_key: bytes) -> tuple[Dict[str, Any], bytes]:
    if payload.startswith(RECORD5_SEALED_MAGIC):
        pos = len(RECORD5_SEALED_MAGIC)
        if len(payload) < pos + 12 + RECORD5_META_LEN_STRUCT.size:
            raise ValueError("Запись контейнера повреждена: sealed header обрезан.")
        nonce = payload[pos:pos + 12]
        pos += 12
        meta_len = RECORD5_META_LEN_STRUCT.unpack(payload[pos:pos + RECORD5_META_LEN_STRUCT.size])[0]
        pos += RECORD5_META_LEN_STRUCT.size
        if meta_len <= 0 or pos + meta_len > len(payload):
            raise ValueError("Запись контейнера повреждена: неверная длина sealed metadata.")
        enc_header = payload[pos:pos + meta_len]
        pos += meta_len
        header_bytes = _zt5_decrypt_with_container_key(
            nonce,
            enc_header,
            container_key,
            b"zt5-record-header:" + bytes(record_type),
        )
        return _zt5_json_loads(header_bytes), payload[pos:]

    # Compatibility with original v5 records where metadata was plaintext JSON.
    return _zt5_unpack_record_payload(payload)


def _zt5_read_public_header(fp) -> Dict[str, Any]:
    fp.seek(0)
    magic = fp.read(len(MAGIC5_BYTES))
    if magic != MAGIC5_BYTES:
        raise ValueError("Это не ZEROTRACE5 контейнер.")
    raw_len = fp.read(HDR5_LEN_STRUCT.size)
    if len(raw_len) != HDR5_LEN_STRUCT.size:
        raise ValueError("Контейнер повреждён: нет public header.")
    hlen = HDR5_LEN_STRUCT.unpack(raw_len)[0]
    if hlen <= 0 or hlen > 16 * 1024 * 1024:
        raise ValueError("Контейнер повреждён: неверный размер public header.")
    raw_header = fp.read(int(hlen))
    if len(raw_header) != int(hlen):
        raise ValueError("Контейнер повреждён: public header обрезан.")

    # ZEROTRACE5.1+: public header is intentionally binary.  The only value that
    # has to stay outside encryption is salt, because it is required to derive
    # the container key.  Salt is not secret, but we no longer expose JSON with
    # kdf/compression/settings when the file is opened in a text editor.
    if raw_header.startswith(HEADER5_BIN_MAGIC):
        pos = len(HEADER5_BIN_MAGIC)
        if len(raw_header) < pos + 5:
            raise ValueError("Контейнер повреждён: бинарный header слишком короткий.")
        kdf_iters = struct.unpack(">I", raw_header[pos:pos + 4])[0]
        pos += 4
        salt_len = int(raw_header[pos])
        pos += 1
        if salt_len <= 0 or len(raw_header) < pos + salt_len:
            raise ValueError("Контейнер повреждён: salt в binary header повреждён.")
        salt = raw_header[pos:pos + salt_len]
        return {
            "version": 5,
            "format": "sealed-binary-header-v1",
            "kdf": "pbkdf2-hmac-sha256",
            "kdf_iters": int(kdf_iters or PUBLIC_HEADER_KDF_ITERS),
            "salt": base64.b64encode(salt).decode("ascii"),
            "record_format": "sealed-typed-binary-v2",
        }

    # Compatibility with the first ZEROTRACE5 builds and legacy conversions.
    return _zt5_json_loads(raw_header)


def _zt5_write_public_header(fp, public_header: Dict[str, Any]) -> None:
    salt_b64 = str(public_header.get("salt") or "")
    if not salt_b64:
        raise ValueError("Не задан salt для ZEROTRACE5 header.")
    salt = base64.b64decode(salt_b64.encode("ascii"))
    if not (1 <= len(salt) <= 255):
        raise ValueError("Неверная длина salt для ZEROTRACE5 header.")
    try:
        kdf_iters = int(public_header.get("kdf_iters") or PUBLIC_HEADER_KDF_ITERS)
    except Exception:
        kdf_iters = PUBLIC_HEADER_KDF_ITERS
    header_bytes = HEADER5_BIN_MAGIC + struct.pack(">I", int(kdf_iters)) + bytes([len(salt)]) + salt
    fp.write(MAGIC5_BYTES)
    fp.write(HDR5_LEN_STRUCT.pack(len(header_bytes)))
    fp.write(header_bytes)


def _zt5_container_key_from_header(public_header: Dict[str, Any], key_hex: str) -> bytes:
    valid, err = validate_key(key_hex)
    if not valid:
        raise ValueError(err)
    salt_b64 = str(public_header.get("salt") or "")
    if not salt_b64:
        raise ValueError("Контейнер повреждён: отсутствует salt.")
    salt = base64.b64decode(salt_b64.encode("ascii"))
    # kdf() is intentionally kept compatible with previous ZeroTrace builds.
    return kdf(normalize_key(key_hex), salt)


def _zt5_footer_offset(fp) -> int:
    fp.seek(0, os.SEEK_END)
    size = int(fp.tell())
    footer_size = len(FOOTER5_MAGIC) + 8
    if size < footer_size:
        raise ValueError("Контейнер повреждён: отсутствует footer.")
    fp.seek(size - footer_size)
    raw = fp.read(footer_size)
    if not raw.startswith(FOOTER5_MAGIC):
        raise ValueError("Контейнер повреждён: отсутствует footer ZEROTRACE5.")
    return struct.unpack(">Q", raw[len(FOOTER5_MAGIC):])[0]


def _zt5_write_footer(fp, manifest_offset: int) -> None:
    fp.write(FOOTER5_MAGIC)
    fp.write(struct.pack(">Q", int(manifest_offset)))


def _zt5_read_manifest(container: Path, key_hex: str) -> tuple[Dict[str, Any], Dict[str, Any], bytes]:
    with container.open("rb") as fp:
        public_header = _zt5_read_public_header(fp)
        container_key = _zt5_container_key_from_header(public_header, key_hex)
        manifest_offset = _zt5_footer_offset(fp)
        record_type, payload, _record_len = _zt5_read_record_at(fp, manifest_offset)
        if record_type != MANF5_TYPE:
            raise ValueError("Контейнер повреждён: footer указывает не на manifest.")
        rec_header, ciphertext = _zt5_unpack_any_record_payload(record_type, payload, container_key)
        nonce = base64.b64decode(str(rec_header.get("nonce") or "").encode("ascii"))
        compressed = _zt5_decrypt_with_container_key(nonce, ciphertext, container_key, b"zt5-manifest")
        codec = str(rec_header.get("compression") or "none")
        manifest_bytes = _zt5_decompress_raw(compressed, codec, int(rec_header.get("plain_size") or 0))
        manifest = _zt5_json_loads(manifest_bytes)
        entries = manifest.get("entries")
        if not isinstance(entries, list):
            raise ValueError("Manifest контейнера не содержит список файлов.")
        return public_header, manifest, container_key


def _zt5_manifest_payload(manifest: Dict[str, Any], container_key: bytes, compression_mode: str, compression_level: int) -> bytes:
    raw = _zt5_json_dumps(manifest)
    stored, codec = _zt5_maybe_compress(raw, compression_mode, compression_level, path_hint="manifest.json", mime="application/json")
    nonce, ct = _zt5_encrypt_with_container_key(stored, container_key, b"zt5-manifest")
    header = {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "compression": codec,
        "plain_size": len(raw),
        "stored_size": len(stored),
        "created_ts": int(time.time()),
    }
    return _zt5_pack_sealed_record_payload(MANF5_TYPE, header, ct, container_key)


def _zt5_prepare_data_chunk(chunk: bytes, container_key: bytes, file_id: str, chunk_index: int, compression_mode: str, compression_level: int, rel_path: str, mime: str) -> tuple[Dict[str, Any], bytes]:
    stored, codec = _zt5_maybe_compress(chunk, compression_mode, compression_level, path_hint=rel_path, mime=mime)
    aad = f"zt5-data:{file_id}:{int(chunk_index)}".encode("utf-8")
    nonce, ct = _zt5_encrypt_with_container_key(stored, container_key, aad)
    header = {
        "file_id": file_id,
        "chunk_index": int(chunk_index),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "compression": codec,
        "plain_size": len(chunk),
        "stored_size": len(stored),
    }
    return header, _zt5_pack_sealed_record_payload(DATA5_TYPE, header, ct, container_key)


def _zt5_write_file_records(
    fp,
    src_path: Path,
    entry: Dict[str, Any],
    container_key: bytes,
    chunk_kb: int,
    workers: int,
    compression_mode: str,
    compression_level: int,
    total_done_ref: list[int],
    total_bytes: int,
    stage_prefix: str,
    progress_cb: ProgressCb,
    cancel_cb: CancelCb,
) -> List[Dict[str, Any]]:
    chunk_size = _safe_int(chunk_kb, 1024, 128, 1024 * 1024) * 1024
    worker_count = _safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS)
    file_id = str(entry.get("id") or "")
    rel_path = str(entry.get("rel_path") or entry.get("name") or src_path.name)
    mime = str(entry.get("mime") or _guess_mime(src_path))
    chunks: List[Dict[str, Any]] = []
    next_read = 0
    next_write = 0
    eof = False
    pending: Dict[int, tuple[Future[tuple[Dict[str, Any], bytes]], int]] = {}
    with src_path.open("rb") as f, ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="zt5-enc") as pool:
        while not eof or pending:
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            while not eof and len(pending) < worker_count:
                chunk = f.read(chunk_size)
                if not chunk:
                    eof = True
                    break
                pending[next_read] = (pool.submit(_zt5_prepare_data_chunk, chunk, container_key, file_id, next_read, compression_mode, compression_level, rel_path, mime), len(chunk))
                next_read += 1
            slot = pending.get(next_write)
            if slot is None:
                if pending:
                    wait([f for f, _n in pending.values()], return_when=FIRST_COMPLETED)
                continue
            fut, chunk_len = slot
            if not fut.done():
                wait([fut], return_when=FIRST_COMPLETED)
                continue
            block_header, payload = fut.result()
            pending.pop(next_write)
            offset, record_len = _zt5_write_record(fp, DATA5_TYPE, payload)
            chunks.append({
                "offset": offset,
                "record_len": record_len,
                "plain_size": int(block_header.get("plain_size") or chunk_len),
                "stored_size": int(block_header.get("stored_size") or 0),
                "compression": str(block_header.get("compression") or "none"),
                "chunk_index": next_write,
            })
            next_write += 1
            total_done_ref[0] += chunk_len
            _call_progress(progress_cb, total_done_ref[0], max(1, total_bytes), stage_prefix)
    return chunks


def _zt5_decrypt_chunk_from_payload(payload: bytes, container_key: bytes, file_id: str, expected_index: int) -> bytes:
    header, ciphertext = _zt5_unpack_any_record_payload(DATA5_TYPE, payload, container_key)
    idx = int(header.get("chunk_index") or 0)
    if idx != int(expected_index):
        # The manifest is authoritative, but a mismatch is suspicious enough to fail.
        raise ValueError("Контейнер повреждён: индекс чанка не совпадает.")
    nonce = base64.b64decode(str(header.get("nonce") or "").encode("ascii"))
    aad = f"zt5-data:{file_id}:{idx}".encode("utf-8")
    stored = _zt5_decrypt_with_container_key(nonce, ciphertext, container_key, aad)
    return _zt5_decompress_raw(stored, str(header.get("compression") or "none"), int(header.get("plain_size") or 0))


def _zt5_extract_entries_to_temp(
    container: Path,
    output_root: Path,
    key_hex: str,
    selected_rel_paths: Optional[List[str]],
    workers: int,
    preserve_root: bool,
    log_cb: LogCb,
    progress_cb: ProgressCb,
    cancel_cb: CancelCb,
) -> tuple[Path, int, str, str]:
    public_header, manifest, container_key = _zt5_read_manifest(container, key_hex)
    entries_raw = list(manifest.get("entries") or [])
    selected = {str(x).replace("\\", "/").strip("/") for x in (selected_rel_paths or []) if str(x).strip("/")}
    selected_entries = [e for e in entries_raw if isinstance(e, dict) and _is_selected_rel(str(e.get("rel_path") or e.get("name") or ""), selected)]
    if not selected_entries:
        raise ValueError("Не найдено выбранных файлов для извлечения.")
    kind = str(manifest.get("kind") or "folder")
    root_name = str(manifest.get("root_name") or container.stem)
    total_bytes = max(1, sum(int(e.get("size") or 0) for e in selected_entries))
    base_root = output_root / root_name if (preserve_root and kind == "folder") else output_root
    done = [0]
    _call_progress(progress_cb, 0, total_bytes, "Подготовка ZEROTRACE5")
    with container.open("rb") as fp, ThreadPoolExecutor(max_workers=_safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS), thread_name_prefix="zt5-dec") as pool:
        for file_index, entry in enumerate(selected_entries, 1):
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{file_index}").replace("\\", "/").strip("/")
            safe_rel = Path(rel_path)
            if safe_rel.is_absolute() or ".." in safe_rel.parts:
                raise ValueError(f"Небезопасный путь в контейнере: {rel_path}")
            target = base_root / safe_rel
            part = target.with_suffix(target.suffix + ".part")
            target.parent.mkdir(parents=True, exist_ok=True)
            file_id = str(entry.get("id") or "")
            chunks = list(entry.get("chunks") or [])
            _call_log(log_cb, f"Расшифрование {file_index}/{len(selected_entries)}: {rel_path}")
            next_read = 0
            next_write = 0
            pending: Dict[int, Future[bytes]] = {}
            with part.open("wb") as out_fp:
                while next_write < len(chunks):
                    if _is_cancelled(cancel_cb):
                        raise KeyboardInterrupt("cancelled")
                    while next_read < len(chunks) and len(pending) < _safe_int(workers, max(1, os.cpu_count() or 1), 1, MAX_WORKERS):
                        chunk_info = chunks[next_read]
                        offset = int(chunk_info.get("offset") or 0)
                        record_type, payload, _record_len = _zt5_read_record_at(fp, offset)
                        if record_type != DATA5_TYPE:
                            raise ValueError("Контейнер повреждён: manifest указывает не на DATA-запись.")
                        pending[next_read] = pool.submit(_zt5_decrypt_chunk_from_payload, payload, container_key, file_id, int(chunk_info.get("chunk_index", next_read)))
                        next_read += 1
                    fut = pending.get(next_write)
                    if fut is None:
                        if pending:
                            wait(list(pending.values()), return_when=FIRST_COMPLETED)
                        continue
                    if not fut.done():
                        wait([fut], return_when=FIRST_COMPLETED)
                        continue
                    data = fut.result()
                    pending.pop(next_write)
                    out_fp.write(data)
                    done[0] += len(data)
                    _call_progress(progress_cb, done[0], total_bytes, f"Расшифрование: {rel_path}")
                    next_write += 1
            os.replace(part, target)
    return output_root, len(selected_entries), kind, root_name


def _zt5_public_header(compression_mode: str, compression_level: int, salt: bytes) -> Dict[str, Any]:
    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    return {
        "version": 5,
        "created_ts": int(time.time()),
        "format": "sealed-binary-compressed-encrypted-manifest",
        "kdf": "pbkdf2-hmac-sha256",
        "kdf_iters": 200000,
        "salt": base64.b64encode(salt).decode("ascii"),
        "compression_mode": mode,
        "compression_level": level,
        "record_format": "sealed-typed-binary-v2",
    }


def encrypt_path_to_container(
    source_path: str,
    output_dir: str,
    key_hex: str,
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    source = Path(source_path).expanduser().resolve()
    if not source.exists():
        return FileOperationResult(False, False, "", "Источник не найден.")
    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    files = _iter_source_files(source, recursive, log_cb=log_cb)
    if not files:
        return FileOperationResult(False, False, "", "Нет доступных файлов для упаковки.")
    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    sanitized_map: Dict[Path, Path] = {}
    temp_workspace = temp_root / f"enc5_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    part_path = temp_workspace / f"{_human_name_for_container(source)}.part"
    final_path = _unique_path(output_root / _human_name_for_container(source))
    try:
        total_bytes = 0
        entries: List[Dict[str, Any]] = []
        packed_files: List[Path] = []
        for fp in files:
            try:
                use_path = fp
                if metadata_mode == "delete":
                    sanitized = _sanitize_image_to_temp(fp, temp_workspace, log_cb=log_cb)
                    if sanitized is not None:
                        use_path = sanitized
                        sanitized_map[fp] = sanitized
                if not _is_readable_regular_file(use_path, log_cb):
                    continue
                stat = use_path.stat()
                size = int(stat.st_size)
                rel_path = fp.name if source.is_file() else str(fp.relative_to(source)).replace("\\", "/")
                entry: Dict[str, Any] = {
                    "id": f"f{len(packed_files):08d}",
                    "rel_path": rel_path,
                    "name": fp.name,
                    "size": size,
                    "mtime": int(fp.stat().st_mtime),
                    "mime": _guess_mime(fp),
                    "chunks": [],
                }
                if metadata_mode == "encrypt":
                    try:
                        meta = _extract_metadata(fp)
                    except Exception as exc:
                        meta = {}
                        _call_log(log_cb, f"Метаданные пропущены для {fp}: {exc}")
                    if meta:
                        entry["meta"] = meta
                total_bytes += size
                packed_files.append(fp)
                entries.append(entry)
            except Exception as exc:
                _call_log(log_cb, f"Пропущен файл при подготовке: {fp} ({exc})")
        if not packed_files:
            return FileOperationResult(False, False, "", "Все файлы оказались недоступны для упаковки.")
        salt = os.urandom(16)
        public_header = _zt5_public_header(mode, level, salt)
        container_key = kdf(normalize_key(key_hex), salt)
        manifest = _manifest_header(source, packed_files, recursive, total_bytes, metadata_mode, chunk_kb)
        manifest.update({
            "version": 5,
            "manifest_encrypted": True,
            "entries": entries,
            "compression_mode": mode,
            "compression_level": level,
            "binary_records": True,
            "updated_ts": int(time.time()),
        })
        _call_progress(progress_cb, 0, max(1, total_bytes), "Подготовка ZEROTRACE5")
        _call_log(log_cb, f"Создаю ZEROTRACE5: {final_path.name}")
        _call_log(log_cb, f"Файлов: {len(packed_files)}, байт: {total_bytes}")
        _call_log(log_cb, f"Формат: бинарные чанки, сжатие={mode}, уровень={level}; base64 больше не используется.")
        total_done = [0]
        with part_path.open("wb") as out_fp:
            _zt5_write_public_header(out_fp, public_header)
            for idx, fp in enumerate(packed_files, 1):
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                use_path = sanitized_map.get(fp, fp)
                entry = entries[idx - 1]
                rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}")
                _call_log(log_cb, f"Шифрование {idx}/{len(packed_files)}: {rel_path}")
                entry["chunks"] = _zt5_write_file_records(
                    out_fp, use_path, entry, container_key, chunk_kb, workers, mode, level,
                    total_done, max(1, total_bytes), f"Шифрование: {rel_path}", progress_cb, cancel_cb,
                )
            manifest_payload = _zt5_manifest_payload(manifest, container_key, mode, level)
            manifest_offset, _ = _zt5_write_record(out_fp, MANF5_TYPE, manifest_payload)
            _zt5_write_footer(out_fp, manifest_offset)
        os.replace(part_path, final_path)
        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Контейнер сохранён: {final_path}")
        return FileOperationResult(True, False, str(final_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(exc))
    finally:
        for tmp in sanitized_map.values():
            with contextlib.suppress(Exception):
                tmp.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)



def _selected_container_name(paths: list[Path], root_name: str = "") -> str:
    raw = (root_name or "").strip()
    if raw:
        base = raw
    elif len(paths) == 1:
        base = paths[0].stem if paths[0].is_file() else paths[0].name
    else:
        base = "ZeroTrace_Selection"
    base = "".join(ch if (ch.isalnum() or ch in " ._-") else "_" for ch in base).strip(" ._-") or "ZeroTrace_Selection"
    return base if base.lower().endswith(".zerotrace") else base + ".zerotrace"


def encrypt_paths_to_container(
    source_paths: Iterable[str],
    output_dir: str,
    key_hex: str,
    root_name: str = "ZeroTrace_Selection",
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    """Encrypt several selected files/folders into one ZEROTRACE5 container.

    This is used by Windows multi-selection context menu. Unlike calling
    encrypt_path_to_container for every selected item, it keeps all selected
    roots in one encrypted container and preserves folder names recursively.
    """
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    selected: list[Path] = []
    for raw in source_paths:
        s = str(raw or "").strip().strip('"')
        if not s:
            continue
        try:
            p = Path(s).expanduser().resolve()
            if p.exists():
                selected.append(p)
            else:
                _call_log(log_cb, f"Пропущено: {p}")
        except Exception as exc:
            _call_log(log_cb, f"Пропущен некорректный путь: {raw} ({exc})")
    if not selected:
        return FileOperationResult(False, False, "", "Не выбраны доступные файлы или папки.")
    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)

    files: list[tuple[Path, str]] = []
    used_rel: set[str] = set()

    def add_rel(fp: Path, rel: str) -> None:
        rel = rel.replace('\\', '/').strip('/') or fp.name
        base = rel
        idx = 2
        while rel.lower() in used_rel:
            pp = Path(base)
            rel = str(pp.with_name(f"{pp.stem} ({idx}){pp.suffix}")).replace('\\', '/')
            idx += 1
        used_rel.add(rel.lower())
        files.append((fp, rel))

    for src in selected:
        if _is_readable_regular_file(src, log_cb):
            add_rel(src, src.name)
        elif src.is_dir():
            for fp in _iter_source_files(src, recursive, log_cb=log_cb):
                try:
                    rel = str(Path(src.name) / fp.relative_to(src)).replace('\\', '/')
                except Exception:
                    rel = str(Path(src.name) / fp.name).replace('\\', '/')
                add_rel(fp, rel)
        else:
            _call_log(log_cb, f"Пропущено: {src}")
    files.sort(key=lambda x: x[1].lower())
    if not files:
        return FileOperationResult(False, False, "", "Нет доступных файлов для упаковки.")

    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    sanitized_map: Dict[Path, Path] = {}
    temp_workspace = temp_root / f"enc5_multi_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    final_path = _unique_path(output_root / _selected_container_name(selected, root_name))
    part_path = temp_workspace / (final_path.name + ".part")
    try:
        total_bytes = 0
        entries: List[Dict[str, Any]] = []
        packed_files: List[Path] = []
        packed_rels: List[str] = []
        for fp, rel_path in files:
            try:
                use_path = fp
                if metadata_mode == "delete":
                    sanitized = _sanitize_image_to_temp(fp, temp_workspace, log_cb=log_cb)
                    if sanitized is not None:
                        use_path = sanitized
                        sanitized_map[fp] = sanitized
                if not _is_readable_regular_file(use_path, log_cb):
                    continue
                stat = use_path.stat()
                size = int(stat.st_size)
                entry: Dict[str, Any] = {
                    "id": f"f{len(packed_files):08d}",
                    "rel_path": rel_path,
                    "name": fp.name,
                    "size": size,
                    "mtime": int(fp.stat().st_mtime),
                    "mime": _guess_mime(fp),
                    "chunks": [],
                }
                if metadata_mode == "encrypt":
                    try:
                        meta = _extract_metadata(fp)
                    except Exception as exc:
                        meta = {}
                        _call_log(log_cb, f"Метаданные пропущены для {fp}: {exc}")
                    if meta:
                        entry["meta"] = meta
                total_bytes += size
                packed_files.append(fp)
                packed_rels.append(rel_path)
                entries.append(entry)
            except Exception as exc:
                _call_log(log_cb, f"Пропущен файл при подготовке: {fp} ({exc})")
        if not packed_files:
            return FileOperationResult(False, False, "", "Все файлы оказались недоступны для упаковки.")
        salt = os.urandom(16)
        public_header = _zt5_public_header(mode, level, salt)
        container_key = kdf(normalize_key(key_hex), salt)
        manifest = {
            "version": 5,
            "kind": "selection",
            "root_name": (root_name or "ZeroTrace_Selection"),
            "source_name": "multiple-selection",
            "file_count": len(packed_files),
            "total_bytes": int(total_bytes),
            "recursive": bool(recursive),
            "metadata_mode": metadata_mode,
            "chunk_kb": int(chunk_kb),
            "created_ts": int(time.time()),
            "manifest_encrypted": True,
            "entries": entries,
            "compression_mode": mode,
            "compression_level": level,
            "binary_records": True,
            "updated_ts": int(time.time()),
        }
        _call_progress(progress_cb, 0, max(1, total_bytes), "Подготовка ZEROTRACE5")
        _call_log(log_cb, f"Создаю единый контейнер: {final_path.name}")
        _call_log(log_cb, f"Выбрано корней: {len(selected)}, файлов: {len(packed_files)}, байт: {total_bytes}")
        total_done = [0]
        with part_path.open("wb") as out_fp:
            _zt5_write_public_header(out_fp, public_header)
            for idx, fp in enumerate(packed_files, 1):
                if _is_cancelled(cancel_cb):
                    raise KeyboardInterrupt("cancelled")
                use_path = sanitized_map.get(fp, fp)
                entry = entries[idx - 1]
                rel_path = packed_rels[idx - 1]
                _call_log(log_cb, f"Шифрование {idx}/{len(packed_files)}: {rel_path}")
                entry["chunks"] = _zt5_write_file_records(
                    out_fp, use_path, entry, container_key, chunk_kb, workers, mode, level,
                    total_done, max(1, total_bytes), f"Шифрование: {rel_path}", progress_cb, cancel_cb,
                )
            manifest_payload = _zt5_manifest_payload(manifest, container_key, mode, level)
            manifest_offset, _ = _zt5_write_record(out_fp, MANF5_TYPE, manifest_payload)
            _zt5_write_footer(out_fp, manifest_offset)
        os.replace(part_path, final_path)
        _call_progress(progress_cb, total_bytes, total_bytes, "Готово")
        _call_log(log_cb, f"Контейнер сохранён: {final_path}")
        return FileOperationResult(True, False, str(final_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        with contextlib.suppress(Exception):
            part_path.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(exc))
    finally:
        for tmp in sanitized_map.values():
            with contextlib.suppress(Exception):
                tmp.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)

def create_empty_container(
    container_path: str,
    key_hex: str,
    root_name: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    target = Path(container_path).expanduser().resolve()
    if target.exists() and target.is_dir():
        return FileOperationResult(False, False, "", "Путь контейнера указывает на папку.")
    target.parent.mkdir(parents=True, exist_ok=True)
    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    salt = os.urandom(16)
    public_header = _zt5_public_header(mode, level, salt)
    container_key = kdf(normalize_key(key_hex), salt)
    name = (root_name or target.stem or "ZeroTrace container").strip() or "ZeroTrace container"
    manifest = {
        "version": 5,
        "kind": "folder",
        "root_name": name,
        "source_name": name,
        "file_count": 0,
        "total_bytes": 0,
        "recursive": True,
        "metadata_mode": "encrypt",
        "chunk_kb": 1024,
        "created_ts": int(time.time()),
        "updated_ts": int(time.time()),
        "manifest_encrypted": True,
        "compression_mode": mode,
        "compression_level": level,
        "binary_records": True,
        "entries": [],
    }
    part = target.with_suffix(target.suffix + f".{time.time_ns()}.part")
    try:
        with part.open("wb") as out_fp:
            _zt5_write_public_header(out_fp, public_header)
            manifest_payload = _zt5_manifest_payload(manifest, container_key, mode, level)
            manifest_offset, _ = _zt5_write_record(out_fp, MANF5_TYPE, manifest_payload)
            _zt5_write_footer(out_fp, manifest_offset)
        os.replace(part, target)
        _call_log(log_cb, f"Создан пустой ZEROTRACE5 контейнер: {target}")
        _call_progress(progress_cb, 1, 1, "Пустой контейнер создан")
        return FileOperationResult(True, False, str(target), "")
    except Exception as exc:
        with contextlib.suppress(Exception):
            part.unlink(missing_ok=True)
        return FileOperationResult(False, False, "", str(exc))


def list_container_entries(container_path: str, key_hex: str = "") -> ContainerListResult:
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return ContainerListResult(False, {}, [], "Контейнер не найден.")
    if not _zt5_is_container(container):
        return _legacy_list_container_entries(container_path, key_hex)
    try:
        public_header, manifest, _container_key = _zt5_read_manifest(container, normalize_key(key_hex))
        entries: List[ContainerEntryInfo] = []
        for idx, entry in enumerate(manifest.get("entries") or []):
            if not isinstance(entry, dict):
                continue
            rel_path = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}").replace("\\", "/")
            entries.append(ContainerEntryInfo(
                rel_path=rel_path,
                name=str(entry.get("name") or Path(rel_path).name),
                size=int(entry.get("size") or 0),
                mtime=int(entry.get("mtime") or 0),
                mime=str(entry.get("mime") or ""),
            ))
        header = dict(manifest)
        header.pop("entries", None)
        header.setdefault("version", 5)
        header["public_format"] = public_header.get("format")
        return ContainerListResult(True, header, entries, "")
    except Exception as exc:
        return ContainerListResult(False, {}, [], str(exc))


def extract_container_entries_to_path(
    container_path: str,
    output_dir: str,
    key_hex: str,
    selected_rel_paths: Optional[List[str]] = None,
    workers: int = 1,
    temp_dir: str = "",
    preserve_root: bool = True,
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")
    if not _zt5_is_container(container):
        return _legacy_extract_container_entries_to_path(container_path, output_dir, key_hex, selected_rel_paths, workers, temp_dir, preserve_root, log_cb, progress_cb, cancel_cb)
    output_root = Path(output_dir).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    temp_root = _default_temp_dir(temp_dir)
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_workspace = temp_root / f"dec5_{time.time_ns()}"
    temp_workspace.mkdir(parents=True, exist_ok=True)
    try:
        _out_root, extracted, kind, root_name = _zt5_extract_entries_to_temp(container, temp_workspace, key_hex, selected_rel_paths, workers, preserve_root, log_cb, progress_cb, cancel_cb)
        if extracted <= 0:
            raise ValueError("Не найдено выбранных файлов для извлечения.")
        if preserve_root and kind == "folder":
            src_root = temp_workspace / root_name
            final_root = _unique_path(output_root / root_name)
            os.replace(src_root, final_root)
            out_path = final_root
        else:
            files = [p for p in temp_workspace.rglob("*") if p.is_file()]
            if extracted == 1 and len(files) == 1:
                final_file = _unique_path(output_root / files[0].name)
                final_file.parent.mkdir(parents=True, exist_ok=True)
                os.replace(files[0], final_file)
                out_path = final_file
            else:
                final_root = _unique_path(output_root / f"{container.stem}_extracted")
                final_root.mkdir(parents=True, exist_ok=True)
                _move_tree_contents(temp_workspace, final_root)
                out_path = final_root
        _call_progress(progress_cb, 1, 1, "Готово")
        _call_log(log_cb, f"Восстановлено: {out_path}")
        return FileOperationResult(True, False, str(out_path), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))
    finally:
        with contextlib.suppress(Exception):
            if temp_workspace.exists():
                shutil.rmtree(temp_workspace)


def decrypt_container_to_path(
    container_path: str,
    output_dir: str,
    key_hex: str,
    chunk_kb: int = 1024,
    workers: int = 1,
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
) -> FileOperationResult:
    container = Path(container_path).expanduser().resolve()
    if container.exists() and _zt5_is_container(container):
        return extract_container_entries_to_path(container_path, output_dir, key_hex, None, workers, temp_dir, True, log_cb, progress_cb, cancel_cb)
    return _legacy_decrypt_container_to_path(container_path, output_dir, key_hex, chunk_kb, workers, temp_dir, log_cb, progress_cb, cancel_cb)


def apply_container_changes_streaming(
    container_path: str,
    key_hex: str,
    add_paths: Optional[List[str]] = None,
    add_items: Optional[List[Dict[str, str]]] = None,
    delete_rel_paths: Optional[List[str]] = None,
    rename_map: Optional[Dict[str, str]] = None,
    target_dir_rel: str = "",
    chunk_kb: int = 1024,
    workers: int = 1,
    recursive: bool = True,
    metadata_mode: str = "encrypt",
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    container = Path(container_path).expanduser().resolve()
    if not container.exists() or not container.is_file():
        return FileOperationResult(False, False, "", "Контейнер не найден.")
    if _is_empty_container_placeholder(container):
        init = create_empty_container(str(container), key_hex, root_name=container.stem, log_cb=log_cb, progress_cb=progress_cb, compression_mode=compression_mode, compression_level=compression_level)
        if not init.ok:
            return init
    if not _zt5_is_container(container):
        return _legacy_apply_container_changes_streaming(container_path, key_hex, add_paths, add_items, delete_rel_paths, rename_map, target_dir_rel, chunk_kb, workers, recursive, metadata_mode, temp_dir, log_cb, progress_cb, cancel_cb)
    mode, level = _zt5_compression_plan(compression_mode, compression_level)
    try:
        public_header, manifest, container_key = _zt5_read_manifest(container, key_hex)
        old_entries = [dict(e) for e in list(manifest.get("entries") or []) if isinstance(e, dict)]
        delete_set = {str(x).replace("\\", "/").strip("/") for x in (delete_rel_paths or []) if str(x).strip("/")}
        clean_renames: Dict[str, str] = {}
        for old, new in (rename_map or {}).items():
            clean_renames[_safe_rel_string(old)] = _safe_rel_string(new)
        used_rel: set[str] = set()
        new_entries: List[Dict[str, Any]] = []
        max_id_num = -1
        for idx, raw_entry in enumerate(old_entries):
            entry = dict(raw_entry)
            file_id = str(entry.get("id") or f"f{idx:08d}")
            entry["id"] = file_id
            if file_id.startswith("f"):
                with contextlib.suppress(Exception):
                    max_id_num = max(max_id_num, int(file_id[1:]))
            old_rel = str(entry.get("rel_path") or entry.get("name") or f"file_{idx}").replace("\\", "/").strip("/")
            if delete_set and _rel_matches_any(old_rel, delete_set):
                continue
            new_rel = _apply_rename_map_to_rel(old_rel, clean_renames)
            new_rel = _unique_rel_path(new_rel, used_rel)
            entry["rel_path"] = new_rel
            entry["name"] = Path(new_rel).name
            new_entries.append(entry)

        add_pairs: list[tuple[Path, str]] = []
        if add_items:
            for item in add_items or []:
                if not isinstance(item, dict):
                    continue
                item_path = str(item.get("path") or "")
                item_target = str(item.get("target_dir_rel") or "").replace("\\", "/").strip("/")
                if item_target:
                    _safe_container_relpath(item_target)
                for src, rel_from_add in _iter_add_files_for_container([item_path], recursive, log_cb=log_cb):
                    rel_clean = str(rel_from_add).replace("\\", "/").strip("/")
                    add_pairs.append((src, f"{item_target}/{rel_clean}" if item_target else rel_clean))
        else:
            base_rel = str(target_dir_rel or "").replace("\\", "/").strip("/")
            if base_rel:
                _safe_container_relpath(base_rel)
            for src, rel_from_add in _iter_add_files_for_container(add_paths or [], recursive, log_cb=log_cb):
                rel_clean = str(rel_from_add).replace("\\", "/").strip("/")
                add_pairs.append((src, f"{base_rel}/{rel_clean}" if base_rel else rel_clean))

        add_entries: List[tuple[Path, Dict[str, Any]]] = []
        skipped_add = 0
        for src, rel_from_add in add_pairs:
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            try:
                if not _is_readable_regular_file(src, log_cb):
                    skipped_add += 1
                    continue
                stat = src.stat()
                max_id_num += 1
                full_rel = _unique_rel_path(str(rel_from_add).replace("\\", "/").strip("/"), used_rel)
                entry = {
                    "id": f"f{max_id_num:08d}",
                    "rel_path": full_rel,
                    "name": Path(full_rel).name,
                    "size": int(stat.st_size),
                    "mtime": int(stat.st_mtime),
                    "mime": _guess_mime(src),
                    "chunks": [],
                }
                if metadata_mode == "encrypt":
                    try:
                        meta = _extract_metadata(src)
                    except Exception as exc:
                        meta = {}
                        _call_log(log_cb, f"Метаданные пропущены для {src}: {exc}")
                    if meta:
                        entry["meta"] = meta
                add_entries.append((src, entry))
                new_entries.append(entry)
            except Exception as exc:
                skipped_add += 1
                _call_log(log_cb, f"Пропущен файл при добавлении: {src} ({exc})")
        if skipped_add:
            _call_log(log_cb, f"Пропущено недоступных файлов при добавлении: {skipped_add}")
        total_bytes = sum(int(e.get("size") or 0) for e in new_entries)
        add_total = sum(int(e.get("size") or 0) for _src, e in add_entries)
        _call_log(log_cb, "Применяю очередь ZEROTRACE5 append-only: неизменённые файлы не переписываются.")
        _call_log(log_cb, f"Удалений: {len(delete_set)}, переименований: {len(clean_renames)}, добавлений: {len(add_entries)}")
        done = [0]
        with container.open("ab") as out_fp:
            for idx, (src, entry) in enumerate(add_entries, 1):
                rel = str(entry.get("rel_path") or src.name)
                _call_log(log_cb, f"Добавление {idx}/{len(add_entries)}: {rel}")
                entry["chunks"] = _zt5_write_file_records(
                    out_fp, src, entry, container_key, chunk_kb, workers, mode, level,
                    done, max(1, add_total), f"Шифрование добавленного файла: {rel}", progress_cb, cancel_cb,
                )
            manifest = dict(manifest)
            manifest.update({
                "version": 5,
                "kind": "folder",
                "file_count": len(new_entries),
                "total_bytes": int(total_bytes),
                "recursive": bool(recursive),
                "metadata_mode": metadata_mode,
                "chunk_kb": int(chunk_kb),
                "manifest_encrypted": True,
                "entries": new_entries,
                "compression_mode": mode,
                "compression_level": level,
                "updated_ts": int(time.time()),
            })
            manifest.setdefault("root_name", container.stem)
            payload = _zt5_manifest_payload(manifest, container_key, mode, level)
            manifest_offset, _ = _zt5_write_record(out_fp, MANF5_TYPE, payload)
            _zt5_write_footer(out_fp, manifest_offset)
        _call_progress(progress_cb, 1, 1, "Контейнер обновлён")
        _call_log(log_cb, f"Контейнер обновлён append-only: {container}")
        return FileOperationResult(True, False, str(container), "")
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))


def embed_payload_into_path(
    carrier_path: str,
    key_hex: str,
    payload_mode: str = "text",
    payload_text: str = "",
    payload_file_path: str = "",
    tag: str = "",
    recursive: bool = True,
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return FileOperationResult(False, False, "", err)
    carrier_root = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier_root.exists():
        return FileOperationResult(False, False, "", "Носитель не найден.")
    try:
        payload_bytes, payload_meta = _payload_bytes_from_inputs(payload_mode, payload_text, payload_file_path)
    except Exception as exc:
        return FileOperationResult(False, False, "", str(exc))
    stored_payload, codec = _zt5_maybe_compress(payload_bytes, compression_mode, compression_level, path_hint=str(payload_meta.get("payload_name") or ""), mime=str(payload_meta.get("payload_mime") or ""))
    payload_meta["payload_original_size"] = len(payload_bytes)
    payload_meta["payload_stored_size"] = len(stored_payload)
    payload_meta["payload_compression"] = codec
    files = _iter_source_files(carrier_root, recursive, log_cb=log_cb)
    if not files:
        return FileOperationResult(False, False, "", "Нет файлов-носителей для внедрения.")
    payload_source = Path((payload_file_path or "").strip()).expanduser().resolve() if str(payload_meta.get("mode")) == "file" else None
    processed = skipped = 0
    tag_norm = _normalize_hidden_tag(tag)
    total = len(files)
    _call_progress(progress_cb, 0, total, "Подготовка внедрения")
    _call_log(log_cb, f"Найдено файлов-носителей: {total}")
    _call_log(log_cb, f"Скрытый payload: compression={codec}, {len(payload_bytes)} -> {len(stored_payload)} байт")
    try:
        for idx, carrier in enumerate(files, 1):
            if _is_cancelled(cancel_cb):
                raise KeyboardInterrupt("cancelled")
            if payload_source is not None and carrier.resolve() == payload_source:
                skipped += 1
                _call_log(log_cb, f"Пропуск {carrier.name}: совпадает с файлом полезной нагрузки")
                continue
            meta = {
                "record_type": "hidden_payload",
                "version": HIDDEN_VERSION,
                "tag": tag_norm,
                "created_ts": int(time.time()),
                **payload_meta,
            }
            enc_payload = encrypt_bytes_blob(stored_payload, key_hex)
            _append_hidden_record(carrier, meta, enc_payload)
            processed += 1
            stage = f"Внедрение {idx}/{total}: {carrier.name}"
            _call_log(log_cb, stage)
            _call_progress(progress_cb, idx, total, stage)
    except KeyboardInterrupt:
        _call_log(log_cb, "Операция отменена пользователем.")
        return FileOperationResult(False, True, "", "Операция отменена.")
    except Exception as exc:
        _call_log(log_cb, f"Ошибка: {exc}")
        return FileOperationResult(False, False, "", str(exc))
    if processed == 0:
        return FileOperationResult(False, False, "", "Ни один файл не был изменён.")
    _call_log(log_cb, f"Готово. Изменено файлов: {processed}. Пропущено: {skipped}.")
    _call_progress(progress_cb, total, total, "Готово")
    return FileOperationResult(True, False, str(carrier_root), "")


def extract_embedded_payload(
    carrier_path: str,
    output_dir: str,
    key_hex: str,
    tag: str = "",
    record_index: int = 0,
) -> HiddenExtractResult:
    valid, err = validate_key(key_hex)
    if not valid:
        return HiddenExtractResult(False, "", "", "", "", "", err)
    carrier = Path((carrier_path or "").strip()).expanduser().resolve()
    if not carrier.exists() or not carrier.is_file():
        return HiddenExtractResult(False, "", "", "", "", "", "Файл-носитель не найден.")
    logs: List[str] = [f"Открыт носитель: {carrier.name}"]
    _, records = _scan_hidden_records(carrier)
    if not records:
        return HiddenExtractResult(False, "", "", "", "", "\n".join(logs), "Скрытые блоки не найдены.")
    wanted_tag = _normalize_hidden_tag(tag)
    try:
        selected = _select_hidden_record(records, wanted_tag, int(record_index or 0))
    except Exception as exc:
        return HiddenExtractResult(False, "", "", "", wanted_tag, "\n".join(logs), str(exc))
    with carrier.open("rb") as fp:
        fp.seek(selected.start + selected.meta_len)
        enc_payload = fp.read(selected.payload_len)
    try:
        stored = decrypt_bytes_blob(enc_payload, key_hex)
        codec = str(selected.meta.get("payload_compression") or "none")
        data = _zt5_decompress_raw(stored, codec, int(selected.meta.get("payload_original_size") or 0))
    except Exception as exc:
        return HiddenExtractResult(False, "", "", "", wanted_tag, "\n".join(logs), f"Не удалось расшифровать блок: {exc}")
    mode = str(selected.meta.get("mode") or "text")
    tag_out = _normalize_hidden_tag(str(selected.meta.get("tag") or ""))
    logs.append(f"Метка: {tag_out or '(без метки)'}")
    logs.append(f"Compression: {selected.meta.get('payload_compression', 'none')}")
    if mode == "file":
        output_root = Path((output_dir or "").strip()).expanduser().resolve()
        output_root.mkdir(parents=True, exist_ok=True)
        payload_name = str(selected.meta.get("payload_name") or "hidden_payload.bin")
        out_path = _unique_path(output_root / payload_name)
        out_path.write_bytes(data)
        logs.append(f"Файл сохранён: {out_path}")
        return HiddenExtractResult(True, mode, "", str(out_path), tag_out, "\n".join(logs), "")
    encoding = str(selected.meta.get("payload_encoding") or ENCODING)
    text_value = data.decode(encoding, errors="replace")
    logs.append(f"Текст извлечён: {len(text_value)} символов")
    return HiddenExtractResult(True, mode, text_value, "", tag_out, "\n".join(logs), "")


def optimize_container_to_v5(
    container_path: str,
    key_hex: str,
    output_dir: str = "",
    chunk_kb: int = 1024,
    workers: int = 1,
    temp_dir: str = "",
    log_cb: LogCb = None,
    progress_cb: ProgressCb = None,
    cancel_cb: CancelCb = None,
    compression_mode: str = "auto",
    compression_level: int = 3,
) -> FileOperationResult:
    """Compact/convert a container by extracting live files and building a fresh ZEROTRACE5 file."""
    container = Path(container_path).expanduser().resolve()
    if not container.exists():
        return FileOperationResult(False, False, "", "Контейнер не найден.")
    temp_root = _default_temp_dir(temp_dir)
    workspace = temp_root / f"opt5_{time.time_ns()}"
    try:
        work_extract = workspace / "extract"
        work_out = workspace / "out"
        work_extract.mkdir(parents=True, exist_ok=True)
        work_out.mkdir(parents=True, exist_ok=True)
        dec = decrypt_container_to_path(str(container), str(work_extract), key_hex, chunk_kb=chunk_kb, workers=workers, temp_dir=str(workspace / "tmp"), log_cb=log_cb, progress_cb=progress_cb, cancel_cb=cancel_cb)
        if not dec.ok:
            return dec
        enc = encrypt_path_to_container(dec.output_path, str(work_out), key_hex, chunk_kb=chunk_kb, workers=workers, recursive=True, metadata_mode="encrypt", temp_dir=str(workspace / "tmp2"), log_cb=log_cb, progress_cb=progress_cb, cancel_cb=cancel_cb, compression_mode=compression_mode, compression_level=compression_level)
        if not enc.ok:
            return enc
        final = Path(output_dir).expanduser().resolve() if output_dir else container.parent
        final.mkdir(parents=True, exist_ok=True)
        dst = _unique_path(final / container.name)
        os.replace(enc.output_path, dst)
        _call_log(log_cb, f"Оптимизированный контейнер сохранён: {dst}")
        return FileOperationResult(True, False, str(dst), "")
    except Exception as exc:
        return FileOperationResult(False, False, "", str(exc))
    finally:
        with contextlib.suppress(Exception):
            if workspace.exists():
                shutil.rmtree(workspace)

if __name__ == "__main__":
    self_test()
    print("OK")
