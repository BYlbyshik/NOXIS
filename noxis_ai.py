from __future__ import annotations

import atexit
import base64
import contextlib
import hashlib
import http.client
import io
import json
import mimetypes
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable
from xml.etree import ElementTree as ET

from tgexport_core.config import load_config, write_config_values
from tgexport_core.paths import get_paths

_AI_ENGINE_LOCK = threading.RLock()
_AI_ENGINE_PROCESS: subprocess.Popen[bytes] | None = None
_AI_ENGINE_MODEL_TOKEN = ""
_AI_ENGINE_ENDPOINT = ""
_AI_ENGINE_LOG_HANDLE: Any = None
_LLAMA_HELP_LOCK = threading.RLock()
_LLAMA_HELP_CACHE: dict[str, dict[str, Any]] = {}
_AI_CLIENT_LOCK = threading.Lock()
_AI_ACTIVE_CLIENTS = 0
_AI_CHAT_HISTORY_LOCK = threading.RLock()
_AI_CHAT_JOBS_LOCK = threading.RLock()
_AI_CHAT_JOBS: dict[str, dict[str, Any]] = {}
_AI_CHAT_CANCEL: dict[str, threading.Event] = {}
_EXTERNAL_MODEL_LOCK = threading.RLock()


class AiChatCancelled(RuntimeError):
    pass

_TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".rst", ".log", ".csv", ".tsv", ".json", ".jsonl",
    ".yaml", ".yml", ".xml", ".html", ".htm", ".css", ".js", ".mjs", ".cjs", ".ts",
    ".tsx", ".jsx", ".py", ".pyw", ".java", ".kt", ".kts", ".c", ".cc", ".cpp", ".h",
    ".hpp", ".cs", ".go", ".rs", ".rb", ".php", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".cmd", ".ini", ".cfg", ".conf", ".toml", ".properties", ".sql", ".graphql", ".gql",
    ".dockerfile", ".gradle", ".srt", ".vtt",
}
_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
_MAX_ATTACHMENTS = 12
_MAX_SINGLE_TEXT_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_TEXT_CHARS = 600_000
_MAX_IMAGE_SOURCE_BYTES = 24 * 1024 * 1024
_MAX_REMOTE_BODY_BYTES = 20 * 1024 * 1024


def _safe_chat_id(value: str) -> str:
    raw = str(value or "main").strip()
    clean = re.sub(r"[^0-9A-Za-zА-Яа-яЁё_.-]+", "_", raw).strip("._-")
    return (clean or "main")[:80]


def _chat_root() -> Path:
    root = get_paths().data_root / "ai" / "chats"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _chat_path(chat_id: str) -> Path:
    return _chat_root() / f"{_safe_chat_id(chat_id)}.json"


def _atomic_json_write(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
    tmp = path.with_name(path.name + f".{secrets.token_hex(4)}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass


def load_chat_history(chat_id: str) -> dict[str, Any]:
    cid = _safe_chat_id(chat_id)
    path = _chat_path(cid)
    if not path.exists():
        return {"ok": True, "chat_id": cid, "messages": []}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        obj = {}
    messages = obj.get("messages") if isinstance(obj, dict) else []
    if not isinstance(messages, list):
        messages = []
    public: list[dict[str, Any]] = []
    for item in messages[-200:]:
        if not isinstance(item, dict):
            continue
        public.append({
            "role": str(item.get("role") or "assistant"),
            "content": str(item.get("content") or ""),
            "attachments": item.get("attachments") if isinstance(item.get("attachments"), list) else [],
            "ts": int(item.get("ts") or 0),
            "model": str(item.get("model") or ""),
            "server": str(item.get("server") or ""),
        })
    return {"ok": True, "chat_id": cid, "messages": public}


def _load_chat_raw(chat_id: str) -> dict[str, Any]:
    cid = _safe_chat_id(chat_id)
    path = _chat_path(cid)
    if not path.exists():
        return {"chat_id": cid, "messages": []}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        obj = {}
    if not isinstance(obj, dict):
        obj = {}
    messages = obj.get("messages")
    if not isinstance(messages, list):
        messages = []
    return {"chat_id": cid, "messages": messages}


def clear_chat_history(chat_id: str) -> dict[str, Any]:
    cid = _safe_chat_id(chat_id)
    path = _chat_path(cid)
    with _AI_CHAT_HISTORY_LOCK:
        try:
            path.unlink(missing_ok=True)
        except Exception:
            _atomic_json_write(path, {"chat_id": cid, "messages": []})
    return {"ok": True, "chat_id": cid, "messages": []}


def server_enabled() -> bool:
    return bool((load_config().raw or {}).get("ai_server_enabled"))


def max_clients() -> int:
    cfg = load_config().raw or {}
    try:
        return max(1, min(64, int(cfg.get("ai_max_clients") or 1)))
    except Exception:
        return 1


def active_client_count() -> int:
    with _AI_CLIENT_LOCK:
        return max(0, int(_AI_ACTIVE_CLIENTS))


def get_server_access_key() -> str:
    cfg = load_config().raw or {}
    key = str(cfg.get("ai_server_access_key") or "").strip()
    if len(key) >= 24:
        return key
    key = secrets.token_urlsafe(32)
    write_config_values({"ai_server_access_key": key})
    return key


class _ClientSlot:
    def __enter__(self) -> None:
        global _AI_ACTIVE_CLIENTS
        with _AI_CLIENT_LOCK:
            if _AI_ACTIVE_CLIENTS >= max_clients():
                raise RuntimeError("ИИ-сервер занят: достигнут лимит клиентов")
            _AI_ACTIVE_CLIENTS += 1
        return None

    def __exit__(self, *_args: Any) -> None:
        global _AI_ACTIVE_CLIENTS
        with _AI_CLIENT_LOCK:
            _AI_ACTIVE_CLIENTS = max(0, _AI_ACTIVE_CLIENTS - 1)


def _decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "cp1251", "latin-1"):
        try:
            text = raw.decode(enc)
        except Exception:
            continue
        if "\x00" not in text[:4096] or enc.startswith("utf-16"):
            return text
    return raw.decode("utf-8", errors="replace")


def _xml_text(data: bytes, tags: set[str] | None = None) -> str:
    try:
        root = ET.fromstring(data)
    except Exception:
        return ""
    out: list[str] = []
    for node in root.iter():
        local = node.tag.rsplit("}", 1)[-1]
        if tags is None or local in tags:
            text = (node.text or "").strip()
            if text:
                out.append(text)
    return "\n".join(out)


def _extract_openxml(path: Path) -> str:
    suffix = path.suffix.lower()
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if suffix == ".docx":
                parts = [n for n in names if n == "word/document.xml" or n.startswith("word/header") or n.startswith("word/footer")]
                return "\n".join(_xml_text(zf.read(n), {"t"}) for n in parts if n in names)
            if suffix == ".pptx":
                parts = sorted(n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml"))
                return "\n\n".join(_xml_text(zf.read(n), {"t"}) for n in parts)
            if suffix == ".xlsx":
                shared: list[str] = []
                if "xl/sharedStrings.xml" in names:
                    try:
                        sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                        for si in sroot.iter():
                            if si.tag.rsplit("}", 1)[-1] == "si":
                                parts = [str(t.text or "") for t in si.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
                                shared.append("".join(parts))
                    except Exception:
                        pass
                rows: list[str] = []
                for name in sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")):
                    try:
                        root = ET.fromstring(zf.read(name))
                    except Exception:
                        continue
                    current: list[str] = []
                    for cell in root.iter():
                        if cell.tag.rsplit("}", 1)[-1] != "c":
                            continue
                        ctype = cell.attrib.get("t", "")
                        value = ""
                        for child in cell:
                            local = child.tag.rsplit("}", 1)[-1]
                            if local == "v":
                                value = str(child.text or "")
                            elif local == "is":
                                value = "".join(str(t.text or "") for t in child.iter() if t.tag.rsplit("}", 1)[-1] == "t")
                        if ctype == "s" and value.isdigit():
                            idx = int(value)
                            if 0 <= idx < len(shared):
                                value = shared[idx]
                        if value:
                            current.append(value)
                    if current:
                        rows.append("\t".join(current))
                return "\n".join(rows)
    except Exception:
        return ""
    return ""


def _extract_pdf(path: Path) -> str:
    try:
        from pypdf import PdfReader  # type: ignore
    except Exception:
        return ""
    try:
        reader = PdfReader(str(path))
        parts: list[str] = []
        for page in reader.pages[:200]:
            try:
                parts.append(page.extract_text() or "")
            except Exception:
                continue
        return "\n\n".join(parts)
    except Exception:
        return ""


def _read_attachment_text(path: Path) -> tuple[str, str]:
    suffix = path.suffix.lower()
    mime = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
    if suffix in {".docx", ".pptx", ".xlsx"}:
        text = _extract_openxml(path)
        return text, "office-openxml"
    if suffix == ".pdf":
        text = _extract_pdf(path)
        return text, "pdf"
    text_like = suffix in _TEXT_EXTENSIONS or mime.startswith("text/") or mime in {
        "application/json", "application/xml", "application/javascript", "application/x-yaml",
    }
    try:
        size = path.stat().st_size
    except Exception:
        size = 0
    if not text_like and size <= 512 * 1024:
        try:
            sample = path.read_bytes()[:4096]
            if sample and sample.count(b"\x00") == 0:
                printable = sum(1 for b in sample if b in b"\t\r\n" or 32 <= b <= 126 or b >= 128)
                text_like = printable / max(1, len(sample)) > 0.85
        except Exception:
            pass
    if not text_like:
        return "", "binary"
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_SINGLE_TEXT_BYTES + 1)
    except Exception:
        return "", "unreadable"
    truncated = len(raw) > _MAX_SINGLE_TEXT_BYTES
    raw = raw[:_MAX_SINGLE_TEXT_BYTES]
    text = _decode_text_bytes(raw)
    if truncated:
        text += "\n\n[Файл обрезан NØXIS по лимиту контекста.]"
    return text, "text"


def _image_data_uri(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_IMAGE_SOURCE_BYTES:
            return ""
    except Exception:
        return ""
    try:
        from PIL import Image  # type: ignore
        with Image.open(path) as im:
            im.load()
            im.thumbnail((1024, 1024))
            buf = io.BytesIO()
            if "A" in im.getbands():
                im.save(buf, format="PNG", optimize=True)
                mime = "image/png"
            else:
                if im.mode != "RGB":
                    im = im.convert("RGB")
                im.save(buf, format="JPEG", quality=82, optimize=True)
                mime = "image/jpeg"
            return f"data:{mime};base64,{base64.b64encode(buf.getvalue()).decode('ascii')}"
    except Exception:
        try:
            raw = path.read_bytes()
            mime = mimetypes.guess_type(str(path))[0] or "image/jpeg"
            return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"
        except Exception:
            return ""


def _attachment_meta(token: str, path_resolver: Callable[[str], Path]) -> dict[str, Any]:
    path = path_resolver(token)
    st = path.stat()
    return {
        "token": token,
        "name": path.name,
        "size": int(st.st_size),
        "mime": mimetypes.guess_type(str(path))[0] or "application/octet-stream",
    }


def _prepare_user_content(text: str, tokens: list[str], path_resolver: Callable[[str], Path]) -> tuple[Any, list[dict[str, Any]]]:
    base_text = str(text or "").strip()
    context_parts: list[str] = []
    image_parts: list[dict[str, Any]] = []
    attachments: list[dict[str, Any]] = []
    total_chars = 0
    for token in tokens[:_MAX_ATTACHMENTS]:
        try:
            path = path_resolver(str(token))
            meta = _attachment_meta(str(token), path_resolver)
        except Exception as exc:
            context_parts.append(f"[Вложение недоступно: {type(exc).__name__}: {exc}]")
            continue
        attachments.append(meta)
        suffix = path.suffix.lower()
        if suffix in _IMAGE_EXTENSIONS or str(meta.get("mime") or "").startswith("image/"):
            uri = _image_data_uri(path)
            if uri:
                image_parts.append({"type": "image_url", "image_url": {"url": uri}})
                context_parts.append(f"[Изображение: {path.name}, {meta['size']} байт]")
                continue
        extracted, mode = _read_attachment_text(path)
        if extracted:
            remaining = _MAX_TOTAL_TEXT_CHARS - total_chars
            if remaining <= 0:
                context_parts.append(f"[Вложение {path.name}: содержимое пропущено, достигнут общий лимит контекста]")
                continue
            extracted = extracted[:remaining]
            total_chars += len(extracted)
            context_parts.append(f"\n--- ФАЙЛ: {path.name} ({mode}) ---\n{extracted}\n--- КОНЕЦ ФАЙЛА: {path.name} ---")
        else:
            context_parts.append(
                f"[Вложение: {path.name}; MIME={meta['mime']}; размер={meta['size']} байт. "
                "Это бинарный формат, текстовое содержимое автоматически не извлечено.]"
            )
    if not base_text:
        base_text = "Проанализируй приложенные файлы и дай полезный ответ."
    combined = base_text
    if context_parts:
        combined += "\n\nКонтекст из приложенных файлов:\n" + "\n".join(context_parts)
    if image_parts:
        content: list[dict[str, Any]] = [{"type": "text", "text": combined}]
        content.extend(image_parts)
        return content, attachments
    return combined, attachments


def _history_to_model_messages(raw_messages: list[dict[str, Any]], path_resolver: Callable[[str], Path]) -> list[dict[str, Any]]:
    cfg = load_config().raw or {}
    system_prompt = str(cfg.get("ai_system_prompt") or "Ты локальный ассистент NØXIS. Отвечай по существу и учитывай приложенные файлы.").strip()
    out: list[dict[str, Any]] = []
    if system_prompt:
        out.append({"role": "system", "content": system_prompt})
    # Bound by conversation turns first; the backend model still enforces its own context window.
    for item in raw_messages[-32:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "")
        if role == "assistant":
            out.append({"role": "assistant", "content": str(item.get("content") or "")})
        elif role == "user":
            tokens = [str(x.get("token") or "") for x in (item.get("attachments") or []) if isinstance(x, dict) and x.get("token")]
            content, _ = _prepare_user_content(str(item.get("content") or ""), tokens, path_resolver)
            out.append({"role": "user", "content": content})
    return out


def _normalize_openai_base(url: str) -> str:
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        return ""
    parsed = urllib.parse.urlparse(raw if "://" in raw else "http://" + raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Неверный URL OpenAI-совместимого API")
    path = parsed.path.rstrip("/")
    if path.endswith("/chat/completions"):
        path = path[: -len("/chat/completions")]
    if not path.endswith("/v1"):
        path = (path + "/v1").replace("//", "/")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", "")).rstrip("/")


def _endpoint_auth_headers(base: str) -> dict[str, str]:
    """Return the bearer token configured for the selected remote endpoint.

    NØXIS is remote-first: it never owns or launches the inference process.
    The generic token works with OpenAI-compatible servers; the historical
    LM Studio token remains a backwards-compatible fallback.
    """
    try:
        cfg = load_config().raw or {}
        token = str(cfg.get("ai_api_token") or "").strip()
        if not token:
            parsed = urllib.parse.urlparse(str(base or ""))
            host = (parsed.hostname or "").lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if host in {"127.0.0.1", "localhost", "::1"} and port == 1234:
                token = str(cfg.get("ai_lmstudio_api_token") or "").strip()
        return {"Authorization": f"Bearer {token}"} if token else {}
    except Exception:
        return {}

def _http_json(url: str, *, payload: Any = None, headers: dict[str, str] | None = None, timeout: float = 60.0) -> dict[str, Any]:
    body = None
    method = "GET"
    request_headers = {"Accept": "application/json", "User-Agent": "NOXIS-AI/1"}
    if headers:
        request_headers.update(headers)
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
        request_headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_REMOTE_BODY_BYTES + 1)
            if len(raw) > _MAX_REMOTE_BODY_BYTES:
                raise RuntimeError("Ответ ИИ-сервера слишком большой")
            obj = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:
            pass
        try:
            parsed = json.loads(detail)
            detail = str(parsed.get("error") or parsed.get("message") or detail)
            if isinstance(parsed.get("error"), dict):
                detail = str(parsed["error"].get("message") or parsed["error"])
        except Exception:
            pass
        raise RuntimeError(f"ИИ API HTTP {exc.code}: {detail[:1200] or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"ИИ API недоступен: {getattr(exc, 'reason', exc)}") from exc
    if not isinstance(obj, dict):
        raise RuntimeError("ИИ API вернул неожиданный формат ответа")
    return obj


def _probe_openai(base: str, timeout: float = 0.8) -> tuple[bool, str]:
    try:
        obj = _http_json(base.rstrip("/") + "/models", headers=_endpoint_auth_headers(base), timeout=timeout)
        data = obj.get("data") if isinstance(obj, dict) else None
        if isinstance(data, list) and data:
            first = data[0]
            if isinstance(first, dict):
                return True, str(first.get("id") or "")
        return True, ""
    except Exception:
        return False, ""


def test_endpoint(url: str, model: str = "", *, chat_test: bool = True) -> dict[str, Any]:
    """Detailed OpenAI-compatible endpoint test used by the activation wizard.

    A server is considered connected when /v1/models works, or when the TCP
    endpoint is reachable and an explicit model successfully answers a tiny
    /chat/completions request. This handles LM Studio/Ollama/llama.cpp variants
    that do not expose exactly the same discovery surface.
    """
    started = time.monotonic()
    try:
        base = _normalize_openai_base(url)
    except Exception as exc:
        return {"ok": False, "ready": False, "stage": "url", "error": str(exc), "elapsed_ms": 0}
    parsed = urllib.parse.urlparse(base)
    host = str(parsed.hostname or "")
    port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
    tcp_ok = False
    tcp_error = ""
    try:
        with socket.create_connection((host, port), timeout=1.2):
            tcp_ok = True
    except Exception as exc:
        tcp_error = f"{type(exc).__name__}: {exc}"

    models_ok = False
    discovered_model = ""
    models_error = ""
    try:
        obj = _http_json(base.rstrip("/") + "/models", headers=_endpoint_auth_headers(base), timeout=2.5)
        data = obj.get("data") if isinstance(obj, dict) else None
        if isinstance(data, list) and data:
            first = data[0]
            if isinstance(first, dict):
                discovered_model = str(first.get("id") or "")
        models_ok = True
    except Exception as exc:
        models_error = f"{type(exc).__name__}: {exc}"

    chosen_model = str(model or discovered_model or "").strip()
    chat_ok = False
    chat_error = ""
    if not models_ok and chat_test and tcp_ok and chosen_model:
        try:
            response = _http_json(
                base.rstrip("/") + "/chat/completions",
                payload={
                    "model": chosen_model,
                    "messages": [{"role": "user", "content": "Reply only with OK."}],
                    "temperature": 0,
                    "max_tokens": 4,
                    "stream": False,
                },
                headers=_endpoint_auth_headers(base),
                timeout=20.0,
            )
            choices = response.get("choices") if isinstance(response, dict) else None
            chat_ok = isinstance(choices, list) and bool(choices)
            if not chat_ok:
                chat_error = "chat/completions returned no choices"
        except Exception as exc:
            chat_error = f"{type(exc).__name__}: {exc}"
    ready = bool(models_ok or chat_ok)
    return {
        "ok": True,
        "ready": ready,
        "base": base,
        "host": host,
        "port": port,
        "tcp": tcp_ok,
        "tcp_error": tcp_error,
        "models": models_ok,
        "models_error": models_error,
        "model": chosen_model,
        "discovered_model": discovered_model,
        "chat_test": chat_ok,
        "chat_error": chat_error,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def _is_android_runtime() -> bool:
    return bool(
        sys.platform == "android"
        or os.environ.get("NOXIS_ANDROID_SERVICE")
        or os.environ.get("ANDROID_ARGUMENT")
        or os.environ.get("ANDROID_PRIVATE")
    )


def _android_native_library_dir() -> Path | None:
    if not _is_android_runtime():
        return None
    try:
        from jnius import autoclass  # type: ignore
    except Exception:
        return None
    probes = (
        ("org.kivy.android.PythonService", "mService"),
        ("org.kivy.android.PythonActivity", "mActivity"),
    )
    for class_name, attr in probes:
        try:
            obj = getattr(autoclass(class_name), attr)
            if obj is None:
                continue
            raw = str(obj.getApplicationInfo().nativeLibraryDir or "").strip()
            if raw:
                path = Path(raw)
                if path.is_dir():
                    return path
        except Exception:
            continue
    return None


def _bundled_android_llama_server() -> str:
    lib_dir = _android_native_library_dir()
    if lib_dir is None:
        return ""
    candidate = lib_dir / "libllama_server_bin.so"
    if candidate.exists() and candidate.is_file():
        return str(candidate)
    return ""


def _llama_tools_root() -> Path:
    root = get_paths().data_root / "tools" / "llama.cpp"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _find_llama_server_binary() -> str:
    cfg = load_config().raw or {}
    candidates: list[str] = []
    explicit = str(cfg.get("ai_llama_server_path") or os.environ.get("NOXIS_LLAMA_SERVER") or "").strip()
    if explicit:
        candidates.append(explicit)
    bundled = _bundled_android_llama_server()
    if bundled:
        candidates.append(bundled)
    for name in ("llama-server", "llama-server.exe"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    paths = get_paths()
    for root in (_llama_tools_root(), paths.data_root / "tools", Path(__file__).resolve().parent / "tools", Path.cwd()):
        for name in ("llama-server", "llama-server.exe"):
            candidates.append(str(root / name))
        try:
            for item in root.glob("*/llama-server*"):
                candidates.append(str(item))
        except Exception:
            pass
    seen: set[str] = set()
    for item in candidates:
        p = Path(item).expanduser()
        key = str(p)
        if key in seen:
            continue
        seen.add(key)
        if p.exists() and p.is_file():
            return str(p.resolve())
    return ""


def _llama_help_info(binary: str, *, refresh: bool = False) -> dict[str, Any]:
    key = str(Path(binary).expanduser().resolve()) if binary else ""
    if not key:
        return {"ok": False, "flags": [], "error": "llama-server path is empty"}
    with _LLAMA_HELP_LOCK:
        cached = _LLAMA_HELP_CACHE.get(key)
        if cached is not None and not refresh:
            return dict(cached)
    info: dict[str, Any]
    try:
        proc = subprocess.run(
            [key, "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=8,
            env=_engine_subprocess_env(key) if "_engine_subprocess_env" in globals() else None,
            creationflags=int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if os.name == "nt" else 0,
        )
        text = (proc.stdout or b"").decode("utf-8", errors="replace")
        flags = sorted(set(re.findall(r"(?<!\w)(--?[A-Za-z0-9][A-Za-z0-9_-]*)", text)))
        info = {
            "ok": bool(text.strip()),
            "returncode": int(proc.returncode),
            "flags": flags,
            "help_excerpt": text[-5000:],
            "error": "" if text.strip() else "llama-server --help returned no text",
        }
    except Exception as exc:
        info = {"ok": False, "returncode": -1, "flags": [], "help_excerpt": "", "error": f"{type(exc).__name__}: {exc}"}
    with _LLAMA_HELP_LOCK:
        _LLAMA_HELP_CACHE[key] = dict(info)
    return info


def _llama_supports(help_info: dict[str, Any], *flags: str) -> bool:
    known = set(str(x) for x in (help_info.get("flags") or []))
    return any(flag in known for flag in flags)


def _append_supported(cmd: list[str], help_info: dict[str, Any], flags: tuple[str, ...], *values: str) -> bool:
    for flag in flags:
        if _llama_supports(help_info, flag):
            cmd.append(flag)
            cmd.extend(str(value) for value in values)
            return True
    return False


def _engine_subprocess_env(binary: str) -> dict[str, str]:
    env = {str(k): str(v) for k, v in os.environ.items()}
    if _is_android_runtime():
        lib_dir = str(Path(binary).resolve().parent)
        current = str(env.get("LD_LIBRARY_PATH") or "").strip()
        env["LD_LIBRARY_PATH"] = lib_dir + ((":" + current) if current else "")
        data_root = get_paths().data_root
        tmp = data_root / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        env.setdefault("HOME", str(data_root))
        env["TMPDIR"] = str(tmp)
    return env


def _proc_memory_mb() -> tuple[int, int]:
    """Return (total_mb, available_mb) without optional dependencies."""
    total_kb = 0
    available_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                available_kb = int(line.split()[1])
    except Exception:
        pass
    return total_kb // 1024, available_kb // 1024


def _android_engine_limits(requested_context: int, requested_threads: int) -> dict[str, int]:
    """Conservative llama.cpp launch limits for an Android foreground service.

    The UI/server and llama.cpp share the same application memory pressure.
    A large default batch/context can make Android kill the Python service,
    which is observed by WebView as ``Failed to fetch``.  Keep desktop settings
    untouched while using a single-slot, smaller-batch profile on Android.
    """
    total_mb, available_mb = _proc_memory_mb()
    if available_mb and available_mb < 2200:
        safe_context, batch, ubatch = 768, 64, 32
    elif available_mb and available_mb < 3500:
        safe_context, batch, ubatch = 1024, 96, 48
    elif available_mb and available_mb < 5200:
        safe_context, batch, ubatch = 2048, 128, 64
    else:
        safe_context, batch, ubatch = 4096, 192, 96
    return {
        "total_mb": int(total_mb),
        "available_mb": int(available_mb),
        "context": max(256, min(int(requested_context), safe_context)),
        "threads": max(1, min(int(requested_threads), 4)),
        "batch": batch,
        "ubatch": ubatch,
    }


def _installer_platform() -> tuple[str, str, str]:
    if _is_android_runtime():
        return "android", "arm64", "Android arm64"
    system = platform.system().lower()
    machine = platform.machine().lower()
    is_arm64 = machine in {"arm64", "aarch64"}
    is_x64 = machine in {"amd64", "x86_64", "x64"}
    if system == "windows" and (is_x64 or is_arm64):
        arch = "arm64" if is_arm64 else "x64"
        return "windows", arch, f"Windows {arch}"
    if system == "linux" and (is_x64 or is_arm64):
        arch = "arm64" if is_arm64 else "x64"
        return "linux", arch, f"Linux {arch}"
    if system == "darwin" and (is_x64 or is_arm64):
        arch = "arm64" if is_arm64 else "x64"
        return "macos", arch, f"macOS {arch}"
    return system or "unknown", machine or "unknown", f"{system or 'unknown'} {machine or 'unknown'}"


def _installer_asset_suffix(kind: str, arch: str) -> str:
    if kind == "windows":
        return f"-bin-win-cpu-{arch}.zip"
    if kind == "linux":
        return f"-bin-ubuntu-{arch}.tar.gz"
    if kind == "macos":
        return f"-bin-macos-{arch}.tar.gz"
    return ""


def _github_json(url: str, timeout: float = 12.0) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "NOXIS-AI-Engine-Installer/0.5.2",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(4 * 1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API HTTP {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub API недоступен: {getattr(exc, 'reason', exc)}") from exc
    if len(raw) > 4 * 1024 * 1024:
        raise RuntimeError("GitHub API вернул слишком большой ответ")
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Не удалось разобрать ответ GitHub API") from exc


def _select_llama_release_asset(kind: str, arch: str) -> tuple[str, dict[str, Any]]:
    suffix = _installer_asset_suffix(kind, arch)
    if not suffix:
        raise RuntimeError("Для этой платформы автоматическая установка llama.cpp пока не поддерживается")
    obj = _github_json("https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=12")
    if not isinstance(obj, list):
        raise RuntimeError("GitHub API вернул неожиданный список релизов")
    for release in obj:
        if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
            continue
        tag = str(release.get("tag_name") or "").strip()
        assets = release.get("assets")
        if not tag or not isinstance(assets, list):
            continue
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")
            if name.endswith(suffix):
                return tag, asset
    raise RuntimeError(f"В последних стабильных релизах llama.cpp нет готовой сборки {kind}/{arch}")


def _safe_extract_archive(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    if archive.name.lower().endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                target = (destination / info.filename).resolve()
                if target != root and root not in target.parents:
                    raise RuntimeError("Архив llama.cpp содержит небезопасный путь")
            zf.extractall(destination)
        return
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            target = (destination / member.name).resolve()
            if target != root and root not in target.parents:
                raise RuntimeError("Архив llama.cpp содержит небезопасный путь")
            if member.issym() or member.islnk():
                raise RuntimeError("Архив llama.cpp содержит ссылку; установка остановлена")
        tf.extractall(destination, filter="data")


def _download_file(url: str, destination: Path, expected_digest: str = "") -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "NOXIS-AI-Engine-Installer/0.5.2"})
    hasher = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=30) as resp, destination.open("wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 2 * 1024 * 1024 * 1024:
                    raise RuntimeError("Архив llama.cpp превышает допустимый размер 2 ГБ")
                hasher.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    digest = hasher.hexdigest()
    normalized = str(expected_digest or "").strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized.split(":", 1)[1]
    if normalized and digest != normalized:
        destination.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 архива llama.cpp не совпал: {digest}")
    return total, digest


def install_llama_server() -> dict[str, Any]:
    raise RuntimeError("Встроенный llama.cpp удалён из режима работы NØXIS. Подключите внешний LM Studio/Ollama/OpenAI-compatible endpoint.")

def _active_model_path(active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> Path | None:
    token = str(active_model_info.get("token") or "")
    if not token:
        return None
    try:
        path = path_resolver(token)
    except Exception:
        return None
    return path if path.is_file() else None


def _find_mmproj(
    model_path: Path,
    active_model_info: dict[str, Any] | None = None,
    path_resolver: Callable[[str], Path] | None = None,
) -> Path | None:
    info = active_model_info or {}

    # fixed15: the model registry can logically attach a projector even when
    # Android's document provider uploaded it in a different bundle directory.
    # Prefer that explicit association over filesystem proximity.
    explicit_tokens: list[str] = []
    token = str(info.get("mmproj_token") or "").strip()
    if token:
        explicit_tokens.append(token)
    for item in info.get("companions") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").lower()
        kind = str(item.get("kind") or "").lower()
        if kind == "projector" or "mmproj" in name or "projector" in name:
            candidate_token = str(item.get("token") or "").strip()
            if candidate_token and candidate_token not in explicit_tokens:
                explicit_tokens.append(candidate_token)
    if path_resolver is not None:
        for candidate_token in explicit_tokens:
            try:
                candidate = path_resolver(candidate_token)
            except Exception:
                continue
            if candidate.is_file() and candidate != model_path:
                return candidate

    # Standard llama.cpp layout: model and mmproj live next to each other.
    siblings = list(model_path.parent.glob("*.gguf"))
    for candidate in siblings:
        low = candidate.name.lower()
        if candidate != model_path and ("mmproj" in low or "projector" in low):
            return candidate

    # Last-resort migration path for files imported one-by-one by older builds.
    # If there is exactly one projector in NØXIS model storage, it is safer to
    # use it than to silently start a vision model without its projector.
    candidates: list[Path] = []
    try:
        roots = [get_paths().data_root / "models", get_paths().data_root / "ai" / "models"]
        seen: set[str] = set()
        for root in roots:
            if not root.exists():
                continue
            for candidate in root.rglob("*.gguf"):
                key = str(candidate.resolve())
                low = candidate.name.lower()
                if key in seen or candidate == model_path or not ("mmproj" in low or "projector" in low):
                    continue
                seen.add(key)
                candidates.append(candidate)
    except Exception:
        candidates = []
    if len(candidates) == 1:
        return candidates[0]
    return None


def _engine_log_path() -> Path:
    root = get_paths().data_root / "logs"
    root.mkdir(parents=True, exist_ok=True)
    return root / "llama-server.log"


def _stop_engine_locked() -> None:
    global _AI_ENGINE_PROCESS, _AI_ENGINE_MODEL_TOKEN, _AI_ENGINE_ENDPOINT, _AI_ENGINE_LOG_HANDLE
    proc = _AI_ENGINE_PROCESS
    _AI_ENGINE_PROCESS = None
    _AI_ENGINE_MODEL_TOKEN = ""
    _AI_ENGINE_ENDPOINT = ""
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if _AI_ENGINE_LOG_HANDLE is not None:
        try:
            _AI_ENGINE_LOG_HANDLE.close()
        except Exception:
            pass
        _AI_ENGINE_LOG_HANDLE = None


def _ensure_llama_server(active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> str:
    global _AI_ENGINE_PROCESS, _AI_ENGINE_MODEL_TOKEN, _AI_ENGINE_ENDPOINT, _AI_ENGINE_LOG_HANDLE
    cfg = load_config().raw or {}
    if cfg.get("ai_auto_start_engine", True) in {False, 0, "0", "false", "False"}:
        raise RuntimeError("Автозапуск llama-server отключён в настройках ИИ")
    model_path = _active_model_path(active_model_info, path_resolver)
    if model_path is None:
        raise RuntimeError("Активная модель не выбрана")
    if model_path.suffix.lower() != ".gguf":
        raise RuntimeError("Автозапуск поддерживает GGUF. Для другого формата укажите OpenAI-совместимый endpoint.")
    binary = _find_llama_server_binary()
    if not binary:
        raise RuntimeError(
            "Локальный inference engine не найден. Нажмите «Установить / проверить локальный движок» в разделе ИИ, "
            "укажите OpenAI-совместимый endpoint (LM Studio/Ollama) или выберите другой NØXIS AI-сервер."
        )
    token = str(active_model_info.get("token") or "")
    try:
        port = max(1024, min(65535, int(cfg.get("ai_engine_port") or 18092)))
    except Exception:
        port = 18092
    endpoint = f"http://127.0.0.1:{port}/v1"
    with _AI_ENGINE_LOCK:
        if _AI_ENGINE_PROCESS is not None and _AI_ENGINE_PROCESS.poll() is None and _AI_ENGINE_MODEL_TOKEN == token:
            ok, _ = _probe_openai(endpoint, timeout=0.5)
            if ok:
                return endpoint
        _stop_engine_locked()
        context = max(128, min(262144, int(cfg.get("ai_context_size") or 4096)))
        threads = max(1, min(256, int(cfg.get("ai_threads") or max(1, os.cpu_count() or 4))))
        gpu_layers = max(0, min(999, int(cfg.get("ai_gpu_layers") or 0)))
        mmproj = _find_mmproj(model_path, active_model_info, path_resolver)
        android_limits: dict[str, int] | None = None
        if _is_android_runtime():
            # The bundled Android release is CPU arm64. Keep one inference slot
            # and cap context/batches so loading the model does not starve/kill
            # the Python foreground service that owns the WebView API.
            gpu_layers = 0
            android_limits = _android_engine_limits(context, threads)
            context = android_limits["context"]
            threads = android_limits["threads"]
        cmd = [binary, "-m", str(model_path), "--host", "127.0.0.1", "--port", str(port), "-c", str(context), "-t", str(threads), "-ngl", str(gpu_layers)]
        help_info = _llama_help_info(binary)
        if android_limits is not None and help_info.get("ok"):
            # llama.cpp changes optional CLI switches between releases. Older
            # NØXIS builds always passed every tuning flag and could make a
            # perfectly valid llama-server exit immediately with "unknown argument".
            # Only add optional flags that this exact binary advertises.
            _append_supported(cmd, help_info, ("-np", "--parallel"), "1")
            _append_supported(cmd, help_info, ("-b", "--batch-size"), str(android_limits["batch"]))
            _append_supported(cmd, help_info, ("-ub", "--ubatch-size"), str(android_limits["ubatch"]))
            _append_supported(cmd, help_info, ("--no-warmup",))
            _append_supported(cmd, help_info, ("--poll",), "0")
            _append_supported(cmd, help_info, ("-ctk", "--cache-type-k"), "q8_0")
            _append_supported(cmd, help_info, ("-ctv", "--cache-type-v"), "q8_0")
        if mmproj is not None:
            if not help_info.get("ok") or _llama_supports(help_info, "--mmproj"):
                cmd += ["--mmproj", str(mmproj)]
        log_path = _engine_log_path()
        _AI_ENGINE_LOG_HANDLE = log_path.open("ab", buffering=0)
        kwargs: dict[str, Any] = {
            "cwd": str(model_path.parent),
            "stdout": _AI_ENGINE_LOG_HANDLE,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
            "env": _engine_subprocess_env(binary),
        }
        if os.name == "nt":
            kwargs["creationflags"] = int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if android_limits is not None:
            profile_line = (
                f"[NOXIS] Android AI safe profile: ctx={context}, threads={threads}, "
                f"batch={android_limits['batch']}, ubatch={android_limits['ubatch']}, "
                f"mem_available={android_limits['available_mb']}MiB, model={model_path.name}, "
                f"mmproj={mmproj.name if mmproj is not None else '-'}\n"
            ).encode("utf-8", errors="replace")
            try:
                _AI_ENGINE_LOG_HANDLE.write(profile_line)
            except Exception:
                pass
        _AI_ENGINE_PROCESS = subprocess.Popen(cmd, **kwargs)
        _AI_ENGINE_MODEL_TOKEN = token
        _AI_ENGINE_ENDPOINT = endpoint
    deadline = time.monotonic() + (120.0 if _is_android_runtime() else 45.0)
    while time.monotonic() < deadline:
        with _AI_ENGINE_LOCK:
            proc = _AI_ENGINE_PROCESS
        if proc is None:
            break
        code = proc.poll()
        if code is not None:
            tail = ""
            try:
                tail = _engine_log_path().read_text(encoding="utf-8", errors="replace")[-4000:]
            except Exception:
                pass
            with _AI_ENGINE_LOCK:
                _stop_engine_locked()
            raise RuntimeError(f"llama-server завершился с кодом {code}. {tail[-1800:]}")
        ok, _ = _probe_openai(endpoint, timeout=0.7)
        if ok:
            return endpoint
        elapsed = (120.0 if _is_android_runtime() else 45.0) - max(0.0, deadline - time.monotonic())
        time.sleep(0.25 if elapsed < 4.0 else 0.6)
    with _AI_ENGINE_LOCK:
        _stop_engine_locked()
    wait_s = 120 if _is_android_runtime() else 45
    raise RuntimeError(f"llama-server не успел запуститься за {wait_s} секунд. Проверьте logs/llama-server.log")


def _resolve_engine(active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> tuple[str, str, str]:
    """Resolve an external OpenAI-compatible endpoint without starting anything.

    Desktop and Android use the same policy: explicit URL first, then local
    LM Studio/Ollama autodetection.  The old managed llama.cpp bootstrap is not
    part of the runtime path anymore.
    """
    del active_model_info, path_resolver
    cfg = load_config().raw or {}
    configured = str(cfg.get("ai_endpoint_url") or "").strip()
    configured_model = str(cfg.get("ai_endpoint_model") or "").strip()
    if configured:
        base = _normalize_openai_base(configured)
        ok, discovered_model = _probe_openai(base, timeout=1.2)
        return base, configured_model or discovered_model, "configured-endpoint" if ok else "configured-endpoint-unprobed"

    candidates = [
        (str(cfg.get("ai_lmstudio_url") or "http://127.0.0.1:1234/v1"), "lmstudio"),
        (str(cfg.get("ai_ollama_url") or "http://127.0.0.1:11434/v1"), "ollama"),
    ]
    for raw, label in candidates:
        try:
            base = _normalize_openai_base(raw)
        except Exception:
            continue
        ok, discovered_model = _probe_openai(base, timeout=0.45)
        if ok:
            return base, configured_model or discovered_model, f"autodetect-{label}"
    raise RuntimeError("AI endpoint не найден. Запустите LM Studio/Ollama либо укажите OpenAI-compatible URL в настройках NØXIS.")

def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text":
                    parts.append(str(item.get("text") or ""))
                elif "text" in item:
                    parts.append(str(item.get("text") or ""))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return str(content or "")


def _content_text_length(content: Any) -> int:
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        return sum(len(str(x.get("text") or "")) for x in content if isinstance(x, dict) and x.get("type") == "text")
    return len(str(content or ""))


def _shorten_text(text: str, limit: int) -> str:
    raw = str(text or "")
    if limit <= 0:
        return ""
    if len(raw) <= limit:
        return raw
    if limit < 800:
        return raw[:limit]
    head = min(2400, max(400, limit // 3))
    tail = max(200, limit - head - 70)
    return raw[:head] + "\n\n[… часть контекста сокращена NØXIS …]\n\n" + raw[-tail:]


def _trim_content(content: Any, limit: int, keep_images: bool) -> Any:
    if isinstance(content, str):
        return _shorten_text(content, limit)
    if not isinstance(content, list):
        return _shorten_text(str(content or ""), limit)
    out: list[dict[str, Any]] = []
    remaining = max(0, limit)
    for item in content:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "text":
            text = _shorten_text(str(item.get("text") or ""), remaining)
            if text:
                out.append({"type": "text", "text": text})
                remaining = max(0, remaining - len(text))
        elif item.get("type") == "image_url" and keep_images:
            out.append(item)
    return out or _shorten_text(_content_to_text(content), limit)


def _trim_model_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cfg = load_config().raw or {}
    try:
        context = max(128, min(262144, int(cfg.get("ai_context_size") or 4096)))
    except Exception:
        context = 4096
    # Approximate text budget. Exact tokenization belongs to the selected
    # backend, but 3 chars/token is conservative for mixed RU/EN/code.
    budget = max(6000, min(600000, context * 3))
    system = [m for m in messages[:1] if str(m.get("role") or "") == "system"]
    system_cost = _content_text_length(system[0].get("content")) if system else 0
    remaining = max(2500, budget - system_cost)
    selected_rev: list[dict[str, Any]] = []
    image_user_messages = 0
    for item in reversed(messages[1:] if system else messages):
        role = str(item.get("role") or "")
        content = item.get("content")
        cost = _content_text_length(content)
        is_user = role == "user"
        has_images = isinstance(content, list) and any(isinstance(x, dict) and x.get("type") == "image_url" for x in content)
        keep_images = bool(is_user and has_images and image_user_messages < 2)
        if keep_images:
            image_user_messages += 1
        # Always keep the newest turn; older turns are included while budget remains.
        if selected_rev and remaining <= 0:
            break
        allowed = max(800 if not selected_rev else 0, min(cost, remaining))
        if cost > 0 and allowed <= 0 and selected_rev:
            break
        trimmed = _trim_content(content, allowed if cost else 0, keep_images)
        selected_rev.append({"role": role, "content": trimmed})
        remaining -= min(cost, allowed)
    selected = list(reversed(selected_rev))
    return (system + selected) if system else selected


def _call_openai_chat(base: str, model: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    cfg = load_config().raw or {}
    try:
        temperature = max(0.0, min(2.0, float(cfg.get("ai_temperature") if cfg.get("ai_temperature") is not None else 0.7)))
    except Exception:
        temperature = 0.7
    try:
        max_tokens = max(1, min(32768, int(cfg.get("ai_max_tokens") or 2048)))
    except Exception:
        max_tokens = 2048
    if not model:
        _, model = _probe_openai(base, timeout=1.0)
    payload: dict[str, Any] = {
        "model": model or "local-model",
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    obj = _http_json(base.rstrip("/") + "/chat/completions", payload=payload, headers=_endpoint_auth_headers(base), timeout=300.0)
    choices = obj.get("choices")
    if not isinstance(choices, list) or not choices:
        raise RuntimeError(f"ИИ API не вернул choices: {json.dumps(obj, ensure_ascii=False)[:1200]}")
    first = choices[0] if isinstance(choices[0], dict) else {}
    message = first.get("message") if isinstance(first, dict) else {}
    content = message.get("content") if isinstance(message, dict) else first.get("text")
    text = _content_to_text(content).strip()
    if not text:
        raise RuntimeError("ИИ вернул пустой ответ")
    return {
        "ok": True,
        "content": text,
        "model": str(obj.get("model") or model or "local-model"),
        "usage": obj.get("usage") if isinstance(obj.get("usage"), dict) else {},
    }



def _call_openai_chat_stream(
    base: str,
    model: str,
    messages: list[dict[str, Any]],
    *,
    on_delta: Callable[[str], None],
    should_cancel: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Call an OpenAI-compatible endpoint with SSE/JSONL streaming.

    llama.cpp, LM Studio and Ollama's OpenAI compatibility layer all emit
    ``data: {...}`` chunks.  A few servers ignore ``stream=true`` and return a
    normal JSON response; that case is handled as a transparent fallback.
    """
    cfg = load_config().raw or {}
    try:
        temperature = max(0.0, min(2.0, float(cfg.get("ai_temperature") if cfg.get("ai_temperature") is not None else 0.7)))
    except Exception:
        temperature = 0.7
    try:
        max_tokens = max(1, min(32768, int(cfg.get("ai_max_tokens") or 2048)))
    except Exception:
        max_tokens = 2048
    if not model:
        _, model = _probe_openai(base, timeout=1.0)
    payload: dict[str, Any] = {
        "model": model or "local-model",
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    stream_headers = {
        "Accept": "text/event-stream, application/json",
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "NOXIS-AI/1",
    }
    stream_headers.update(_endpoint_auth_headers(base))
    req = urllib.request.Request(
        base.rstrip("/") + "/chat/completions",
        data=body,
        headers=stream_headers,
        method="POST",
    )
    chunks: list[str] = []
    usage: dict[str, Any] = {}
    model_name = model or "local-model"

    def cancelled() -> bool:
        return bool(should_cancel and should_cancel())

    def emit(text: Any) -> None:
        value = _content_to_text(text)
        if not value:
            return
        chunks.append(value)
        on_delta(value)

    try:
        with urllib.request.urlopen(req, timeout=320.0) as resp:
            content_type = str(resp.headers.get("Content-Type") or "").lower()
            if "text/event-stream" not in content_type and "ndjson" not in content_type and "jsonl" not in content_type:
                raw = resp.read(_MAX_REMOTE_BODY_BYTES + 1)
                if len(raw) > _MAX_REMOTE_BODY_BYTES:
                    raise RuntimeError("Ответ ИИ-сервера слишком большой")
                obj = json.loads(raw.decode("utf-8"))
                choices = obj.get("choices") if isinstance(obj, dict) else None
                if not isinstance(choices, list) or not choices:
                    raise RuntimeError(f"ИИ API не вернул choices: {json.dumps(obj, ensure_ascii=False)[:1200]}")
                first = choices[0] if isinstance(choices[0], dict) else {}
                message = first.get("message") if isinstance(first, dict) else {}
                text = message.get("content") if isinstance(message, dict) else first.get("text")
                emit(text)
                if isinstance(obj, dict):
                    model_name = str(obj.get("model") or model_name)
                    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
            else:
                for raw_line in resp:
                    if cancelled():
                        raise AiChatCancelled("Генерация остановлена пользователем")
                    if not raw_line:
                        continue
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line or line.startswith(":"):
                        continue
                    data = line[5:].strip() if line.startswith("data:") else line
                    if not data:
                        continue
                    if data == "[DONE]":
                        break
                    try:
                        obj = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    if obj.get("model"):
                        model_name = str(obj.get("model"))
                    if isinstance(obj.get("usage"), dict):
                        usage = obj["usage"]
                    choices = obj.get("choices")
                    if not isinstance(choices, list):
                        continue
                    for choice in choices[:1]:
                        if not isinstance(choice, dict):
                            continue
                        delta = choice.get("delta")
                        if isinstance(delta, dict):
                            emit(delta.get("content"))
                        elif choice.get("text") is not None:
                            emit(choice.get("text"))
                        elif isinstance(choice.get("message"), dict):
                            emit(choice["message"].get("content"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:
            pass
        try:
            parsed = json.loads(detail)
            err = parsed.get("error") if isinstance(parsed, dict) else None
            if isinstance(err, dict):
                detail = str(err.get("message") or err)
            elif isinstance(parsed, dict):
                detail = str(err or parsed.get("message") or detail)
        except Exception:
            pass
        raise RuntimeError(f"ИИ API HTTP {exc.code}: {detail[:1200] or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"ИИ API недоступен: {getattr(exc, 'reason', exc)}") from exc

    if cancelled():
        raise AiChatCancelled("Генерация остановлена пользователем")
    text = "".join(chunks).strip()
    if not text:
        raise RuntimeError("ИИ вернул пустой ответ")
    return {"ok": True, "content": text, "model": model_name, "usage": usage}


def serve_chat_stream(
    payload: dict[str, Any],
    active_model_info: dict[str, Any],
    path_resolver: Callable[[str], Path],
    *,
    on_delta: Callable[[str], None],
    should_cancel: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages required")
    cleaned: list[dict[str, Any]] = []
    for item in messages[-40:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip()
        if role not in {"system", "user", "assistant"}:
            continue
        content = item.get("content")
        if not isinstance(content, (str, list)):
            continue
        cleaned.append({"role": role, "content": content})
    if not cleaned:
        raise ValueError("no valid messages")
    cleaned = _trim_model_messages(cleaned)
    with _ClientSlot():
        base, model, mode = _resolve_engine(active_model_info, path_resolver)
        result = _call_openai_chat_stream(
            base,
            model,
            cleaned,
            on_delta=on_delta,
            should_cancel=should_cancel,
        )
        result["engine"] = mode
        result["endpoint"] = base
        return result

def serve_chat(payload: dict[str, Any], active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> dict[str, Any]:
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages required")
    cleaned: list[dict[str, Any]] = []
    for item in messages[-40:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip()
        if role not in {"system", "user", "assistant"}:
            continue
        content = item.get("content")
        if not isinstance(content, (str, list)):
            continue
        cleaned.append({"role": role, "content": content})
    if not cleaned:
        raise ValueError("no valid messages")
    cleaned = _trim_model_messages(cleaned)
    with _ClientSlot():
        base, model, mode = _resolve_engine(active_model_info, path_resolver)
        result = _call_openai_chat(base, model, cleaned)
        result["engine"] = mode
        result["endpoint"] = base
        return result


def _remote_ai_endpoint(node: dict[str, Any]) -> tuple[str, int, str]:
    # ``seen_from`` is the UDP source address and therefore the address that is
    # actually reachable from this client. Prefer it over an advertised address
    # that may belong to VPN, WSL, Hyper-V or another virtual adapter.
    host = str(node.get("seen_from") or node.get("host") or "").strip()
    try:
        port = int(node.get("port") or 8090)
    except Exception:
        port = 8090
    key = str(node.get("access_key") or "").strip()
    if not host or not key:
        raise RuntimeError("Удалённый NØXIS AI-сервер не предоставил данные подключения")
    if not (1 <= port <= 65535):
        raise RuntimeError("Удалённый NØXIS AI-сервер сообщил неверный порт")
    return host, port, key


def _remote_ai_preflight(host: str, port: int, timeout: float = 2.5) -> None:
    try:
        with socket.create_connection((host, int(port)), timeout=max(0.3, float(timeout))):
            return
    except OSError as exc:
        raise RuntimeError(f"NØXIS AI на {host}:{port} недоступен по локальной сети: {exc}") from exc


def _proxy_remote_chat(node: dict[str, Any], messages: list[dict[str, Any]]) -> dict[str, Any]:
    host, port, key = _remote_ai_endpoint(node)
    _remote_ai_preflight(host, port)
    url = f"http://{host}:{port}/api/noxis/ai/serve/chat"
    try:
        return _http_json(url, payload={"messages": messages}, headers={"X-Noxis-Ai-Key": key}, timeout=320.0)
    except Exception as exc:
        raise RuntimeError(f"NØXIS AI {host}:{port}: {exc}") from exc


def _proxy_remote_chat_stream(
    node: dict[str, Any],
    messages: list[dict[str, Any]],
    *,
    on_delta: Callable[[str], None],
    should_cancel: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    host, port, key = _remote_ai_endpoint(node)
    _remote_ai_preflight(host, port)
    url = f"http://{host}:{port}/api/noxis/ai/serve/chat/stream"
    body = json.dumps({"messages": messages}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "X-Noxis-Ai-Key": key,
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/x-ndjson",
            "User-Agent": "NOXIS-AI/1",
        },
        method="POST",
    )
    try:
        # v0.5.8 servers emit an immediate ready event and a heartbeat every few
        # seconds while a model is loading. A 45 s socket timeout is therefore
        # long enough for old servers too, while avoiding multi-minute dead hangs.
        with urllib.request.urlopen(req, timeout=45.0) as resp:
            final: dict[str, Any] | None = None
            saw_stream_event = False
            for raw_line in resp:
                if should_cancel and should_cancel():
                    raise AiChatCancelled("Генерация остановлена пользователем")
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                kind = str(event.get("type") or "")
                if kind in {"ready", "heartbeat"}:
                    saw_stream_event = True
                    continue
                if kind == "delta":
                    saw_stream_event = True
                    delta = str(event.get("delta") or "")
                    if delta:
                        on_delta(delta)
                elif kind == "done":
                    saw_stream_event = True
                    result = event.get("result")
                    if isinstance(result, dict):
                        final = result
                elif kind == "error":
                    raise RuntimeError(str(event.get("error") or "Удалённый ИИ-сервер завершил запрос с ошибкой"))
            if final is not None:
                return final
            if saw_stream_event:
                raise RuntimeError("Удалённый NØXIS AI завершил соединение до готового ответа")
            raise RuntimeError("Удалённый NØXIS AI не начал передачу ответа")
    except urllib.error.HTTPError as exc:
        if exc.code in {404, 405}:
            result = _proxy_remote_chat(node, messages)
            text = str(result.get("content") or "")
            if text:
                on_delta(text)
            return result
        detail = ""
        try:
            detail = exc.read(128 * 1024).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"Удалённый ИИ HTTP {exc.code}: {detail[:1000] or exc.reason}") from exc
    except (urllib.error.URLError, http.client.RemoteDisconnected, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"NØXIS AI {host}:{port} не ответил: {reason}") from exc



# ================= EXTERNAL AI RUNTIME MODEL MANAGER =================

def _external_lmstudio_headers() -> dict[str, str]:
    cfg = load_config().raw or {}
    token = str(cfg.get("ai_api_token") or cfg.get("ai_lmstudio_api_token") or "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}


def _external_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 1.2,
) -> dict[str, Any]:
    body = None
    req_headers = {"Accept": "application/json", "User-Agent": "NOXIS-AI-Manager/1"}
    if headers:
        req_headers.update(headers)
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=max(0.2, float(timeout))) as resp:
            raw = resp.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise RuntimeError("Ответ менеджера моделей слишком большой")
            if not raw:
                return {}
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            return obj if isinstance(obj, dict) else {"data": obj}
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(64 * 1024).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {exc.code}: {detail[:700] or exc.reason}") from exc
    except (urllib.error.URLError, http.client.RemoteDisconnected, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(str(reason) or type(exc).__name__) from exc


def _lmstudio_external_catalog() -> dict[str, Any]:
    cfg = load_config().raw or {}
    base = str(cfg.get("ai_lmstudio_url") or "http://127.0.0.1:1234").strip().rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3].rstrip("/")
    try:
        obj = _external_json_request(base + "/api/v1/models", headers=_external_lmstudio_headers(), timeout=0.85)
    except Exception as exc:
        return {"provider": "lmstudio", "title": "LM Studio", "connected": False, "error": str(exc), "models": []}
    raw_models = obj.get("models") if isinstance(obj, dict) else []
    if not isinstance(raw_models, list):
        raw_models = []
    models: list[dict[str, Any]] = []
    for item in raw_models:
        if not isinstance(item, dict) or str(item.get("type") or "llm").lower() != "llm":
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        instances = item.get("loaded_instances") if isinstance(item.get("loaded_instances"), list) else []
        instance_ids = [str(x.get("id") or "").strip() for x in instances if isinstance(x, dict) and str(x.get("id") or "").strip()]
        quant = item.get("quantization") if isinstance(item.get("quantization"), dict) else {}
        models.append({
            "provider": "lmstudio",
            "id": key,
            "name": str(item.get("display_name") or key),
            "loaded": bool(instance_ids),
            "instances": instance_ids,
            "size": int(item.get("size_bytes") or 0),
            "params": str(item.get("params_string") or ""),
            "quant": str(quant.get("name") or ""),
            "architecture": str(item.get("architecture") or ""),
        })
    return {"provider": "lmstudio", "title": "LM Studio", "connected": True, "endpoint": base + "/v1", "models": models, "error": ""}


def _ollama_external_catalog() -> dict[str, Any]:
    cfg = load_config().raw or {}
    base = str(cfg.get("ai_ollama_url") or "http://127.0.0.1:11434").strip().rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3].rstrip("/")
    try:
        tags = _external_json_request(base + "/api/tags", timeout=0.85)
        running = _external_json_request(base + "/api/ps", timeout=0.85)
    except Exception as exc:
        return {"provider": "ollama", "title": "Ollama", "connected": False, "error": str(exc), "models": []}
    running_rows = running.get("models") if isinstance(running.get("models"), list) else []
    loaded = {str(x.get("name") or x.get("model") or "").strip() for x in running_rows if isinstance(x, dict)}
    loaded.discard("")
    raw_models = tags.get("models") if isinstance(tags.get("models"), list) else []
    models: list[dict[str, Any]] = []
    for item in raw_models:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("model") or "").strip()
        if not name:
            continue
        details = item.get("details") if isinstance(item.get("details"), dict) else {}
        models.append({
            "provider": "ollama",
            "id": name,
            "name": name,
            "loaded": name in loaded,
            "instances": [name] if name in loaded else [],
            "size": int(item.get("size") or 0),
            "params": str(details.get("parameter_size") or ""),
            "quant": str(details.get("quantization_level") or ""),
            "architecture": str(details.get("family") or ""),
        })
    # A running model can be absent from /api/tags for some remote/cloud aliases.
    known = {m["id"] for m in models}
    for row in running_rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("model") or "").strip()
        if not name or name in known:
            continue
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        models.append({"provider": "ollama", "id": name, "name": name, "loaded": True, "instances": [name], "size": int(row.get("size") or 0), "params": str(details.get("parameter_size") or ""), "quant": str(details.get("quantization_level") or ""), "architecture": str(details.get("family") or "")})
    return {"provider": "ollama", "title": "Ollama", "connected": True, "endpoint": base + "/v1", "models": models, "error": ""}


def external_model_catalog() -> dict[str, Any]:
    providers = [_lmstudio_external_catalog(), _ollama_external_catalog()]
    all_models = [m for provider in providers for m in provider.get("models", []) if isinstance(m, dict)]
    loaded = [m for m in all_models if bool(m.get("loaded"))]
    return {
        "ok": True,
        "providers": providers,
        "models": all_models,
        "loaded": loaded,
        "loaded_count": len(loaded),
        "active": loaded[0] if len(loaded) == 1 else None,
        "multiple_loaded": len(loaded) > 1,
    }


def _unload_lmstudio_models(catalog: dict[str, Any]) -> list[str]:
    unloaded: list[str] = []
    headers = _external_lmstudio_headers()
    for model in catalog.get("models", []):
        if not isinstance(model, dict):
            continue
        for instance_id in model.get("instances", []) if isinstance(model.get("instances"), list) else []:
            iid = str(instance_id or "").strip()
            if not iid:
                continue
            _external_json_request("http://127.0.0.1:1234/api/v1/models/unload", method="POST", payload={"instance_id": iid}, headers=headers, timeout=20.0)
            unloaded.append(iid)
    return unloaded


def _unload_ollama_models(catalog: dict[str, Any]) -> list[str]:
    unloaded: list[str] = []
    for model in catalog.get("models", []):
        if not isinstance(model, dict) or not model.get("loaded"):
            continue
        name = str(model.get("id") or "").strip()
        if not name:
            continue
        _external_json_request("http://127.0.0.1:11434/api/generate", method="POST", payload={"model": name, "prompt": "", "stream": False, "keep_alive": 0}, timeout=45.0)
        unloaded.append(name)
    return unloaded


def unload_external_models() -> dict[str, Any]:
    """Forget NØXIS' selected remote model; never control the external runtime."""
    write_config_values({"ai_endpoint_model": "", "ai_external_provider": "", "ai_external_model": ""})
    return {"ok": True, "unloaded": [], "managed": False, "message": "NØXIS не выгружает модели внешнего AI runtime.", "catalog": external_model_catalog()}

def switch_external_model(provider: str, model_id: str) -> dict[str, Any]:
    """Select a model exposed by LM Studio/Ollama without loading/unloading it."""
    provider = str(provider or "").strip().lower()
    model_id = str(model_id or "").strip()
    if provider not in {"lmstudio", "ollama"}:
        raise ValueError("Неизвестный AI provider")
    if not model_id:
        raise ValueError("Модель не выбрана")
    catalog = external_model_catalog()
    target = next((m for m in catalog.get("models", []) if isinstance(m, dict) and m.get("provider") == provider and str(m.get("id")) == model_id), None)
    if target is None:
        raise RuntimeError("Выбранная модель не опубликована внешним AI API. Обновите список.")
    providers = {str(p.get("provider")): p for p in catalog.get("providers", []) if isinstance(p, dict)}
    selected_provider = providers.get(provider) or {}
    endpoint = str(selected_provider.get("endpoint") or "").strip()
    if not endpoint:
        raise RuntimeError("AI provider найден, но не сообщил OpenAI-compatible endpoint")
    write_config_values({
        "ai_provider_mode": provider,
        "ai_endpoint_url": _normalize_openai_base(endpoint),
        "ai_endpoint_model": model_id,
        "ai_external_provider": provider,
        "ai_external_model": model_id,
        "ai_auto_start_engine": False,
    })
    return {"ok": True, "provider": provider, "model": model_id, "endpoint": _normalize_openai_base(endpoint), "managed": False, "catalog": external_model_catalog()}

def _commit_chat_turn(chat_id: str, user_record: dict[str, Any], assistant_record: dict[str, Any]) -> None:
    with _AI_CHAT_HISTORY_LOCK:
        history = _load_chat_raw(chat_id)
        history["messages"].extend([user_record, assistant_record])
        history["messages"] = history["messages"][-200:]
        _atomic_json_write(_chat_path(chat_id), history)


def stream_chat(
    data: dict[str, Any],
    *,
    path_resolver: Callable[[str], Path],
    active_model_info: dict[str, Any],
    find_node: Callable[[str], dict[str, Any] | None],
    on_delta: Callable[[str], None],
    should_cancel: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    chat_id = _safe_chat_id(str(data.get("chat_id") or "main"))
    text = str(data.get("message") or "").strip()
    raw_tokens = data.get("attachments") if isinstance(data.get("attachments"), list) else []
    tokens = [str(x) for x in raw_tokens if str(x or "").strip()][:_MAX_ATTACHMENTS]
    if not text and not tokens:
        raise ValueError("Введите сообщение или добавьте файл")
    with _AI_CHAT_HISTORY_LOCK:
        history = _load_chat_raw(chat_id)
    current_content, attachment_meta = _prepare_user_content(text, tokens, path_resolver)
    model_messages = _history_to_model_messages(history["messages"], path_resolver)
    model_messages.append({"role": "user", "content": current_content})
    target = str(data.get("server") or "").strip()
    node = find_node(target) if target else None
    if target and node is None:
        raise RuntimeError("Выбранный NØXIS AI-сервер не найден в локальной сети. Обновите список серверов или выберите это устройство.")
    if node and not bool(node.get("local")):
        result = _proxy_remote_chat_stream(node, model_messages, on_delta=on_delta, should_cancel=should_cancel)
        server_label = f"{node.get('host')}:{node.get('port')}"
    else:
        result = serve_chat_stream(
            {"messages": model_messages},
            active_model_info,
            path_resolver,
            on_delta=on_delta,
            should_cancel=should_cancel,
        )
        server_label = target or "local"
    assistant_text = str(result.get("content") or "").strip()
    now = int(time.time())
    user_record = {
        "role": "user",
        "content": text or "Проанализируй приложенные файлы.",
        "attachments": attachment_meta,
        "ts": now,
        "server": server_label,
    }
    assistant_record = {
        "role": "assistant",
        "content": assistant_text,
        "attachments": [],
        "ts": int(time.time()),
        "model": str(result.get("model") or ""),
        "server": server_label,
    }
    _commit_chat_turn(chat_id, user_record, assistant_record)
    return {
        "ok": True,
        "chat_id": chat_id,
        "message": assistant_record,
        "usage": result.get("usage") if isinstance(result.get("usage"), dict) else {},
        "engine": str(result.get("engine") or ("remote-noxis" if node and not node.get("local") else "")),
        "server": server_label,
    }

def send_chat(
    data: dict[str, Any],
    *,
    path_resolver: Callable[[str], Path],
    active_model_info: dict[str, Any],
    find_node: Callable[[str], dict[str, Any] | None],
) -> dict[str, Any]:
    chat_id = _safe_chat_id(str(data.get("chat_id") or "main"))
    text = str(data.get("message") or "").strip()
    raw_tokens = data.get("attachments") if isinstance(data.get("attachments"), list) else []
    tokens = [str(x) for x in raw_tokens if str(x or "").strip()][:_MAX_ATTACHMENTS]
    if not text and not tokens:
        raise ValueError("Введите сообщение или добавьте файл")
    history = _load_chat_raw(chat_id)
    current_content, attachment_meta = _prepare_user_content(text, tokens, path_resolver)
    model_messages = _history_to_model_messages(history["messages"], path_resolver)
    model_messages.append({"role": "user", "content": current_content})
    target = str(data.get("server") or "").strip()
    node = find_node(target) if target else None
    if target and node is None:
        raise RuntimeError("Выбранный NØXIS AI-сервер не найден в локальной сети. Обновите список серверов или выберите это устройство.")
    if node and not bool(node.get("local")):
        result = _proxy_remote_chat(node, model_messages)
        server_label = f"{node.get('host')}:{node.get('port')}"
    else:
        result = serve_chat({"messages": model_messages}, active_model_info, path_resolver)
        server_label = target or "local"
    assistant_text = str(result.get("content") or "").strip()
    now = int(time.time())
    user_record = {
        "role": "user",
        "content": text or "Проанализируй приложенные файлы.",
        "attachments": attachment_meta,
        "ts": now,
        "server": server_label,
    }
    assistant_record = {
        "role": "assistant",
        "content": assistant_text,
        "attachments": [],
        "ts": int(time.time()),
        "model": str(result.get("model") or ""),
        "server": server_label,
    }
    _commit_chat_turn(chat_id, user_record, assistant_record)
    return {
        "ok": True,
        "chat_id": chat_id,
        "message": assistant_record,
        "usage": result.get("usage") if isinstance(result.get("usage"), dict) else {},
        "engine": str(result.get("engine") or ("remote-noxis" if node and not node.get("local") else "")),
        "server": server_label,
    }


_AI_CHAT_JOB_PERSIST_INTERVAL = 2.0


def _chat_job_root() -> Path:
    root = get_paths().data_root / "ai" / "jobs"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _chat_job_path(job_id: str) -> Path:
    clean = re.sub(r"[^0-9a-fA-F]+", "", str(job_id or ""))[:64]
    if not clean:
        clean = "invalid"
    return _chat_job_root() / f"{clean}.json"


def _persist_public_chat_job(job: dict[str, Any]) -> None:
    job_id = str(job.get("id") or "").strip()
    if not job_id:
        return
    payload = dict(job)
    payload["persisted_at"] = time.time()
    try:
        _atomic_json_write(_chat_job_path(job_id), payload)
    except Exception:
        # Persistence is recovery metadata only; an unwritable cache must not
        # break inference itself.
        pass


def _load_persisted_chat_job(job_id: str) -> dict[str, Any] | None:
    path = _chat_job_path(job_id)
    if not path.exists() or not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict) or str(obj.get("id") or "") != str(job_id or ""):
        return None
    status = str(obj.get("status") or "")
    if status in {"queued", "starting", "streaming", "cancelling"}:
        # A running job only exists in memory. Seeing this checkpoint after a
        # fresh process means Android restarted/killed the core service while
        # the model was loading or generating. Surface that instead of leaving
        # the WebView on an unexplained network error.
        now = time.time()
        obj.update({
            "status": "error",
            "phase": "Задача ИИ прервана перезапуском службы",
            "error": (
                "Служба NØXIS была перезапущена во время работы ИИ. "
                "На Android это чаще всего означает нехватку памяти при загрузке модели. "
                "Уменьшите модель/контекст или повторите запрос; подробности: logs/llama-server.log"
            ),
            "finished_at": now,
            "updated_at": now,
        })
        _persist_public_chat_job(obj)
    return {k: v for k, v in obj.items() if k != "persisted_at"}


def _cleanup_persisted_chat_jobs() -> None:
    cutoff = time.time() - 24 * 3600
    try:
        for path in _chat_job_root().glob("*.json"):
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
            except Exception:
                continue
    except Exception:
        pass


def _cleanup_chat_jobs_locked() -> None:
    now = time.time()
    stale: list[str] = []
    for job_id, job in _AI_CHAT_JOBS.items():
        status = str(job.get("status") or "")
        finished = float(job.get("finished_at") or 0.0)
        if status in {"done", "error", "cancelled"} and finished and now - finished > 3600:
            stale.append(job_id)
    for job_id in stale:
        _AI_CHAT_JOBS.pop(job_id, None)
        _AI_CHAT_CANCEL.pop(job_id, None)
    if len(_AI_CHAT_JOBS) > 48:
        ordered = sorted(
            _AI_CHAT_JOBS.items(),
            key=lambda item: float(item[1].get("updated_at") or item[1].get("started_at") or 0.0),
        )
        for job_id, job in ordered:
            if len(_AI_CHAT_JOBS) <= 48:
                break
            if str(job.get("status") or "") in {"done", "error", "cancelled"}:
                _AI_CHAT_JOBS.pop(job_id, None)
                _AI_CHAT_CANCEL.pop(job_id, None)


def _public_chat_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(job.get("id") or ""),
        "chat_id": str(job.get("chat_id") or "main"),
        "status": str(job.get("status") or "queued"),
        "phase": str(job.get("phase") or ""),
        "content": str(job.get("content") or ""),
        "chars": int(job.get("chars") or 0),
        "user_message": str(job.get("user_message") or ""),
        "user_attachments": job.get("user_attachments") if isinstance(job.get("user_attachments"), list) else [],
        "model": str(job.get("model") or ""),
        "engine": str(job.get("engine") or ""),
        "server": str(job.get("server") or ""),
        "error": str(job.get("error") or ""),
        "started_at": float(job.get("started_at") or 0.0),
        "updated_at": float(job.get("updated_at") or 0.0),
        "finished_at": float(job.get("finished_at") or 0.0),
        "usage": job.get("usage") if isinstance(job.get("usage"), dict) else {},
    }


def _update_chat_job(job_id: str, **changes: Any) -> dict[str, Any] | None:
    persist: dict[str, Any] | None = None
    with _AI_CHAT_JOBS_LOCK:
        job = _AI_CHAT_JOBS.get(job_id)
        if job is None:
            return None
        previous_status = str(job.get("status") or "")
        job.update(changes)
        now = time.time()
        job["updated_at"] = now
        public = _public_chat_job(job)
        current_status = str(job.get("status") or "")
        last_persist = float(job.get("_persisted_at") or 0.0)
        force = current_status != previous_status or current_status in {"done", "error", "cancelled"}
        if force or now - last_persist >= _AI_CHAT_JOB_PERSIST_INTERVAL:
            job["_persisted_at"] = now
            persist = dict(public)
    if persist is not None:
        _persist_public_chat_job(persist)
    return public


def get_chat_job(job_id: str) -> dict[str, Any]:
    key = str(job_id or "").strip()
    if not key:
        return {"ok": True, "missing": True, "job": None}
    with _AI_CHAT_JOBS_LOCK:
        _cleanup_chat_jobs_locked()
        job = _AI_CHAT_JOBS.get(key)
        if job is not None:
            return {"ok": True, "job": _public_chat_job(job)}
    persisted = _load_persisted_chat_job(key)
    if persisted is not None:
        return {"ok": True, "recovered": True, "job": persisted}
    return {"ok": True, "missing": True, "job": None}


def cancel_chat_job(job_id: str) -> dict[str, Any]:
    key = str(job_id or "").strip()
    with _AI_CHAT_JOBS_LOCK:
        job = _AI_CHAT_JOBS.get(key)
        event = _AI_CHAT_CANCEL.get(key)
        if job is None or event is None:
            return {"ok": False, "error": "AI chat job not found", "missing": True}
        if str(job.get("status") or "") in {"done", "error", "cancelled"}:
            return {"ok": True, "job": _public_chat_job(job)}
        event.set()
        job["status"] = "cancelling"
        job["phase"] = "Останавливаю генерацию…"
        job["updated_at"] = time.time()
        return {"ok": True, "job": _public_chat_job(job)}


def start_chat_job(
    data: dict[str, Any],
    *,
    path_resolver: Callable[[str], Path],
    active_model_info: dict[str, Any],
    find_node: Callable[[str], dict[str, Any] | None],
) -> dict[str, Any]:
    chat_id = _safe_chat_id(str(data.get("chat_id") or "main"))
    text = str(data.get("message") or "").strip()
    raw_tokens = data.get("attachments") if isinstance(data.get("attachments"), list) else []
    tokens = [str(x) for x in raw_tokens if str(x or "").strip()][:_MAX_ATTACHMENTS]
    if not text and not tokens:
        raise ValueError("Введите сообщение или добавьте файл")

    public_attachments: list[dict[str, Any]] = []
    for token in tokens:
        try:
            public_attachments.append(_attachment_meta(token, path_resolver))
        except Exception:
            continue

    job_id = secrets.token_hex(12)
    now = time.time()
    cancel_event = threading.Event()
    payload = {
        "chat_id": chat_id,
        "message": text,
        "attachments": tokens,
        "server": str(data.get("server") or "").strip(),
    }
    job: dict[str, Any] = {
        "id": job_id,
        "chat_id": chat_id,
        "status": "queued",
        "phase": "Запрос поставлен в очередь…",
        "content": "",
        "chars": 0,
        "user_message": text or "Проанализируй приложенные файлы.",
        "user_attachments": public_attachments,
        "model": "",
        "engine": "",
        "server": str(data.get("server") or "local") or "local",
        "error": "",
        "started_at": now,
        "updated_at": now,
        "finished_at": 0.0,
        "usage": {},
    }
    with _AI_CHAT_JOBS_LOCK:
        _cleanup_chat_jobs_locked()
        _AI_CHAT_JOBS[job_id] = job
        _AI_CHAT_CANCEL[job_id] = cancel_event
    _cleanup_persisted_chat_jobs()
    _persist_public_chat_job(_public_chat_job(job))

    def worker() -> None:
        # Let the HTTP /chat/start response (and its persisted job id) leave the
        # Python service before llama.cpp begins its memory-heavy model load.
        # This makes Android service/OOM recovery deterministic instead of
        # occasionally losing the job id together with the connection.
        time.sleep(0.15)
        pieces: list[str] = []
        _update_chat_job(job_id, status="starting", phase="Подключаю модель…")

        def on_delta(delta: str) -> None:
            if cancel_event.is_set():
                raise AiChatCancelled("Генерация остановлена пользователем")
            pieces.append(delta)
            content = "".join(pieces)
            _update_chat_job(
                job_id,
                status="streaming",
                phase="Модель отвечает…",
                content=content,
                chars=len(content),
            )

        try:
            result = stream_chat(
                payload,
                path_resolver=path_resolver,
                active_model_info=active_model_info,
                find_node=find_node,
                on_delta=on_delta,
                should_cancel=cancel_event.is_set,
            )
            message = result.get("message") if isinstance(result.get("message"), dict) else {}
            content = str(message.get("content") or "".join(pieces)).strip()
            _update_chat_job(
                job_id,
                status="done",
                phase="Готово",
                content=content,
                chars=len(content),
                model=str(message.get("model") or ""),
                engine=str(result.get("engine") or ""),
                server=str(result.get("server") or job.get("server") or "local"),
                usage=result.get("usage") if isinstance(result.get("usage"), dict) else {},
                finished_at=time.time(),
            )
        except AiChatCancelled:
            _update_chat_job(
                job_id,
                status="cancelled",
                phase="Генерация остановлена",
                content="".join(pieces),
                chars=len("".join(pieces)),
                finished_at=time.time(),
            )
        except Exception as exc:
            _update_chat_job(
                job_id,
                status="error",
                phase="Ошибка генерации",
                content="".join(pieces),
                chars=len("".join(pieces)),
                error=f"{type(exc).__name__}: {exc}",
                finished_at=time.time(),
            )

    threading.Thread(target=worker, name=f"noxis-ai-chat-{job_id[:8]}", daemon=True).start()
    return {"ok": True, "job": _public_chat_job(job)}

def engine_status(active_model_info: dict[str, Any], path_resolver: Callable[[str], Path], probe: bool = False) -> dict[str, Any]:
    del active_model_info, path_resolver
    cfg = load_config().raw or {}
    configured = str(cfg.get("ai_endpoint_url") or "").strip()
    provider = str(cfg.get("ai_provider_mode") or ("endpoint" if configured else "auto")).strip().lower() or "auto"
    out: dict[str, Any] = {
        "ok": True,
        "remote_only": True,
        "managed_local_runtime": False,
        "configured_endpoint": configured,
        "endpoint_model": str(cfg.get("ai_endpoint_model") or ""),
        "provider_mode": provider,
        "running": False,
        "mode": "remote-endpoint" if configured else "autodetect",
        "ready": False,
        "ai_server_enabled": bool(cfg.get("ai_server_enabled")),
        "active_clients": active_client_count(),
        "installer_supported": False,
    }
    if probe:
        try:
            base, model, resolved = _resolve_engine({}, lambda _x: Path("."))
            ok, discovered = _probe_openai(base, timeout=0.8)
            out.update({"ready": bool(ok), "endpoint": base, "endpoint_model": model or discovered, "mode": resolved})
        except Exception as exc:
            out["probe_error"] = f"{type(exc).__name__}: {exc}"
    return out

def _engine_log_tail(limit: int = 7000) -> str:
    try:
        path = _engine_log_path()
        if not path.exists():
            return ""
        raw = path.read_bytes()[-max(1000, min(int(limit or 7000), 50000)):]
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def diagnose_engine(active_model_info: dict[str, Any], path_resolver: Callable[[str], Path], *, endpoint_chat_test: bool = False) -> dict[str, Any]:
    del active_model_info, path_resolver
    cfg = load_config().raw or {}
    steps: list[dict[str, Any]] = []
    configured = str(cfg.get("ai_endpoint_url") or "").strip()
    probes: list[dict[str, Any]] = []
    candidates: list[tuple[str, str]] = []
    if configured:
        candidates.append((configured, "Настроенный endpoint"))
    else:
        candidates.extend([
            (str(cfg.get("ai_lmstudio_url") or "http://127.0.0.1:1234/v1"), "LM Studio"),
            (str(cfg.get("ai_ollama_url") or "http://127.0.0.1:11434/v1"), "Ollama"),
        ])
    for raw, label in candidates:
        result = test_endpoint(raw, str(cfg.get("ai_endpoint_model") or ""), chat_test=endpoint_chat_test)
        probes.append({"label": label, **result})
    found = next((row for row in probes if row.get("ready")), None)
    steps.append({
        "id": "remote-endpoint",
        "ok": bool(found),
        "title": "Remote AI endpoint",
        "detail": (str(found.get("base") or "") if found else "LM Studio/Ollama/OpenAI-compatible API не обнаружен"),
        "probes": probes,
    })
    steps.append({
        "id": "local-runtime",
        "ok": True,
        "title": "Локальный inference runtime",
        "detail": "Отключён архитектурой: NØXIS больше не запускает и не устанавливает модели самостоятельно.",
    })
    return {"ok": True, "ready": bool(found), "steps": steps, "engine": engine_status({}, lambda _x: Path("."), probe=False), "log_tail": "", "return_code": None}

def activate_engine(payload: dict[str, Any], active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> dict[str, Any]:
    del active_model_info, path_resolver
    data = payload if isinstance(payload, dict) else {}
    cfg = load_config().raw or {}
    mode = str(data.get("mode") or data.get("ai_provider_mode") or cfg.get("ai_provider_mode") or "auto").strip().lower()
    if mode not in {"auto", "endpoint", "lmstudio", "ollama"}:
        raise ValueError("NØXIS поддерживает только внешний AI endpoint, LM Studio/Ollama autodetect или явный URL")
    updates: dict[str, Any] = {"ai_provider_mode": mode, "ai_auto_start_engine": False}
    for key in ("ai_endpoint_model", "ai_system_prompt", "ai_lmstudio_url", "ai_ollama_url"):
        if key in data:
            updates[key] = str(data.get(key) or "").strip()
    for key in ("ai_context_size", "ai_max_tokens"):
        if key in data:
            updates[key] = max(1, int(data.get(key) or 1))
    if "ai_temperature" in data:
        updates["ai_temperature"] = max(0.0, min(2.0, float(data.get("ai_temperature") or 0.0)))
    if "ai_api_token" in data:
        updates["ai_api_token"] = str(data.get("ai_api_token") or "").strip()
    if "ai_lmstudio_api_token" in data and not updates.get("ai_api_token"):
        updates["ai_api_token"] = str(data.get("ai_lmstudio_api_token") or "").strip()

    endpoint = str(data.get("ai_endpoint_url") or data.get("endpoint_url") or cfg.get("ai_endpoint_url") or "").strip()
    if mode == "endpoint":
        if not endpoint:
            raise ValueError("Укажите URL OpenAI-compatible AI API")
        updates["ai_endpoint_url"] = _normalize_openai_base(endpoint)
    elif mode == "lmstudio":
        updates["ai_endpoint_url"] = _normalize_openai_base(str(data.get("ai_lmstudio_url") or cfg.get("ai_lmstudio_url") or "http://127.0.0.1:1234/v1"))
    elif mode == "ollama":
        updates["ai_endpoint_url"] = _normalize_openai_base(str(data.get("ai_ollama_url") or cfg.get("ai_ollama_url") or "http://127.0.0.1:11434/v1"))
    else:
        updates["ai_endpoint_url"] = ""
    write_config_values(updates)
    try:
        base, model, resolved = _resolve_engine({}, lambda _x: Path("."))
        test = test_endpoint(base, str(updates.get("ai_endpoint_model") or cfg.get("ai_endpoint_model") or model or ""), chat_test=True)
        return {"ok": True, "mode": mode, "ready": bool(test.get("ready")), "endpoint": base, "model": model, "resolved_mode": resolved, "test": test, "config": updates, "diagnostics": diagnose_engine({}, lambda _x: Path("."))}
    except Exception as exc:
        return {"ok": True, "mode": mode, "ready": False, "error": f"{type(exc).__name__}: {exc}", "config": updates, "diagnostics": diagnose_engine({}, lambda _x: Path("."))}

def restart_engine(payload: dict[str, Any], active_model_info: dict[str, Any], path_resolver: Callable[[str], Path]) -> dict[str, Any]:
    """Compatibility alias: remote-only NØXIS simply re-probes/re-applies endpoint settings."""
    return activate_engine(payload, active_model_info, path_resolver)

def remote_request_body_limit() -> int:
    return _MAX_REMOTE_BODY_BYTES


def shutdown_engine() -> None:
    with _AI_ENGINE_LOCK:
        _stop_engine_locked()


atexit.register(shutdown_engine)
