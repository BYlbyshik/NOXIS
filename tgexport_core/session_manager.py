from __future__ import annotations

import asyncio
import secrets
import threading
import time
import traceback
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict

from .config import load_config, validate_telegram_credentials
from .sessions import normalize_session_name, session_path, session_paths


@dataclass
class LoginOutcome:
    ok: bool
    status: str
    message: str = ""
    session: str = ""
    phone_code_hash: str = ""
    code_delivery: str = ""
    code_next_delivery: str = ""
    user: Dict[str, Any] | None = None
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _sent_code_delivery(sent: Any) -> tuple[str, str]:
    """Return human-readable current/next Telegram code delivery methods."""
    labels = {
        "sentcodetypeapp": "Приложение Telegram",
        "sentcodetypesms": "SMS",
        "sentcodetypecall": "Звонок",
        "sentcodetypeflashcall": "Flash-call",
        "sentcodetypemissedcall": "Пропущенный звонок",
        "sentcodetypeemailcode": "E-mail",
        "sentcodetypefirebasesms": "SMS / Firebase",
        "sentcodetypefragmentsms": "SMS",
        "sentcodetypesetupemailrequired": "Подтверждение e-mail",
    }
    def label(value: Any) -> str:
        if value is None:
            return ""
        name = value.__class__.__name__
        return labels.get(name.lower(), name.replace("SentCodeType", "") or name)
    return label(getattr(sent, "type", None)), label(getattr(sent, "next_type", None))


def _client_kwargs() -> Dict[str, Any]:
    base: Dict[str, Any] = {}
    try:
        cfg = load_config()
        base.update({
            "request_retries": int(getattr(cfg, "request_retries", 5) or 5),
            "connection_retries": int(getattr(cfg, "connection_retries", 6) or 6),
            "flood_sleep_threshold": int(getattr(cfg, "flood_sleep_threshold", 60) or 60),
            # Session/login operations are request/response based. They do not
            # consume live Telegram updates, so keep this client lean and avoid
            # wasting bandwidth while checking/authenticating sessions.
            "receive_updates": False,
            "catch_up": False,
            "entity_cache_limit": 20000,
        })
    except Exception:
        pass
    return base


def _proxy_public() -> Dict[str, Any]:
    try:
        from proxy_support import proxy_summary
        return proxy_summary()
    except Exception as exc:
        return {"enabled": False, "label": "unknown", "error": f"{type(exc).__name__}: {exc}"}


def _error_message(exc: BaseException) -> tuple[str, str]:
    err = f"{type(exc).__name__}: {exc}"
    try:
        from proxy_support import connection_error_hint
        hint = connection_error_hint(exc)
    except Exception:
        hint = ""
    return err, hint


def _user_dict(user: Any) -> Dict[str, Any]:
    if not user:
        return {}
    return {
        "id": getattr(user, "id", ""),
        "username": getattr(user, "username", "") or "",
        "first_name": getattr(user, "first_name", "") or "",
        "last_name": getattr(user, "last_name", "") or "",
        "phone": getattr(user, "phone", "") or "",
    }


async def _make_client(session_name: str):
    from telethon import TelegramClient

    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean = normalize_session_name(session_name)
    if not clean:
        raise ValueError("Имя session обязательно")
    path = session_path(clean)
    path.parent.mkdir(parents=True, exist_ok=True)
    return TelegramClient(str(path.with_suffix("")), cfg.api_id, cfg.api_hash, **_client_kwargs())


class _GuardedSessionClient:
    def __init__(self, client: Any, guard: Any) -> None:
        self._client = client
        self._guard = guard
        self._released = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    async def disconnect(self) -> Any:
        try:
            return await self._client.disconnect()
        finally:
            if not self._released:
                self._released = True
                try:
                    self._guard.__exit__(None, None, None)
                except Exception:
                    pass


async def _make_connected_client(session_name: str):
    cfg = load_config()
    validate_telegram_credentials(cfg)
    clean = normalize_session_name(session_name)
    if not clean:
        raise ValueError("Имя session обязательно")
    path = session_path(clean)
    path.parent.mkdir(parents=True, exist_ok=True)
    from .telegram_client import connect_telegram_client
    from session_guard import exclusive_session

    guard = exclusive_session(path, owner="NØXIS session manager", wait=True, timeout=10.0)
    guard.__enter__()
    client = None
    try:
        client = await connect_telegram_client(
            str(path.with_suffix("")),
            cfg.api_id,
            cfg.api_hash,
            base_kwargs=_client_kwargs(),
        )
        return _GuardedSessionClient(client, guard)
    except BaseException:
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass
        guard.__exit__(None, None, None)
        raise


def run_coro(coro: Any) -> Any:
    return asyncio.run(coro)


async def _connect_client(client: Any) -> None:
    try:
        await client.connect()
    except Exception as exc:
        err, hint = _error_message(exc)
        if hint:
            raise RuntimeError(f"{err}. {hint}") from exc
        raise


async def check_session_async(session_name: str) -> LoginOutcome:
    clean = normalize_session_name(session_name)
    if not clean:
        return LoginOutcome(False, "missing_session", "Имя session не указано")
    path = session_path(clean)
    if not path.exists():
        return LoginOutcome(False, "missing_file", f"Файл session не найден: {path}", session=clean)
    client = await _make_connected_client(clean)
    try:
        if not await client.is_user_authorized():
            return LoginOutcome(False, "unauthorized", "Session существует, но не авторизована", session=clean)
        user = await client.get_me()
        return LoginOutcome(True, "authorized", "Session авторизована", session=clean, user=_user_dict(user))
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


async def send_phone_code_async(session_name: str, phone: str) -> LoginOutcome:
    clean = normalize_session_name(session_name)
    phone = str(phone or "").strip()
    if not clean:
        return LoginOutcome(False, "missing_session", "Имя session обязательно")
    if not phone:
        return LoginOutcome(False, "missing_phone", "Телефон обязателен")
    client = await _make_connected_client(clean)
    try:
        if await client.is_user_authorized():
            user = await client.get_me()
            return LoginOutcome(True, "already_authorized", "Session уже авторизована", session=clean, user=_user_dict(user))
        sent = await client.send_code_request(phone)
        code_hash = getattr(sent, "phone_code_hash", "") or ""
        delivery, next_delivery = _sent_code_delivery(sent)
        message = f"Код подтверждения отправлен: {delivery or 'Telegram'}. Введите его вторым шагом."
        return LoginOutcome(True, "code_sent", message, session=clean, phone_code_hash=code_hash, code_delivery=delivery, code_next_delivery=next_delivery)
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


async def complete_phone_login_async(session_name: str, phone: str, code: str, phone_code_hash: str = "", password: str = "") -> LoginOutcome:
    """Step 2 of phone login: confirm the SMS/Telegram code.

    If Telegram requires 2FA, this function intentionally returns
    status='password_required' without trying to finish everything in the same
    form. The GUI then shows a separate third step handled by
    complete_password_login_async(). The password parameter is kept only for
    backward compatibility with older CLI/API callers.
    """
    clean = normalize_session_name(session_name)
    phone = str(phone or "").strip()
    code = str(code or "").strip().replace(" ", "")
    password = str(password or "")
    if not clean:
        return LoginOutcome(False, "missing_session", "Имя session обязательно")
    if not phone or not code:
        return LoginOutcome(False, "missing_code", "Телефон и код обязательны")
    client = await _make_connected_client(clean)
    try:
        if await client.is_user_authorized():
            user = await client.get_me()
            return LoginOutcome(True, "already_authorized", "Session уже авторизована", session=clean, user=_user_dict(user))
        try:
            kwargs: Dict[str, Any] = {"phone": phone, "code": code}
            if phone_code_hash:
                kwargs["phone_code_hash"] = phone_code_hash
            await client.sign_in(**kwargs)
        except Exception as exc:
            if exc.__class__.__name__ == "SessionPasswordNeededError":
                if password:
                    # Compatibility path for old scripts. New GUI uses a separate 2FA step.
                    await client.sign_in(password=password)
                else:
                    return LoginOutcome(
                        False,
                        "password_required",
                        "Код принят. Аккаунт требует пароль 2FA. Введите пароль отдельным третьим шагом.",
                        session=clean,
                        phone_code_hash=phone_code_hash,
                    )
            else:
                raise
        user = await client.get_me()
        return LoginOutcome(True, "authorized", "Вход выполнен", session=clean, user=_user_dict(user))
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


async def complete_password_login_async(session_name: str, password: str) -> LoginOutcome:
    """Step 3 for accounts with Telegram 2FA enabled."""
    clean = normalize_session_name(session_name)
    password = str(password or "")
    if not clean:
        return LoginOutcome(False, "missing_session", "Имя session обязательно")
    if not password:
        return LoginOutcome(False, "missing_password", "Пароль 2FA обязателен", session=clean)
    client = await _make_connected_client(clean)
    try:
        if await client.is_user_authorized():
            user = await client.get_me()
            return LoginOutcome(True, "already_authorized", "Session уже авторизована", session=clean, user=_user_dict(user))
        try:
            await client.sign_in(password=password)
        except Exception as exc:
            if exc.__class__.__name__ in {"PasswordHashInvalidError", "PasswordHashInvalid"}:
                return LoginOutcome(False, "password_invalid", "Неверный пароль 2FA", session=clean, error=str(exc))
            raise
        user = await client.get_me()
        return LoginOutcome(True, "authorized", "2FA подтверждена, вход выполнен", session=clean, user=_user_dict(user))
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


class PhoneLoginRegistry:
    """Phone login jobs backed by one dedicated asyncio loop/client per job.

    The previous Android implementation passed the code to a background polling
    coroutine through shared state.  Under python-for-android that hand-off could
    remain in ``code_submitted`` even though the HTTP request itself completed.

    This implementation follows the working mobile client architecture: the
    TelegramClient stays connected on one event loop for the whole login, while
    HTTP actions submit the actual ``sign_in`` coroutine directly to that loop
    and wait for its result.  There is no intermediate polling hand-off between
    the UI and Telethon.
    """

    _TERMINAL = {"authorized", "already_authorized", "error", "expired", "code_expired"}

    def __init__(self) -> None:
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    _UI_RESPONSE_STATUSES = {
        "starting",
        "code_sent",
        "code_submitted",
        "code_invalid",
        "password_required",
        "password_submitted",
        "password_invalid",
        "authorized",
        "already_authorized",
    }

    def _public_job(self, job: Dict[str, Any]) -> Dict[str, Any]:
        public = {k: v for k, v in dict(job).items() if not k.startswith("_")}
        # ``ok`` is the HTTP/API transport success flag in the Web UI.  It must
        # stay true for interactive login states such as password_required or
        # code_invalid; otherwise the generic fetch helper throws before the UI
        # can render the next step (this was the cause of the invisible 2FA box).
        public["auth_ok"] = bool(public.get("ok"))
        if str(public.get("status") or "") in self._UI_RESPONSE_STATUSES:
            public["ok"] = True
        return public

    def _update(self, job_id: str, **updates: Any) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id].update(updates)

    def _set_ready(self, job_id: str) -> None:
        with self._lock:
            ready = (self._jobs.get(job_id) or {}).get("_ready")
        if ready:
            try:
                ready.set()
            except Exception:
                pass

    def get(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(str(job_id or ""))
            if not job:
                return {"ok": False, "status": "missing_job", "error": "Phone login job не найден"}
            return self._public_job(job)

    def _stop_old_jobs_for_session(self, session_name: str) -> None:
        loops: list[Any] = []
        with self._lock:
            for job in self._jobs.values():
                if job.get("session") != session_name:
                    continue
                if str(job.get("status") or "") in self._TERMINAL:
                    continue
                job["ok"] = False
                job["status"] = "expired"
                job["message"] = "Этот вход заменён новым запросом авторизации."
                job["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                loop = job.get("_loop")
                if loop is not None:
                    loops.append(loop)
        for loop in loops:
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass

    def start(self, session_name: str, phone: str, timeout_sec: int = 300) -> Dict[str, Any]:
        clean = normalize_session_name(session_name)
        phone = str(phone or "").strip()
        if not clean:
            return {"ok": False, "status": "missing_session", "error": "Имя session обязательно"}
        if not phone:
            return {"ok": False, "status": "missing_phone", "error": "Телефон обязателен"}
        timeout_sec = max(60, min(900, int(timeout_sec or 300)))
        self._stop_old_jobs_for_session(clean)

        job_id = secrets.token_hex(8)
        ready = threading.Event()
        job: Dict[str, Any] = {
            "id": job_id,
            "ok": True,
            "session": clean,
            "phone": phone,
            "status": "starting",
            "message": "Подключаюсь к Telegram и отправляю код...",
            "phone_code_hash": "",
            "code_delivery": "",
            "code_next_delivery": "",
            "user": {},
            "error": "",
            "code_error": "",
            "password_error": "",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": "",
            "timeout_sec": timeout_sec,
            "proxy": _proxy_public(),
            "_ready": ready,
            "_loop": None,
            "_client": None,
            "_thread": None,
        }
        th = threading.Thread(
            target=self._thread_main,
            args=(job_id, clean, phone, timeout_sec),
            daemon=True,
            name=f"tgexport-phone-login-{job_id}",
        )
        job["_thread"] = th
        with self._lock:
            self._jobs[job_id] = job
        th.start()
        ready.wait(timeout=35)
        result = self.get(job_id)
        if result.get("status") == "starting" and not ready.is_set():
            self._update(
                job_id,
                ok=False,
                status="error",
                error="Telegram connection initialization timeout",
                message="Telegram слишком долго не отвечает при отправке кода.",
                finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
            return self.get(job_id)
        return result

    def _loop_for_job(self, job_id: str) -> Any:
        with self._lock:
            job = self._jobs.get(str(job_id or ""))
            return job.get("_loop") if job else None

    def submit_code(self, job_id: str, code: str) -> Dict[str, Any]:
        job_id = str(job_id or "")
        code = str(code or "").strip().replace(" ", "")
        if not code:
            return {"ok": False, "status": "missing_code", "error": "Код обязателен"}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"ok": False, "status": "missing_job", "error": "Phone login job не найден"}
            status = str(job.get("status") or "")
            if status == "code_submitted":
                return self._public_job(job)
            if status not in {"code_sent", "code_invalid"}:
                return {"ok": False, "status": status or "unknown", "error": "Этот login-сеанс сейчас не ожидает код"}
            job["status"] = "code_submitted"
            job["message"] = "Проверяю код в Telegram..."
            job["code_error"] = ""
            loop = job.get("_loop")
        if loop is None:
            self._update(job_id, ok=False, status="error", error="Telegram event loop unavailable", message="Внутренний Telegram-сеанс уже остановлен.")
            return self.get(job_id)
        try:
            future = asyncio.run_coroutine_threadsafe(self._confirm_code(job_id, code), loop)
            return future.result(timeout=40)
        except TimeoutError:
            self._update(
                job_id,
                ok=False,
                status="code_sent",
                code_error="Telegram не ответил на проверку кода за 40 секунд",
                message="Проверка кода превысила 40 секунд. Соединение сохранено — можно повторить код или отправить новый.",
            )
            try:
                future.cancel()
            except Exception:
                pass
            return self.get(job_id)
        except Exception as exc:
            err, hint = _error_message(exc)
            self._update(job_id, ok=False, status="error", error=err, message="Не удалось проверить код" + ((". " + hint) if hint else ""))
            return self.get(job_id)

    def submit_password(self, job_id: str, password: str) -> Dict[str, Any]:
        job_id = str(job_id or "")
        password = str(password or "")
        if not password:
            return {"ok": False, "status": "missing_password", "error": "Пароль 2FA обязателен"}
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"ok": False, "status": "missing_job", "error": "Phone login job не найден"}
            status = str(job.get("status") or "")
            if status == "password_submitted":
                return self._public_job(job)
            if status not in {"password_required", "password_invalid"}:
                return {"ok": False, "status": status or "unknown", "error": "Этот login-сеанс сейчас не ожидает пароль 2FA"}
            job["status"] = "password_submitted"
            job["message"] = "Проверяю пароль 2FA..."
            job["password_error"] = ""
            loop = job.get("_loop")
        if loop is None:
            self._update(job_id, ok=False, status="error", error="Telegram event loop unavailable", message="Внутренний Telegram-сеанс уже остановлен.")
            return self.get(job_id)
        try:
            future = asyncio.run_coroutine_threadsafe(self._confirm_password(job_id, password), loop)
            return future.result(timeout=40)
        except TimeoutError:
            self._update(
                job_id,
                ok=False,
                status="password_required",
                password_error="Telegram не ответил на проверку 2FA за 40 секунд",
                message="Проверка 2FA превысила 40 секунд. Попробуйте пароль ещё раз.",
            )
            try:
                future.cancel()
            except Exception:
                pass
            return self.get(job_id)
        except Exception as exc:
            err, hint = _error_message(exc)
            self._update(job_id, ok=False, status="error", error=err, message="Не удалось проверить пароль 2FA" + ((". " + hint) if hint else ""))
            return self.get(job_id)

    def _thread_main(self, job_id: str, session_name: str, phone: str, timeout_sec: int) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["_loop"] = loop
        try:
            loop.run_until_complete(self._initialize(job_id, session_name, phone))
            status = str(self.get(job_id).get("status") or "")
            if status not in self._TERMINAL:
                loop.call_later(timeout_sec, lambda: asyncio.create_task(self._expire(job_id)))
                loop.run_forever()
        except Exception as exc:
            err, hint = _error_message(exc)
            self._update(
                job_id,
                ok=False,
                status="error",
                error=err,
                message="Вход по телефону завершился ошибкой" + ((". " + hint) if hint else ""),
                traceback=traceback.format_exc(),
                finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
        finally:
            self._set_ready(job_id)
            with self._lock:
                client = (self._jobs.get(job_id) or {}).get("_client")
            if client is not None:
                try:
                    if not loop.is_closed():
                        loop.run_until_complete(client.disconnect())
                except Exception:
                    pass
            with self._lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["_client"] = None
                    job["_loop"] = None
            try:
                loop.close()
            except Exception:
                pass

    async def _initialize(self, job_id: str, session_name: str, phone: str) -> None:
        client = await _make_connected_client(session_name)
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["_client"] = client
        try:
            if await asyncio.wait_for(client.is_user_authorized(), timeout=15):
                user = await asyncio.wait_for(client.get_me(), timeout=15)
                self._update(
                    job_id,
                    ok=True,
                    status="authorized",
                    message="Session уже авторизована",
                    user=_user_dict(user),
                    finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                )
                return
            sent = await asyncio.wait_for(client.send_code_request(phone), timeout=30)
            code_hash = str(getattr(sent, "phone_code_hash", "") or "")
            if not code_hash:
                raise RuntimeError("Telegram не вернул phone_code_hash")
            delivery, next_delivery = _sent_code_delivery(sent)
            message = f"Код подтверждения отправлен: {delivery or 'Telegram'}. Введите полученный код."
            if next_delivery:
                message += f" Резервный способ: {next_delivery}."
            self._update(
                job_id,
                ok=True,
                status="code_sent",
                phone_code_hash=code_hash,
                code_delivery=delivery,
                code_next_delivery=next_delivery,
                proxy=_proxy_public(),
                message=message,
            )
        finally:
            self._set_ready(job_id)

    async def _confirm_code(self, job_id: str, code: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id) or {}
            client = job.get("_client")
            phone = str(job.get("phone") or "")
            code_hash = str(job.get("phone_code_hash") or "")
        if client is None:
            self._update(job_id, ok=False, status="error", error="Telegram client unavailable", message="Telegram-сеанс уже остановлен.")
            return self.get(job_id)
        try:
            # Same call shape as the known-good Android client.
            await asyncio.wait_for(client.sign_in(phone, code.strip(), phone_code_hash=code_hash), timeout=30)
        except Exception as exc:
            name = exc.__class__.__name__
            if name == "SessionPasswordNeededError":
                self._update(
                    job_id,
                    ok=False,
                    status="password_required",
                    message="Код принят. Нужен пароль 2FA.",
                    code_error="",
                    password_error="",
                )
                return self.get(job_id)
            if name in {"PhoneCodeInvalidError", "PhoneCodeInvalid"}:
                self._update(job_id, ok=False, status="code_invalid", message="Неверный код. Введите код ещё раз.", code_error="Неверный код")
                return self.get(job_id)
            if name in {"PhoneCodeExpiredError", "PhoneCodeExpired"}:
                self._update(job_id, ok=False, status="code_expired", message="Код истёк. Отправьте код заново.", code_error="Код истёк", finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
                self._schedule_stop(job_id)
                return self.get(job_id)
            if isinstance(exc, asyncio.TimeoutError):
                self._update(job_id, ok=False, status="code_sent", message="Telegram не ответил на проверку кода вовремя. Попробуйте ещё раз.", code_error="Тайм-аут проверки кода")
                return self.get(job_id)
            err, hint = _error_message(exc)
            self._update(job_id, ok=False, status="error", error=err, message="Ошибка проверки кода" + ((". " + hint) if hint else ""), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
            self._schedule_stop(job_id)
            return self.get(job_id)

        try:
            authorized = bool(await asyncio.wait_for(client.is_user_authorized(), timeout=15))
        except Exception:
            authorized = True
        if not authorized:
            self._update(job_id, ok=False, status="code_sent", message="Telegram принял запрос, но сессия ещё не авторизована. Повторите код.", code_error="Авторизация не подтверждена")
            return self.get(job_id)
        user = await asyncio.wait_for(client.get_me(), timeout=15)
        self._update(
            job_id,
            ok=True,
            status="authorized",
            message="Вход выполнен",
            user=_user_dict(user),
            error="",
            code_error="",
            password_error="",
            finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
        )
        self._schedule_stop(job_id, delay=2.0)
        return self.get(job_id)

    async def _confirm_password(self, job_id: str, password: str) -> Dict[str, Any]:
        with self._lock:
            client = (self._jobs.get(job_id) or {}).get("_client")
        if client is None:
            self._update(job_id, ok=False, status="error", error="Telegram client unavailable", message="Telegram-сеанс уже остановлен.")
            return self.get(job_id)
        try:
            await asyncio.wait_for(client.sign_in(password=password), timeout=30)
        except Exception as exc:
            name = exc.__class__.__name__
            if name in {"PasswordHashInvalidError", "PasswordHashInvalid"}:
                self._update(job_id, ok=False, status="password_invalid", message="Неверный пароль 2FA. Введите пароль ещё раз.", password_error="Неверный пароль 2FA")
                return self.get(job_id)
            if isinstance(exc, asyncio.TimeoutError):
                self._update(job_id, ok=False, status="password_required", message="Telegram не ответил на проверку 2FA вовремя. Попробуйте ещё раз.", password_error="Тайм-аут проверки 2FA")
                return self.get(job_id)
            err, hint = _error_message(exc)
            self._update(job_id, ok=False, status="error", error=err, message="Ошибка проверки 2FA" + ((". " + hint) if hint else ""), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
            self._schedule_stop(job_id)
            return self.get(job_id)
        user = await asyncio.wait_for(client.get_me(), timeout=15)
        self._update(
            job_id,
            ok=True,
            status="authorized",
            message="2FA подтверждена, вход выполнен",
            user=_user_dict(user),
            error="",
            code_error="",
            password_error="",
            finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
        )
        self._schedule_stop(job_id, delay=2.0)
        return self.get(job_id)

    async def _expire(self, job_id: str) -> None:
        status = str(self.get(job_id).get("status") or "")
        if status not in self._TERMINAL:
            self._update(job_id, ok=False, status="expired", message="Время ожидания истекло. Запустите вход заново.", finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        try:
            asyncio.get_running_loop().stop()
        except Exception:
            pass

    def _schedule_stop(self, job_id: str, delay: float = 0.2) -> None:
        loop = self._loop_for_job(job_id)
        if loop is None:
            return
        try:
            loop.call_later(max(0.0, float(delay)), loop.stop)
        except Exception:
            pass


async def phone_login_wizard_async(session_name: str, phone: str, code_provider: Any, password_provider: Any) -> LoginOutcome:
    """CLI-oriented phone login that keeps one TelegramClient alive across all steps."""
    clean = normalize_session_name(session_name)
    phone = str(phone or "").strip()
    if not clean:
        return LoginOutcome(False, "missing_session", "Имя session обязательно")
    if not phone:
        return LoginOutcome(False, "missing_phone", "Телефон обязателен", session=clean)
    client = await _make_connected_client(clean)
    try:
        if await client.is_user_authorized():
            user = await client.get_me()
            return LoginOutcome(True, "already_authorized", "Session уже авторизована", session=clean, user=_user_dict(user))
        sent = await client.send_code_request(phone)
        code_hash = getattr(sent, "phone_code_hash", "") or ""
        code = str(code_provider() or "").strip().replace(" ", "")
        if not code:
            return LoginOutcome(False, "missing_code", "Код обязателен", session=clean, phone_code_hash=code_hash)
        try:
            await client.sign_in(phone=phone, code=code, phone_code_hash=code_hash)
        except Exception as exc:
            if exc.__class__.__name__ != "SessionPasswordNeededError":
                raise
            password = str(password_provider() or "")
            if not password:
                return LoginOutcome(False, "missing_password", "Пароль 2FA обязателен", session=clean, phone_code_hash=code_hash)
            try:
                await client.sign_in(password=password)
            except Exception as pass_exc:
                if pass_exc.__class__.__name__ in {"PasswordHashInvalidError", "PasswordHashInvalid"}:
                    return LoginOutcome(False, "password_invalid", "Неверный пароль 2FA", session=clean, error=str(pass_exc))
                raise
        user = await client.get_me()
        return LoginOutcome(True, "authorized", "Вход выполнен", session=clean, user=_user_dict(user))
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass


class QrLoginRegistry:
    def __init__(self) -> None:
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start(self, session_name: str, timeout_sec: int = 120) -> Dict[str, Any]:
        clean = normalize_session_name(session_name)
        if not clean:
            return {"ok": False, "error": "Имя session обязательно"}
        timeout_sec = max(20, min(300, int(timeout_sec or 120)))
        job_id = secrets.token_hex(8)
        job = {
            "id": job_id,
            "ok": True,
            "session": clean,
            "status": "starting",
            "url": "",
            "message": "QR login запускается",
            "user": {},
            "error": "",
            "password_error": "",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": "",
            "timeout_sec": timeout_sec,
            "proxy": _proxy_public(),
            "_password": "",
            "_password_version": 0,
        }
        with self._lock:
            self._jobs[job_id] = job
        th = threading.Thread(target=self._thread_main, args=(job_id, clean, timeout_sec), daemon=True, name=f"tgexport-qr-login-{job_id}")
        th.start()
        return self._public_job(job)

    def get(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(str(job_id or ""))
            if not job:
                return {"ok": False, "error": "QR job не найден"}
            return self._public_job(job)

    def submit_password(self, job_id: str, password: str) -> Dict[str, Any]:
        password = str(password or "")
        if not password:
            return {"ok": False, "status": "missing_password", "error": "Пароль 2FA обязателен"}
        with self._lock:
            job = self._jobs.get(str(job_id or ""))
            if not job:
                return {"ok": False, "error": "QR job не найден"}
            if job.get("status") not in {"password_required", "password_invalid"}:
                return {"ok": False, "status": job.get("status", "unknown"), "error": "Этот QR-login сейчас не ожидает пароль 2FA"}
            job["_password"] = password
            job["_password_version"] = int(job.get("_password_version") or 0) + 1
            job["status"] = "password_submitted"
            job["message"] = "Пароль 2FA получен, завершаю QR-вход..."
            job["password_error"] = ""
            return self._public_job(job)

    _UI_RESPONSE_STATUSES = {
        "starting",
        "waiting",
        "password_required",
        "password_submitted",
        "password_invalid",
        "authorized",
    }

    def _public_job(self, job: Dict[str, Any]) -> Dict[str, Any]:
        public = {k: v for k, v in dict(job).items() if not k.startswith("_")}
        public["auth_ok"] = bool(public.get("ok"))
        if str(public.get("status") or "") in self._UI_RESPONSE_STATUSES:
            public["ok"] = True
        return public

    def _update(self, job_id: str, **updates: Any) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id].update(updates)

    def _thread_main(self, job_id: str, session_name: str, timeout_sec: int) -> None:
        try:
            asyncio.run(self._qr_flow(job_id, session_name, timeout_sec))
        except Exception as exc:
            err, hint = _error_message(exc)
            self._update(job_id, ok=False, status="error", error=err, message=("QR login завершился ошибкой" + (". " + hint if hint else "")), traceback=traceback.format_exc(), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))

    def _consume_password(self, job_id: str, last_version: int) -> tuple[int, str]:
        with self._lock:
            job = self._jobs.get(job_id) or {}
            version = int(job.get("_password_version") or 0)
            if version > last_version:
                password = str(job.get("_password") or "")
                job["_password"] = ""
                return version, password
            return last_version, ""

    async def _wait_for_qr_password(self, job_id: str, timeout_sec: int, last_version: int = 0) -> tuple[int, str]:
        deadline = time.time() + max(30, min(300, timeout_sec))
        while time.time() < deadline:
            version, password = self._consume_password(job_id, last_version)
            if password:
                return version, password
            await asyncio.sleep(0.5)
        return last_version, ""

    async def _qr_flow(self, job_id: str, session_name: str, timeout_sec: int) -> None:
        client = await _make_connected_client(session_name)
        try:
            if await client.is_user_authorized():
                user = await client.get_me()
                self._update(job_id, ok=True, status="authorized", message="Session уже авторизована", user=_user_dict(user), finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
                return
            qr_login = await client.qr_login()
            proxy = _proxy_public()
            proxy_note = f" Прокси: {proxy.get('label', 'unknown')}."
            self._update(job_id, ok=True, status="waiting", url=getattr(qr_login, "url", ""), proxy=proxy, message="Отсканируйте QR-код официальным Telegram: Настройки → Устройства → Подключить устройство." + proxy_note)
            try:
                await qr_login.wait(timeout=timeout_sec)
            except asyncio.TimeoutError:
                self._update(job_id, ok=False, status="expired", message="QR-код истёк. Запустите QR-вход заново.", finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
                return
            except Exception as exc:
                if exc.__class__.__name__ != "SessionPasswordNeededError":
                    raise
                self._update(
                    job_id,
                    ok=False,
                    status="password_required",
                    message="QR принят. Аккаунт требует пароль 2FA. Введите пароль ниже, не перезапуская QR-вход.",
                    password_error="",
                )
                version = 0
                while True:
                    version, password = await self._wait_for_qr_password(job_id, timeout_sec, version)
                    if not password:
                        self._update(job_id, ok=False, status="expired", message="Время ожидания 2FA-пароля истекло. Запустите QR-вход заново.", finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
                        return
                    try:
                        await client.sign_in(password=password)
                        break
                    except Exception as pass_exc:
                        if pass_exc.__class__.__name__ in {"PasswordHashInvalidError", "PasswordHashInvalid"}:
                            self._update(
                                job_id,
                                ok=False,
                                status="password_invalid",
                                message="Неверный пароль 2FA. Введите пароль ещё раз в этом же QR-мастере.",
                                password_error="Неверный пароль 2FA",
                            )
                            continue
                        raise
            user = await client.get_me()
            self._update(job_id, ok=True, status="authorized", message="QR-вход выполнен", user=_user_dict(user), error="", password_error="", finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        finally:
            try:
                await client.disconnect()
            except Exception:
                pass


def delete_session_files(session_name: str) -> Dict[str, Any]:
    clean = normalize_session_name(session_name)
    if not clean:
        return {"ok": False, "error": "Имя session обязательно"}
    bases = session_paths(clean)
    if not bases:
        bases = [session_path(clean)]
    removed: list[str] = []
    seen: set[str] = set()
    # SQLite may leave rollback/WAL sidecars next to the Telethon session.
    # Remove every known copy across current/legacy storage layouts so deleting
    # an account cannot make an older duplicate reappear on the next scan.
    candidates: list[Path] = []
    for base in bases:
        candidates.extend((base, Path(str(base) + "-journal"), Path(str(base) + "-wal"), Path(str(base) + "-shm")))
    for item in candidates:
        key = str(item)
        if key in seen:
            continue
        seen.add(key)
        try:
            if item.exists():
                item.unlink()
                removed.append(str(item))
        except Exception as exc:
            return {"ok": False, "error": f"Не удалось удалить {item}: {type(exc).__name__}: {exc}", "removed": removed}

    # Do not leave stale pointers behind. Older builds could keep a deleted
    # noxis_messenger_session forever and Messenger would then ignore a newly
    # working global session.
    try:
        from .config import load_config, write_config_values
        raw = dict(load_config().raw or {})
        updates: Dict[str, Any] = {}
        for key in ("active_session", "noxis_messenger_session"):
            if normalize_session_name(str(raw.get(key) or "")) == clean:
                updates[key] = ""
        if updates:
            write_config_values(updates)
    except Exception:
        pass
    return {"ok": True, "session": clean, "removed": removed}
