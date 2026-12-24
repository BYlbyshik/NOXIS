from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .config import load_config, validate_telegram_credentials
from .paths import get_paths
from .sessions import list_sessions, normalize_session_name

LogFn = Optional[Callable[[str], None]]


FAV_FILE_NAME = "bot_favorite_targets.json"


ACTION_TITLES = {
    "export": "Экспорт",
    "scan": "Сканер",
    "watch": "Запись новых сообщений",
    "reconcile": "Проверка базы",
    "download": "Докачка медиа",
}


FORMAT_LABELS = {
    "txt": "TXT",
    "html-media": "HTML + медиа",
    "html": "HTML без медиа",
}


def _safe_log(log: LogFn, message: str) -> None:
    if not log:
        return
    try:
        log(str(message))
    except Exception:
        pass


def _cfg_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    s = str(value).strip().lower()
    if s in {"1", "true", "yes", "y", "on", "да", "вкл"}:
        return True
    if s in {"0", "false", "no", "n", "off", "нет", "выкл"}:
        return False
    return default


def _cfg_int(value: Any, default: int = 0, low: int | None = None, high: int | None = None) -> int:
    try:
        n = int(str(value).strip())
    except Exception:
        n = default
    if low is not None:
        n = max(low, n)
    if high is not None:
        n = min(high, n)
    return n


def _parse_admin_ids(raw: Any) -> set[int]:
    if raw is None:
        return set()
    if isinstance(raw, (list, tuple, set)):
        parts = raw
    else:
        parts = re.split(r"[,;\s]+", str(raw or ""))
    out: set[int] = set()
    for item in parts:
        try:
            if str(item).strip():
                out.add(int(str(item).strip()))
        except Exception:
            pass
    return out


def _safe_target_ref(raw: str) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    value = value.strip(" ,;\n\t")
    if value.startswith("https://t.me/") or value.startswith("http://t.me/") or value.startswith("t.me/"):
        value = value.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1].strip()
        if value and not value.startswith("@") and not re.fullmatch(r"-?\d+", value):
            value = "@" + value
    return value


def _parse_targets(raw: str) -> list[str]:
    text = str(raw or "").strip()
    if not text:
        return []
    parts = re.split(r"[,;\n]+", text)
    out: list[str] = []
    seen: set[str] = set()
    for part in parts:
        ref = _safe_target_ref(part)
        if not ref:
            continue
        key = ref.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(ref)
    return out


def _short(text: str, limit: int = 180) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _human_target(opt: dict[str, Any]) -> str:
    title = str(opt.get("title") or opt.get("chat_title") or opt.get("ref") or opt.get("target_ref") or "").strip()
    ref = str(opt.get("ref") or opt.get("target_ref") or opt.get("found_ref") or "").strip()
    kind = str(opt.get("kind") or "unknown").strip()
    if title and ref and title != ref:
        return f"{title} · {ref} · {kind}"
    return f"{ref or title} · {kind}".strip(" ·")


def _format_targets(targets: list[str], limit: int = 12) -> str:
    if not targets:
        return "не выбраны"
    lines = [f"• {x}" for x in targets[:limit]]
    if len(targets) > limit:
        lines.append(f"… ещё {len(targets) - limit}")
    return "\n".join(lines)


@dataclass
class BotDialogState:
    action: str = ""
    step: str = ""
    session: str = ""
    targets: list[str] = field(default_factory=list)
    options: list[dict[str, Any]] = field(default_factory=list)
    source: str = ""
    params: dict[str, Any] = field(default_factory=dict)


class TelegramControlBot:
    def __init__(self, dashboard_state: Any, stop_event: threading.Event, log: LogFn = None) -> None:
        self.dashboard_state = dashboard_state
        self.repo = dashboard_state.repo
        self.stop_event = stop_event
        self.log = log
        self.context: dict[int, BotDialogState] = {}
        self.client = None

    # ---------------- access / persistence ----------------
    def _admin_ids(self) -> set[int]:
        cfg = load_config().raw or {}
        return _parse_admin_ids(cfg.get("bot_admin_ids") or cfg.get("control_bot_admin_ids") or "")

    async def _allowed(self, event: Any) -> bool:
        admins = self._admin_ids()
        if not admins:
            return True
        try:
            sender = await event.get_sender()
            sid = int(getattr(sender, "id", 0) or 0)
        except Exception:
            sid = int(getattr(event, "sender_id", 0) or 0)
        return sid in admins

    async def _deny(self, event: Any) -> None:
        await event.respond("Доступ к управлению TgExport для этого Telegram ID не разрешён.")

    def _chat_key(self, event: Any) -> int:
        return int(getattr(event, "chat_id", 0) or getattr(event, "sender_id", 0) or 0)

    def _fav_path(self) -> Path:
        p = get_paths().data_root / FAV_FILE_NAME
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def _load_favorites(self) -> list[dict[str, Any]]:
        path = self._fav_path()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data = data.get("favorites", [])
            if not isinstance(data, list):
                return []
        except Exception:
            return []
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in data:
            if isinstance(item, str):
                item = {"ref": item, "title": item, "kind": "unknown"}
            if not isinstance(item, dict):
                continue
            ref = _safe_target_ref(str(item.get("ref") or item.get("target_ref") or ""))
            if not ref:
                continue
            key = ref.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "ref": ref,
                "title": str(item.get("title") or item.get("chat_title") or ref),
                "kind": str(item.get("kind") or "unknown"),
                "note": str(item.get("note") or ""),
                "created_at": str(item.get("created_at") or ""),
            })
        return out

    def _save_favorites(self, items: list[dict[str, Any]]) -> None:
        path = self._fav_path()
        payload = {"favorites": items, "updated_at": int(time.time())}
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _add_favorites(self, refs: list[str], *, title: str = "", kind: str = "unknown") -> int:
        items = self._load_favorites()
        seen = {str(x.get("ref") or "").lower() for x in items}
        added = 0
        for ref in refs:
            ref = _safe_target_ref(ref)
            if not ref or ref.lower() in seen:
                continue
            items.append({"ref": ref, "title": title or ref, "kind": kind or "unknown", "created_at": str(int(time.time()))})
            seen.add(ref.lower())
            added += 1
        self._save_favorites(items)
        return added

    def _remove_favorite_index(self, index: int) -> bool:
        items = self._load_favorites()
        if index < 0 or index >= len(items):
            return False
        items.pop(index)
        self._save_favorites(items)
        return True

    # ---------------- UI helpers ----------------
    def _sessions(self) -> list[str]:
        return [s.name for s in list_sessions()]

    def _default_params(self, action: str) -> dict[str, Any]:
        raw = load_config().raw or {}
        if action == "export":
            return {
                "format": "html-media",
                "date_from": "",
                "date_to": "",
                "count_range": False,
                "auto_upload": _cfg_bool(raw.get("export_auto_upload"), False),
                "encrypt_export": _cfg_bool(raw.get("export_encrypt_enabled"), False),
                "embed_meta": _cfg_bool(raw.get("export_meta_enabled"), False),
                "auto_rename": _cfg_bool(raw.get("export_auto_rename"), False),
                "ignore_webp": _cfg_bool(raw.get("export_ignore_webp"), True),
            }
        if action == "scan":
            return {"max_depth": 2, "limit_per_chat": 500, "max_results": 200}
        if action == "watch":
            return {"download_media": True, "poll_interval_sec": 20}
        if action == "reconcile":
            return {"limit": 1000, "queue_missing": True, "check_messages_without_media": True}
        if action == "download":
            return {"batch_size": 100, "parallel": 3}
        return {}

    def _session_buttons(self, prefix: str) -> list[list[Any]]:
        from telethon import Button  # type: ignore
        sessions = self._sessions()
        rows: list[list[Any]] = []
        for idx, name in enumerate(sessions[:25]):
            rows.append([Button.inline(name[:48], f"s:{prefix}:{idx}".encode())])
        rows.append([Button.inline("Назад", b"main")])
        return rows

    def _target_options(self, session: str, source: str = "base", limit: int = 80) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add(ref: str, title: str = "", kind: str = "", source_name: str = "") -> None:
            ref = _safe_target_ref(ref)
            if not ref or ref.lower() in seen:
                return
            seen.add(ref.lower())
            out.append({"ref": ref, "title": title or ref, "kind": kind or "unknown", "source": source_name})

        if source in {"fav", "all"}:
            for f in self._load_favorites():
                add(str(f.get("ref") or ""), str(f.get("title") or ""), str(f.get("kind") or "unknown"), "favorites")
        if source in {"base", "all"}:
            try:
                for t in self.repo.list_targets(session_name=session or None)[:limit]:
                    d = t.to_dict()
                    add(d.get("target_ref", ""), d.get("chat_title", "") or d.get("target_ref", ""), d.get("kind", "unknown"), "targets")
            except Exception:
                pass
        if source in {"scan", "all"}:
            try:
                for d in self.repo.list_discovered_chats(session_name=session or "", limit=limit):
                    add(d.get("found_ref", ""), d.get("title", "") or d.get("found_ref", ""), d.get("kind", "unknown"), "scanner")
            except Exception:
                pass
        return out[:limit]

    async def _edit_or_respond(self, event: Any, text: str, buttons: Any = None) -> None:
        if hasattr(event, "edit") and bytes(getattr(event, "data", b"") or b""):
            await event.edit(text, buttons=buttons)
        else:
            await event.respond(text, buttons=buttons)

    async def main_menu(self, event: Any, *, edit: bool = False) -> None:
        from telethon import Button  # type: ignore
        text = (
            "TgExport: удалённое управление\n\n"
            "Выберите действие. Для экспорта, сканера и проверки бот проведёт по шагам: session, цель, параметры и подтверждение."
        )
        buttons = [
            [Button.inline("Статус", b"status"), Button.inline("Службы", b"services")],
            [Button.inline("Экспорт", b"act:export"), Button.inline("Сканер", b"act:scan")],
            [Button.inline("Запись чатов", b"act:watch"), Button.inline("Докачка", b"act:download")],
            [Button.inline("Проверка базы", b"act:reconcile"), Button.inline("Избранные цели", b"fav")],
        ]
        if edit and hasattr(event, "edit"):
            await event.edit(text, buttons=buttons)
        else:
            await event.respond(text, buttons=buttons)

    async def status(self, event: Any) -> None:
        try:
            st = self.dashboard_state.service_status()
            stats = self.repo.stats()
            services = []
            for name in ["bot", "monitor", "downloader", "watchdog", "scanner"]:
                item = (st.get("threads") or {}).get(name) or {}
                services.append(f"{name}: {'работает' if item.get('alive') else 'остановлен'}")
            queue = stats.get("download_jobs_by_status") or {}
            text = (
                "Статус TgExport\n"
                + "\n".join(services)
                + "\n\n"
                + f"Целей: {stats.get('tg_targets', 0)}\n"
                + f"Сообщений в базе: {stats.get('tg_messages', 0)}\n"
                + f"Медиа: {stats.get('tg_media', 0)}\n"
                + f"Очередь скачивания: {json.dumps(queue, ensure_ascii=False)}"
            )
        except Exception as exc:
            text = f"Не удалось получить статус: {type(exc).__name__}: {exc}"
        await event.respond(text)

    async def services_menu(self, event: Any) -> None:
        from telethon import Button  # type: ignore
        rows = []
        for name in ["monitor", "downloader", "watchdog", "scanner"]:
            rows.append([Button.inline(f"{name} ON", f"svc:start:{name}".encode()), Button.inline(f"{name} OFF", f"svc:stop:{name}".encode())])
        rows.append([Button.inline("Перезапустить службы", b"srv:restart-all"), Button.inline("Остановить всё", b"srv:stop-all")])
        rows.append([Button.inline("Назад", b"main")])
        await event.edit("Управление службами", buttons=rows)

    # ---------------- favorites ----------------
    async def favorites_menu(self, event: Any) -> None:
        from telethon import Button  # type: ignore
        favs = self._load_favorites()
        lines = ["Избранные цели"]
        if favs:
            for i, item in enumerate(favs[:20], start=1):
                lines.append(f"{i}. {_human_target(item)}")
            if len(favs) > 20:
                lines.append(f"… ещё {len(favs) - 20}")
        else:
            lines.append("Список пуст. Добавьте @username, id, t.me ссылку или номер телефона.")
        buttons = [
            [Button.inline("Добавить вручную", b"fav:add"), Button.inline("Удалить", b"fav:remove")],
            [Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(event, "\n".join(lines), buttons=buttons)

    async def ask_favorite_add(self, event: Any) -> None:
        chat_id = self._chat_key(event)
        self.context[chat_id] = BotDialogState(action="favorite", step="await_fav_add")
        await event.edit(
            "Отправьте цели для избранного одним сообщением.\n"
            "Поддерживается: @username, numeric id, t.me ссылка, номер телефона.\n"
            "Несколько целей разделяйте запятой или новой строкой.",
            buttons=None,
        )

    async def favorite_remove_menu(self, event: Any) -> None:
        from telethon import Button  # type: ignore
        favs = self._load_favorites()
        rows: list[list[Any]] = []
        for idx, item in enumerate(favs[:30]):
            rows.append([Button.inline("Удалить: " + _short(_human_target(item), 38), f"fav:del:{idx}".encode())])
        rows.append([Button.inline("Назад", b"fav")])
        await event.edit("Выберите цель для удаления из избранного", buttons=rows)

    # ---------------- action flow ----------------
    async def choose_session(self, event: Any, action: str) -> None:
        chat_id = self._chat_key(event)
        self.context[chat_id] = BotDialogState(action=action, step="session", params=self._default_params(action))
        title = ACTION_TITLES.get(action, action)
        await event.edit(f"{title}: выберите Telegram session", buttons=self._session_buttons(action))

    async def choose_target_source(self, event: Any, action: str, session: str) -> None:
        from telethon import Button  # type: ignore
        chat_id = self._chat_key(event)
        ctx = self.context.setdefault(chat_id, BotDialogState(action=action))
        ctx.action = action
        ctx.step = "source"
        ctx.session = normalize_session_name(session)
        if not ctx.params:
            ctx.params = self._default_params(action)
        if action == "download":
            await self.show_confirm(event, ctx)
            return
        buttons = [
            [Button.inline("Избранное", b"src:fav"), Button.inline("Ввести вручную", b"src:manual")],
            [Button.inline("Цели из базы", b"src:base"), Button.inline("Найденные сканером", b"src:scan")],
            [Button.inline("Все списки", b"src:all"), Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(
            event,
            f"{ACTION_TITLES.get(action, action)} · session: {ctx.session}\n"
            "Откуда взять цели?",
            buttons=buttons,
        )

    async def ask_manual_targets(self, event: Any) -> None:
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx:
            await event.answer("Сначала выберите режим", alert=True)
            return
        ctx.step = "await_manual_targets"
        await event.edit(
            "Отправьте цель или список целей одним сообщением.\n"
            "Поддерживается: @username, numeric id, t.me ссылка, номер телефона.\n"
            "Несколько целей разделяйте запятой или новой строкой.",
            buttons=None,
        )

    async def choose_targets_from_source(self, event: Any, source: str) -> None:
        from telethon import Button  # type: ignore
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx:
            await event.answer("Сначала выберите режим", alert=True)
            return
        ctx.source = source
        ctx.step = "targets"
        ctx.options = self._target_options(ctx.session, source=source)
        ctx.targets = []
        if not ctx.options:
            await event.edit(
                "В выбранном списке нет целей. Можно ввести цель вручную или добавить избранные.",
                buttons=[[Button.inline("Ввести вручную", b"src:manual"), Button.inline("Избранные", b"fav")], [Button.inline("Назад", b"main")]],
            )
            return
        await self.render_target_picker(event, ctx)

    async def render_target_picker(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        rows: list[list[Any]] = []
        for idx, opt in enumerate(ctx.options[:25]):
            ref = str(opt.get("ref") or "")
            mark = "☑" if ref in ctx.targets else "☐"
            rows.append([Button.inline(f"{mark} {_short(_human_target(opt), 42)}", f"tg:{idx}".encode())])
        rows.append([Button.inline(f"Далее ({len(ctx.targets)})", b"next"), Button.inline("Ввести вручную", b"src:manual")])
        rows.append([Button.inline("Назад", b"main")])
        await event.edit(
            f"{ACTION_TITLES.get(ctx.action, ctx.action)} · session: {ctx.session}\n"
            f"Выберите цели галочками. Выбрано: {len(ctx.targets)}",
            buttons=rows,
        )

    async def toggle_target(self, event: Any, index: int) -> None:
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx or index < 0 or index >= len(ctx.options):
            await event.answer("Цель недоступна", alert=False)
            return
        ref = str(ctx.options[index].get("ref") or "")
        if ref in ctx.targets:
            ctx.targets.remove(ref)
        else:
            ctx.targets.append(ref)
        await self.render_target_picker(event, ctx)

    async def next_after_targets(self, event: Any) -> None:
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx:
            await event.answer("Сначала выберите режим", alert=True)
            return
        if ctx.action != "download" and not ctx.targets:
            await event.answer("Выберите хотя бы одну цель или введите вручную", alert=True)
            return
        if ctx.action == "export":
            await self.export_options(event, ctx)
            return
        if ctx.action == "scan":
            await self.scan_options(event, ctx)
            return
        if ctx.action == "watch":
            await self.watch_options(event, ctx)
            return
        if ctx.action == "reconcile":
            await self.reconcile_options(event, ctx)
            return
        await self.show_confirm(event, ctx)

    async def export_options(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        p = ctx.params
        rows = [
            [Button.inline("Формат: " + FORMAT_LABELS.get(str(p.get("format")), str(p.get("format"))), b"exp:fmt")],
            [Button.inline(("✅" if p.get("auto_upload") else "☐") + " загрузить в канал", b"exp:auto_upload"), Button.inline(("✅" if p.get("encrypt_export") else "☐") + " шифровать", b"exp:encrypt")],
            [Button.inline(("✅" if p.get("embed_meta") else "☐") + " вшить meta", b"exp:meta"), Button.inline(("✅" if p.get("ignore_webp") else "☐") + " игнорировать webp", b"exp:webp")],
            [Button.inline("Период: " + self._period_label(p), b"exp:dates")],
            [Button.inline("Подтвердить", b"run"), Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(event, self._summary_text(ctx, title="Настройка экспорта"), buttons=rows)

    def _period_label(self, p: dict[str, Any]) -> str:
        df = str(p.get("date_from") or "").strip()
        dt = str(p.get("date_to") or "").strip()
        if df and dt:
            return f"{df} — {dt}"
        if df:
            return f"с {df}"
        if dt:
            return f"до {dt}"
        return "весь чат"

    async def ask_dates(self, event: Any) -> None:
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx:
            await event.answer("Контекст потерян", alert=True)
            return
        ctx.step = "await_dates"
        await event.edit(
            "Отправьте период одним сообщением:\n"
            "• пусто или all — весь чат\n"
            "• 01-01-2025 — с даты до конца\n"
            "• - 31-12-2025 — от начала до даты\n"
            "• 01-01-2025 31-12-2025 — диапазон",
            buttons=None,
        )

    async def scan_options(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        p = ctx.params
        rows = [
            [Button.inline(f"Глубина: {p.get('max_depth')}", b"scan:depth"), Button.inline(f"Лимит/чат: {p.get('limit_per_chat')}", b"scan:limit")],
            [Button.inline(f"Макс. результатов: {p.get('max_results')}", b"scan:max")],
            [Button.inline("Подтвердить", b"run"), Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(event, self._summary_text(ctx, title="Настройка сканера"), buttons=rows)

    async def watch_options(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        p = ctx.params
        rows = [
            [Button.inline(("✅" if p.get("download_media") else "☐") + " скачивать медиа", b"watch:media")],
            [Button.inline(f"Интервал: {p.get('poll_interval_sec')} сек", b"watch:interval")],
            [Button.inline("Подтвердить", b"run"), Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(event, self._summary_text(ctx, title="Настройка записи чатов"), buttons=rows)

    async def reconcile_options(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        p = ctx.params
        rows = [
            [Button.inline(("✅" if p.get("queue_missing") else "☐") + " докачать отсутствующее", b"rec:queue")],
            [Button.inline(("✅" if p.get("check_messages_without_media") else "☐") + " проверять текстовые сообщения", b"rec:text")],
            [Button.inline(f"Лимит: {p.get('limit')}", b"rec:limit")],
            [Button.inline("Подтвердить", b"run"), Button.inline("Назад", b"main")],
        ]
        await self._edit_or_respond(event, self._summary_text(ctx, title="Настройка проверки базы"), buttons=rows)

    async def show_confirm(self, event: Any, ctx: BotDialogState) -> None:
        from telethon import Button  # type: ignore
        rows = [[Button.inline("Запустить", b"run"), Button.inline("Отмена", b"main")]]
        await self._edit_or_respond(event, self._summary_text(ctx, title="Подтверждение"), buttons=rows)

    def _summary_text(self, ctx: BotDialogState, *, title: str = "Параметры") -> str:
        p = ctx.params
        lines = [title, f"Режим: {ACTION_TITLES.get(ctx.action, ctx.action)}", f"Session: {ctx.session or '-'}"]
        if ctx.action != "download":
            lines.append("Цели:\n" + _format_targets(ctx.targets))
        if ctx.action == "export":
            lines.extend([
                "",
                f"Формат: {FORMAT_LABELS.get(str(p.get('format')), p.get('format'))}",
                f"Период: {self._period_label(p)}",
                f"Загрузка в канал: {'да' if p.get('auto_upload') else 'нет'}",
                f"Шифрование экспорта: {'да' if p.get('encrypt_export') else 'нет'}",
                f"Вшить meta: {'да' if p.get('embed_meta') else 'нет'}",
            ])
        elif ctx.action == "scan":
            lines.extend(["", f"Глубина: {p.get('max_depth')}", f"Лимит/чат: {p.get('limit_per_chat')}", f"Макс. результатов: {p.get('max_results')}"])
        elif ctx.action == "watch":
            lines.extend(["", f"Скачивать медиа: {'да' if p.get('download_media') else 'нет'}", f"Интервал: {p.get('poll_interval_sec')} сек"])
        elif ctx.action == "reconcile":
            lines.extend(["", f"Докачать отсутствующее: {'да' if p.get('queue_missing') else 'нет'}", f"Проверять текстовые: {'да' if p.get('check_messages_without_media') else 'нет'}", f"Лимит: {p.get('limit')}"])
        elif ctx.action == "download":
            lines.extend(["", f"Batch: {p.get('batch_size')}", f"Параллельно: {p.get('parallel')}"])
        return "\n".join(str(x) for x in lines)

    async def _cycle_export_format(self, event: Any, ctx: BotDialogState) -> None:
        order = ["html-media", "html", "txt"]
        cur = str(ctx.params.get("format") or "html-media")
        ctx.params["format"] = order[(order.index(cur) + 1) % len(order)] if cur in order else "html-media"
        await self.export_options(event, ctx)

    async def _cycle_scan_value(self, event: Any, ctx: BotDialogState, key: str, values: list[int]) -> None:
        cur = _cfg_int(ctx.params.get(key), values[0])
        ctx.params[key] = values[(values.index(cur) + 1) % len(values)] if cur in values else values[0]
        await self.scan_options(event, ctx)

    async def _cycle_watch_interval(self, event: Any, ctx: BotDialogState) -> None:
        values = [10, 20, 30, 60, 120, 300]
        cur = _cfg_int(ctx.params.get("poll_interval_sec"), 20)
        ctx.params["poll_interval_sec"] = values[(values.index(cur) + 1) % len(values)] if cur in values else 20
        await self.watch_options(event, ctx)

    async def _cycle_reconcile_limit(self, event: Any, ctx: BotDialogState) -> None:
        values = [200, 1000, 2000, 5000, 10000]
        cur = _cfg_int(ctx.params.get("limit"), 1000)
        ctx.params["limit"] = values[(values.index(cur) + 1) % len(values)] if cur in values else 1000
        await self.reconcile_options(event, ctx)

    # ---------------- execution ----------------
    async def run_selected(self, event: Any) -> None:
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)
        if not ctx or not ctx.action or not ctx.session:
            await event.respond("Сначала выберите режим и session.")
            return
        if ctx.action != "download" and not ctx.targets:
            await event.respond("Цели не выбраны.")
            return
        await self._execute(ctx, event)

    async def _execute(self, ctx: BotDialogState, event: Any) -> None:
        action = ctx.action
        session = normalize_session_name(ctx.session)
        targets = list(ctx.targets)
        p = ctx.params
        if action == "export":
            for ref in targets:
                self.dashboard_state.start_export_job({
                    "session": session,
                    "target_mode": "manual",
                    "target": ref,
                    "format": str(p.get("format") or "html-media"),
                    "date_from": str(p.get("date_from") or ""),
                    "date_to": str(p.get("date_to") or ""),
                    "count_range": bool(p.get("count_range")),
                    "auto_upload": bool(p.get("auto_upload")),
                    "encrypt_export": bool(p.get("encrypt_export")),
                    "embed_meta": bool(p.get("embed_meta")),
                    "auto_rename": bool(p.get("auto_rename")),
                    "ignore_webp": bool(p.get("ignore_webp")),
                })
            await event.respond(f"Экспорт запущен. Задач: {len(targets)}")
            return
        if action == "watch":
            from .server_dashboard import _resolve_target_meta  # local import avoids cycle during module load
            added = 0
            for ref in targets:
                meta: dict[str, Any] = {}
                try:
                    meta = await _resolve_target_meta(session, ref)
                except Exception:
                    meta = {}
                self.repo.upsert_target(
                    session_name=session,
                    target_ref=str(meta.get("target_ref") or ref),
                    chat_id=meta.get("chat_id"),
                    chat_title=str(meta.get("chat_title") or ""),
                    username=str(meta.get("username") or ""),
                    kind=str(meta.get("kind") or "unknown"),
                    monitor_enabled=True,
                    download_media=bool(p.get("download_media", True)),
                    poll_interval_sec=_cfg_int(p.get("poll_interval_sec"), 20, 5, 3600),
                )
                added += 1
            self.dashboard_state.start_service("watchdog")
            await event.respond(f"Цели добавлены в постоянную запись: {added}. WatchDog запущен.")
            return
        if action == "scan":
            from .chat_scanner import ScannerOptions, run_scanner
            async def one(ref: str) -> dict[str, Any]:
                return await asyncio.to_thread(
                    run_scanner,
                    ScannerOptions(
                        session_name=session,
                        start_target=ref,
                        max_depth=_cfg_int(p.get("max_depth"), 2, 0, 5),
                        limit_per_chat=_cfg_int(p.get("limit_per_chat"), 500, 1, 10000),
                        max_results=_cfg_int(p.get("max_results"), 200, 1, 5000),
                    ),
                    self._scanner_log,
                )
            results = []
            for ref in targets:
                results.append(await one(ref))
            await event.respond("Сканер завершил задачи:\n" + json.dumps(results, ensure_ascii=False)[:2500])
            return
        if action == "reconcile":
            from .reconcile_service import TelegramReconcileOptions, run_telegram_reconcile
            report = await asyncio.to_thread(
                run_telegram_reconcile,
                TelegramReconcileOptions(
                    session_name=session,
                    target_refs=targets,
                    limit=_cfg_int(p.get("limit"), 1000, 1, 100000),
                    queue_missing=bool(p.get("queue_missing", True)),
                    check_messages_without_media=bool(p.get("check_messages_without_media", True)),
                ),
                self._reconcile_log,
            )
            await event.respond("Проверка базы завершена:\n" + json.dumps(report, ensure_ascii=False)[:2500])
            return
        if action == "download":
            from .download_queue import DownloadOptions, run_downloader
            result = await asyncio.to_thread(
                run_downloader,
                DownloadOptions(
                    session_name=session,
                    once=True,
                    batch_size=_cfg_int(p.get("batch_size"), 100, 1, 5000),
                    parallel=_cfg_int(p.get("parallel"), 3, 1, 20),
                    loop_delay_sec=0,
                    worker_id="bot",
                ),
                self._download_log,
            )
            await event.respond("Докачка завершена:\n" + json.dumps(result, ensure_ascii=False)[:2500])
            return
        await event.respond("Неизвестное действие.")

    def _scanner_log(self, message: str) -> None:
        self.repo.service_log("scanner", str(message))

    def _reconcile_log(self, message: str) -> None:
        self.repo.service_log("reconcile", str(message))

    def _download_log(self, message: str) -> None:
        self.repo.service_log("downloader", str(message))

    # ---------------- event handlers ----------------
    async def handle_text(self, event: Any) -> None:
        if not await self._allowed(event):
            await self._deny(event)
            return
        text = str(getattr(event, "raw_text", "") or "").strip()
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)

        if ctx and ctx.step == "await_manual_targets":
            targets = _parse_targets(text)
            if not targets:
                await event.respond("Цели не распознаны. Отправьте @username, id, t.me ссылку или телефон.")
                return
            ctx.targets = targets
            ctx.step = "targets_done"
            self._add_favorites(targets)
            if ctx.action == "export":
                await self.export_options(event, ctx)
            elif ctx.action == "scan":
                await self.scan_options(event, ctx)
            elif ctx.action == "watch":
                await self.watch_options(event, ctx)
            elif ctx.action == "reconcile":
                await self.reconcile_options(event, ctx)
            else:
                await self.show_confirm(event, ctx)
            return

        if ctx and ctx.step == "await_fav_add":
            refs = _parse_targets(text)
            added = self._add_favorites(refs)
            await event.respond(f"Добавлено в избранное: {added}")
            await self.favorites_menu(event)
            return

        if ctx and ctx.step == "await_dates":
            raw = text.strip()
            if not raw or raw.lower() in {"all", "все", "всё", "0"}:
                ctx.params["date_from"] = ""
                ctx.params["date_to"] = ""
            else:
                dates = re.findall(r"\d{2}-\d{2}-\d{4}", raw)
                if len(dates) >= 2:
                    ctx.params["date_from"] = dates[0]
                    ctx.params["date_to"] = dates[1]
                elif len(dates) == 1:
                    if raw.strip().startswith("-") or raw.lower().startswith("до"):
                        ctx.params["date_from"] = ""
                        ctx.params["date_to"] = dates[0]
                    else:
                        ctx.params["date_from"] = dates[0]
                        ctx.params["date_to"] = ""
                else:
                    await event.respond("Не распознал дату. Формат: dd-mm-yyyy, например 31-12-2025.")
                    return
            ctx.step = "export_options"
            await self.export_options(event, ctx)
            return

        if not text or text.startswith("/start") or text.startswith("/menu"):
            await self.main_menu(event)
            return
        if text.startswith("/status"):
            await self.status(event)
            return
        if text.startswith("/favorites") or text.startswith("/fav"):
            await self.favorites_menu(event)
            return
        m = re.match(r"^/(export|scan|watch|reconcile|download)\s+(\S+)(?:\s+(.+))?$", text, re.S)
        if m:
            action, session, rest = m.group(1), normalize_session_name(m.group(2)), (m.group(3) or "")
            targets = _parse_targets(rest)
            self.context[chat_id] = BotDialogState(action=action, step="quick", session=session, targets=targets, params=self._default_params(action))
            if action == "download":
                await self.show_confirm(event, self.context[chat_id])
            elif targets:
                if action == "export":
                    await self.export_options(event, self.context[chat_id])
                elif action == "scan":
                    await self.scan_options(event, self.context[chat_id])
                elif action == "watch":
                    await self.watch_options(event, self.context[chat_id])
                elif action == "reconcile":
                    await self.reconcile_options(event, self.context[chat_id])
            else:
                await self.choose_target_source(event, action, session)
            return
        await event.respond("Команда не распознана. Нажмите /menu.")

    async def handle_callback(self, event: Any) -> None:
        if not await self._allowed(event):
            await event.answer("Нет доступа", alert=True)
            return
        data = bytes(getattr(event, "data", b"") or b"").decode("utf-8", errors="ignore")
        chat_id = self._chat_key(event)
        ctx = self.context.get(chat_id)

        if data == "main":
            await self.main_menu(event, edit=True)
            return
        if data == "status":
            await self.status(event)
            await event.answer("Готово")
            return
        if data == "services":
            await self.services_menu(event)
            return
        if data == "fav":
            await self.favorites_menu(event)
            return
        if data == "fav:add":
            await self.ask_favorite_add(event)
            return
        if data == "fav:remove":
            await self.favorite_remove_menu(event)
            return
        if data.startswith("fav:del:"):
            idx = _cfg_int(data.rsplit(":", 1)[-1], -1)
            ok = self._remove_favorite_index(idx)
            await event.answer("Удалено" if ok else "Не найдено", alert=False)
            await self.favorites_menu(event)
            return
        if data.startswith("act:"):
            action = data.split(":", 1)[1]
            await self.choose_session(event, action)
            return
        if data.startswith("s:"):
            parts = data.split(":", 2)
            if len(parts) != 3:
                await event.answer("Некорректная кнопка", alert=True)
                return
            _, action, idx_s = parts
            idx = _cfg_int(idx_s, -1)
            sessions = self._sessions()
            if idx < 0 or idx >= len(sessions):
                await event.answer("Session не найдена", alert=True)
                return
            await self.choose_target_source(event, action, sessions[idx])
            return
        if data.startswith("src:"):
            source = data.split(":", 1)[1]
            if source == "manual":
                await self.ask_manual_targets(event)
            else:
                await self.choose_targets_from_source(event, source)
            return
        if data.startswith("tg:"):
            await self.toggle_target(event, _cfg_int(data.split(":", 1)[1], -1))
            return
        if data == "next":
            await self.next_after_targets(event)
            return
        if data == "run":
            await self.run_selected(event)
            return
        if data.startswith("svc:"):
            _, op, name = data.split(":", 2)
            res = self.dashboard_state.start_service(name) if op == "start" else self.dashboard_state.stop_service(name)
            await event.respond(json.dumps(res, ensure_ascii=False))
            await event.answer("Команда принята")
            return
        if data.startswith("srv:"):
            action = data.split(":", 1)[1]
            if action == "restart-all":
                res = self.dashboard_state.restart_all_services()
            elif action == "stop-all":
                res = self.dashboard_state.stop_all()
            else:
                res = {"ok": False, "error": "unknown"}
            await event.respond(json.dumps(res, ensure_ascii=False))
            await event.answer("Готово")
            return

        if ctx and ctx.action == "export":
            if data == "exp:fmt":
                await self._cycle_export_format(event, ctx)
                return
            if data == "exp:dates":
                await self.ask_dates(event)
                return
            if data in {"exp:auto_upload", "exp:encrypt", "exp:meta", "exp:webp"}:
                key = {"exp:auto_upload": "auto_upload", "exp:encrypt": "encrypt_export", "exp:meta": "embed_meta", "exp:webp": "ignore_webp"}[data]
                ctx.params[key] = not bool(ctx.params.get(key))
                await self.export_options(event, ctx)
                return
        if ctx and ctx.action == "scan":
            if data == "scan:depth":
                await self._cycle_scan_value(event, ctx, "max_depth", [0, 1, 2, 3, 4, 5])
                return
            if data == "scan:limit":
                await self._cycle_scan_value(event, ctx, "limit_per_chat", [100, 500, 1000, 2000, 5000])
                return
            if data == "scan:max":
                await self._cycle_scan_value(event, ctx, "max_results", [50, 100, 200, 500, 1000])
                return
        if ctx and ctx.action == "watch":
            if data == "watch:media":
                ctx.params["download_media"] = not bool(ctx.params.get("download_media"))
                await self.watch_options(event, ctx)
                return
            if data == "watch:interval":
                await self._cycle_watch_interval(event, ctx)
                return
        if ctx and ctx.action == "reconcile":
            if data == "rec:queue":
                ctx.params["queue_missing"] = not bool(ctx.params.get("queue_missing"))
                await self.reconcile_options(event, ctx)
                return
            if data == "rec:text":
                ctx.params["check_messages_without_media"] = not bool(ctx.params.get("check_messages_without_media"))
                await self.reconcile_options(event, ctx)
                return
            if data == "rec:limit":
                await self._cycle_reconcile_limit(event, ctx)
                return
        await event.answer("Неизвестная кнопка", alert=False)

    async def run(self) -> None:
        cfg = load_config()
        raw = cfg.raw or {}
        token = str(raw.get("bot_token") or "").strip()
        if not token:
            raise RuntimeError("bot_token не задан в настройках")
        validate_telegram_credentials(cfg)
        try:
            from telethon import events  # type: ignore
        except Exception as exc:
            raise RuntimeError(f"Telethon не установлен: {type(exc).__name__}: {exc}") from exc
        from .telegram_client import connect_telegram_client
        session_root = get_paths().sessions_dir
        session_root.mkdir(parents=True, exist_ok=True)
        base = str((session_root / ".tgexport_control_bot").with_suffix(""))
        self.client = await connect_telegram_client(base, cfg.api_id, cfg.api_hash, log=lambda m: _safe_log(self.log, m))
        if not await self.client.is_user_authorized():
            await self.client.sign_in(bot_token=token)
        self.client.add_event_handler(self.handle_text, events.NewMessage(incoming=True))
        self.client.add_event_handler(self.handle_callback, events.CallbackQuery())
        me = await self.client.get_me()
        _safe_log(self.log, f"Control bot started: @{getattr(me, 'username', '') or getattr(me, 'id', '')}")
        while not self.stop_event.is_set():
            await asyncio.sleep(0.8)
        await self.client.disconnect()


def run_bot_control(dashboard_state: Any, stop_event: threading.Event, log: LogFn = None) -> None:
    bot = TelegramControlBot(dashboard_state, stop_event, log=log)
    asyncio.run(bot.run())
