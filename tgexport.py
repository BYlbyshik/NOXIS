#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Main console entrypoint for TgExport.

Use this file for Termux/Linux/headless work:
    python tgexport.py --help
    python tgexport.py templates
    python tgexport.py doctor
    python tgexport.py export --session main --target @channel
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path
from typing import Iterable, Optional

BUNDLE_ROOT = Path(__file__).resolve().parent
if str(BUNDLE_ROOT) not in sys.path:
    sys.path.insert(0, str(BUNDLE_ROOT))

from tgexport_core.paths import apply_early_path_env, get_paths, prepare_runtime_paths

apply_early_path_env(sys.argv[1:])
prepare_runtime_paths()

from tgexport_core import ExportProgress, ExportRequest, run_export
from tgexport_core.config import load_config
from tgexport_core.models import DB_MODE_ALIASES, FORMAT_ALIASES, normalize_db_mode, normalize_format
from tgexport_core.sessions import list_sessions
from tgexport_core.state import init_state_db, schema_sql
from tgexport_core.telegram_client import telethon_available

EXAMPLES = r"""
Шаблоны команд:
  python tgexport.py doctor
  python tgexport.py login
  python tgexport.py sessions

  python tgexport.py export --session main --target @channel
  python tgexport.py export --session main --target https://t.me/channel --format html-media
  python tgexport.py export --session main --target @channel --from 01-01-2026 --to 31-01-2026 --no-upload

  python tgexport.py export-db --session main --db-mode all
  python tgexport.py export-db --session main --db-mode missing-tg
  python tgexport.py export-db --session main --db-mode pick --pick 1,2,5

  python tgexport.py zerotrace key
  python tgexport.py zerotrace self-test
  python tgexport.py zerotrace encrypt --source ./Export --out ./secure --key HEXKEY --compression auto
  python tgexport.py zerotrace decrypt --container ./secure/Export.zerotrace --out ./restore --key HEXKEY
  python tgexport.py zerotrace list --container ./secure/Export.zerotrace --key HEXKEY

  python tgexport.py db-template --print
  python tgexport.py db-init --path ./tgexport_state.db

  python tgexport.py web --host 0.0.0.0 --port 8090 --pin 1234
  python tgexport.py target add --session main --target @channel --enable --download-media
  python tgexport.py target list
  python tgexport.py monitor once --session main --limit 100
  python tgexport.py monitor run --session main --delay 10
  python tgexport.py queue status
  python tgexport.py queue retry-failed
  python tgexport.py queue run --session main --batch-size 12 --parallel 3

  python tgexport.py traffic audit
  python tgexport.py traffic show

  python tgexport.py config show
  python tgexport.py config zerotrace-compression --mode auto --level 3
  python tgexport.py config export --out config.backup.yaml
  python tgexport.py config import --in config.backup.yaml

  python tgexport.py scanner links --session main --target @channel --depth 2 --limit 500 --max-results 100

Глобальные пути:
  python tgexport.py --config ./config.yaml --data-root ./data doctor
  TGEXPORT_CONFIG=/path/config.yaml TGEXPORT_DATA_ROOT=/path/data python tgexport.py doctor
"""


def out(message: str = "") -> None:
    print(message, flush=True)


def cmd_templates(_args: argparse.Namespace) -> int:
    out(EXAMPLES.strip())
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    paths = get_paths()
    cfg = load_config()
    ok_tel, tel_info = telethon_available()
    out("TgExport console doctor")
    out(f"  bundle root : {paths.bundle_root}")
    out(f"  data root   : {paths.data_root}")
    out(f"  config      : {paths.config_path} {'OK' if paths.config_path.exists() else 'MISSING'}")
    out(f"  sessions    : {paths.sessions_dir} ({len(list_sessions())} found)")
    out(f"  exports     : {paths.exports_dir}")
    out(f"  downloads   : {paths.downloads_dir}")
    out(f"  db path     : {paths.db_path}")
    out(f"  telethon    : {'OK' if ok_tel else 'MISSING/ERROR'} ({tel_info})")
    try:
        import yaml  # type: ignore
        out("  pyyaml      : OK")
    except Exception as exc:
        out(f"  pyyaml      : MISSING/ERROR ({type(exc).__name__}: {exc})")
    try:
        import zstandard  # type: ignore
        out(f"  zstandard   : OK ({getattr(zstandard, '__version__', 'unknown')})")
    except Exception as exc:
        out(f"  zstandard   : optional missing ({type(exc).__name__}: {exc})")
    try:
        from crypto4_core import _zt5_zstd_available, validate_key
        out(f"  ZeroTrace5  : OK, zstd_available={_zt5_zstd_available()}")
    except Exception as exc:
        out(f"  ZeroTrace5  : ERROR ({type(exc).__name__}: {exc})")
    out(f"  crypto cfg  : workers={cfg.crypto_workers}, chunk_kb={cfg.crypto_chunk_kb}, compression={cfg.zerotrace_compression_mode}/{cfg.zerotrace_compression_level}")
    return 0


def cmd_sessions(_args: argparse.Namespace) -> int:
    sessions = list_sessions()
    if not sessions:
        out(f"Сессии не найдены: {get_paths().sessions_dir}")
        out("Создать: python tgexport.py login")
        return 1
    for idx, item in enumerate(sessions, 1):
        out(f"[{idx}] {item.name}  size={item.size}  path={item.path}")
    return 0


async def _login_async() -> int:
    """Modern step-by-step Telethon login using one live client for all steps."""
    from tgexport_core.session_manager import phone_login_wizard_async

    default_name = "main"
    session_name = input(f"Session name [{default_name}]: ").strip() or default_name
    phone = input("Phone (+79990000000): ").strip()

    def ask_code() -> str:
        return input("Code from Telegram: ").strip()

    def ask_password() -> str:
        out("Telegram requested 2FA cloud password.")
        return getpass.getpass("2FA password: ")

    result = await phone_login_wizard_async(session_name, phone, ask_code, ask_password)
    if not result.ok:
        out(f"Login failed: {result.status}: {result.error or result.message}")
        return 2
    out(f"Login OK. Session: {result.session}")
    user = result.user or {}
    if user:
        out(f"User: {user.get('id')} @{user.get('username','')} {user.get('first_name','')} {user.get('last_name','')}")
    return 0

def cmd_login(_args: argparse.Namespace) -> int:
    try:
        return asyncio.run(_login_async())
    except Exception as exc:
        out(f"Login failed: {type(exc).__name__}: {exc}")
        return 2


def _progress(progress: ExportProgress) -> None:
    total = progress.total or 0
    cur = progress.current or 0
    if total > 0:
        out(f"[{cur}/{total}] {progress.message or progress.stage}")
    else:
        out(progress.message or progress.stage)


def _log(message: str) -> None:
    out(str(message))


def _make_request(args: argparse.Namespace, *, target_mode: str, target: str = "") -> ExportRequest:
    encrypt = getattr(args, "encrypt", None)
    embed_meta = getattr(args, "embed_meta", None)
    return ExportRequest(
        session=str(args.session or ""),
        target_mode=target_mode,
        target=str(target or ""),
        format=normalize_format(args.format),
        date_from=str(getattr(args, "date_from", "") or ""),
        date_to=str(getattr(args, "date_to", "") or ""),
        count_range=bool(getattr(args, "count_range", False)),
        db_mode=normalize_db_mode(str(getattr(args, "db_mode", "all") or "all")),
        db_pick=str(getattr(args, "db_pick", "") or ""),
        auto_upload=not bool(getattr(args, "no_upload", False)),
        encrypt_export=bool(encrypt) if encrypt is not None else None,
        embed_meta=bool(embed_meta) if embed_meta is not None else None,
        meta_fields=str(getattr(args, "meta_fields", "") or ""),
        security_suffix=str(getattr(args, "security_suffix", "") or ""),
        auto_rename=bool(getattr(args, "auto_rename", False)),
        ignore_webp=not bool(getattr(args, "keep_webp", False)),
    )


def cmd_export(args: argparse.Namespace) -> int:
    target = str(args.target or "").strip()
    if not target:
        raise SystemExit("Для export нужен --target")
    result = run_export(_make_request(args, target_mode="manual", target=target), bundle_root=BUNDLE_ROOT, log_callback=_log, progress_callback=_progress)
    if not result.ok:
        out(f"ERROR: {result.error}")
        return 130 if result.cancelled else 2
    out(f"OK: export finished in {result.duration_sec:.1f}s")
    return 0


def cmd_export_db(args: argparse.Namespace) -> int:
    if normalize_db_mode(args.db_mode) == "5" and not str(args.db_pick or "").strip():
        raise SystemExit("Для --db-mode pick нужен --pick, например --pick 1,2,5")
    result = run_export(_make_request(args, target_mode="db"), bundle_root=BUNDLE_ROOT, log_callback=_log, progress_callback=_progress)
    if not result.ok:
        out(f"ERROR: {result.error}")
        return 130 if result.cancelled else 2
    out(f"OK: DB export finished in {result.duration_sec:.1f}s")
    return 0


def cmd_db_template(args: argparse.Namespace) -> int:
    sql = schema_sql()
    if args.print_sql:
        out(sql.rstrip())
        return 0
    dst = Path(args.out or "tgexport_state_schema.sql").expanduser().resolve()
    dst.write_text(sql, encoding="utf-8")
    out(f"SQL-шаблон записан: {dst}")
    return 0


def cmd_db_init(args: argparse.Namespace) -> int:
    path = init_state_db(args.path or None)
    out(f"DB schema ready: {path}")
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    from tgexport_core.server_dashboard import run_dashboard
    run_dashboard(host=args.host, port=args.port, pin=args.pin or None)
    return 0


def _repo():
    from tgexport_core.db_repository import repository
    return repository()


def cmd_target_add(args: argparse.Namespace) -> int:
    row = _repo().upsert_target(
        session_name=args.session,
        target_ref=args.target,
        monitor_enabled=bool(args.enable),
        download_media=bool(args.download_media),
        poll_interval_sec=args.poll_interval,
    )
    out(f"Target ready: {row.session_name} {row.target_ref} monitor={'on' if row.monitor_enabled else 'off'} media={'on' if row.download_media else 'off'}")
    return 0


def cmd_target_list(args: argparse.Namespace) -> int:
    rows = _repo().list_targets(session_name=args.session or None, enabled_only=args.enabled)
    if not rows:
        out("Targets not found.")
        return 0
    for row in rows:
        status = "ON" if row.monitor_enabled else "off"
        media = "media" if row.download_media else "index-only"
        out(f"[{row.id}] {status:3} {media:10} session={row.session_name} target={row.target_ref} last={row.last_seen_message_id} error={row.last_error}")
    return 0


def cmd_target_enable(args: argparse.Namespace) -> int:
    n = _repo().set_target_enabled(args.session, args.target, True)
    out(f"Enabled targets: {n}")
    return 0 if n else 1


def cmd_target_disable(args: argparse.Namespace) -> int:
    n = _repo().set_target_enabled(args.session, args.target, False)
    out(f"Disabled targets: {n}")
    return 0 if n else 1


def cmd_target_remove(args: argparse.Namespace) -> int:
    n = _repo().remove_target(args.session, args.target)
    out(f"Removed targets: {n}")
    return 0 if n else 1


def cmd_db_stats(_args: argparse.Namespace) -> int:
    import json
    out(json.dumps(_repo().stats(), ensure_ascii=False, indent=2))
    return 0


def cmd_db_reconcile_local(args: argparse.Namespace) -> int:
    import json
    roots = args.root or []
    if not roots:
        paths = get_paths()
        roots = [str(paths.downloads_dir), str(paths.exports_dir)]
    report = _repo().reconcile_local_files(roots)
    out(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_queue_status(_args: argparse.Namespace) -> int:
    import json
    repo = _repo()
    out(json.dumps({"queue": repo.queue_stats(), "stats": repo.stats()}, ensure_ascii=False, indent=2))
    return 0


def cmd_queue_retry_failed(_args: argparse.Namespace) -> int:
    n = _repo().retry_failed_jobs()
    out(f"Requeued failed jobs: {n}")
    return 0


def cmd_queue_run(args: argparse.Namespace) -> int:
    from tgexport_core.download_queue import DownloadOptions, run_downloader
    result = run_downloader(
        DownloadOptions(
            session_name=args.session or "",
            once=bool(args.once),
            batch_size=args.batch_size,
            loop_delay_sec=args.delay,
            parallel=args.parallel,
            worker_id=args.worker_id,
        ),
        log=_log,
    )
    import json
    out(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_monitor_once(args: argparse.Namespace) -> int:
    from tgexport_core.monitor_service import MonitorOptions, run_monitor
    result = run_monitor(
        MonitorOptions(
            session_name=args.session or "",
            once=True,
            loop_delay_sec=args.delay,
            limit_per_target=args.limit,
            download_media=not args.no_media,
        ),
        log=_log,
    )
    import json
    out(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_monitor_run(args: argparse.Namespace) -> int:
    from tgexport_core.monitor_service import MonitorOptions, run_monitor
    result = run_monitor(
        MonitorOptions(
            session_name=args.session or "",
            once=False,
            loop_delay_sec=args.delay,
            limit_per_target=args.limit,
            download_media=not args.no_media,
        ),
        log=_log,
    )
    import json
    out(json.dumps(result, ensure_ascii=False, indent=2))
    return 0





def cmd_config_show(_args: argparse.Namespace) -> int:
    import json
    cfg = load_config()
    out(json.dumps({
        "config_path": str(get_paths().config_path),
        "raw": cfg.raw or {},
        "resolved": {
            "zerotrace_compression_mode": cfg.zerotrace_compression_mode,
            "zerotrace_compression_level": cfg.zerotrace_compression_level,
            "zerotrace_metadata_mode": cfg.zerotrace_metadata_mode,
            "traffic_profile": cfg.traffic_profile,
            "concurrency": cfg.concurrency,
            "download_parallel": cfg.download_parallel,
        },
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_config_zerotrace_compression(args: argparse.Namespace) -> int:
    from tgexport_core.config import write_config_values
    mode = str(args.mode or "auto").strip().lower()
    if mode not in {"none", "auto", "fast", "optimal", "max"}:
        raise SystemExit("mode must be one of: none, auto, fast, optimal, max")
    level = max(1, min(19, int(args.level or 3)))
    path = write_config_values({
        "zerotrace_compression_mode": mode,
        "zerotrace_compression_level": level,
    })
    out(f"ZeroTrace compression saved: mode={mode}, level={level}")
    out(f"config: {path}")
    return 0




def cmd_config_export(args: argparse.Namespace) -> int:
    src = get_paths().config_path
    if not src.exists():
        out(f"config.yaml не найден: {src}")
        return 1
    text = src.read_text(encoding="utf-8")
    if str(args.out or "").strip():
        dst = Path(args.out).expanduser().resolve()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text, encoding="utf-8")
        out(f"Config exported: {dst}")
    else:
        out(text.rstrip())
    return 0


def cmd_config_import(args: argparse.Namespace) -> int:
    src = Path(args.input).expanduser().resolve()
    if not src.exists():
        raise SystemExit(f"config source not found: {src}")
    text = src.read_text(encoding="utf-8")
    # Validate YAML before replacing the active config.
    try:
        import yaml  # type: ignore
        loaded = yaml.safe_load(text) if text.strip() else {}
        if loaded is not None and not isinstance(loaded, dict):
            raise ValueError("config root must be a mapping/object")
    except Exception as exc:
        raise SystemExit(f"bad config yaml: {type(exc).__name__}: {exc}")
    dst = get_paths().config_path
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(text, encoding="utf-8")
    out(f"Config imported: {dst}")
    return 0


def cmd_scanner_links(args: argparse.Namespace) -> int:
    from tgexport_core.chat_scanner import ScannerOptions, run_scanner
    result = run_scanner(
        ScannerOptions(
            session_name=str(args.session or ""),
            start_target=str(args.target or ""),
            max_depth=int(args.depth or 2),
            limit_per_chat=int(args.limit or 500),
            max_results=int(args.max_results or 100),
        ),
        log=_log,
    )
    out("Scanner result:")
    import json
    out(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_scanner_list(args: argparse.Namespace) -> int:
    from tgexport_core.db_repository import repository
    rows = repository().list_discovered_chats(session_name=str(args.session or ""), limit=int(args.limit or 200))
    if not rows:
        out("Найденных чатов/каналов пока нет.")
        return 0
    for row in rows:
        out(f"{row.get('session_name')}\t{row.get('found_ref')}\t{row.get('title')}\tdepth={row.get('depth')}\tvia={row.get('via')}")
    return 0

def cmd_traffic_audit(_args: argparse.Namespace) -> int:
    import json
    from tgexport_core.traffic import audit_traffic_settings
    out(json.dumps(audit_traffic_settings(), ensure_ascii=False, indent=2))
    return 0


def cmd_traffic_show(_args: argparse.Namespace) -> int:
    import json
    from tgexport_core.traffic import load_traffic_settings
    out(json.dumps(load_traffic_settings().to_dict(), ensure_ascii=False, indent=2))
    return 0

def cmd_zt_key(_args: argparse.Namespace) -> int:
    from crypto4_core import gen_key
    out(gen_key())
    return 0


def cmd_zt_self_test(_args: argparse.Namespace) -> int:
    from crypto4_core import self_test
    self_test()
    out("ZeroTrace self-test: OK")
    return 0


def cmd_zt_encrypt(args: argparse.Namespace) -> int:
    from crypto4_core import encrypt_path_to_container, validate_key
    ok, err = validate_key(args.key)
    if not ok:
        raise SystemExit(err)
    res = encrypt_path_to_container(
        args.source,
        args.out,
        args.key,
        chunk_kb=args.chunk_kb,
        workers=args.workers,
        recursive=not args.no_recursive,
        metadata_mode=args.metadata,
        compression_mode=args.compression or load_config().zerotrace_compression_mode,
        compression_level=args.level if args.level is not None else load_config().zerotrace_compression_level,
        log_cb=_log,
        progress_cb=lambda c, t, m: out(f"[{c}/{t}] {m}" if t else m),
    )
    if not res.ok:
        out(f"ERROR: {res.error}")
        return 2
    out(f"ZeroTrace container: {res.output_path}")
    return 0


def cmd_zt_decrypt(args: argparse.Namespace) -> int:
    from crypto4_core import decrypt_container_to_path, validate_key
    ok, err = validate_key(args.key)
    if not ok:
        raise SystemExit(err)
    res = decrypt_container_to_path(
        args.container,
        args.out,
        args.key,
        chunk_kb=args.chunk_kb,
        workers=args.workers,
        log_cb=_log,
        progress_cb=lambda c, t, m: out(f"[{c}/{t}] {m}" if t else m),
    )
    if not res.ok:
        out(f"ERROR: {res.error}")
        return 2
    out(f"Decrypted to: {res.output_path}")
    return 0


def cmd_zt_list(args: argparse.Namespace) -> int:
    from crypto4_core import list_container_entries, validate_key
    ok, err = validate_key(args.key)
    if not ok:
        raise SystemExit(err)
    res = list_container_entries(args.container, args.key)
    if not res.ok:
        out(f"ERROR: {res.error}")
        return 2
    for item in res.entries:
        out(f"{item.rel_path}\t{item.size}\t{item.mime}")
    return 0


def _add_export_args(sp: argparse.ArgumentParser) -> None:
    formats = sorted(set(FORMAT_ALIASES) - {"1", "2", "3"}) + ["1", "2", "3"]
    sp.add_argument("--session", required=True, help="Имя Telegram-сессии без .session")
    sp.add_argument("--format", default="html-media", choices=formats, help="Формат: txt, html-media, html")
    sp.add_argument("--from", dest="date_from", default="", help="Дата начала dd-mm-yyyy")
    sp.add_argument("--to", dest="date_to", default="", help="Дата конца dd-mm-yyyy")
    sp.add_argument("--count-range", action="store_true", help="Перед экспортом посчитать сообщения в диапазоне")
    sp.add_argument("--no-upload", action="store_true", help="Не отправлять результат в Telegram DB-канал")
    sp.add_argument("--keep-webp", action="store_true", help="Оставить .webp стикеры в результате")
    sp.add_argument("--encrypt", action="store_true", help="После экспорта упаковать результат в ZeroTrace5-контейнер")
    sp.add_argument("--embed-meta", action="store_true", help="Внедрить export meta перед шифрованием/загрузкой")
    sp.add_argument("--meta-fields", default="", help="Список meta-полей, если включён embed-meta")
    sp.add_argument("--security-suffix", default="", help="Суффикс папки для защищённого результата")
    sp.add_argument("--auto-rename", action="store_true", help="Автопереименование результата экспорта")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tgexport.py",
        description="Главная консольная версия TgExport: export, Termux, DB, ZeroTrace5.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--config", default="", help="Путь к config.yaml. Лучше указывать до команды.")
    p.add_argument("--data-root", default="", help="Папка данных TgExport. Лучше указывать до команды.")

    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("templates", help="Показать шаблоны команд")
    sp.set_defaults(func=cmd_templates)

    sp = sub.add_parser("doctor", help="Проверить пути, зависимости и ZeroTrace5")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("sessions", help="Показать сохранённые Telegram-сессии")
    sp.set_defaults(func=cmd_sessions)

    sp = sub.add_parser("login", help="Создать Telegram user-сессию интерактивно")
    sp.set_defaults(func=cmd_login)

    sp = sub.add_parser("export", help="Экспортировать один target: @username, t.me link или id")
    sp.add_argument("--target", required=True, help="@username, https://t.me/... или numeric Telegram id")
    _add_export_args(sp)
    sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("export-db", help="Экспортировать targets из SQLite DB TgExport")
    db_modes = sorted(set(DB_MODE_ALIASES) - {"1", "2", "3", "4", "5"}) + ["1", "2", "3", "4", "5"]
    sp.add_argument("--db-mode", default="all", choices=db_modes, help="all, never, missing-tg, missing-local, pick")
    sp.add_argument("--pick", dest="db_pick", default="", help="CSV row numbers для --db-mode pick, например 1,2,5")
    _add_export_args(sp)
    sp.set_defaults(func=cmd_export_db)

    sp = sub.add_parser("db-template", help="Вывести или сохранить SQL-шаблон новой state DB")
    sp.add_argument("--print", dest="print_sql", action="store_true", help="Напечатать SQL в stdout")
    sp.add_argument("--out", default="", help="Куда сохранить SQL, если не указан --print")
    sp.set_defaults(func=cmd_db_template)

    sp = sub.add_parser("db-init", help="Создать/обновить тестовую DB по SQL-шаблону")
    sp.add_argument("--path", default="", help="Путь к sqlite DB. По умолчанию путь из TgExport")
    sp.set_defaults(func=cmd_db_init)


    sp = sub.add_parser("web", aliases=["server", "gui"], help="Запустить новый красный Web GUI на 0.0.0.0/порт с PIN")
    sp.add_argument("--host", default="0.0.0.0", help="Адрес привязки. Для сети: 0.0.0.0")
    sp.add_argument("--port", type=int, default=8090, help="Порт Web GUI")
    sp.add_argument("--pin", default="", help="PIN входа. Если пусто: TGEXPORT_PIN/config/random")
    sp.set_defaults(func=cmd_web)

    target = sub.add_parser("target", help="Цели постоянной записи/наблюдения")
    target_sub = target.add_subparsers(dest="target_cmd", required=True)

    sp = target_sub.add_parser("add", help="Добавить target в DB")
    sp.add_argument("--session", required=True, help="Имя Telegram-сессии")
    sp.add_argument("--target", required=True, help="@channel, ссылка или id")
    sp.add_argument("--enable", action="store_true", help="Сразу включить мониторинг")
    sp.add_argument("--download-media", action="store_true", help="Сразу ставить медиа в очередь скачивания")
    sp.add_argument("--poll-interval", type=int, default=20, help="Интервал опроса target в секундах")
    sp.set_defaults(func=cmd_target_add)

    sp = target_sub.add_parser("list", help="Показать targets")
    sp.add_argument("--session", default="", help="Фильтр по session")
    sp.add_argument("--enabled", action="store_true", help="Только включённые")
    sp.set_defaults(func=cmd_target_list)

    for name, func, help_text in [
        ("enable", cmd_target_enable, "Включить target"),
        ("disable", cmd_target_disable, "Выключить target"),
        ("remove", cmd_target_remove, "Удалить target"),
    ]:
        sp = target_sub.add_parser(name, help=help_text)
        sp.add_argument("--session", required=True)
        sp.add_argument("--target", required=True)
        sp.set_defaults(func=func)

    db = sub.add_parser("db", help="DB Control: stats/reconcile/local repair")
    db_sub = db.add_subparsers(dest="db_cmd", required=True)
    sp = db_sub.add_parser("stats", help="Статистика state DB")
    sp.set_defaults(func=cmd_db_stats)
    sp = db_sub.add_parser("reconcile-local", aliases=["scan-local"], help="Проверить локальные файлы по DB")
    sp.add_argument("--root", action="append", default=[], help="Папка для поиска orphan files. Можно указать несколько раз")
    sp.set_defaults(func=cmd_db_reconcile_local)
    sp = db_sub.add_parser("init", help="Создать/обновить schema")
    sp.add_argument("--path", default="", help="Путь к sqlite DB. По умолчанию путь из TgExport")
    sp.set_defaults(func=cmd_db_init)

    monitor = sub.add_parser("monitor", help="Постоянная запись выбранных Telegram targets")
    monitor_sub = monitor.add_subparsers(dest="monitor_cmd", required=True)
    for name, func, once_default, help_text in [
        ("once", cmd_monitor_once, True, "Один проход по включённым targets"),
        ("run", cmd_monitor_run, False, "Постоянный цикл мониторинга"),
    ]:
        sp = monitor_sub.add_parser(name, help=help_text)
        sp.add_argument("--session", default="", help="Фильтр по session")
        sp.add_argument("--limit", type=int, default=0, help="Максимум новых сообщений на target за проход. 0 = из traffic profile")
        sp.add_argument("--delay", type=int, default=0, help="Пауза между циклами. 0 = из traffic profile")
        sp.add_argument("--no-media", action="store_true", help="Не ставить медиа в очередь")
        sp.set_defaults(func=func)

    queue = sub.add_parser("queue", help="Очередь докачки медиа")
    queue_sub = queue.add_subparsers(dest="queue_cmd", required=True)
    sp = queue_sub.add_parser("status", help="Статус очереди")
    sp.set_defaults(func=cmd_queue_status)
    sp = queue_sub.add_parser("retry-failed", help="Вернуть failed jobs в очередь")
    sp.set_defaults(func=cmd_queue_retry_failed)
    sp = queue_sub.add_parser("run", help="Запустить worker докачки")
    sp.add_argument("--session", default="", help="Фильтр по session")
    sp.add_argument("--batch-size", type=int, default=0, help="Сколько задач брать за цикл. 0 = из traffic profile")
    sp.add_argument("--delay", type=int, default=0, help="Пауза между циклами. 0 = из traffic profile")
    sp.add_argument("--parallel", type=int, default=0, help="Параллельные скачивания внутри session. 0 = из traffic profile")
    sp.add_argument("--worker-id", default="cli-downloader", help="ID worker в lock-поле")
    sp.add_argument("--once", action="store_true", help="Один проход и выход")
    sp.set_defaults(func=cmd_queue_run)


    traffic = sub.add_parser("traffic", help="Аудит и настройки скорости/трафика Telegram")
    traffic_sub = traffic.add_subparsers(dest="traffic_cmd", required=True)
    sp = traffic_sub.add_parser("audit", help="Показать возможные ограничения скорости и рекомендации")
    sp.set_defaults(func=cmd_traffic_audit)
    sp = traffic_sub.add_parser("show", help="Показать активные traffic settings")
    sp.set_defaults(func=cmd_traffic_show)


    cfgp = sub.add_parser("config", help="Просмотр и изменение config.yaml")
    cfg_sub = cfgp.add_subparsers(dest="config_cmd", required=True)
    sp = cfg_sub.add_parser("show", help="Показать активный config.yaml и resolved settings")
    sp.set_defaults(func=cmd_config_show)
    sp = cfg_sub.add_parser("zerotrace-compression", help="Сохранить дефолтное сжатие ZeroTrace в config.yaml")
    sp.add_argument("--mode", default="auto", choices=["none", "auto", "fast", "optimal", "max"], help="Режим сжатия")
    sp.add_argument("--level", type=int, default=3, help="Уровень zstd 1..19")
    sp.set_defaults(func=cmd_config_zerotrace_compression)
    sp = cfg_sub.add_parser("export", help="Экспортировать config.yaml в файл или stdout")
    sp.add_argument("--out", default="", help="Файл назначения. Если пусто — печать в stdout")
    sp.set_defaults(func=cmd_config_export)
    sp = cfg_sub.add_parser("import", help="Импортировать config.yaml из файла")
    sp.add_argument("--in", dest="input", required=True, help="Файл config.yaml")
    sp.set_defaults(func=cmd_config_import)

    scanner = sub.add_parser("scanner", help="Рекурсивный поиск ссылок на каналы/чаты и локальные сверки")
    scanner_sub = scanner.add_subparsers(dest="scanner_cmd", required=True)
    sp = scanner_sub.add_parser("links", help="Искать t.me/@ ссылки внутри чата/канала рекурсивно")
    sp.add_argument("--session", required=True, help="Имя Telegram-сессии")
    sp.add_argument("--target", required=True, help="Стартовый @channel/chat или ссылка")
    sp.add_argument("--depth", type=int, default=2, help="Глубина рекурсии, 1..5")
    sp.add_argument("--limit", type=int, default=500, help="Сколько сообщений читать в каждом чате")
    sp.add_argument("--max-results", type=int, default=100, help="Максимум найденных чатов/каналов")
    sp.set_defaults(func=cmd_scanner_links)
    sp = scanner_sub.add_parser("list", help="Показать найденные scanner-ом чаты/каналы")
    sp.add_argument("--session", default="", help="Фильтр по session")
    sp.add_argument("--limit", type=int, default=200)
    sp.set_defaults(func=cmd_scanner_list)

    zt = sub.add_parser("zerotrace", help="Команды нового ZeroTrace5 crypto-core")
    zsub = zt.add_subparsers(dest="zt_cmd", required=True)

    sp = zsub.add_parser("key", help="Сгенерировать 32-byte hex ключ")
    sp.set_defaults(func=cmd_zt_key)

    sp = zsub.add_parser("self-test", help="Проверить ZeroTrace crypto-core")
    sp.set_defaults(func=cmd_zt_self_test)

    sp = zsub.add_parser("encrypt", help="Зашифровать файл/папку в ZeroTrace5-контейнер")
    sp.add_argument("--source", required=True, help="Файл или папка")
    sp.add_argument("--out", required=True, help="Папка результата")
    sp.add_argument("--key", required=True, help="32-byte hex ключ")
    sp.add_argument("--compression", default=None, choices=["none", "auto", "fast", "optimal", "max"], help="Режим сжатия ZeroTrace5. По умолчанию из config.yaml")
    sp.add_argument("--level", type=int, default=None, help="Уровень zstd 1..19. По умолчанию из config.yaml")
    sp.add_argument("--chunk-kb", type=int, default=1024, help="Размер чанка в KB")
    sp.add_argument("--workers", type=int, default=max(1, os.cpu_count() or 1), help="Потоки шифрования")
    sp.add_argument("--metadata", default="encrypt", choices=["encrypt", "delete", "ignore"], help="Что делать с метаданными")
    sp.add_argument("--no-recursive", action="store_true", help="Не обходить папки рекурсивно")
    sp.set_defaults(func=cmd_zt_encrypt)

    sp = zsub.add_parser("decrypt", help="Расшифровать ZeroTrace-контейнер")
    sp.add_argument("--container", required=True, help=".zerotrace контейнер")
    sp.add_argument("--out", required=True, help="Папка восстановления")
    sp.add_argument("--key", required=True, help="32-byte hex ключ")
    sp.add_argument("--chunk-kb", type=int, default=1024, help="Размер чанка в KB")
    sp.add_argument("--workers", type=int, default=max(1, os.cpu_count() or 1), help="Потоки расшифрования")
    sp.set_defaults(func=cmd_zt_decrypt)

    sp = zsub.add_parser("list", help="Показать содержимое ZeroTrace-контейнера")
    sp.add_argument("--container", required=True, help=".zerotrace контейнер")
    sp.add_argument("--key", required=True, help="32-byte hex ключ")
    sp.set_defaults(func=cmd_zt_list)

    return p


def _move_global_path_args(argv: list[str]) -> list[str]:
    """Allow --config/--data-root before or after the subcommand."""
    front: list[str] = []
    rest: list[str] = []
    i = 0
    while i < len(argv):
        item = argv[i]
        if item in {"--config", "--data-root"} and i + 1 < len(argv):
            front.extend([item, argv[i + 1]])
            i += 2
            continue
        rest.append(item)
        i += 1
    return front + rest


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = build_parser()
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    args = parser.parse_args(_move_global_path_args(raw_args))
    if getattr(args, "config", ""):
        os.environ["TGEXPORT_CONFIG"] = str(Path(args.config).expanduser().resolve())
    if getattr(args, "data_root", ""):
        os.environ["TGEXPORT_DATA_ROOT"] = str(Path(args.data_root).expanduser().resolve())
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        out("Interrupted.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
