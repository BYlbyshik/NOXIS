"""Bounded background YouTube downloads; no media work on the UI thread."""
from __future__ import annotations

import copy
import shutil
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

_lock = threading.RLock()
_jobs: dict[str, dict] = {}
_cache: dict[str, tuple[float, dict]] = {}
_slots = threading.BoundedSemaphore(2)


def canonical_url(value: str) -> str:
    url = urlsplit(str(value).strip())
    if url.scheme != 'https' or url.username or url.password or url.port:
        raise ValueError('Укажите HTTPS-ссылку на ролик YouTube.')
    host = (url.hostname or '').lower()
    if host == 'youtu.be':
        video_id = url.path.strip('/')
    elif host in {'youtube.com', 'www.youtube.com', 'm.youtube.com', 'music.youtube.com'}:
        parts = url.path.strip('/').split('/')
        video_id = parse_qs(url.query).get('v', [''])[0] if url.path == '/watch' else (parts[1] if len(parts) == 2 and parts[0] in {'shorts', 'live', 'embed'} else '')
    else:
        video_id = ''
    import re
    if not re.fullmatch(r'[A-Za-z0-9_-]{11}', video_id):
        raise ValueError('Ссылка должна вести на один ролик YouTube.')
    return 'https://www.youtube.com/watch?v=' + video_id


def ffmpeg_path() -> str | None:
    from project_layout import BUNDLE_ROOT
    from noxis_ai import _android_native_library_dir
    native = _android_native_library_dir()
    if native and (native / 'libffmpeg_exec.so').is_file():
        return str(native / 'libffmpeg_exec.so')
    for p in (BUNDLE_ROOT / 'tools' / 'ffmpeg.exe', BUNDLE_ROOT / 'tools' / 'ffmpeg'):
        if p.is_file():
            return str(p)
    return shutil.which('ffmpeg')


def _options() -> dict:
    return {'quiet': True, 'noprogress': True, 'no_warnings': True, 'noplaylist': True, 'socket_timeout': 20,
            'retries': 2, 'fragment_retries': 2, 'cachedir': False,
            'js_runtimes': {'node': {}, 'deno': {}, 'quickjs': {}}}


def inspect_video(value: str) -> dict:
    from yt_dlp import YoutubeDL
    url = canonical_url(value)
    with _lock:
        cached = _cache.get(url)
        if cached and time.monotonic() - cached[0] < 300:
            return copy.deepcopy(cached[1])
    with YoutubeDL(_options()) as ydl:
        info = ydl.extract_info(url, download=False)
    if not isinstance(info, dict) or info.get('is_live'):
        raise ValueError('Дождитесь завершения прямого эфира.')
    formats = []
    merge = bool(ffmpeg_path())
    raw = info.get('formats') or []
    audio = sorted((f for f in raw if f.get('acodec') not in {None, 'none'} and f.get('vcodec') == 'none' and not f.get('has_drm')), key=lambda f: f.get('abr') or 0, reverse=True)
    for f in raw:
        if f.get('has_drm') or not f.get('url'):
            continue
        video = f.get('vcodec') not in {None, 'none'}
        sound = f.get('acodec') not in {None, 'none'}
        if not video and not sound:
            continue
        mode = 'combined' if video and sound else 'video' if video else 'audio'
        row = {'id': str(f['format_id']), 'mode': mode, 'ext': str(f.get('ext') or ''),
               'height': f.get('height'), 'fps': f.get('fps'), 'abr': f.get('abr'),
               'size': f.get('filesize') or f.get('filesize_approx')}
        formats.append(row)
        if mode == 'video' and merge and audio:
            compatible = next((a for a in audio if a.get('ext') == ('m4a' if f.get('ext') == 'mp4' else 'webm')), audio[0])
            formats.append({**row, 'id': row['id'] + '+' + str(compatible['format_id']), 'mode': 'combined', 'size': None})
    formats.sort(key=lambda f: (f['mode'], -(f['height'] or 0), -(f['abr'] or 0)))
    result = {'url': url, 'title': str(info.get('title') or ''), 'thumbnail': str(info.get('thumbnail') or ''),
              'duration': info.get('duration'), 'author': str(info.get('uploader') or ''), 'formats': formats,
              'ffmpeg': merge}
    with _lock:
        if len(_cache) >= 24:
            _cache.pop(next(iter(_cache)))
        _cache[url] = (time.monotonic(), result)
    return copy.deepcopy(result)


def _update(job_id: str, **values) -> None:
    with _lock:
        _jobs[job_id].update(values)


def job_status(job_id: str) -> dict:
    with _lock:
        return copy.deepcopy({k: v for k, v in _jobs[job_id].items() if not k.startswith('_')})


def start_job(value: str, format_id: str = '') -> str:
    url = canonical_url(value)
    if not _slots.acquire(blocking=False):
        raise ValueError('Уже выполняются две задачи YouTube. Дождитесь завершения.')
    job_id = uuid.uuid4().hex
    with _lock:
        for key in list(_jobs):
            if len(_jobs) < 50:
                break
            if _jobs[key]['state'] in {'done', 'error', 'cancelled'}:
                del _jobs[key]
        _jobs[job_id] = {'id': job_id, 'state': 'queued', 'percent': 0, 'error': '', '_cancel': threading.Event()}
    threading.Thread(target=_worker, args=(job_id, url, format_id), daemon=True, name='noxis-youtube').start()
    return job_id


def cancel_job(job_id: str) -> dict:
    with _lock:
        _jobs[job_id]['_cancel'].set()
    return job_status(job_id)


def _worker(job_id: str, url: str, format_id: str) -> None:
    output = None
    try:
        _update(job_id, state='inspecting')
        info = inspect_video(url)
        if _jobs[job_id]['_cancel'].is_set():
            raise ValueError('Загрузка отменена.')
        if not format_id:
            _update(job_id, state='done', info=info)
            return
        if format_id not in {f['id'] for f in info['formats']}:
            raise ValueError('Формат больше недоступен. Обновите сведения о ролике.')
        from yt_dlp import YoutubeDL
        from storage_paths import downloads_root
        output = downloads_root() / 'YouTube' / job_id
        output.mkdir(parents=True, exist_ok=True)
        def hook(data):
            if _jobs[job_id]['_cancel'].is_set():
                raise ValueError('Загрузка отменена.')
            total = data.get('total_bytes') or data.get('total_bytes_estimate') or 0
            _update(job_id, state='downloading' if data.get('status') == 'downloading' else 'processing',
                    percent=min(99, int(data.get('downloaded_bytes', 0) * 100 / total)) if total else 0)
        options = {**_options(), 'format': format_id, 'outtmpl': str(output / '%(title).120B [%(id)s].%(ext)s'),
                   'progress_hooks': [hook], 'concurrent_fragment_downloads': 2, 'restrictfilenames': False,
                   'windowsfilenames': True, 'overwrites': False}
        if ffmpeg_path():
            options['ffmpeg_location'] = ffmpeg_path()
        _update(job_id, state='downloading')
        with YoutubeDL(options) as ydl:
            ydl.extract_info(url, download=True)
        if _jobs[job_id]['_cancel'].is_set():
            raise ValueError('Загрузка отменена.')
        files = [p for p in output.iterdir() if p.is_file() and p.suffix not in {'.part', '.ytdl'}]
        if len(files) != 1:
            raise ValueError('Не удалось получить единый готовый файл.')
        _update(job_id, state='done', percent=100, filename=files[0].name, _file=str(files[0]))
    except Exception as exc:
        if output:
            shutil.rmtree(output, ignore_errors=True)
        cancelled = _jobs[job_id]['_cancel'].is_set()
        _update(job_id, state='cancelled' if cancelled else 'error', error=str(exc))
    finally:
        _slots.release()


def result_file(job_id: str) -> Path:
    with _lock:
        job = _jobs[job_id]
        if job['state'] != 'done' or not job.get('_file'):
            raise ValueError('Файл ещё не готов.')
        return Path(job['_file'])
