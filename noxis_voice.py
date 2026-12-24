"""Create Telegram-compatible OGG/Opus voice notes and their real waveform."""
from __future__ import annotations
import array
import math
import subprocess
from pathlib import Path
from functools import lru_cache


def _run(command, *, timeout=120):
    flags = int(getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, creationflags=flags)
    if result.returncode:
        raise ValueError('Не удалось подготовить голосовое сообщение. Запись сохранена в черновике; повторите попытку.')
    return result.stdout


@lru_cache(maxsize=4)
def _encoder(ffmpeg: str) -> str:
    encoders = _run([ffmpeg, '-hide_banner', '-encoders'], timeout=15).decode('utf-8', 'replace')
    return 'libopus' if 'libopus' in encoders else 'opus'


def prepare_voice(source: Path, target: Path) -> tuple[Path, int, bytes]:
    from noxis_youtube import ffmpeg_path
    from telethon.utils import encode_waveform
    ffmpeg = ffmpeg_path()
    if not ffmpeg:
        raise ValueError('Для отправки голосовых требуется встроенный FFmpeg. Обновите сборку приложения.')
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        _run([ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-y', '-i', str(source),
              '-t', '120', '-vn', '-map_metadata', '-1', '-c:a', _encoder(ffmpeg), '-strict', '-2',
              '-b:a', '32k', '-ar', '48000', '-ac', '1', '-f', 'ogg', str(target)])
        pcm = _run([ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-i', str(target),
                    '-t', '120', '-f', 's16le', '-c:a', 'pcm_s16le', '-ar', '8000', '-ac', '1', 'pipe:1'])
        samples = array.array('h'); samples.frombytes(pcm[:len(pcm)//2*2])
        if not samples:
            raise ValueError('Запись пуста. Запишите голосовое ещё раз.')
        width = max(1, math.ceil(len(samples) / 80))
        peaks = [max(abs(v) for v in samples[i:i+width]) for i in range(0, len(samples), width)]
        maximum = max(1, max(peaks))
        waveform = encode_waveform(bytes(min(31, round(value / maximum * 31)) for value in peaks))
        return target, max(1, math.ceil(len(samples) / 8000)), waveform
    except Exception:
        target.unlink(missing_ok=True)
        raise
