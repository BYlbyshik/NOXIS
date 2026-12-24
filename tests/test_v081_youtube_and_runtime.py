import asyncio
import time
from pathlib import Path

import pytest
import noxis_youtube as yt


@pytest.mark.parametrize('url', ['http://youtube.com/watch?v=BaW_jenozKc', 'https://youtube.com.evil/watch?v=BaW_jenozKc', 'https://localhost/watch?v=BaW_jenozKc', 'https://youtube.com/playlist?list=test', 'https://user@youtube.com/watch?v=BaW_jenozKc'])
def test_reject_non_video_or_untrusted_urls(url):
    with pytest.raises(ValueError):
        yt.canonical_url(url)


def test_inspection_formats_cache_and_download(monkeypatch, tmp_path):
    import yt_dlp
    import storage_paths
    calls = []
    class FakeDL:
        def __init__(self, options): self.options = options
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def extract_info(self, url, download=False):
            calls.append(download)
            if download:
                destination = Path(self.options['outtmpl']).parent / 'sample.mp4'
                destination.write_bytes(b'test media')
                self.options['progress_hooks'][0]({'status':'finished', 'downloaded_bytes':10, 'total_bytes':10})
            return {'title':'Sample', 'formats':[
                {'format_id':'18', 'vcodec':'avc1', 'acodec':'aac', 'url':'https://example.com/file', 'height':360, 'ext':'mp4'},
                {'format_id':'137', 'vcodec':'avc1', 'acodec':'none', 'url':'https://example.com/video', 'height':1080, 'ext':'mp4'},
                {'format_id':'140', 'vcodec':'none', 'acodec':'aac', 'url':'https://example.com/audio', 'abr':128, 'ext':'m4a'}]}
    monkeypatch.setattr(yt_dlp, 'YoutubeDL', FakeDL)
    monkeypatch.setattr(yt, 'ffmpeg_path', lambda: None)
    monkeypatch.setattr(storage_paths, 'downloads_root', lambda: tmp_path)
    yt._cache.clear()
    url = 'https://youtu.be/BaW_jenozKc'
    first = yt.inspect_video(url)
    assert {f['mode'] for f in first['formats']} == {'combined','video','audio'}
    first['formats'].clear()
    assert len(yt.inspect_video(url)['formats']) == 3
    assert calls == [False]
    job_id = yt.start_job(url, '18')
    deadline = time.monotonic()+5
    while yt.job_status(job_id)['state'] not in {'done','error'} and time.monotonic()<deadline:
        time.sleep(.01)
    assert yt.job_status(job_id)['state'] == 'done'
    assert yt.result_file(job_id).read_bytes() == b'test media'
    assert '_file' not in yt.job_status(job_id)


def test_repository_skips_repeated_schema_migrations(monkeypatch, tmp_path):
    from tgexport_core import state
    from tgexport_core.db_repository import repository
    calls=[]
    original=state._initialize_state_db
    def initialize(path):
        calls.append(path)
        return original(path)
    monkeypatch.setattr(state, '_initialize_state_db', initialize)
    for _ in range(5): repository(tmp_path/'state.db')
    assert len(calls) == 1


