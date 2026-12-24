import asyncio
import math
import struct
import wave
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_real_voice_is_ogg_opus_with_duration_and_waveform(tmp_path):
    from noxis_voice import prepare_voice
    from noxis_youtube import ffmpeg_path
    if not ffmpeg_path(): pytest.skip('FFmpeg not installed')
    source=tmp_path/'source.wav'
    with wave.open(str(source),'wb') as audio:
        audio.setnchannels(1);audio.setsampwidth(2);audio.setframerate(8000)
        audio.writeframes(b''.join(struct.pack('<h',int(5000*math.sin(2*math.pi*440*i/8000))) for i in range(16000)))
    output,duration,waveform=prepare_voice(source,tmp_path/'voice.ogg')
    assert output.read_bytes().startswith(b'OggS')
    assert b'OpusHead' in output.read_bytes()[:100]
    assert 2 <= duration <= 3
    assert 0 < len(waveform) <= 50


def test_voice_send_sets_telegram_voice_attribute(monkeypatch,tmp_path):
    from noxis_core import server
    from tgexport_core import entity_resolver
    import noxis_voice
    calls=[]
    class Client:
        async def send_file(self,*args,**kwargs): calls.append(kwargs);return SimpleNamespace(id=7)
        async def disconnect(self): pass
    async def client(*a): return Client()
    async def entity(*a,**kw): return 'peer'
    monkeypatch.setattr(server.legacy,'_telegram_client',client)
    monkeypatch.setattr(entity_resolver,'resolve_entity',entity)
    monkeypatch.setattr(server,'load_config',lambda:SimpleNamespace())
    monkeypatch.setattr(server,'get_paths',lambda:SimpleNamespace(data_root=tmp_path))
    monkeypatch.setattr(server,'_path_from_token',lambda token:tmp_path/'source.m4a')
    def prepare(source,dest): dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b'OggS');return dest,2,b'wave'
    monkeypatch.setattr(noxis_voice,'prepare_voice',prepare)
    result=asyncio.run(server._send_messenger_files_async('main','@target','',False,[{'token':'test','voice':True}]))
    assert result['ids']==[7]
    assert calls[0]['voice_note'] is True
    assert calls[0]['force_document'] is False
    assert calls[0]['mime_type']=='audio/ogg'
    assert calls[0]['attributes'][0].voice is True
    assert calls[0]['attributes'][0].waveform==b'wave'


def test_encrypted_voice_does_not_silently_send_a_document():
    from noxis_core.server import _send_messenger_files_async
    with pytest.raises(ValueError,match='Шифр'):
        asyncio.run(_send_messenger_files_async('main','@target','',True,[{'voice':True}]))
