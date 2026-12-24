import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
import noxis_container as nx
import noxis_integration as integration

KEY='ac'*32

def test_parallel_chunks_overlap_and_roundtrip_without_nonce_reuse(tmp_path,monkeypatch):
    source=tmp_path/'data.bin';source.write_bytes(os.urandom(nx.CHUNK*7+137))
    pool=ThreadPoolExecutor(max_workers=4);monkeypatch.setattr(nx.parallel,'executor',lambda:pool);monkeypatch.setattr(nx.parallel,'pipeline_window',lambda:8)
    original=nx._encode_chunk;lock=threading.Lock();active=0;peak=0;nonces=set();threads=set()
    def observed(key,prefix,aad,entry_id,index,block,level):
        nonlocal active,peak
        with lock:
            active+=1;peak=max(peak,active);threads.add(threading.get_ident());nonce=(key,prefix,index)
            assert nonce not in nonces;nonces.add(nonce)
        try:time.sleep(.01);return original(key,prefix,aad,entry_id,index,block,level)
        finally:
            with lock:active-=1
    monkeypatch.setattr(nx,'_encode_chunk',observed)
    try:
        target=tmp_path/'parallel.noxis';nx.create([source],target,KEY,compression='fast');nx.verify(target,KEY);nx.extract(target,tmp_path/'out',KEY)
        assert (tmp_path/'out/data.bin').read_bytes()==source.read_bytes()
        assert peak>1 and len(threads)>1 and len(nonces)==8
    finally:pool.shutdown(wait=True)

def test_failed_parallel_worker_preserves_archive_atomically(tmp_path,monkeypatch):
    original=tmp_path/'original.txt';original.write_bytes(b'keep original')
    archive=tmp_path/'safe.noxis';nx.create([original],archive,KEY);before=archive.read_bytes()
    addition=tmp_path/'large.bin';addition.write_bytes(b'new'*(nx.CHUNK*2))
    encode=nx._encode_chunk
    def fail(*args):
        if args[4]==2:raise OSError('Worker failed')
        return encode(*args)
    monkeypatch.setattr(nx,'_encode_chunk',fail)
    with pytest.raises(OSError,match='Worker failed'):nx.edit(archive,KEY,add=[(addition,'large.bin')])
    assert archive.read_bytes()==before and not list(tmp_path.glob('.noxis-edit-*.tmp'))

def test_more_than_100000_entries_and_index_over_32_mib(tmp_path,monkeypatch):
    folder=tmp_path/'virtual';folder.mkdir()
    components=['prefix'+str(i)+'_'+'x'*62 for i in range(5)];parents=['/'.join(components[:i]) for i in range(1,6)]
    directories=parents+[parents[-1]+'/folder_'+str(i) for i in range(100001)]
    monkeypatch.setattr(nx,'inventory',lambda paths,progress=None:([],directories))
    monkeypatch.setattr(nx.parallel,'index_budget',lambda:256*1024*1024)
    target=tmp_path/'large_index.noxisc';nx.create([folder],target,KEY)
    assert target.stat().st_size>32*1024*1024
    assert len(nx.public_index(target,KEY)['directories'])==100006

def test_import_and_native_tickets_accept_more_than_100_files(tmp_path,monkeypatch):
    data=tmp_path/'app';data.mkdir();monkeypatch.setattr(integration,'root',lambda:data)
    paths=[]
    for i in range(151):
        path=tmp_path/f'item_{i}.txt';path.write_bytes(str(i).encode());paths.append(path)
    ticket=integration.enqueue(paths,can_delete=True)
    assert len(integration.public_ticket(ticket)['items'])==151
    imported=integration.imported_files([{'token':str(i),'name':path.name} for i,path in enumerate(paths)],lambda token:paths[int(token)])
    sources=[Path(path) for path in integration.ticket(imported)['paths']]
    archive=tmp_path/'many.noxisc';nx.create(sources,archive,KEY)
    assert len(nx.public_index(archive,KEY)['entries'])==151

def test_native_import_progress_has_no_paths_and_cannot_start_early(tmp_path,monkeypatch):
    data=tmp_path/'app';data.mkdir();monkeypatch.setattr(integration,'root',lambda:data)
    identifier='a'*32
    integration._write_json(integration.inbox()/(identifier+'.json'),{'id':identifier,'action':'import','paths':[],'can_delete':False,'created':time.time(),'seen':False,'quick':True,'progress':{'phase':'import','bytes':75,'total_bytes':100,'completed_files':1,'total_files':2}})
    ticket=integration.public_ticket(identifier)
    assert ticket['progress']['bytes']==75 and ticket['items']==[] and 'paths' not in ticket
    with pytest.raises(ValueError,match='импорта'):integration.start_job('encrypt',{'ticket':identifier,'custom_key':True,'key':KEY})
