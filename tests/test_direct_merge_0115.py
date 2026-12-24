"""Synthetic direct transfer and offline union, no phone or GUI required."""
from __future__ import annotations
import json
import shutil
import socket
import sqlite3
import struct
import sys
import threading
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import noxis_direct_merge as m


def make_graph(path, vertices):
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as con:
        con.execute('PRAGMA foreign_keys=ON')
        con.executescript('CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT UNIQUE, meta TEXT);'
                          'CREATE TABLE edges(id INTEGER PRIMARY KEY, source_id INTEGER REFERENCES nodes(id), label TEXT);')
        for name, text in vertices:
            cur = con.execute('INSERT INTO nodes(name,meta) VALUES(?,?)',(name,text))
            con.execute('INSERT INTO edges(source_id,label) VALUES(?,?)',(cur.lastrowid,'edge-'+name))


def test_sqlite_union_relocates_integer_foreign_keys(tmp_path):
    src, dst=tmp_path/'source.db',tmp_path/'dest.db'
    make_graph(src,[('telephone','android'),('common','from-android')])
    make_graph(dst,[('desktop','pc'),('common','from-pc')])
    counts=m._merge_sqlite(src,dst,path_mapper=lambda s:s)
    assert counts['inserted'] >= 2
    with sqlite3.connect(dst) as con:
        names=[r[0] for r in con.execute('SELECT name FROM nodes ORDER BY name')]
        assert names==['common','desktop','telephone']
        assert con.execute('PRAGMA foreign_key_check').fetchall()==[]
        links=con.execute('SELECT n.name,e.label FROM edges e JOIN nodes n ON n.id=e.source_id').fetchall()
        assert ('telephone','edge-telephone') in links


def test_path_security():
    for path in ('../escape', '/tmp/outside', r'a\\..\\x', 'CON', 'a/COM1', 'a/trailing.','c:/bad',''):
        with pytest.raises(m.MergeError):m._safe_rel(path)
    assert m._safe_rel('downloads/export.bin')==Path('downloads')/'export.bin'


def test_receiver_transport_recovery_and_offline_merge(tmp_path):
    phone=tmp_path/'phone';desktop=tmp_path/'pc'
    phone.mkdir();desktop.mkdir()
    (phone/'exports').mkdir();(desktop/'exports').mkdir()
    (phone/'exports'/'same.txt').write_text('a','utf-8')
    (desktop/'exports'/'same.txt').write_text('pc','utf-8')
    (phone/'exports'/'original.dat').write_bytes(b'x'*(2*1024*1024+1200))
    make_graph(phone/'data.db',[('android','from phone'),('common','android')])
    make_graph(desktop/'data.db',[('pc','on desktop'),('common','pc')])
    (phone/'config.yaml').write_text('local_pin: neveroverwrite\ntransfer_only: abc\n','utf-8')
    (desktop/'config.yaml').write_text('local_pin: pcPIN\n','utf-8')
    receiver=m._Receiver(desktop,'usb',0)
    try:
        port=receiver.server.server_address[1]
        peer=m._EncryptedPeer(receiver.pair_key)
        job={'id':'test','stage':'connecting','started':m.time.monotonic(),'last_activity':m.time.monotonic(), 'files_done':0,'files_total':0,'bytes_done':0,'bytes_total':0, 'error':''}
        m._sender_run(phone,'127.0.0.1',port,peer,job,threading.Event())
        assert job['stage']=='done',job['error']
        assert receiver.ready
        assert receiver.files_total == receiver.files_done
        assert sum(1 for f in (receiver.work/'objects').glob('*.bin')) >= 3
        report=m.apply_pending_merge(desktop)
        assert report['applied']
        assert (desktop/'exports'/'same.txt').read_text('utf-8')=='pc'
        assert list((desktop/'exports').glob('same (Android*).txt'))
        assert (desktop/'exports'/'original.dat').read_bytes()==(phone/'exports'/'original.dat').read_bytes()
        with sqlite3.connect(desktop/'data.db') as con:
            assert set(r[0] for r in con.execute('SELECT name FROM nodes'))=={'pc','common','android'}
            assert not con.execute('PRAGMA foreign_key_check').fetchall()
        assert 'pcPIN' in (desktop/'config.yaml').read_text('utf-8')
        assert 'transfer_only' in (desktop/'config.yaml').read_text('utf-8')
        # Processing the same completed job twice is idempotent.
        assert not m.apply_pending_merge(desktop)['applied']
    finally:
        receiver.stop()


def test_reject_wrong_peer_and_unverified_file(tmp_path):
    receiver=m._Receiver(tmp_path,'usb',0)
    try:
        port=receiver.server.server_address[1]
        with pytest.raises(m.MergeError):
            m._api_request('127.0.0.1',port,m._EncryptedPeer('ff'*32),'/v1/hello',b'{}')
        peer=m._EncryptedPeer(receiver.pair_key)
        m._api_request('127.0.0.1',port,peer,'/v1/begin',m._json({'source_roots':{'data':'/phone'},'files_total':1,'bytes_total':4}))
        record={'scope':'data','rel':'data.bin','size':4,'mtime_ns':1,'sha256':m.hashlib.sha256(b'abcd').hexdigest()}
        record['id']=m._file_id('data','data.bin',4,1)
        r=m._api_request('127.0.0.1',port,peer,'/v1/prepare',m._json(record))
        assert r['offset']==0
        payload=m._json({'id':record['id'],'offset':0})
        m._api_request('127.0.0.1',port,peer,'/v1/chunk',struct.pack('>I',len(payload))+payload+b'zzzz')
        with pytest.raises(m.MergeError,match='SHA-256'):
            m._api_request('127.0.0.1',port,peer,'/v1/file_end',m._json({'id':record['id']}))
        assert not (receiver.work/'ready.json').exists()
    finally:
        receiver.stop()
