from __future__ import annotations
import asyncio,json,sqlite3,threading,time
from dataclasses import replace
from pathlib import Path
import pytest
import noxis_data_transfer as transfer
import noxis_bridge_crypto as crypto
import noxis_bridge_client as bridge
from noxis_auth_crypto import load_or_create_server_key,open_credentials,seal_session_for_device
from server_linux.noxis_bridge_server import Store
from server_linux.noxis_identity_v2 import AccountManager


def test_sqlite_snapshot_keeps_one_generation_during_live_writes(tmp_path):
    path=tmp_path/'data #1.sqlite';source=sqlite3.connect(path)
    source.execute('PRAGMA journal_mode=WAL');source.execute('CREATE TABLE payload(b BLOB)')
    source.execute('INSERT INTO payload VALUES(zeroblob(8388608))')
    source.execute('CREATE TABLE counter(value)');source.execute('INSERT INTO counter VALUES(0)');source.commit()
    events=[]
    def changed(status,remaining,total):
        events.append(remaining)
        source.execute('UPDATE counter SET value=value+1');source.commit()
        if len(events)>20:raise AssertionError('Snapshot restarted on a live commit')
    target=tmp_path/'snapshot.sqlite'
    transfer._sqlite_snapshot(path,target,changed)
    with sqlite3.connect(target) as copy:
        assert copy.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert copy.execute('SELECT value FROM counter').fetchone()[0]==0
    assert events[-1]==0 and events==sorted(events,reverse=True)
    assert source.execute('SELECT value FROM counter').fetchone()[0]>1
    source.close()


def test_snapshot_progress_moves_and_cancellation_cleans_staging(tmp_path):
    root=tmp_path/'root';root.mkdir()
    with sqlite3.connect(root/'data.db') as con:
        con.execute('CREATE TABLE data(b)');con.execute('INSERT INTO data VALUES(zeroblob(8388608))')
    events=[];result=transfer.create_archive(root,progress_cb=events.append)
    assert result['files']==1 and events[-1]['percent']==100
    assert any(e['stage']=='snapshot' for e in events)
    cancelled=False
    def update(event):
        nonlocal cancelled
        if event['stage']=='snapshot':cancelled=True
    with pytest.raises(transfer.TransferError,match='отменена'):
        transfer.create_archive(root,progress_cb=update,cancel_cb=lambda:cancelled)
    assert not list((root/'transfer_out').glob('*.tmp'))
    assert not list((root/'transfer_out').glob('noxis_snap_*'))


def test_restore_renews_device_sessions_preserving_all_e2ee_keys(tmp_path,monkeypatch):
    source=tmp_path/'source';source.mkdir();monkeypatch.setattr(crypto,'_data_root',lambda:source/'noxis_messenger')
    (source/'noxis_messenger').mkdir()
    identity=replace(crypto.create_identity('Fixture'),server_user_id='NX-OWNER',device_token='portable-token',telegram_account_id='12345')
    crypto.save_identity(identity);crypto.stash_identity_profile(identity);crypto.stash_noxis_identity_profile(identity)
    result=transfer.create_archive(source)
    dest=tmp_path/'dest';dest.mkdir();transfer.stage_restore(Path(result['path']),result['pin'],dest);transfer.apply_pending_restore(dest)
    rows=[json.loads(p.read_text('utf-8')) for p in (dest/'noxis_messenger').rglob('identity*.json')]
    assert len(rows)==3 and len({row['device_id'] for row in rows})==1
    assert all(row['device_id']!=identity.device_id and row['device_token']=='' for row in rows)
    assert all(row['private_key_b64']==identity.private_key_b64 and row['public_key_b64']==identity.public_key_b64 and row['server_user_id']==identity.server_user_id for row in rows)
    assert json.loads((source/'noxis_messenger/identity.json').read_text())['device_token']=='portable-token'


@pytest.fixture
def local_identity(tmp_path,monkeypatch):
    local=tmp_path/'local';local.mkdir();monkeypatch.setattr(crypto,'_data_root',lambda:local)
    identity=replace(crypto.create_identity('Owner'),server_user_id='NX-TEST',device_token='stale-device-token',telegram_account_id='123')
    crypto.save_identity(identity);crypto.stash_identity_profile(identity);crypto.stash_noxis_identity_profile(identity)
    monkeypatch.setattr(bridge,'settings',lambda:{'display_name':'Owner','session':'chosen'})
    monkeypatch.setattr(bridge,'_init_db',lambda:None)
    monkeypatch.setattr(bridge,'public_status',lambda **kw:{'registered':bool(crypto.load_identity().device_token)})
    return identity


def test_reauthorization_uses_route_and_password_without_stale_device_auth(tmp_path,monkeypatch,local_identity):
    db=tmp_path/'server.db';Store(db);accounts=AccountManager(db)
    first=accounts.create_route_account(password='Correct-Password-123',display_name='Owner',device_id=local_identity.device_id,
        public_key_b64=local_identity.public_key_b64,platform='windows',client_version='test',route_transport='telegram',route_peer_id='70001')
    current=replace(local_identity,server_user_id=first['user_id']);crypto.save_identity(current)
    pair=load_or_create_server_key(tmp_path/'server-key.json');seen=[];saved=[]
    monkeypatch.setattr(bridge,'save_settings',lambda values:saved.append(values))
    async def rpc(packet,expected,**kw):
        assert kw['session_name']=='chosen'
        assert 'auth' not in packet
        seen.append(packet['type'])
        if packet['type']=='account.route.lookup':return {'type':'account.route.info','linked':True,'account':accounts.route_account('telegram','70001')}
        if packet['type']=='auth.bootstrap':return {'type':'auth.bootstrap','key':{'public_key_b64':pair.public_key_b64}}
        credentials=open_credentials(pair,packet['sealed'])
        assert credentials['password']=='Correct-Password-123'
        fresh=accounts.login_route_account(password=credentials['password'],device_id=packet['device_id'],public_key_b64=packet['public_key_b64'],
            platform='android',client_version='test',route_transport='telegram',route_peer_id='70001')
        return {'type':'account.session','account':accounts.account_public(fresh['user_id']), 'session_box':seal_session_for_device(packet['public_key_b64'],fresh)}
    monkeypatch.setattr(bridge,'_rpc_exchange',rpc)
    result=asyncio.run(bridge.noxis_route_account_reauthorize('Correct-Password-123',session_name='chosen'))
    updated=crypto.load_identity()
    assert result['ok'] and updated.device_id!=current.device_id and updated.private_key_b64==current.private_key_b64
    assert accounts.authenticate(updated.auth_packet())['user_id']==first['user_id']
    assert accounts.authenticate({**current.auth_packet(),'device_token':first['device_token']})['user_id']==first['user_id']
    assert saved[-1]['session']=='chosen'
    assert seen==['account.route.lookup','auth.bootstrap','account.route.login']
    with pytest.raises(ValueError,match='Telegram-сессию'):
        asyncio.run(bridge.noxis_route_account_reauthorize('password',session_name=''))


def test_failed_reauthorization_preserves_current_device_session(tmp_path,monkeypatch,local_identity):
    pair=load_or_create_server_key(tmp_path/'key.json')
    async def rpc(packet,*args,**kw):
        if packet['type']=='account.route.lookup':return {'linked':True,'account':{'user_id':local_identity.server_user_id}}
        if packet['type']=='auth.bootstrap':return {'key':{'public_key_b64':pair.public_key_b64}}
        return {'type':'error','message':'invalid NOXIS password'}
    monkeypatch.setattr(bridge,'_rpc_exchange',rpc)
    with pytest.raises(RuntimeError,match='invalid NOXIS password'):
        asyncio.run(bridge.noxis_route_account_reauthorize('wrong',session_name='chosen'))
    assert crypto.load_identity()==local_identity


def test_logout_is_local_first_and_late_revoke_cannot_touch_new_session(monkeypatch,local_identity):
    entered=threading.Event();release=threading.Event();finished=threading.Event();seen=[]
    async def rpc(packet,*args,**kw):
        seen.append(packet['auth']);entered.set()
        await asyncio.to_thread(release.wait,3)
        finished.set();return {'type':'account.logged_out'}
    monkeypatch.setattr(bridge,'_rpc_exchange',rpc)
    start=time.monotonic();result=asyncio.run(bridge.noxis_account_logout('chosen'))
    assert time.monotonic()-start<1.5 and result['logged_out'] and not result['server_revoked']
    assert entered.wait(1)
    cleared=crypto.load_identity();assert not cleared.device_token and cleared.device_id!=local_identity.device_id
    for folder in ('account_identities','noxis_account_identities'):
        assert all(json.loads(p.read_text())['device_token']=='' for p in (crypto._data_root()/folder).glob('*.json'))
    logged_in=replace(cleared,device_token='new-login-token');crypto.save_identity(logged_in)
    release.set();assert finished.wait(2)
    for _ in range(50):
        if bridge.logout_job_status(result['revocation_job'])['state']!='pending':break
        time.sleep(.02)
    assert bridge.logout_job_status(result['revocation_job'])['server_revoked']
    assert crypto.load_identity()==logged_in and seen[0]==local_identity.auth_packet()


def test_offline_logout_stays_logged_out_and_reports_unconfirmed(monkeypatch,local_identity):
    async def offline(*args,**kw):raise TimeoutError('server offline')
    monkeypatch.setattr(bridge,'_rpc_exchange',offline)
    result=asyncio.run(bridge.noxis_account_logout('chosen'))
    for _ in range(50):
        job=bridge.logout_job_status(result['revocation_job'])
        if job['state']!='pending':break
        time.sleep(.02)
    assert job['state']=='unconfirmed' and not job['server_revoked'] and not crypto.load_identity().device_token


def test_logout_invalidates_inflight_login_commit(tmp_path,monkeypatch,local_identity):
    pair=load_or_create_server_key(tmp_path/'key.json');entered=threading.Event();release=threading.Event();errors=[]
    monkeypatch.setattr(bridge,'save_settings',lambda values:None)
    async def rpc(packet,*args,**kw):
        kind=packet['type']
        if kind=='account.route.lookup':return {'linked':True,'account':{'user_id':local_identity.server_user_id}}
        if kind=='auth.bootstrap':return {'key':{'public_key_b64':pair.public_key_b64}}
        if kind=='account.logout':return {'type':'account.logged_out'}
        entered.set();await asyncio.to_thread(release.wait,3)
        return {'type':'account.session','session_box':seal_session_for_device(packet['public_key_b64'],
            {'user_id':local_identity.server_user_id,'device_id':packet['device_id'],'device_token':'late-token'})}
    monkeypatch.setattr(bridge,'_rpc_exchange',rpc)
    def login():
        try:asyncio.run(bridge.noxis_route_account_reauthorize('password',session_name='chosen'))
        except RuntimeError as error:errors.append(str(error))
    thread=threading.Thread(target=login);thread.start();assert entered.wait(2)
    asyncio.run(bridge.noxis_account_logout('chosen'));release.set();thread.join(3)
    assert errors and 'Вход отменён' in errors[0] and not crypto.load_identity().device_token


@pytest.mark.parametrize('mismatch',['user_id','device_id'])
def test_reauthorization_rejects_session_for_another_account_or_device(tmp_path,monkeypatch,local_identity,mismatch):
    pair=load_or_create_server_key(tmp_path/'key.json')
    async def rpc(packet,*args,**kw):
        if packet['type']=='account.route.lookup':return {'linked':True,'account':{'user_id':local_identity.server_user_id}}
        if packet['type']=='auth.bootstrap':return {'key':{'public_key_b64':pair.public_key_b64}}
        session={'user_id':local_identity.server_user_id,'device_id':packet['device_id'],'device_token':'token'}
        session[mismatch]='another-identity'
        return {'type':'account.session','session_box':seal_session_for_device(packet['public_key_b64'],session)}
    monkeypatch.setattr(bridge,'_rpc_exchange',rpc)
    with pytest.raises(RuntimeError,match='Сервер вернул'):
        asyncio.run(bridge.noxis_route_account_reauthorize('password',session_name='chosen'))
    assert crypto.load_identity()==local_identity
