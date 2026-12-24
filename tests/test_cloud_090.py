from __future__ import annotations
import asyncio,hashlib,json,os,time
from pathlib import Path
from types import SimpleNamespace
import pytest
import noxis_cloud as client
import noxis_cloud_crypto as crypto
import server_linux.noxis_cloud_server as cloud
from server_linux.noxis_bridge_server import Store,BridgeService,Config
from noxis_bridge_crypto import BridgeIdentity,public_from_private
from noxis_transport_types import RouteContext

def test_key_envelope_context_and_wrong_key():
    original={'key':'secret random file key','name':'личный файл.txt'}
    wrapped=crypto.seal('personal secret',original,'file|1')
    assert 'личный' not in json.dumps(wrapped) and 'secret random' not in json.dumps(wrapped)
    assert crypto.open_envelope('personal secret',wrapped,'file|1')==original
    for key,context in [('wrong','file|1'),('personal secret','file|2')]:
        with pytest.raises(ValueError):crypto.open_envelope(key,wrapped,context)
    wrapped['c']=wrapped['c'][:-2]+'aa'
    with pytest.raises(ValueError):crypto.open_envelope('personal secret',wrapped,'file|1')

def test_links_password_and_strict_parsing():
    secret={'key':crypto.b64(os.urandom(32))};token=crypto.b64(os.urandom(32));sid='ab'*16
    link=crypto.make_link('@noxis_test_bot',sid,token,{'wrapped':crypto.seal('link password',secret,'NOXIS Cloud share')})
    bot,actual,body=crypto.parse_link(link)
    assert (bot,actual)==('noxis_test_bot',sid)
    assert crypto.open_envelope('link password',body['wrapped'],'NOXIS Cloud share')==secret
    with pytest.raises(ValueError):crypto.open_envelope('wrong',body['wrapped'],'NOXIS Cloud share')
    for invalid in ['https://example.com/','noxis://cloud/../abc#bad',link.replace('noxis://','file://'),link+'!']:
        with pytest.raises(ValueError):crypto.parse_link(invalid)

def test_cloud_refuses_a_human_telegram_recipient(monkeypatch):
    closed=[]
    class Fake:
        async def get_entity(self,name):return SimpleNamespace(bot=False)
        async def disconnect(self):closed.append(True)
    async def connect(name):return Fake(),'test'
    monkeypatch.setattr(client.bridge,'_telegram_client',connect)
    monkeypatch.setattr(client.bridge,'settings',lambda:{'bot_username':'some_person','session':'test'})
    with pytest.raises(ValueError,match='не является ботом'):asyncio.run(client.Session().__aenter__())
    assert closed

def test_fast_random_key_envelope_and_nonce_uniqueness():
    key=crypto.b64(os.urandom(32));rows=[crypto.seal_key(key,{'n':n},'metadata|'+str(n)) for n in range(200)]
    assert len({r['n'] for r in rows})==200
    for n,row in enumerate(rows):assert crypto.open_envelope(key,row,'metadata|'+str(n))=={'n':n}
    with pytest.raises(ValueError):crypto.open_envelope(key,rows[0],'metadata|wrong')

def test_portable_transfer_preserves_cloud_keys_without_large_transfer_cache(tmp_path,monkeypatch):
    import noxis_data_transfer as transfer
    source=tmp_path/'source';source.mkdir();keys=source/'noxis_cloud';keys.mkdir()
    monkeypatch.setattr(client,'root',lambda:keys)
    client.prepare_key_change('old personal key','new personal key')
    vault=crypto.seal('new personal key',{'master':crypto.b64(os.urandom(32))},'vault')
    vault_name='vault-'+('ab'*16)+'.json';(keys/vault_name).write_text(json.dumps(vault),'utf-8')
    cache=keys/'transfers/test';cache.mkdir(parents=True);(cache/'payload.noxisc').write_bytes(os.urandom(2*1024*1024))
    (cache/'state.json').write_text('{"cache":true}','utf-8')
    (source/'config.yaml').write_text('encryption_key: new personal key\n','utf-8')
    result=transfer.create_archive(source,output_dir=tmp_path/'exports')
    assert result['source_bytes']<20000 and result['archive_bytes']<20000
    dest=tmp_path/'restored';dest.mkdir();transfer.stage_restore(Path(result['path']),result['pin'],dest);transfer.apply_pending_restore(dest)
    assert not (dest/'noxis_cloud/transfers').exists()
    assert json.loads((dest/'noxis_cloud'/vault_name).read_text('utf-8'))==vault
    monkeypatch.setattr(client,'root',lambda:dest/'noxis_cloud')
    assert client.previous_keys('new personal key')==['old personal key']

def test_messenger_does_not_consume_cloud_packets(monkeypatch):
    from noxis_bridge_protocol import encode_packet
    packets=[{'type':'cloud.result','request_id':'cloud_one'}, {'type':'error','request_id':'cloud_two'}, {'type':'ack','request_id':'message_three'}]
    class Fake:
        async def iter_messages(self,*args,**kw):
            for n,p in enumerate(packets,1):yield SimpleNamespace(id=n,message=encode_packet(p),media=None)
    rows,_,cleanup=asyncio.run(client.bridge._collect_packets(Fake(),'bot'))
    assert [p['request_id'] for _,p,_ in rows]==['message_three'] and cleanup==[3]
    allrows,_,_=asyncio.run(client.bridge._collect_packets(Fake(),'bot',include_cloud=True))
    assert len(allrows)==3

def test_cloud_document_uses_user_session_id_not_bot_api_id(monkeypatch):
    removed=[]
    async def packets(*args,**kw):
        return [(101,{'type':'cloud.part','request_id':'cloud_one'},SimpleNamespace(media=True)),(102,{'type':'cloud.result','request_id':'cloud_one','message_id':7},SimpleNamespace(media=None))],102,[102]
    async def delete(tg,bot,ids):removed.extend(ids)
    monkeypatch.setattr(client.bridge,'_collect_packets',packets)
    monkeypatch.setattr(client.bridge,'_delete_messages',delete)
    ready=asyncio.run(client.wait_cloud(None,'bot','cloud_one',100,{'cloud.result','error'},media=True))
    assert ready['message_id']==7 and ready['telegram_message_id']==101
    assert removed==[100,102] and 101 not in removed

def test_server_errors_redact_bot_url_and_stop_competing_poll(service):
    import requests
    from server_linux.noxis_bridge_server import TelegramApiError
    s,_,_=service
    class Response:
        status_code=409
        def json(self):return {'ok':False,'error_code':409}
        def raise_for_status(self):raise requests.HTTPError('https://api.telegram.org/botSECRET/getUpdates')
    s.bot.session.post=lambda *a,**kw:Response()
    with pytest.raises(TelegramApiError) as error:s.bot.call('getUpdates')
    assert error.value.code==409 and 'SECRET' not in str(error.value)
    s.bot.get_updates=lambda *a,**kw:(_ for _ in ()).throw(TelegramApiError(409,'getUpdates'))
    s._bot_loop();assert s.bot_state=='conflict'

@pytest.fixture
def service(tmp_path,monkeypatch):
    cfg=Config(path=tmp_path/'config.json',bot_token='123456789:'+'a'*35,data_dir=tmp_path,telegram_api_base='https://api.telegram.org')
    s=BridgeService(cfg);s.bot_info={'username':'noxis_test_bot','id':123456789}
    private=os.urandom(32);public=public_from_private(private)
    identity=BridgeIdentity(local_uid='test',device_id='cloud-device-12345678',display_name='Test',private_key_b64=crypto.b64(private),public_key_b64=crypto.b64(public),created_at=1)
    result=s.accounts.create_route_account(password='correct horse battery staple',device_id=identity.device_id,public_key_b64=identity.public_key_b64,platform='test',client_version='0.9.0',route_transport='telegram',route_peer_id='101',display_name='Test')
    identity=BridgeIdentity(**{**identity.__dict__,'server_user_id':result['user_id'],'device_token':result['device_token']})
    s.store.setting_set('cloud_storage_chat_id','-1001234567890')
    monkeypatch.setattr(client.bridge,'load_identity',lambda:identity)
    monkeypatch.setattr(client,'root',lambda:tmp_path/'client')
    (tmp_path/'client').mkdir()
    monkeypatch.setattr(client,'current_key',lambda:'personal-original-key')
    return s,identity,RouteContext('telegram','101',external_user_id='101')

def rpc(s,i,r,action,**p):return s.cloud.dispatch(s,r,i.server_user_id,{'type':'cloud.'+action,**p})

def test_share_download_hides_auth_but_share_revocation_authenticates(service,monkeypatch):
    s,identity,route=service;sent=[]
    async def send(tg,bot,packet):sent.append(packet);return 100
    async def wait(*args,**kwargs):return {'type':'cloud.result'}
    monkeypatch.setattr(client.bridge,'_send_packet',send);monkeypatch.setattr(client,'wait_cloud',wait)
    session=client.Session('noxis_test_bot');session.client=object();session.bot='bot'
    for action,values,expected in [('revoke',{'share':'ab'*16},True),('resolve',{'share':'ab'*16,'token':'token'},False),('part',{'share':'ab'*16,'token':'token'},False),('info',{},True)]:
        asyncio.run(session.rpc(action,**values));assert ('auth' in sent[-1]) is expected
        if expected:assert sent[-1]['auth']==identity.auth_packet()

def test_one_gb_parts_acl_resume_and_incomplete_commit(service):
    s,i,r=service;fid='01'*16;size=cloud.PART_BYTES+1
    assert cloud.PART_BYTES==1_000_000_000
    args=dict(id=fid,size=size,parts=2,sha256='ab'*32,metadata={'encrypted':True})
    assert rpc(s,i,r,'begin',**args)['uploaded']==[]
    with pytest.raises(ValueError):rpc(s,i,r,'commit',id=fid)
    other=SimpleNamespace(server_user_id='another-user')
    for action in ['resolve','commit','delete','share']:
        with pytest.raises(PermissionError):rpc(s,other,r,action,id=fid)
    calls=[];acks=[]
    s.bot.call=lambda method,data:(calls.append((method,data)) or {'message_id':len(calls)})
    s._send_route=lambda route,p:acks.append(p)
    s._error_route=lambda route,rid,code,msg:acks.append({'error':msg})
    for index,n in [(0,cloud.PART_BYTES),(0,cloud.PART_BYTES),(1,1)]:
        msg={'chat':{'type':'private'},'message_id':20+index,'document':{'file_size':n}}
        s.cloud.ingest(s,r,msg,{'id':fid,'index':index,'sha256':'cd'*32,'request_id':str(index)})
        assert not acks[-1].get('error'),acks[-1]
    assert len(calls)==2 and all(method=='copyMessage' for method,_ in calls)
    assert rpc(s,i,r,'begin',**args)['uploaded']==[0,1]
    assert rpc(s,i,r,'commit',id=fid)['id']==fid
    shared=rpc(s,i,r,'share',id=fid,ttl=86400)
    public={'share':shared['share'],'token':shared['token']}
    assert rpc(s,other,r,'resolve',**public)['file']['id']==fid
    with pytest.raises(PermissionError):rpc(s,other,r,'resolve',share=shared['share'],token='wrong')
    rpc(s,i,r,'revoke',share=shared['share'])
    with pytest.raises(PermissionError):rpc(s,other,r,'resolve',**public)
    fresh=rpc(s,i,r,'share',id=fid,ttl=86400)
    s.accounts.delete_account(i.server_user_id)
    with pytest.raises(PermissionError):rpc(s,other,r,'resolve',share=fresh['share'],token=fresh['token'])

def test_key_rotation_and_recovery_across_devices(service,monkeypatch):
    s,i,r=service
    class FakeSession:
        bot_name='noxis_test_bot'
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        async def rpc(self,action,**p):return rpc(s,i,r,action,**p)
    session=FakeSession();original,code=asyncio.run(client.vault(session))
    assert code and 'master' in original
    client.prepare_key_change('personal-original-key','new-key')
    assert client.previous_keys('personal-original-key')==[]
    assert client.previous_keys('new-key')==['personal-original-key']
    monkeypatch.setattr(client,'current_key',lambda:'new-key')
    rotated,_=asyncio.run(client.vault(session));assert rotated==original
    wrapped=rpc(s,i,r,'vault.get')['vault']
    assert crypto.open_envelope('new-key',json.loads(wrapped['wrapped']),'NOXIS Cloud vault|'+i.server_user_id)==original
    monkeypatch.setattr(client,'previous_keys',lambda key:[])
    monkeypatch.setattr(client,'current_key',lambda:'forgot-everything')
    with pytest.raises(ValueError):asyncio.run(client.vault(session))
    recovered,_=asyncio.run(client.vault(session,recovery=code));assert recovered==original
    monkeypatch.setattr(client,'Session',FakeSession)
    def corrupt_history(key):raise ValueError('unreadable old history')
    monkeypatch.setattr(client,'previous_keys',corrupt_history)
    assert asyncio.run(client.listing(recovery=code))['ok']
    with pytest.raises(ValueError):client.prepare_key_change('forgot-everything','')

def test_real_client_multipart_encryption_download_share(service,tmp_path,monkeypatch):
    s,identity,route=service;monkeypatch.setattr(client,'PART_BYTES',1024*1024);monkeypatch.setattr(cloud,'PART_BYTES',1024*1024)
    monkeypatch.setattr(client.bridge,'settings',lambda:{'bot_username':'noxis_test_bot','session':'test'})
    source=tmp_path/'original.bin';content=os.urandom(2*1024*1024+111);source.write_bytes(content)
    messages={};acks={};nextid=[100];uploads=[0];fail_commit=[True]
    def sendroute(route,packet):acks[packet['request_id']]=packet
    s._send_route=sendroute
    def errorroute(route,rid,code,msg):raise AssertionError(msg)
    s._error_route=errorroute
    def botcall(method,data):
        if method=='copyMessage':
            nextid[0]+=1;src=messages[(str(data['from_chat_id']),data['message_id'])];messages[(str(data['chat_id']),nextid[0])]=src
            return {'message_id':nextid[0]}
        if method=='deleteMessage':return True
        raise AssertionError(method)
    s.bot.call=botcall
    class FakeClient:
        async def send_file(self,bot,file,caption,force_document,progress_callback):
            uploads[0]+=1
            from noxis_bridge_protocol import decode_packet
            nextid[0]+=1;mid=nextid[0];data=Path(file).read_bytes();messages[('101',mid)]=data
            progress_callback(len(data),len(data))
            s.cloud.ingest(s,route,{'chat':{'type':'private'},'message_id':mid,'document':{'file_size':len(data)}},decode_packet(caption))
            return SimpleNamespace(id=mid)
        async def get_messages(self,bot,ids):return SimpleNamespace(id=ids,media=messages[('101',ids)])
        async def download_media(self,message,file,progress_callback):
            Path(file).write_bytes(message.media);progress_callback(len(message.media),len(message.media));return file
    class FakeSession:
        def __init__(self,bot=''):self.bot_name=bot or 'noxis_test_bot';self.client=FakeClient();self.bot='bot'
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        async def rpc(self,action,**p):
            p['request_id']='rid-'+str(time.time_ns())
            if action=='commit' and fail_commit[0]:
                fail_commit[0]=False;raise RuntimeError('simulated network disconnect')
            result=rpc(s,identity,route,action,**p)
            if action=='part':result['telegram_message_id']=result['message_id']
            return result
    async def wait(tg,bot,rid,floor,types,**kw):return acks[rid]
    monkeypatch.setattr(client,'Session',FakeSession);monkeypatch.setattr(client,'wait_cloud',wait)
    from tgexport_core import paths as pathmodule
    monkeypatch.setattr(pathmodule,'get_paths',lambda:SimpleNamespace(downloads_dir=tmp_path/'downloads'))
    import noxis_core.server as server
    monkeypatch.setattr(server,'_path_token',lambda p:str(p))
    job={'state':'running'}
    with pytest.raises(RuntimeError,match='simulated network'):asyncio.run(client.upload(job,[source]))
    assert uploads[0]==3
    uploaded=asyncio.run(client.upload(job,[source]));fid=uploaded['id']
    assert uploads[0]==3,'Retry must reuse all already uploaded parts'
    result=rpc(s,identity,route,'resolve',id=fid)
    assert result['file']['parts']==3
    assert content[:100] not in b''.join(messages.values())
    downloaded=asyncio.run(client.download(job,fid=fid));assert (Path(downloaded['path'])/'original.bin').read_bytes()==content
    assert downloaded['token']==str(Path(downloaded['path'])/'original.bin'),'Single file must be saved directly, without an extra ZIP'
    link=asyncio.run(client.share_file(fid,'share-password',86400))['link']
    shared=asyncio.run(client.download(job,link=link,password='share-password'));assert (Path(shared['path'])/'original.bin').read_bytes()==content
    with pytest.raises(ValueError):asyncio.run(client.download(job,link=link,password='wrong'))
    assert not list((tmp_path/'client/downloads').glob('*/payload.noxisc'))
    reselected=tmp_path/'different-upload-slot/original.bin';reselected.parent.mkdir();reselected.write_bytes(content)
    assert asyncio.run(client.upload(job,[reselected]))['id']==fid
    assert uploads[0]==3,'Reselecting identical bytes after restart must not duplicate the file'
    second=tmp_path/'another.bin';second.write_bytes(b'second file')
    batch=asyncio.run(client.upload(job,[reselected,second]));assert len(batch['ids'])==2 and batch['ids'][0]==fid
