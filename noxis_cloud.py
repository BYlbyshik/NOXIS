"""Encrypted, resumable Telegram-channel storage and share links."""
from __future__ import annotations
import asyncio
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import threading
import time
from pathlib import Path
import noxis_bridge_client as bridge
import noxis_container as container
from noxis_bridge_protocol import encode_packet, request_id
from noxis_cloud_crypto import PART_BYTES,b64,seal,seal_key,open_envelope,recovery_code,make_link,parse_link

_lock=threading.RLock()
_jobs={}
_slot=threading.BoundedSemaphore(1)

def root():
    from tgexport_core.paths import get_paths
    p=get_paths().data_root/'noxis_cloud';p.mkdir(parents=True,exist_ok=True);return p

def current_key():
    from tgexport_core.config import load_config
    c=load_config().raw or {}
    key=str(c.get('encryption_key') or c.get('zerotrace_message_key') or '').strip()
    if not key:raise ValueError('Сначала задайте личный ключ в настройках защиты.')
    return key

def atomic(path,value):
    temp=path.with_name(path.name+'.'+secrets.token_hex(8)+'.tmp')
    try:
        temp.write_text(json.dumps(value,ensure_ascii=False),encoding='utf-8')
        with contextlib.suppress(OSError):os.chmod(temp,0o600)
        os.replace(temp,path)
    finally:temp.unlink(missing_ok=True)

def previous_keys(key):
    p=root()/'key-history.json'
    if not p.exists():return []
    raw=json.loads(p.read_text('utf-8'))
    candidates=raw.get('envelopes',[]) if raw.get('v')==2 else [raw]
    for wrapped in candidates:
        try:return open_envelope(key,wrapped,'NOXIS Cloud key history')['keys']
        except ValueError:continue
    raise ValueError('История ключей Cloud не открывается. Используйте код восстановления.')

def prepare_key_change(old,new):
    """Keep old cloud keys encrypted under the replacement key, also offline."""
    if not old or old==new:return
    if not new:
        if any(root().glob('vault-*.json')):raise ValueError('У Cloud есть защищённые ключи. Вместо удаления задайте новый ключ.')
        return
    with _lock:
        previous=previous_keys(old)
        keys=list(dict.fromkeys([old,*previous]));keys=[k for k in keys if k!=new]
        # Both wrappers survive an interrupted config rename. The old wrapper
        # contains only the previous history, never the replacement key.
        atomic(root()/'key-history.json',{'v':2,'envelopes':[
            seal(new,{'keys':keys},'NOXIS Cloud key history'),
            seal(old,{'keys':previous},'NOXIS Cloud key history')]})

def account():
    identity=bridge.load_identity()
    if not identity or not identity.server_user_id or not identity.device_token:raise ValueError('Войдите в NOXIS Messenger для подключения Cloud.')
    return identity

def cache_key(identity,bot):
    return hashlib.sha256((bot.lstrip('@').lower()+'|'+identity.server_user_id).encode()).hexdigest()[:32]

class Session:
    def __init__(self,bot=''):
        self.bot_name=bot or bridge.settings()['bot_username'];self.client=None;self.bot=None
    async def __aenter__(self):
        if not self.bot_name:raise ValueError('Укажите Telegram-бот сервера в настройках подключения.')
        from noxis_telegram_rpc import cloud_live_client
        self.client=await cloud_live_client(bridge.settings()['session'])
        if self.client is None:
            self.client,_=await bridge._telegram_client(bridge.settings()['session'])
        try:
            self.bot=await bridge._bot_entity(self.client,self.bot_name)
            if not getattr(self.bot,'bot',False):raise ValueError('Указанный Telegram-аккаунт не является ботом сервера.')
        except BaseException:
            await self.client.disconnect();raise
        return self
    async def __aexit__(self,*args):
        await self.client.disconnect()
    async def rpc(self,action,**values):
        identity=bridge.load_identity()
        rid=request_id('cloud')
        packet={'type':'cloud.'+action,'request_id':rid,**values}
        public_share=action in {'resolve','part'} and values.get('share')
        if identity and not public_share:packet['auth']=identity.auth_packet()
        sent=await bridge._send_packet(self.client,self.bot,packet)
        reply=await wait_cloud(self.client,self.bot,rid,sent,{'cloud.result','error'},media=(action=='part'))
        if reply.get('type')=='error':raise RuntimeError(str(reply.get('message') or 'Ошибка Cloud.'))
        return reply

async def wait_cloud(client,bot,rid,floor,types,timeout=240,media=False):
    deadline=time.monotonic()+timeout
    media_id=None;response=None;response_id=None
    while time.monotonic()<deadline:
        packets,_,_=await bridge._collect_packets(client,bot,min_id=floor,limit=260,include_cloud=True)
        for mid,p,message in packets:
            if p.get('request_id')!=rid:continue
            if media and p.get('type')=='cloud.part' and getattr(message,'media',None) is not None:
                media_id=mid
            if p.get('type') in types:response=p;response_id=mid
        if response is not None and (not media or media_id is not None or response.get('type')=='error'):
            await bridge._delete_messages(client,bot,[floor,response_id])
            # Bot API message IDs and a user session's MTProto IDs are different.
            # The correlated document, rather than the bot's local ID, is authoritative.
            return {**response,'telegram_message_id':media_id} if media else response
        await asyncio.sleep(.65)
    raise TimeoutError('Сервер Cloud не ответил. Проверьте его подключение и повторите операцию.')

async def vault(session,recovery='',previous=''):
    identity=account();key=current_key();context='NOXIS Cloud vault|'+identity.server_user_id
    record=(await session.rpc('vault.get')).get('vault')
    local=root()/('vault-'+cache_key(identity,session.bot_name)+'.json')
    if record:
        try:history=previous_keys(key)
        except ValueError:history=[]
        secrets_to_try=[key,*history]
        if previous:secrets_to_try.append(previous)
        value=None;used_key=None
        for candidate in secrets_to_try:
            try:value=open_envelope(candidate,json.loads(record['wrapped']),context);used_key=candidate;break
            except ValueError:continue
        if value is None and recovery:
            value=open_envelope(recovery.strip().upper(),json.loads(record['recovery']),context)
        if value is None:raise ValueError('Личный ключ изменился. Введите предыдущий ключ или код восстановления Cloud.')
        wrapped=seal(key,value,context)
        # A revision guard prevents concurrent devices from overwriting a rotation.
        if used_key!=key:
            await session.rpc('vault.put',wrapped=wrapped,recovery=json.loads(record['recovery']),revision=record['revision'])
        atomic(local,wrapped)
        return value,''
    master=b64(secrets.token_bytes(32));code=recovery_code();value={'master':master}
    wrapped=seal(key,value,context);backup=seal(code,value,context)
    await session.rpc('vault.put',wrapped=wrapped,recovery=backup,revision=0)
    atomic(local,wrapped)
    # Persist the unacknowledged code encrypted, so a closed window cannot lose it.
    atomic(local.with_suffix('.recovery.json'),seal(key,{'code':code},context))
    return value,code

async def listing(recovery='',previous=''):
    async with Session() as s:
        info=await s.rpc('info');v,code=await vault(s,recovery,previous)
        files=[];after=''
        while True:
            page=await s.rpc('list',after=after)
            for f in page.get('files',[]):
                if f['state']=='deleted':continue
                try:meta=open_envelope(v['master'],json.loads(f['metadata']),'NOXIS Cloud file|'+f['id'])
                except ValueError:meta={'name':'Заголовок не удалось расшифровать','locked':True}
                meta.pop('key',None)
                files.append({**meta,'id':f['id'],'state':f['state'],'created':f['created'],'encrypted_size':f['size']})
            after=page.get('next') or ''
            if not after:break
        identity=account();pending=root()/('vault-'+cache_key(identity,s.bot_name)+'.recovery.json')
        if not code and pending.exists():
            try:history=previous_keys(current_key())
            except ValueError:history=[]
            for candidate in [current_key(),*history]:
                try:code=open_envelope(candidate,json.loads(pending.read_text('utf-8')),'NOXIS Cloud vault|'+identity.server_user_id)['code'];break
                except ValueError:continue
        return {'ok':True,'server':info,'files':files,'shares':(await s.rpc('shares')).get('shares',[]),'recovery_code':code}

def hash_file(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda:f.read(1024*1024),b''):h.update(data)
    return h.hexdigest()

def update(job,**data):
    with _lock:
        job.update(data);job['updated']=time.time()

def check(job):
    if job.get('cancel'):raise InterruptedError('Операция отменена. Проверенные части сохранены для повтора.')

class CryptoProgress:
    def __init__(self,job):self.job=job;self.bytes=0
    def __call__(self,name,count):
        check(self.job);self.bytes+=count
        update(self.job,bytes=self.bytes,current=name)
    def event(self,phase,**data):
        check(self.job);update(self.job,progress={'phase':phase,**data})

async def upload(job,paths):
    async with Session() as session:
        info=await session.rpc('info')
        if not info.get('storage_configured'):raise ValueError('Администратор ещё не настроил канал Cloud.')
        v,_=await vault(session);results=[]
        for number,path in enumerate(paths,1):
            check(job);update(job,current_file=number,total_files=len(paths))
            results.append(await _upload_one(job,[path],session,v))
        return results[0] if len(results)==1 else {'ids':[r['id'] for r in results],'message':f'Загружено файлов: {len(results)}.'}

async def _upload_one(job,paths,s,v):
    identity=account();bot=bridge.settings()['bot_username']
    fingerprints=[(p.name,p.stat().st_size,await asyncio.to_thread(hash_file,p)) for p in paths]
    fingerprint=hashlib.sha256(json.dumps(fingerprints,sort_keys=True).encode()).hexdigest()
    workspace=root()/'transfers'/cache_key(identity,bot)/fingerprint;workspace.mkdir(parents=True,exist_ok=True)
    statepath=workspace/'state.json';encrypted=workspace/'payload.noxisc'
    if statepath.exists():
        oldstate=open_envelope(v['master'],json.loads(statepath.read_text('utf-8')),'NOXIS Cloud upload')
        if oldstate.get('completed'):
            try:
                await s.rpc('resolve',id=oldstate['id'])
                return {'id':oldstate['id'],'message':'Файл уже находится в Cloud.'}
            except (RuntimeError,PermissionError) as exc:
                if 'Файл' not in str(exc) or not any(word in str(exc) for word in ('недоступен','не найден')):raise
                statepath.unlink(missing_ok=True)
    if statepath.exists() and encrypted.exists():
        st=open_envelope(v['master'],json.loads(statepath.read_text('utf-8')),'NOXIS Cloud upload')
    else:
        fid=secrets.token_hex(16);filekey=secrets.token_hex(32)
        encrypted.unlink(missing_ok=True)
        update(job,phase='encrypt',message='Шифрование перед загрузкой')
        await asyncio.to_thread(container.create,paths,encrypted,filekey,progress=CryptoProgress(job))
        st={'id':fid,'key':filekey,'name':paths[0].name if len(paths)==1 else f'Файлы ({len(paths)})','size':sum(p.stat().st_size for p in paths if p.is_file()),'encrypted_size':encrypted.stat().st_size,'sha256':await asyncio.to_thread(hash_file,encrypted)}
        atomic(statepath,seal_key(v['master'],st,'NOXIS Cloud upload'))
    size=st['encrypted_size'];total=(size+PART_BYTES-1)//PART_BYTES
    meta=seal_key(v['master'],{k:st[k] for k in ('key','name','size')},'NOXIS Cloud file|'+st['id'])
    status=await s.rpc('begin',id=st['id'],metadata=meta,size=size,parts=total,sha256=st['sha256'])
    done=set(status['uploaded'])
    with encrypted.open('rb') as source:
        for index in range(total):
            check(job)
            if index in done:continue
            part=workspace/'upload.part';source.seek(index*PART_BYTES)
            remaining=min(PART_BYTES,size-index*PART_BYTES);h=hashlib.sha256()
            with part.open('wb') as out:
                while remaining:
                    check(job);block=source.read(min(1024*1024,remaining))
                    if not block:raise ValueError('Повреждён локальный файл загрузки.')
                    out.write(block);h.update(block);remaining-=len(block)
            rid=request_id('cloudpart');caption=encode_packet({'type':'cloud.chunk','id':st['id'],'index':index,'sha256':h.hexdigest(),'request_id':rid})
            def sent_progress(current,total_bytes):
                check(job);update(job,phase='upload',message=f'Загрузка части {index+1} из {total}',bytes=index*PART_BYTES+current,total_bytes=size,percent=int(100*(index*PART_BYTES+current)/size))
            message=await s.client.send_file(s.bot,file=str(part),caption=caption,force_document=True,progress_callback=sent_progress)
            reply=await wait_cloud(s.client,s.bot,rid,int(message.id),{'cloud.chunk.ok','error'})
            if reply.get('type')=='error':raise ValueError(str(reply.get('message') or 'Часть не принята сервером.'))
            part.unlink(missing_ok=True)
    check(job)
    await s.rpc('commit',id=st['id'])
    encrypted.unlink(missing_ok=True)
    st['completed']=True
    atomic(statepath,seal_key(v['master'],st,'NOXIS Cloud upload'))
    return {'id':st['id'],'message':'Файлы загружены в Cloud.'}

async def download(job,fid='',link='',password=''):
    bot='';share={};linkpayload=None
    if link:
        bot,sid,linkpayload=parse_link(link);share={'share':sid,'token':linkpayload['t']}
    async with Session(bot) as s:
        if linkpayload:
            if 'wrapped' in linkpayload:
                if not password:raise ValueError('Для этой ссылки требуется пароль.')
                secret=open_envelope(password,linkpayload['wrapped'],'NOXIS Cloud share')
            else:secret=linkpayload.get('plain') or {}
            filekey=str(secret.get('key') or '')
        else:
            v,_=await vault(s);after='';target=None
            while True:
                page=await s.rpc('list',after=after)
                target=next((f for f in page.get('files',[]) if f['id']==fid),None)
                after=page.get('next') or ''
                if target or not after:break
            if not target:raise ValueError('Файл не найден.')
            secret=open_envelope(v['master'],json.loads(target['metadata']),'NOXIS Cloud file|'+fid);filekey=secret['key']
        if not filekey:raise ValueError('В ссылке отсутствует ключ расшифровки.')
        result=await s.rpc('resolve',id=fid,**share);f=result['file'];fid=f['id']
        workspace=root()/'downloads'/hashlib.sha256((s.bot_name+'|'+fid).encode()).hexdigest();workspace.mkdir(parents=True,exist_ok=True)
        for part in result['part_info']:
            check(job);index=int(part['idx']);path=workspace/f'{index:08d}.part'
            if path.exists() and path.stat().st_size==part['size'] and await asyncio.to_thread(hash_file,path)==part['sha']:continue
            ready=await s.rpc('part',id=fid,index=index,**share)
            message=await s.client.get_messages(s.bot,ids=int(ready['telegram_message_id']))
            if not message or not getattr(message,'media',None):raise ValueError('Telegram не вернул часть. Повторите загрузку.')
            def received(current,total_bytes):
                check(job);update(job,phase='download',message=f'Скачивание части {index+1} из {f["parts"]}',bytes=index*PART_BYTES+current,total_bytes=f['size'],percent=int(100*(index*PART_BYTES+current)/f['size']))
            incomplete=path.with_suffix('.partial');incomplete.unlink(missing_ok=True)
            await s.client.download_media(message,file=str(incomplete),progress_callback=received)
            if not incomplete.exists() or incomplete.stat().st_size!=part['size'] or await asyncio.to_thread(hash_file,incomplete)!=part['sha']:
                incomplete.unlink(missing_ok=True);raise ValueError('Проверка части не пройдена. Повторите загрузку.')
            os.replace(incomplete,path)
            with contextlib.suppress(Exception):
                await bridge._delete_messages(s.client,s.bot,[int(ready['telegram_message_id'])])
        check(job);update(job,phase='assemble',message='Сборка и проверка файла',percent=100)
        assembled=workspace/'payload.noxisc';h=hashlib.sha256()
        with assembled.open('wb') as out:
            for i in range(f['parts']):
                with (workspace/f'{i:08d}.part').open('rb') as src:
                    while block:=src.read(1024*1024):check(job);out.write(block);h.update(block)
        if assembled.stat().st_size!=f['size'] or h.hexdigest()!=f['sha']:raise ValueError('Проверка собранного файла не пройдена.')
        from tgexport_core.paths import get_paths
        dest=get_paths().downloads_dir/'NOXIS Cloud'/f'{int(time.time())}-{secrets.token_hex(4)}'
        update(job,phase='decrypt',message='Расшифровка на устройстве')
        await asyncio.to_thread(container.extract,assembled,dest,filekey,progress=CryptoProgress(job))
        shutil.rmtree(workspace)
        from noxis_core.server import _path_token
        children=list(dest.iterdir())
        output=children[0] if len(children)==1 and children[0].is_file() else dest
        return {'message':'Файлы скачаны и расшифрованы.','name':output.name if output.is_file() else str(secret.get('name') or 'Файлы'),'token':_path_token(output),'path':str(dest)}

async def share_file(fid,password='',ttl=0):
    async with Session() as s:
        v,_=await vault(s);after='';target=None
        while True:
            page=await s.rpc('list',after=after);target=next((f for f in page['files'] if f['id']==fid),None);after=page.get('next') or ''
            if target or not after:break
        if not target:raise ValueError('Файл не найден.')
        secret=open_envelope(v['master'],json.loads(target['metadata']),'NOXIS Cloud file|'+fid)
        reply=await s.rpc('share',id=fid,ttl=int(ttl))
        payload={'wrapped':seal(password,secret,'NOXIS Cloud share')} if password else {'plain':secret}
        return {'ok':True,'link':make_link(s.bot_name,reply['share'],reply['token'],payload),'expires':reply['expires']}

def start(action,data):
    if not _slot.acquire(blocking=False):raise ValueError('Дождитесь текущей передачи Cloud.')
    jid=secrets.token_hex(16);job={'id':jid,'state':'running','phase':'prepare','percent':0,'message':'Подготовка Cloud','created':time.time()}
    with _lock:
        for key in list(_jobs):
            if _jobs[key]['state']!='running' and time.time()-_jobs[key]['created']>3600:_jobs.pop(key)
        _jobs[jid]=job
    def work():
        try:
            if action=='upload':
                from noxis_core.server import _path_from_token,_upload_root
                uploadroot=_upload_root('cloud').resolve();paths=[]
                for token in data.get('tokens') or []:
                    p=_path_from_token(token).resolve()
                    if not p.is_relative_to(uploadroot) or not p.is_file():raise ValueError('Недопустимый источник Cloud.')
                    paths.append(p)
                if not paths:raise ValueError('Выберите файлы.')
                result=asyncio.run(upload(job,paths))
            elif action=='download':result=asyncio.run(download(job,str(data.get('id') or ''),str(data.get('link') or ''),str(data.get('password') or '')))
            else:raise ValueError('Неизвестная операция Cloud.')
            update(job,state='done',result=result,percent=100)
        except Exception as exc:update(job,state='cancelled' if isinstance(exc,InterruptedError) else 'error',error=str(exc),message=str(exc))
        finally:_slot.release()
    threading.Thread(target=work,name='noxis-cloud-transfer',daemon=True).start()
    return {'ok':True,'id':jid}

def status(jid):
    with _lock:
        if jid not in _jobs:raise ValueError('Передача не найдена.')
        return {k:v for k,v in _jobs[jid].items() if k!='cancel'}

def http_post(data,action):
    if action in {'upload','download'}:return start(action,data)
    if action=='cancel':
        with _lock:
            if data.get('id') in _jobs:_jobs[data['id']]['cancel']=True
        return {'ok':True}
    if action=='list':return asyncio.run(listing(str(data.get('recovery') or ''),str(data.get('previous_key') or '')))
    if action=='share':return asyncio.run(share_file(str(data.get('id') or ''),str(data.get('password') or ''),int(data.get('ttl') or 0)))
    if action=='recovery-saved':
        identity=account();p=root()/('vault-'+cache_key(identity,bridge.settings()['bot_username'])+'.recovery.json');p.unlink(missing_ok=True);return {'ok':True}
    async def command():
        async with Session() as s:
            if action=='delete':return await s.rpc('delete',id=str(data.get('id') or ''))
            if action=='revoke':return await s.rpc('revoke',share=str(data.get('share') or ''))
            raise ValueError('Неизвестная операция Cloud.')
    return {'ok':True,**asyncio.run(command())}
