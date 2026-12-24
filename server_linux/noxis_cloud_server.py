"""Owner-isolated Cloud catalogue; file bytes live solely in an admin TG channel."""
from __future__ import annotations
import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time

PART_BYTES=1_000_000_000

def ident(value):
    if not re.fullmatch('[a-f0-9]{32}',str(value)):raise ValueError('Некорректный Cloud ID.')
    return str(value)

def digest(value):
    if not re.fullmatch('[a-f0-9]{64}',str(value)):raise ValueError('Некорректная контрольная сумма.')
    return str(value)

def envelope(value):
    if not isinstance(value,dict) or len(json.dumps(value))>256*1024:raise ValueError('Некорректный зашифрованный заголовок.')
    return json.dumps(value,separators=(',',':'))

class CloudStore:
    def __init__(self,db_path):
        self.path=str(db_path);self.lock=threading.RLock()
        with self.connect() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS cloud_vaults(owner TEXT PRIMARY KEY,wrapped TEXT NOT NULL,recovery TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS cloud_files(id TEXT PRIMARY KEY,owner TEXT NOT NULL,metadata TEXT NOT NULL,size INTEGER NOT NULL,sha TEXT NOT NULL,parts INTEGER NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS cloud_owner ON cloud_files(owner,created,id);
            CREATE TABLE IF NOT EXISTS cloud_parts(file TEXT NOT NULL,idx INTEGER NOT NULL,size INTEGER NOT NULL,sha TEXT NOT NULL,channel TEXT NOT NULL,message INTEGER NOT NULL,PRIMARY KEY(file,idx));
            CREATE TABLE IF NOT EXISTS cloud_shares(id TEXT PRIMARY KEY,file TEXT NOT NULL,owner TEXT NOT NULL,token_hash TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS cloud_share_owner ON cloud_shares(owner,file);
            ''')

    def connect(self):
        c=sqlite3.connect(self.path,timeout=30);c.row_factory=sqlite3.Row
        return c

    def owned(self,c,uid,fid):
        row=c.execute('SELECT * FROM cloud_files WHERE id=? AND owner=?',(ident(fid),uid)).fetchone()
        if row is None:raise PermissionError('Файл не найден или недоступен.')
        return dict(row)

    def resolve(self,c,uid,packet):
        sid=packet.get('share')
        if not sid:return self.owned(c,uid,packet.get('id'))
        row=c.execute('SELECT * FROM cloud_shares WHERE id=? AND revoked=0',(ident(sid),)).fetchone()
        token=str(packet.get('token') or '')
        if row is None or (row['expires'] and row['expires']<=int(time.time())) or not secrets.compare_digest(row['token_hash'],hashlib.sha256(token.encode()).hexdigest()):
            raise PermissionError('Ссылка отозвана, истекла или недоступна.')
        owner=c.execute("SELECT 1 FROM accounts_v2 WHERE user_id=? AND status='active'",(row['owner'],)).fetchone()
        if owner is None:raise PermissionError('Владелец ссылки больше не активен.')
        f=c.execute("SELECT * FROM cloud_files WHERE id=? AND state='ready'",(row['file'],)).fetchone()
        if not f:raise PermissionError('Файл недоступен.')
        return dict(f)

    def ingest(self,service,route,message,packet):
        """Copy large documents by reference: no Bot API getFile/download limit."""
        rid=str(packet.get('request_id') or '')
        try:
            if str((message.get('chat') or {}).get('type'))!='private':raise PermissionError('Cloud принимает файлы только в личном диалоге с ботом.')
            account=service.accounts.route_account('telegram',str(route.peer_id))
            if not account:raise PermissionError('Сначала войдите в NOXIS.')
            doc=message.get('document') or {};fid=ident(packet.get('id'));index=int(packet.get('index',-1));sha=digest(packet.get('sha256'))
            size=int(doc.get('file_size') or 0)
            channel=service.store.setting_get('cloud_storage_chat_id','')
            if not channel:raise ValueError('Администратор не настроил канал Cloud.')
            with self.lock,self.connect() as c:
                f=self.owned(c,str(account['user_id']),fid)
                expected=min(PART_BYTES,f['size']-index*PART_BYTES)
                if index<0 or index>=f['parts'] or size!=expected or f['state']!='uploading':raise ValueError('Размер или номер части не соответствует загрузке.')
                old=c.execute('SELECT * FROM cloud_parts WHERE file=? AND idx=?',(fid,index)).fetchone()
                if old:
                    if old['sha']!=sha or old['size']!=size:raise ValueError('Эта часть уже загружена с другими данными.')
                else:
                    result=service.bot.call('copyMessage',{'chat_id':channel,'from_chat_id':str(route.peer_id),'message_id':int(message['message_id']),'caption':f'NOXIS Cloud · {fid} · {index+1}/{f["parts"]}'})
                    mid=int(result['message_id'])
                    c.execute('INSERT INTO cloud_parts VALUES(?,?,?,?,?,?)',(fid,index,size,sha,str(channel),mid))
            service._send_route(route,{'type':'cloud.chunk.ok','request_id':rid,'id':fid,'index':index})
        except Exception as exc:service._error_route(route,rid,'cloud_error',str(exc))

    def dispatch(self,service,route,uid,p):
        action=str(p.get('type') or '')[6:];now=int(time.time())
        with self.lock,self.connect() as c:
            if action=='info':
                with service.accounts.connect() as a:
                    users=a.execute("SELECT count(*) FROM accounts_v2 WHERE status='active'").fetchone()[0]
                    online=a.execute('SELECT count(DISTINCT user_id) FROM presence_v2 WHERE online=1 AND last_seen>?',(now-360,)).fetchone()[0]
                    devices=a.execute('SELECT count(*) FROM devices WHERE revoked_at=0').fetchone()[0]
                totals=c.execute("SELECT count(*),COALESCE(sum(size),0) FROM cloud_files WHERE state='ready'").fetchone()
                own=c.execute("SELECT count(*),COALESCE(sum(size),0) FROM cloud_files WHERE owner=? AND state='ready'",(uid,)).fetchone()
                return dict(server_version='2.1.0',bot_username=str(service.bot_info.get('username') or ''),server_name=service.store.setting_get('cloud_server_name','NOXIS Cloud'),users=users,online=online,devices=devices,files=totals[0],bytes=totals[1],own_files=own[0],own_bytes=own[1],storage_configured=bool(service.store.setting_get('cloud_storage_chat_id','')),part_bytes=PART_BYTES,uptime=max(0,now-int(service.started_at)))
            if action=='vault.get':
                row=c.execute('SELECT * FROM cloud_vaults WHERE owner=?',(uid,)).fetchone()
                return {'vault':dict(row) if row else None}
            if action=='vault.put':
                wrapped=envelope(p.get('wrapped'));recovery=envelope(p.get('recovery'))
                rev=int(p.get('revision') or 0)
                old=c.execute('SELECT revision FROM cloud_vaults WHERE owner=?',(uid,)).fetchone()
                if old and old[0]!=rev:raise ValueError('Ключ изменён на другом устройстве. Обновите Cloud.')
                if not old and rev:raise ValueError('Хранилище ключей не найдено.')
                c.execute('INSERT INTO cloud_vaults VALUES(?,?,?,?) ON CONFLICT(owner) DO UPDATE SET wrapped=excluded.wrapped,recovery=excluded.recovery,revision=excluded.revision',(uid,wrapped,recovery,rev+1))
                return {'revision':rev+1}
            if action=='list':
                after=str(p.get('after') or '');limit=100
                rows=c.execute("SELECT * FROM cloud_files WHERE owner=? AND id>? ORDER BY id LIMIT ?",(uid,after,limit+1)).fetchall()
                return {'files':[dict(r) for r in rows[:limit]],'next':rows[limit-1]['id'] if len(rows)>limit else ''}
            if action=='begin':
                fid=ident(p.get('id'));size=int(p.get('size') or 0);parts=int(p.get('parts') or 0)
                if size<=0 or parts!=(size+PART_BYTES-1)//PART_BYTES:raise ValueError('Некорректный размер файла.')
                sha=digest(p.get('sha256'));meta=envelope(p.get('metadata'))
                old=c.execute('SELECT * FROM cloud_files WHERE id=?',(fid,)).fetchone()
                if old:
                    if old['owner']!=uid or old['size']!=size or old['sha']!=sha:raise ValueError('Конфликт загрузки.')
                else:c.execute('INSERT INTO cloud_files VALUES(?,?,?,?,?,?,?,?)',(fid,uid,meta,size,sha,parts,'uploading',now))
                return {'id':fid,'uploaded':[r[0] for r in c.execute('SELECT idx FROM cloud_parts WHERE file=?',(fid,))]}
            if action=='commit':
                f=self.owned(c,uid,p.get('id'));rows=c.execute('SELECT idx,size FROM cloud_parts WHERE file=? ORDER BY idx',(f['id'],)).fetchall()
                if f['state'] not in {'uploading','ready'}:raise PermissionError('Файл недоступен.')
                if len(rows)!=f['parts'] or sum(r['size'] for r in rows)!=f['size'] or any(r['idx']!=i for i,r in enumerate(rows)):raise ValueError('Загружены не все части.')
                c.execute("UPDATE cloud_files SET state='ready' WHERE id=?",(f['id'],));return {'id':f['id']}
            if action in {'resolve','part'}:
                f=self.resolve(c,uid,p)
                if f['state']=='deleted':raise PermissionError('Файл недоступен.')
                if f['state']!='ready':raise ValueError('Загрузка ещё не завершена.')
                if action=='resolve':return {'file':{k:f[k] for k in ('id','size','sha','parts','created')},'part_info':[dict(r) for r in c.execute('SELECT idx,size,sha FROM cloud_parts WHERE file=? ORDER BY idx',(f['id'],))]}
                part=c.execute('SELECT * FROM cloud_parts WHERE file=? AND idx=?',(f['id'],int(p.get('index',-1)))).fetchone()
                if not part:raise ValueError('Часть не найдена.')
                meta={'type':'cloud.part','request_id':str(p.get('request_id') or ''),'id':f['id'],'index':part['idx'],'sha256':part['sha'],'size':part['size']}
                caption=service._route_document_caption(route,meta)
                result=service.bot.call('copyMessage',{'chat_id':str(route.peer_id),'from_chat_id':part['channel'],'message_id':part['message'],'caption':caption})
                return {'message_id':int(result['message_id']),**meta}
            if action=='shares':
                return {'shares':[dict(r) for r in c.execute('SELECT id,file,expires,revoked,created FROM cloud_shares WHERE owner=? ORDER BY created DESC',(uid,))]}
            if action=='share':
                f=self.owned(c,uid,p.get('id'))
                if f['state']!='ready':raise ValueError('Дождитесь окончания загрузки.')
                ttl=int(p.get('ttl') or 0)
                if ttl<0 or ttl>366*86400:raise ValueError('Некорректный срок действия.')
                token=secrets.token_urlsafe(32);sid=secrets.token_hex(16)
                c.execute('INSERT INTO cloud_shares VALUES(?,?,?,?,?,?,?)',(sid,f['id'],uid,hashlib.sha256(token.encode()).hexdigest(),now+ttl if ttl else 0,0,now))
                return {'share':sid,'token':token,'expires':now+ttl if ttl else 0}
            if action=='revoke':
                sid=ident(p.get('share'));c.execute('UPDATE cloud_shares SET revoked=1 WHERE id=? AND owner=?',(sid,uid));return {}
            if action=='delete':
                f=self.owned(c,uid,p.get('id'))
                c.execute('UPDATE cloud_shares SET revoked=1 WHERE file=?',(f['id'],));c.execute("UPDATE cloud_files SET state='deleted' WHERE id=?",(f['id'],))
                # Revoke access first. Telegram may refuse removal of old messages;
                # ciphertext remains inaccessible through Cloud in that case.
                for part in c.execute('SELECT channel,message FROM cloud_parts WHERE file=?',(f['id'],)).fetchall():
                    try:service.bot.call('deleteMessage',{'chat_id':part['channel'],'message_id':part['message']})
                    except Exception:pass
                return {}
        raise ValueError('Обновите сервер: неизвестная команда Cloud.')
