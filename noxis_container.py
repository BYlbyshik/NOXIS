"""NOXIS6 binary containers: bounded AEAD chunks, encrypted index, atomic edits.

The main key is a 256-bit hex key. Optional per-file/per-directory passwords
protect independent random file keys in addition to the main key. Metadata is
visible only after unlocking the main index. Edits copy unchanged ciphertext;
they never append a partially committed index to the working container.
"""
from __future__ import annotations
import hashlib
import errno
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import tempfile
import unicodedata
import zlib
from pathlib import Path
from collections import deque
import noxis_parallel as parallel
from noxis_crypto_aead import ChaCha20Poly1305

MAGIC = b'NOXIS6\x00\x01'
END = b'NX6END!\x00'
HEADER = struct.Struct('>8s16s16s')
FOOTER = struct.Struct('>8sQQ')
CHUNK = 1024 * 1024
MAX_TOTAL = 1024 ** 4
_RESERVED = {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}


def safe_name(raw: str, *, root=False) -> str:
    value = unicodedata.normalize('NFC', str(raw)).replace('\\','/')
    if root and value in {'','/'}: return ''
    if not value or value.startswith('/') or len(value)>4096:
        raise ValueError('Недопустимый путь в контейнере.')
    parts=value.split('/')
    for part in parts:
        if part in {'','.','..'} or part.endswith((' ','.')) or any(ord(c)<32 or c in ':<>"|?*' for c in part) or part.split('.')[0].upper() in _RESERVED:
            raise ValueError('Недопустимое имя файла: '+value)
    return value


def _main_key(key: str, salt: bytes) -> bytes:
    if not re.fullmatch('[0-9a-fA-F]{64}',str(key).strip()):
        raise ValueError('Ключ должен содержать 64 шестнадцатеричных символа.')
    # HKDF-SHA256, RFC 5869: one expansion block for the existing random key.
    prk=hmac.new(salt,bytes.fromhex(key.strip()),hashlib.sha256).digest()
    return hmac.new(prk,b'NOXIS6 main key\x01',hashlib.sha256).digest()


def _password_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password,str) or not 8<=len(password.encode('utf-8'))<=1024:
        raise ValueError('Дополнительный пароль должен содержать от 8 до 1024 байт.')
    return hashlib.scrypt(password.encode('utf-8'),salt=salt,n=16384,r=8,p=1,dklen=32,maxmem=64*1024*1024)


def _scope_list(name,locks):
    scopes=[''] if '' in locks else []
    parts=name.split('/') if name else []
    for count in range(1,len(parts)+1):
        scope='/'.join(parts[:count])
        if scope in locks:scopes.append(scope)
    return scopes


def _scope_secret(scope,locks,passwords,cache,identity):
    if scope in cache: return cache[scope]
    if scope not in passwords: raise ValueError('Требуется дополнительный пароль: '+(scope or '/'))
    lock=locks[scope]
    secret=_password_key(passwords[scope],bytes.fromhex(lock['salt']))
    check=hmac.new(secret,identity+scope.encode('utf-8'),hashlib.sha256).hexdigest()
    if not hmac.compare_digest(check,lock['check']): raise ValueError('Неверный дополнительный пароль: '+(scope or '/'))
    cache[scope]=secret
    return secret


def _wrap_key(root,entry,locks,passwords,cache,identity):
    data=b'NOXIS6 wrap'+bytes.fromhex(entry['id'])
    for scope in _scope_list(entry['name'],locks):
        data+=scope.encode('utf-8')+b'\x00'+_scope_secret(scope,locks,passwords,cache,identity)
    return hmac.new(root,data,hashlib.sha256).digest()


def _new_lock(scope,password,identity,cache=None):
    salt=secrets.token_bytes(16);secret=_password_key(password,salt)
    if cache is not None:cache[scope]=secret
    return {'salt':salt.hex(),'check':hmac.new(secret,identity+scope.encode('utf-8'),hashlib.sha256).hexdigest()}


def _seal_key(root,entry,file_key,locks,passwords,cache,identity,aad):
    nonce=secrets.token_bytes(12)
    key=_wrap_key(root,entry,locks,passwords,cache,identity)
    entry['wrapped']=(nonce+ChaCha20Poly1305(key).encrypt(nonce,file_key,aad+bytes.fromhex(entry['id']))).hex()


def _open_key(root,entry,locks,passwords,cache,identity,aad):
    data=bytes.fromhex(entry['wrapped'])
    if len(data)!=60: raise ValueError('Повреждён ключ файла.')
    key=_wrap_key(root,entry,locks,passwords,cache,identity)
    try: return ChaCha20Poly1305(key).decrypt(data[:12],data[12:],aad+bytes.fromhex(entry['id']))
    except Exception as exc: raise ValueError('Неверный пароль или повреждён ключ файла.') from exc


def _not_link(p):
    return not p.is_symlink() and not (hasattr(p,'is_junction') and p.is_junction())


def _notify(progress,phase,**values):
    event=getattr(progress,"event",None)
    if event:event(phase,**values)


def inventory(paths,progress=None):
    files=[];dirs=[];seen=set()
    _notify(progress,"scanning",total_bytes=None,total_files=None)
    def add(p,name):
        if not p.is_file() or not _not_link(p): raise ValueError('Поддерживаются только обычные файлы: '+p.name)
        name=safe_name(name)
        if name.casefold() in seen: raise ValueError('Повторяющееся имя: '+name)
        seen.add(name.casefold());files.append((p,name))
    for source in paths:
        p=Path(source)
        if not _not_link(p): raise ValueError('Ссылки и точки соединения не поддерживаются: '+p.name)
        if p.is_file(): add(p,p.name)
        elif p.is_dir():
            prefix='' if len(paths)==1 else safe_name(p.name)+'/'
            for base,sub,items in os.walk(p,followlinks=False):
                sub.sort();items.sort()
                for name in sub+items:
                    if not _not_link(Path(base)/name): raise ValueError('В каталоге есть ссылка: '+name)
                relative=Path(base).relative_to(p).as_posix()
                if relative!='.': dirs.append(safe_name(prefix+relative))
                elif prefix: dirs.append(prefix.rstrip('/'))
                for name in items: add(Path(base)/name,prefix+((relative+'/') if relative!='.' else '')+name)
                _notify(progress,'scanning',scanned_files=len(files),scanned_directories=len(dirs),current=str(base))
        else: raise ValueError('Файл или каталог не найден: '+str(p))
    return files,sorted(set(dirs))


def _unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError('Повторяющееся поле индекса.')
        result[k]=v
    return result


def read_index(path,key):
    path=Path(path)
    with path.open('rb') as f:
        header=f.read(HEADER.size)
        if len(header)!=HEADER.size: raise ValueError('Контейнер обрезан.')
        magic,salt,identity=HEADER.unpack(header)
        if magic!=MAGIC: raise ValueError('Это не контейнер NOXIS6.')
        root=_main_key(key,salt);aad=hashlib.sha256(header).digest()
        f.seek(0,2);size=f.tell()
        if size<HEADER.size+FOOTER.size+28: raise ValueError('Контейнер обрезан.')
        f.seek(-FOOTER.size,2);end,offset,length=FOOTER.unpack(f.read(FOOTER.size))
        if end!=END or length<28 or offset<HEADER.size or offset+length+FOOTER.size!=size:
            raise ValueError('Повреждён индекс контейнера.')
        if length>parallel.index_budget()+28:raise ValueError('Недостаточно свободной памяти для индекса контейнера.')
        f.seek(offset);blob=f.read(length)
        try: raw=ChaCha20Poly1305(root).decrypt(blob[:12],blob[12:],aad+b'index')
        except Exception as exc: raise ValueError('Неверный основной ключ или повреждён контейнер.') from exc
        meta=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_object)
    if not isinstance(meta,dict) or meta.get('version')!=6 or meta.get('kind') not in {'file','folder'}:
        raise ValueError('Неподдерживаемый индекс контейнера.')
    entries=meta.get('entries');dirs=meta.get('directories');locks=meta.get('locks')
    if not isinstance(entries,list) or not isinstance(dirs,list) or not isinstance(locks,dict):
        raise ValueError('Недопустимое число элементов.')
    seen=set();ids=set();total=0
    for entry in entries:
        name=safe_name(entry['name'])
        if name.casefold() in seen or not re.fullmatch('[0-9a-f]{32}',entry['id']) or entry['id'] in ids: raise ValueError('Повторяющийся элемент.')
        seen.add(name.casefold());ids.add(entry['id'])
        if not isinstance(entry['size'],int) or entry['size']<0: raise ValueError('Недопустимый размер.')
        total+=entry['size']
        if total>MAX_TOTAL: raise ValueError('Превышен лимит объёма контейнера.')
        if not re.fullmatch('[0-9a-f]{64}',entry['sha256']) or len(bytes.fromhex(entry['nonce']))!=8: raise ValueError('Повреждены метаданные файла.')
        count=0
        for chunk in entry['chunks']:
            off,length,plain,codec=chunk
            if not all(isinstance(v,int) for v in (off,length,plain)) or off<HEADER.size or off+length>offset or not 16<=length<=CHUNK+16 or not 0<plain<=CHUNK or codec not in {0,1}:
                raise ValueError('Повреждена таблица блоков.')
            count+=plain
        if count!=entry['size']: raise ValueError('Размер файла не совпадает с индексом.')
    directory_names=set()
    for name in dirs:
        safe_name(name)
        if name.casefold() in directory_names: raise ValueError('Повторяющийся каталог.')
        directory_names.add(name.casefold())
        if name.casefold() in seen: raise ValueError('Конфликт имени файла и каталога.')
    for name in [e['name'] for e in entries]+dirs:
        for parent in Path(name).parents:
            if parent.as_posix()!='.' and parent.as_posix().casefold() in seen: raise ValueError('Файл использован как каталог.')
    for scope,lock in locks.items():
        safe_name(scope,root=True)
        if len(bytes.fromhex(lock['salt']))!=16 or not re.fullmatch('[0-9a-f]{64}',lock['check']): raise ValueError('Повреждена дополнительная защита.')
    return header,meta,root,identity,aad


def _finish(f,meta,root,aad):
    raw=json.dumps(meta,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    if len(raw)>parallel.index_budget(): raise ValueError('Недостаточно свободной памяти для индекса контейнера.')
    nonce=secrets.token_bytes(12);blob=nonce+ChaCha20Poly1305(root).encrypt(nonce,raw,aad+b'index')
    offset=f.tell();f.write(blob);f.write(FOOTER.pack(END,offset,len(blob)));f.flush();os.fsync(f.fileno())


def _rename_noreplace(source,destination):
    """Linux/Android atomic publication where SELinux forbids hard links."""
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    arguments=(-100,os.fsencode(source),-100,os.fsencode(destination),1)
    rename=getattr(libc,'renameat2',None)
    if rename is not None:
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        rename.restype=ctypes.c_int
        result=rename(*arguments)
    else:
        # Android API 26-29 has the kernel operation but not the libc wrapper.
        # __NR_renameat2 for the shipped arm64 ABI (asm-generic/unistd.h).
        if os.uname().machine not in {'aarch64','arm64'}: raise OSError(errno.ENOTSUP,'Atomic no-replace rename unavailable')
        syscall=libc.syscall;syscall.restype=ctypes.c_long
        result=syscall(ctypes.c_long(276),ctypes.c_int(-100),ctypes.c_char_p(arguments[1]),ctypes.c_int(-100),ctypes.c_char_p(arguments[3]),ctypes.c_uint(1))
    if result!=0:
        error=ctypes.get_errno();raise OSError(error,os.strerror(error),str(destination))


def _publish(source,destination):
    if os.name=='nt': os.rename(source,destination)
    else:
        try: os.link(source,destination)
        except OSError as exc:
            if exc.errno not in {errno.EPERM,errno.EACCES,errno.ENOTSUP,errno.ENOSYS}: raise
            _rename_noreplace(source,destination)


def _aad(aad,entry,index,plain,codec):
    return aad+bytes.fromhex(entry['id'])+struct.pack('>IIB',index,plain,codec)


def _compression_level(source,compression):
    level={'none':0,'fast':1,'auto':3,'optimal':6,'max':9}.get(compression)
    if level is None: raise ValueError('Неизвестный режим сжатия.')
    if compression=='auto' and source.suffix.lower() in {'.jpg','.jpeg','.png','.webp','.mp4','.mkv','.webm','.mp3','.ogg','.m4a','.flac','.zip','.7z','.rar','.gz','.xz','.apk','.docx','.xlsx','.pptx','.noxis','.noxisc','.zerotrace'}:level=0
    return level


def _encode_chunk(file_key,prefix,aad,entry_id,index,block,level):
    plain=len(block);codec=0;stored=block
    if level:
        compressed=zlib.compress(block,level)
        if len(compressed)<plain:stored=compressed;codec=1
    associated=aad+entry_id+struct.pack('>IIB',index,plain,codec)
    encrypted=ChaCha20Poly1305(file_key).encrypt(prefix+struct.pack('>I',index),stored,associated)
    return encrypted,plain,codec


def _write_files(f,files,root,locks,passwords,cache,identity,aad,compression,progress):
    entries=[];pending=deque();pool=parallel.executor();window=parallel.pipeline_window();completed=0
    def drain():
        nonlocal completed
        event=pending.popleft();entry=event[1]
        if event[0]=='block':
            encrypted,plain,codec=event[2].result();offset=f.tell();f.write(encrypted)
            entry['chunks'].append([offset,len(encrypted),plain,codec]);entry['size']+=plain
            if progress:progress(entry['name'],plain)
        else:
            _,_,source,before,size,digest=event;after=source.stat()
            if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino) or size!=before.st_size or entry['size']!=size:
                raise ValueError('Исходный файл изменился во время шифрования: '+entry['name'])
            entry['sha256']=digest;completed+=1
            _notify(progress,'encrypt',completed_files=completed,current=entry['name'])
    try:
        for source,name in files:
            source=Path(source)
            entry={'name':safe_name(name),'id':secrets.token_hex(16),'size':0,'sha256':'','nonce':secrets.token_hex(8),'chunks':[]}
            file_key=secrets.token_bytes(32);_seal_key(root,entry,file_key,locks,passwords,cache,identity,aad);entries.append(entry)
            prefix=bytes.fromhex(entry['nonce']);entry_id=bytes.fromhex(entry['id']);level=_compression_level(source,compression)
            before=source.stat();digest=hashlib.sha256();size=0;index=0
            with source.open('rb') as input:
                while True:
                    block=input.read(CHUNK)
                    if not block:break
                    if index>=2**32:raise ValueError('Слишком большой файл.')
                    digest.update(block);size+=len(block)
                    pending.append(('block',entry,pool.submit(_encode_chunk,file_key,prefix,aad,entry_id,index,block,level)));index+=1
                    if len(pending)>=window:drain()
            pending.append(('end',entry,source,before,size,digest.hexdigest()))
            if len(pending)>=window:drain()
        while pending:drain()
        return entries
    finally:
        for event in pending:
            if event[0]=='block':event[2].cancel()


def _write_file(f,source,name,root,locks,passwords,cache,identity,aad,compression,progress):
    return _write_files(f,[(source,name)],root,locks,passwords,cache,identity,aad,compression,progress)[0]


def create(paths,destination,key,*,passwords=None,compression='auto',progress=None,kind=None):
    paths=[Path(p) for p in paths];dest=Path(destination)
    if not paths: raise ValueError('Не выбраны файлы.')
    for source in paths:
        if source.resolve()==dest.resolve() or source.is_dir() and dest.resolve().is_relative_to(source.resolve()):
            raise ValueError('Контейнер нельзя сохранять внутри исходного каталога.')
    if dest.exists(): raise FileExistsError('Выходной файл уже существует.')
    files,dirs=inventory(paths,progress)
    total=sum(p.stat().st_size for p,_ in files)
    if total>MAX_TOTAL: raise ValueError('Слишком большой объём данных.')
    _notify(progress,'encrypt',total_bytes=total,total_files=len(files),completed_files=0,**parallel.info())
    salt=secrets.token_bytes(16);identity=secrets.token_bytes(16);header=HEADER.pack(MAGIC,salt,identity)
    root=_main_key(key,salt);aad=hashlib.sha256(header).digest();passwords=dict(passwords or {})
    locks={};cache={}
    if passwords:_notify(progress,'keys',total_bytes=None,total_files=len(passwords),completed_files=0)
    for completed,(raw,password) in enumerate(passwords.items(),1):
        scope=safe_name(raw,root=True);locks[scope]=_new_lock(scope,password,identity,cache)
        _notify(progress,'keys',completed_files=completed,current=scope)
    valid={name for _,name in files}|set(dirs)|{''}
    if not set(locks)<=valid: raise ValueError('Пароль назначен несуществующему элементу.')
    meta={'version':6,'kind':kind or ('file' if len(paths)==1 and paths[0].is_file() else 'folder'),'root_name':paths[0].name,'entries':[],'directories':dirs,'locks':locks}
    dest.parent.mkdir(parents=True,exist_ok=True)
    fd,temp=tempfile.mkstemp(prefix='.noxis-',suffix='.tmp',dir=dest.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(header)
            _notify(progress,'encrypt',total_bytes=total,total_files=len(files),completed_files=0,**parallel.info())
            meta['entries']=_write_files(f,files,root,locks,passwords,cache,identity,aad,compression,progress)
            _finish(f,meta,root,aad)
        # Re-read the authenticated index before publishing. Source deletion,
        # when requested by the caller, requires a separate full verification.
        read_index(temp,key)
        if dest.exists(): raise FileExistsError('Выходной файл уже существует.')
        _publish(temp,dest)
        return meta
    finally:
        Path(temp).unlink(missing_ok=True)


def _selected(name,selection):
    return not selection or any(name==s or name.startswith(s+'/') for s in selection)


def _decode_chunk(file_key,prefix,aad,entry_id,index,encrypted,plain,codec,name):
    associated=aad+entry_id+struct.pack('>IIB',index,plain,codec)
    try:stored=ChaCha20Poly1305(file_key).decrypt(prefix+struct.pack('>I',index),encrypted,associated)
    except Exception as exc:raise ValueError('Повреждён зашифрованный блок: '+name) from exc
    if codec:
        decoder=zlib.decompressobj();block=decoder.decompress(stored,plain+1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:raise ValueError('Повреждён сжатый блок.')
    else:block=stored
    if len(block)!=plain:raise ValueError('Размер блока не совпадает с индексом.')
    return block


def _plain_blocks(f,entry,file_key,aad):
    prefix=bytes.fromhex(entry['nonce']);entry_id=bytes.fromhex(entry['id']);digest=hashlib.sha256();count=0
    pending=deque();pool=parallel.executor();window=parallel.pipeline_window()
    def result():
        nonlocal count
        block=pending.popleft().result();digest.update(block);count+=len(block);return block
    try:
        for index,(offset,length,plain,codec) in enumerate(entry['chunks']):
            f.seek(offset);encrypted=f.read(length)
            if len(encrypted)!=length:raise ValueError('Контейнер обрезан.')
            if len(entry['chunks'])==1:
                block=_decode_chunk(file_key,prefix,aad,entry_id,index,encrypted,plain,codec,entry['name'])
                digest.update(block);count+=len(block);yield block
            else:
                pending.append(pool.submit(_decode_chunk,file_key,prefix,aad,entry_id,index,encrypted,plain,codec,entry['name']))
                if len(pending)>=window:yield result()
        while pending:yield result()
        if count!=entry['size'] or not hmac.compare_digest(digest.hexdigest(),entry['sha256']):raise ValueError('Проверка целостности файла не пройдена.')
    finally:
        for future in pending:future.cancel()


def verify(path,key,*,passwords=None,selection=None,progress=None):
    header,meta,root,identity,aad=read_index(path,key);cache={};selection=[safe_name(n) for n in selection or []]
    chosen=[entry for entry in meta['entries'] if _selected(entry['name'],selection)]
    _notify(progress,'verify',total_bytes=sum(entry['size'] for entry in chosen),total_files=len(chosen),completed_files=0,**parallel.info())
    with Path(path).open('rb') as f:
        for completed,entry in enumerate(chosen,1):
            file_key=_open_key(root,entry,meta['locks'],passwords or {},cache,identity,aad)
            for block in _plain_blocks(f,entry,file_key,aad):
                if progress:progress(entry['name'],len(block))
            _notify(progress,'verify',completed_files=completed)
    return meta


def extract(path,destination,key,*,passwords=None,selection=None,progress=None):
    header,meta,root,identity,aad=read_index(path,key);dest=Path(destination)
    if dest.exists(): raise FileExistsError('Каталог извлечения уже существует.')
    selection=[safe_name(n) for n in selection or []];chosen=[e for e in meta['entries'] if _selected(e['name'],selection)]
    chosen_dirs=[n for n in meta['directories'] if _selected(n,selection)]
    _notify(progress,'extract',total_bytes=sum(entry['size'] for entry in chosen),total_files=len(chosen),completed_files=0,**parallel.info())
    if not chosen and not chosen_dirs and (selection or meta['entries'] or meta['directories']): raise ValueError('Нет выбранных элементов.')
    dest.parent.mkdir(parents=True,exist_ok=True)
    if sum(e['size'] for e in chosen)>shutil.disk_usage(dest.parent).free: raise ValueError('Недостаточно свободного места.')
    temp=Path(tempfile.mkdtemp(prefix='.noxis-extract-',dir=dest.parent));cache={}
    try:
        for name in chosen_dirs: (temp/name).mkdir(parents=True,exist_ok=True)
        with Path(path).open('rb') as f:
            for entry in chosen:
                file_key=_open_key(root,entry,meta['locks'],passwords or {},cache,identity,aad)
                output=temp/entry['name'];output.parent.mkdir(parents=True,exist_ok=True)
                with output.open('xb') as out:
                    for block in _plain_blocks(f,entry,file_key,aad):
                        out.write(block)
                        if progress: progress(entry['name'],len(block))
        if dest.exists(): raise FileExistsError('Каталог извлечения уже существует.')
        os.replace(temp,dest)
        return [dest/e['name'] for e in chosen]
    finally:
        if temp.exists(): shutil.rmtree(temp)


def public_index(path,key):
    _,meta,*_=read_index(path,key)
    return {'version':6,'kind':meta['kind'],'root_name':meta['root_name'],
            'entries':[{'name':e['name'],'size':e['size'],'locks':_scope_list(e['name'],meta['locks'])} for e in meta['entries']],
            'directories':meta['directories'],'locks':list(meta['locks'])}


def edit(path,key,*,add=None,delete=None,mkdir=None,passwords=None,lock_changes=None,compression='auto',progress=None):
    """Atomic copy-on-write: copy live ciphertext and replace the index once."""
    path=Path(path);header,meta,root,identity,aad=read_index(path,key)
    before=path.stat();passwords=dict(passwords or {});new_passwords=dict(passwords)
    selected=[safe_name(n) for n in delete or []]
    entries=[dict(e) for e in meta['entries'] if not any(_selected(e['name'],[n]) for n in selected)]
    dirs=[n for n in meta['directories'] if not any(_selected(n,[s]) for s in selected)]
    old_locks=meta['locks'];locks={scope:dict(lock) for scope,lock in old_locks.items() if not any(scope and _selected(scope,[s]) for s in selected)}
    old_cache={};new_cache={}
    file_names={e['name'].casefold() for e in entries}
    directory_names={d.casefold() for d in dirs}
    for raw in mkdir or []:
        name=safe_name(raw)
        if name.casefold() in file_names: raise ValueError('Элемент уже существует: '+name)
        if name.casefold() in directory_names: continue
        for scope in _scope_list(name,old_locks): _scope_secret(scope,old_locks,passwords,old_cache,identity)
        parts=name.split('/')
        for count in range(1,len(parts)+1):
            parent='/'.join(parts[:count])
            if parent.casefold() in file_names: raise ValueError('Имя папки занято файлом: '+parent)
            if parent.casefold() not in directory_names: dirs.append(parent);directory_names.add(parent.casefold())

    if lock_changes:_notify(progress,'keys',total_bytes=None,total_files=len(lock_changes),completed_files=0)
    for completed,(raw,password) in enumerate((lock_changes or {}).items(),1):
        scope=safe_name(raw,root=True)
        valid={e['name'] for e in entries}|set(dirs)|{''}
        if scope not in valid: raise ValueError('Не найден элемент для дополнительного пароля.')
        if scope in old_locks: _scope_secret(scope,old_locks,passwords,old_cache,identity)
        if password:
            locks[scope]=_new_lock(scope,password,identity,new_cache);new_passwords[scope]=password
        else: locks.pop(scope,None);new_passwords.pop(scope,None)
        _notify(progress,'keys',completed_files=completed,current=scope)
    for entry in entries:
        scopes=_scope_list(entry['name'],old_locks)
        if scopes!=_scope_list(entry['name'],locks) or any(old_locks.get(s)!=locks.get(s) for s in set(scopes)|set(_scope_list(entry['name'],locks))):
            file_key=_open_key(root,entry,old_locks,passwords,old_cache,identity,aad)
            _seal_key(root,entry,file_key,locks,new_passwords,new_cache,identity,aad)
    additions=[(Path(p),safe_name(name)) for p,name in add or []]
    names={e['name'].casefold() for e in entries}
    for p,name in additions:
        if not p.is_file() or not _not_link(p): raise ValueError('Нельзя добавить ссылку или отсутствующий файл.')
        if name.casefold() in names or name.casefold() in {d.casefold() for d in dirs}: raise ValueError('Элемент уже существует: '+name)
        names.add(name.casefold())
        for parent in Path(name).parents:
            if parent.as_posix()!='.': dirs.append(parent.as_posix())
    fd,temp=tempfile.mkstemp(prefix='.noxis-edit-',suffix='.tmp',dir=path.parent)
    try:
        with path.open('rb') as src,os.fdopen(fd,'wb') as out:
            _notify(progress,'updating',total_bytes=sum(e['size'] for e in entries),total_files=len(entries),completed_files=0)
            out.write(header)
            for entry in entries:
                chunks=[]
                for offset,length,plain,codec in entry['chunks']:
                    src.seek(offset);block=src.read(length)
                    if len(block)!=length: raise ValueError('Исходный контейнер обрезан.')
                    new_offset=out.tell();out.write(block);chunks.append([new_offset,length,plain,codec])
                    if progress:progress(entry['name'],plain)
                entry['chunks']=chunks
            _notify(progress,'encrypt',total_bytes=sum(p.stat().st_size for p,_ in additions),total_files=len(additions),completed_files=0,**parallel.info())
            entries.extend(_write_files(out,additions,root,locks,new_passwords,new_cache,identity,aad,compression,progress))
            updated={**meta,'kind':('file' if meta['kind']=='file' and len(entries)==1 and not dirs else 'folder'),'entries':entries,'directories':sorted(set(dirs)),'locks':locks}
            _finish(out,updated,root,aad)
        read_index(temp,key)
        after=path.stat()
        if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino): raise ValueError('Контейнер изменился в другом процессе.')
        os.replace(temp,path)
    finally: Path(temp).unlink(missing_ok=True)
    return public_index(path,key)
