"""Native file entry points and authenticated integration operations."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import json
import mimetypes
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
import zipfile
from pathlib import Path
import noxis_container as nx
import noxis_carrier as hc

_mutex=threading.RLock()
_container_locks={}
_jobs={}
_slots=threading.BoundedSemaphore(2)


def root():
    from tgexport_core.paths import get_paths
    p=get_paths().data_root;p.mkdir(parents=True,exist_ok=True);return p


def inbox():
    p=root()/'runtime/integration_inbox';p.mkdir(parents=True,exist_ok=True);return p


def _identifier(value):
    if not re.fullmatch('[0-9a-f]{32}',str(value)): raise ValueError('Некорректный идентификатор.')
    return str(value)


def _write_json(path,data):
    temp=path.with_name(path.name+'.'+secrets.token_hex(8)+'.tmp')
    try:
        temp.write_text(json.dumps(data,ensure_ascii=False),encoding='utf-8');os.replace(temp,path)
    finally: temp.unlink(missing_ok=True)


def enqueue(paths,action='encrypt',*,can_delete=False):
    if action not in {'encrypt','open','send','embed'}: raise ValueError('Неизвестное действие интеграции.')
    if not paths: raise ValueError('Выберите файлы или каталоги.')
    items=[]
    for value in paths:
        p=Path(value).absolute()
        if not nx._not_link(p) or not (p.is_file() or p.is_dir()): raise ValueError('Не найден обычный файл или каталог.')
        items.append(str(p))
    identifier=secrets.token_hex(16)
    ticket={'id':identifier,'action':action,'paths':items,'can_delete':bool(can_delete),'created':time.time(),'seen':False}
    _write_json(inbox()/(identifier+'.json'),ticket)
    return identifier


def enqueue_new(destination=None):
    """Only native callers grant write authority to an external directory."""
    parent=Path(destination).absolute() if destination else root()/'zerotrace/integration'
    if destination and not parent.is_dir(): parent=parent.parent
    if not nx._not_link(parent) or not parent.is_dir():
        if destination: raise ValueError('Недоступна папка нового контейнера.')
        parent.mkdir(parents=True,exist_ok=True)
    identifier=secrets.token_hex(16)
    _write_json(inbox()/(identifier+'.json'),{'id':identifier,'action':'new','paths':[str(parent)],
        'can_delete':False,'created':time.time(),'seen':False,'native_destination':bool(destination)})
    return identifier


def ticket(identifier):
    p=inbox()/(_identifier(identifier)+'.json')
    if not p.is_file(): raise ValueError('Запрос интеграции не найден.')
    data=json.loads(p.read_text(encoding='utf-8'))
    if data.get('id')!=identifier or data.get('action') not in {'encrypt','open','send','embed','new','import'} or not isinstance(data.get('paths'),list) or (not data['paths'] and data.get('action')!='import'):
        raise ValueError('Повреждён запрос интеграции.')
    for raw in data['paths']:
        p=Path(raw)
        if not p.is_absolute() or not nx._not_link(p): raise ValueError('Недопустимый источник.')
    return data


def public_ticket(identifier):
    data=ticket(identifier)
    result={k:data[k] for k in ('id','action','can_delete','created','seen')}|{'items':[{'name':Path(p).name,'directory':Path(p).is_dir(),'size':Path(p).stat().st_size if Path(p).is_file() else 0} for p in data['paths']]}
    if data['action']=='import':
        result.update(progress=data.get('progress') or {},error=str(data.get('error') or ''))
        if os.name!='nt' and data.get('producer_pid'):
            try:os.kill(int(data['producer_pid']),0)
            except (OSError,ValueError):result['error']='Импорт был прерван. Повторите отправку файлов через «Поделиться».'
    return result


def pending():
    values=[]
    for p in sorted(inbox().glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:100]:
        try:
            item=public_ticket(p.stem)
            if not item['seen'] and not ticket(p.stem).get('quick'): values.append(item)
        except (ValueError,OSError,KeyError): pass
    return values


def acknowledge(identifier):
    data=ticket(identifier);data['seen']=True;_write_json(inbox()/(identifier+'.json'),data)


def selected_key(data):
    if data.get('custom_key'): return str(data.get('key') or '').strip()
    from tgexport_core.config import load_config
    cfg=load_config().raw or {}
    return str(cfg.get('encryption_key') or cfg.get('zerotrace_message_key') or '').strip()


def format_of(path):
    with Path(path).open('rb') as f: prefix=f.read(16)
    if prefix.startswith(nx.MAGIC): return 'noxis6'
    if prefix.startswith(b'ZEROTRACE'): return 'legacy'
    if hc.inspect(path): return 'carrier'
    return 'unknown'


def view(identifier,key):
    data=ticket(identifier)
    if len(data['paths'])!=1 or not Path(data['paths'][0]).is_file(): raise ValueError('Выберите один контейнер.')
    path=Path(data['paths'][0]);fmt=format_of(path)
    if fmt=='noxis6': result=nx.public_index(path,key)
    elif fmt=='carrier':
        with hc.archive(path,root()/'runtime/integration_embedded') as embedded: result=nx.public_index(embedded,key)
        result.update(carrier=True,carrier_name=path.name,root_name='Скрытый контейнер · '+path.name,kind='folder')
    elif fmt=='legacy':
        from crypto4_core import list_container_entries
        legacy=list_container_entries(str(path),key)
        if not legacy.ok: raise ValueError(legacy.error)
        result={'version':'legacy','kind':legacy.header.get('kind','folder'),'root_name':path.name,'locks':[],
                'entries':[{'name':e.rel_path,'size':e.size,'locks':[]} for e in legacy.entries],'directories':[]}
        dirs=set()
        for entry in result['entries']:
            for parent in Path(entry['name']).parents:
                if parent.as_posix()!='.': dirs.add(parent.as_posix())
        result['directories']=sorted(dirs)
    else: raise ValueError('Контейнер NOXIS не найден. Для файла-носителя используйте «Создать скрытый контейнер».')
    return result


def imported_files(items,path_from_token,action='encrypt'):
    if not isinstance(items,list) or not items: raise ValueError('Выберите файлы.')
    folder=root()/'integration/incoming'/secrets.token_hex(16);folder.mkdir(parents=True)
    try:
        for item in items:
            if not isinstance(item,dict): raise ValueError('Неверное описание файла.')
            source=path_from_token(str(item.get('token') or ''));name=nx.safe_name(str(item.get('name') or source.name))
            target=folder/name;target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists(): raise ValueError('Повторяющееся имя файла.')
            shutil.copyfile(source,target)
        files=[p for p in folder.iterdir()]
        if len(files)==1: return enqueue(files,action)
        return enqueue([folder],action)
    except Exception:
        shutil.rmtree(folder);raise


def _snapshot(paths):
    files,dirs=nx.inventory([Path(p) for p in paths]);result={}
    for p,_ in files:
        s=p.stat();result[str(p)]=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
    return result


def _delete_verified(paths,snapshot):
    deleted=0;skipped=[]
    for raw,expected in snapshot.items():
        p=Path(raw)
        try:
            if not nx._not_link(p): raise ValueError('source changed')
            stat=p.stat()
            if (stat.st_dev,stat.st_ino,stat.st_size,stat.st_mtime_ns)!=expected: raise ValueError('source changed')
            p.unlink();deleted+=1
        except (OSError,ValueError): skipped.append(p.name)
    for raw in paths:
        p=Path(raw)
        if p.is_dir() and nx._not_link(p):
            for base,dirs,_ in os.walk(p,topdown=False,followlinks=False):
                try: Path(base).rmdir()
                except OSError: pass
    return {'deleted':deleted,'preserved':skipped}


@contextmanager
def _file_lock(path):
    directory=root()/'runtime/integration_locks';directory.mkdir(parents=True,exist_ok=True)
    lock_path=directory/(hashlib.sha256(str(path.resolve()).casefold().encode('utf-8')).hexdigest()+'.lock')
    with lock_path.open('a+b') as handle:
        handle.seek(0,2)
        if handle.tell()==0: handle.write(b'0');handle.flush()
        handle.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc: raise ValueError('Контейнер занят другой операцией NOXIS.') from exc
        try: yield
        finally:
            handle.seek(0)
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(),fcntl.LOCK_UN)


def start_job(operation,data,path_from_token=None):
    if operation not in {'encrypt','extract','edit','verify','convert','embed','new'}: raise ValueError('Неизвестная операция.')
    for field in ('passwords','lock_changes'):
        value=data.get(field) or {}
        if not isinstance(value,dict) or any(not isinstance(k,str) or not isinstance(v,str) or len(k)>4096 or len(v)>1024 for k,v in value.items()):
            raise ValueError('Неверный список дополнительных паролей.')
    for field in ('selection','delete','add','mkdir'):
        value=data.get(field) or []
        if not isinstance(value,list): raise ValueError('Неверный список выбранных элементов.')
        if field!='add' and any(not isinstance(n,str) or len(n)>4096 for n in value): raise ValueError('Неверный путь элемента.')
    for field in ('delete_source','open_original','custom_key','inplace','native_export'):
        if field in data and not isinstance(data[field],bool): raise ValueError('Неверное значение переключателя.')
    current=ticket(str(data.get('ticket') or ''));key=selected_key(data)
    if current['action']=='import':raise ValueError('Дождитесь завершения импорта файлов.')
    if (current['action']=='new') != (operation=='new'): raise ValueError('Для нового контейнера используйте действие «Создать».')
    nx._main_key(key,b'\x00'*16)
    if data.get('delete_source') and (not current.get('can_delete') or data.get('delete_confirm')!='DELETE_SOURCE'):
        raise ValueError('Удаление оригинала требует отдельного подтверждения и доступно только для выбранных файлов Windows.')
    if data.get('inplace') and (operation!='embed' or not current.get('can_delete') or data.get('inplace_confirm')!='REPLACE_CARRIER'):
        raise ValueError('Изменение исходного носителя требует отдельного подтверждения.')
    if operation!='encrypt' and data.get('delete_source'): raise ValueError('Удаление оригинала относится только к шифрованию.')
    additions=[]
    for item in data.get('add') or []:
        if not isinstance(item,dict): raise ValueError('Неверное описание добавляемого файла.')
        if path_from_token is None: raise ValueError('Добавление файлов недоступно.')
        additions.append((path_from_token(str(item.get('token') or '')),nx.safe_name(str(item.get('name') or ''))))
    native_sources=None
    if data.get('native_add'):
        native=ticket(str(data['native_add']))
        if operation!='edit' or not native.get('can_delete'): raise ValueError('Не подтверждён выбор файлов Windows.')
        native_sources=[Path(p) for p in native['paths']]
        nx.safe_name(str(data.get('add_prefix') or ''),root=True)
    if not _slots.acquire(blocking=False): raise ValueError('Уже выполняются две операции. Дождитесь завершения.')
    identifier=secrets.token_hex(16)
    with _mutex:
        for old in list(_jobs):
            if len(_jobs)<100: break
            if _jobs[old]['state'] in {'done','error'}: del _jobs[old]
        _jobs[identifier]={'id':identifier,'state':'queued','operation':operation,'bytes':0,'current':'','error':'','_files':[],'phase':'queued','phase_started':time.time(),'started':time.time(),'total_bytes':None,'total_files':None,'completed_files':0}
    threading.Thread(target=_worker,args=(identifier,operation,current,key,dict(data),additions,native_sources),daemon=True,name='noxis-integration').start()
    return identifier


def _worker(identifier,operation,current,key,data,additions,native_sources=None):
    def update(**values):
        with _mutex: _jobs[identifier].update(values)
    def progress(name,count):
        with _mutex:
            _jobs[identifier]['current']=name;_jobs[identifier]['bytes']+=count
    def event(phase,**values):
        with _mutex:
            row=_jobs[identifier]
            if row.get('phase')!=phase:row.update(phase=phase,phase_started=time.time(),bytes=0,completed_files=0)
            row.update(values)
    progress.event=event
    paths=[Path(p) for p in current['paths']];passwords=dict(data.get('passwords') or {});compression=str(data.get('compression') or 'auto')
    try:
        update(state='running');outputs=[];extra={}
        if native_sources is not None:
            files,dirs=nx.inventory(native_sources,progress)
            base=nx.safe_name(str(data.get('add_prefix') or ''),root=True)
            source_prefix=native_sources[0].name+'/' if len(native_sources)==1 and native_sources[0].is_dir() else ''
            prefix=(base+'/' if base else '')+source_prefix
            additions.extend((path,nx.safe_name(prefix+name)) for path,name in files)
            requested=list(data.get('mkdir') or [])
            if source_prefix:requested.append(prefix.rstrip('/'))
            requested.extend(nx.safe_name(prefix+name) for name in dirs if name)
            data={**data,'mkdir':requested}
        if operation=='new':
            name=nx.safe_name(str(data.get('name') or 'Новый контейнер'))
            if '/' in name: raise ValueError('Укажите только имя контейнера, без пути.')
            if not name.lower().endswith('.noxisc'): name+='.noxisc'
            parent=paths[0]
            if len(paths)!=1 or not parent.is_dir() or not nx._not_link(parent): raise ValueError('Папка назначения недоступна.')
            output=parent/name
            runtime=root()/'runtime';runtime.mkdir(parents=True,exist_ok=True)
            with tempfile.TemporaryDirectory(prefix='new-container-',dir=runtime) as temporary:
                folder=Path(temporary)/name[:-7];folder.mkdir()
                candidate=Path(temporary)/'new.noxisc'
                nx.create([folder],candidate,key,passwords=passwords,compression=compression)
                nx.verify(candidate,key,passwords=passwords)
                # Publish atomically on the destination volume; never overwrite.
                staged=parent/('.noxis-'+identifier+'.tmp')
                try:
                    with staged.open('xb') as stream, candidate.open('rb') as source:
                        shutil.copyfileobj(source,stream,1024*1024);stream.flush();os.fsync(stream.fileno())
                    nx._publish(staged,output)
                finally: staged.unlink(missing_ok=True)
            outputs=[output];extra['ticket']=enqueue([output],'open');acknowledge(extra['ticket'])
        elif operation=='embed':
            if len(paths)!=1 or not paths[0].is_file(): raise ValueError('Выберите один файл-носитель.')
            if hc.inspect(paths[0]): raise ValueError('В носителе уже есть контейнер. Откройте его для добавления файлов.')
            parent=paths[0].parent if current.get('can_delete') and os.name=='nt' else root()/'zerotrace/integration'
            parent.mkdir(parents=True,exist_ok=True)
            target=paths[0] if data.get('inplace') else parent/(paths[0].stem+'_noxis_'+identifier[:6]+paths[0].suffix)
            with tempfile.TemporaryDirectory(prefix='noxis-embed-',dir=root()/'runtime') as temporary:
                directory=Path(temporary)/'Скрытый контейнер';directory.mkdir()
                embedded=Path(temporary)/'payload.noxisc'
                nx.create([directory],embedded,key,passwords=passwords,compression=compression)
                if additions: nx.edit(embedded,key,add=additions,passwords=passwords,compression=compression,progress=progress)
                with _file_lock(paths[0]): hc.pack(paths[0],embedded,target,key,passwords=passwords,replace=bool(data.get('inplace')))
            outputs=[target];extra['ticket']=enqueue([target],'open');acknowledge(extra['ticket'])
        elif operation=='encrypt':
            snap=_snapshot(paths) if data.get('delete_source') else None
            single=len(paths)==1 and paths[0].is_file()
            extension='.noxis' if single else '.noxisc'
            parent=paths[0].parent if current.get('can_delete') and os.name=='nt' else root()/'zerotrace/integration'
            parent.mkdir(parents=True,exist_ok=True)
            output_name=nx.safe_name(str(data.get('output_name') or paths[0].name+extension))
            if '/' in output_name: raise ValueError('Укажите только имя результата, без пути.')
            if not output_name.lower().endswith(extension): output_name+=extension
            output=parent/output_name
            if output.exists(): output=parent/(output.stem+'_'+secrets.token_hex(3)+extension)
            nx.create(paths,output,key,passwords=passwords,compression=compression,progress=progress)
            update(state='verifying',current='Проверка целостности контейнера')
            nx.verify(output,key,passwords=passwords,progress=progress)
            outputs=[output];extra['ticket']=enqueue([output],'open')
            acknowledge(extra['ticket'])
            if snap is not None: extra['source_cleanup']=_delete_verified(paths,snap)
        elif operation in {'extract','convert'}:
            if len(paths)!=1: raise ValueError('Выберите один контейнер.')
            output=root()/'downloads/integration'/identifier
            fmt=format_of(paths[0])
            if fmt=='noxis6': outputs=nx.extract(paths[0],output,key,passwords=passwords,selection=data.get('selection'),progress=progress)
            elif fmt=='carrier':
                with hc.archive(paths[0],root()/'runtime/integration_embedded') as embedded:
                    outputs=nx.extract(embedded,output,key,passwords=passwords,selection=data.get('selection'),progress=progress)
            elif fmt=='legacy':
                from crypto4_core import extract_container_entries_to_path
                result=extract_container_entries_to_path(str(paths[0]),str(output),key,selected_rel_paths=data.get('selection') or None,preserve_root=False,workers=2)
                if not result.ok: raise ValueError(result.error)
                outputs=[p for p in output.rglob('*') if p.is_file()]
            else: raise ValueError('Неизвестный формат контейнера.')
            if operation=='extract': update(_export_root=str(output))
            if operation=='convert':
                target=root()/'zerotrace/integration'/(paths[0].stem+'_'+identifier[:6]+'.noxisc')
                nx.create([output],target,key,compression=compression)
                nx.verify(target,key);outputs=[target];extra['ticket']=enqueue([target],'open');acknowledge(extra['ticket'])
            elif not data.get('native_export') and (len(outputs)!=1 or (any(p.is_dir() for p in output.iterdir()) and not (len(data.get('selection') or [])==1 and (output/nx.safe_name(data['selection'][0])).is_file()))):
                bundle=output.parent/(paths[0].stem+'_'+identifier[:6]+'_extracted.zip')
                with zipfile.ZipFile(bundle,'w',compression=zipfile.ZIP_STORED) as z:
                    for p in output.rglob('*'):
                        z.write(p,p.relative_to(output).as_posix())
                outputs.insert(0,bundle)
            if operation=='extract' and data.get('open_original') and current['action']=='open' and os.name=='nt' and len(outputs)==1:
                if outputs[0].suffix.lower() in {'.txt','.csv','.pdf','.png','.jpg','.jpeg','.webp','.gif','.mp3','.mp4','.wav','.ogg','.m4a','.docx','.xlsx','.pptx','.odt','.ods','.zip'}:
                    os.startfile(str(outputs[0]));extra['opened']=True
        else:
            if len(paths)!=1: raise ValueError('Выберите один контейнер.')
            name=str(paths[0].resolve())
            with _mutex: lock=_container_locks.setdefault(name,threading.Lock())
            with lock, _file_lock(paths[0]):
                if format_of(paths[0])=='carrier':
                    original_carrier=hc._stat(paths[0])
                    with hc.archive(paths[0],root()/'runtime/integration_embedded') as embedded:
                        if operation=='verify': nx.verify(embedded,key,passwords=passwords,selection=data.get('selection'),progress=progress)
                        else:
                            nx.edit(embedded,key,add=additions,delete=data.get('delete'),mkdir=data.get('mkdir'),passwords=passwords,lock_changes=data.get('lock_changes'),compression=compression,progress=progress)
                            updated={**passwords,**(data.get('lock_changes') or {})};updated={k:v for k,v in updated.items() if v}
                            hc.pack(paths[0],embedded,paths[0],key,passwords=updated,replace=True,expected_source=original_carrier)
                    if operation=='edit': extra['index']=view(current['id'],key)
                elif operation=='verify':
                    if format_of(paths[0])=='noxis6': nx.verify(paths[0],key,passwords=passwords,selection=data.get('selection'),progress=progress)
                    else:
                        from crypto4_core import extract_container_entries_to_path
                        directory=root()/'runtime/integration_verify';directory.mkdir(parents=True,exist_ok=True)
                        with tempfile.TemporaryDirectory(prefix='legacy-',dir=directory) as temporary:
                            result=extract_container_entries_to_path(str(paths[0]),temporary,key,selected_rel_paths=data.get('selection') or None,preserve_root=False,workers=2)
                            if not result.ok: raise ValueError(result.error)
                else:
                    if format_of(paths[0])!='noxis6': raise ValueError('Сначала преобразуйте старый контейнер в NOXIS6.')
                    extra['index']=nx.edit(paths[0],key,add=additions,delete=data.get('delete'),mkdir=data.get('mkdir'),passwords=passwords,lock_changes=data.get('lock_changes'),compression=compression,progress=progress)
            outputs=[paths[0]]
        update(state='done',_files=[str(p) for p in outputs],file_count=len(outputs),files=[] if data.get('native_export') else [{'name':p.name,'size':p.stat().st_size} for p in outputs],**extra)
    except Exception as exc: update(state='error',error=str(exc) or type(exc).__name__)
    finally: _slots.release()


def job_status(identifier):
    with _mutex:
        job=_jobs[_identifier(identifier)]
        result={k:v for k,v in job.items() if not k.startswith('_')}
        elapsed=max(.001,time.time()-job.get('phase_started',time.time()))
        result['speed']=job['bytes']/elapsed
        total=job.get('total_bytes')
        result['progress']=min(1,job['bytes']/total) if total else None
        result['eta']=(max(0,total-job['bytes'])/result['speed']) if total and result['speed']>0 else None
        return result


def result_file(identifier,index=0):
    with _mutex:
        job=_jobs[_identifier(identifier)]
        if job['state']!='done' or not 0<=index<len(job['_files']): raise ValueError('Результат ещё не готов.')
        return Path(job['_files'][index])


def prepare_native_export(identifier):
    """Grant native hosts access only to a completed extraction's private tree."""
    with _mutex:
        job=_jobs[_identifier(identifier)]
        if job['state']!='done' or job['operation']!='extract' or not job.get('_export_root'):
            raise ValueError('Извлечение ещё не завершено.')
        folder=Path(job['_export_root'])
    expected=root()/'downloads/integration'/identifier
    if folder.resolve()!=expected.resolve() or not folder.is_dir() or not nx._not_link(folder):
        raise ValueError('Недопустимая папка результата.')
    entries=[]
    for path in sorted(folder.rglob('*')):
        if not nx._not_link(path): raise ValueError('Ссылки в результатах недопустимы.')
        name=nx.safe_name(path.relative_to(folder).as_posix())
        entries.append({'name':name,'directory':path.is_dir(),'size':path.stat().st_size if path.is_file() else 0})
    token=secrets.token_hex(16)
    directory=root()/'runtime/integration_exports';directory.mkdir(parents=True,exist_ok=True)
    _write_json(directory/(token+'.json'),{'id':token,'job':identifier,'root':str(folder.resolve()),'entries':entries,'created':time.time()})
    return token


def container_file(identifier):
    data=ticket(identifier)
    if len(data['paths'])!=1: raise ValueError('Выберите один контейнер.')
    path=Path(data['paths'][0])
    if not path.is_file() or format_of(path) not in {'noxis6','legacy','carrier'}:
        raise ValueError('Защищённый контейнер не найден.')
    return path


def attachment_file(identifier,index):
    data=ticket(identifier)
    if not 0<=index<len(data['paths']): raise ValueError('Не найден файл.')
    p=Path(data['paths'][index])
    if not p.is_file() or p.stat().st_size>8*1024*1024: raise ValueError('Для NØXIS Messenger нужен файл не более 8 МиБ.')
    return p


_VERBS=[r'*\shell\NOXIS.Encrypt',r'Directory\shell\NOXIS.Encrypt',r'*\shell\NOXIS.Send']
_MENU=r'AllFilesystemObjects\shell\NOXIS'
_MENUS=[r'*\shell\NOXIS',r'Directory\shell\NOXIS']
_EXTS={'.noxis':'NOXIS.File6','.noxisc':'NOXIS.Container6'}


def install_windows(enable=True):
    if os.name!='nt': raise ValueError('Этот переключатель предназначен для Windows.')
    if not getattr(sys,'frozen',False): raise ValueError('Интеграция Windows включается из собранного NOXIS.exe.')
    import winreg
    base='Software\\Classes\\';exe=str(Path(sys.executable).resolve())
    from noxis_quick import helper_path
    helper=helper_path();launcher=str(helper) if helper.is_file() else exe
    def put(path,name,value):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,base+path) as h: winreg.SetValueEx(h,name,0,winreg.REG_SZ,value)
    def remove(path):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+path,0,winreg.KEY_READ|winreg.KEY_WRITE) as h:
                children=[]
                while True:
                    try: children.append(winreg.EnumKey(h,len(children)))
                    except OSError: break
            for child in children: remove(path+'\\'+child)
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER,base+path)
        except FileNotFoundError: pass
    if enable:
        put('noxis','','URL:NOXIS Cloud')
        put('noxis','URL Protocol','')
        put(r'noxis\DefaultIcon','',exe+',0')
        put(r'noxis\shell\open\command','',f'"{launcher}" "%1"')
        for verb in _VERBS: remove(verb)
        remove(_MENU)
        for menu in _MENUS:
            put(menu,'MUIVerb','NOXIS');put(menu,'Icon',exe+',0');put(menu,'SubCommands','');put(menu,'Position','Top')
            for order,action,label in [('01','encrypt','Зашифровать файл или папку'),('02','open','Открыть в NOXIS / скрытые блоки'),('03','embed','Создать скрытый контейнер'),('04','send','Отправить в NOXIS Messenger')]:
                verb=menu+'\\shell\\'+order+action
                put(verb,'MUIVerb',label);put(verb,'Icon',exe+',0')
                put(verb+'\\command','',f'"{launcher}" --integration {action} -- "%1"')
        for extension,progid in _EXTS.items():
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+extension) as h: old=winreg.QueryValueEx(h,'')[0]
            except FileNotFoundError: old=''
            if not old or old==progid: put(extension,'',progid)
            put(extension+'\\OpenWithProgids',progid,'')
            put(progid,'','Защищённый файл NOXIS' if extension=='.noxis' else 'Контейнер NOXIS')
            file_icon=Path(exe).with_name('NOXIS.File.ico' if extension=='.noxis' else 'NOXIS.Container.ico')
            put(progid+'\\DefaultIcon','',(str(file_icon) if file_icon.is_file() else exe)+',0')
            put(progid+'\\shell\\open\\command','',f'"{launcher}" --integration open -- "%1"')
        if helper.is_file():
            put(r'.noxisc\ShellNew','Command',f'"{helper}" --shell-new "%1"')
            put(r'.noxisc\ShellNew','MenuText','Контейнер NOXIS')
        put(r'.zerotrace\OpenWithProgids','NOXIS.Container6','')
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+r'noxis\shell\open\command') as h:
                own_protocol=launcher.casefold() in str(winreg.QueryValueEx(h,'')[0]).casefold()
            if own_protocol:remove('noxis')
        except FileNotFoundError:pass
        for verb in _VERBS: remove(verb)
        remove(_MENU)
        for menu in _MENUS: remove(menu)
        remove(r'.noxisc\ShellNew')
        for extension,progid in _EXTS.items():
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+extension,0,winreg.KEY_READ|winreg.KEY_WRITE) as h:
                    if winreg.QueryValueEx(h,'')[0]==progid: winreg.DeleteValue(h,'')
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+extension+'\\OpenWithProgids',0,winreg.KEY_WRITE) as h: winreg.DeleteValue(h,progid)
            except FileNotFoundError: pass
            remove(progid)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,base+r'.zerotrace\OpenWithProgids',0,winreg.KEY_WRITE) as h: winreg.DeleteValue(h,'NOXIS.Container6')
        except FileNotFoundError: pass
    ctypes.windll.shell32.SHChangeNotify(0x08000000,0,None,None)
    return windows_status()


def windows_status():
    installed=False
    if os.name=='nt':
        import winreg
        try:
            installed=True
            for menu in _MENUS:
                for verb,action in [('01encrypt','encrypt'),('02open','open'),('03embed','embed'),('04send','send')]:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,'Software\\Classes\\'+menu+'\\shell\\'+verb+'\\command') as h:
                        command=winreg.QueryValueEx(h,'')[0]
                        from noxis_quick import helper_path
                        launcher=helper_path() if helper_path().is_file() else Path(sys.executable).resolve()
                        expected=f'"{launcher}" --integration {action} -- "%1"'
                        installed=installed and command.casefold()==expected.casefold()
        except FileNotFoundError: installed=False
    return {'windows':os.name=='nt','enabled':installed,'formats':['.noxis','.noxisc','.zerotrace'],'carrier_extensions':list(hc.SUPPORTED),'format_version':6}


def publish_server(port):
    _write_json(root()/'runtime/integration_server.json',{'port':int(port),'pid':os.getpid()})


def handle_cli(argv):
    if '--integration' not in argv: return None
    index=argv.index('--integration');parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['encrypt','open','send','embed','install','uninstall']);parser.add_argument('paths',nargs='*')
    args=parser.parse_args(argv[index+1:])
    if args.action in {'install','uninstall'}: install_windows(args.action=='install');return 0
    if os.name=='nt' and getattr(sys,'frozen',False):
        from noxis_quick import helper_path
        helper=helper_path()
        if helper.is_file():
            import subprocess
            subprocess.Popen([str(helper),'--integration',args.action,'--',*args.paths],creationflags=0x08000000,close_fds=True)
            return 0
    identifier=enqueue(args.paths,args.action,can_delete=True)
    try:
        rendezvous=json.loads((root()/'runtime/integration_server.json').read_text());port=int(rendezvous['port'])
        if not 1024<=port<=65535: raise ValueError('invalid port')
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/noxis/integration/ping',timeout=2) as response: info=json.load(response)
        if info.get('app')!='NOXIS' or info.get('pid')!=rendezvous.get('pid'): raise ValueError('not NOXIS')
        webbrowser.open(f'http://127.0.0.1:{port}/#integration?ticket={identifier}');return 0
    except (OSError,ValueError,KeyError):
        os.environ['NOXIS_START_ROUTE']='#integration?ticket='+identifier
        sys.argv=[sys.argv[0],'--browser']
        from noxis_data_transfer import apply_pending_restore
        apply_pending_restore(root())
        from noxis_runtime_diagnostics import start_runtime_diagnostics
        start_runtime_diagnostics()
        from noxis_webview_entry import main
        return main()


def http_get(handler,path,qs):
    from noxis_core.server import _send_file_stream,_content_disposition
    from tgexport_core import server_dashboard as legacy
    def argument(name,default=''): return str((qs.get(name) or [default])[0])
    try:
        if path.endswith('/pending'): result={'items':pending()}
        elif path.endswith('/ticket'): result={'ticket':public_ticket(argument('ticket'))}
        elif path.endswith('/status'): result=windows_status()
        elif path.endswith('/job'): result={'job':job_status(argument('id'))}
        elif path.endswith('/download'):
            file=container_file(argument('ticket'))
            return _send_file_stream(handler,file,'application/octet-stream',_content_disposition('attachment',file.name))
        elif path.endswith('/result') or path.endswith('/attachment'):
            index=int(argument('index','0'))
            file=result_file(argument('id'),index) if path.endswith('/result') else attachment_file(argument('ticket'),index)
            return _send_file_stream(handler,file,mimetypes.guess_type(file.name)[0] or 'application/octet-stream',_content_disposition('attachment',file.name))
        else: return legacy._send_json(handler,{'ok':False,'error':'Неизвестная операция.'},404)
        return legacy._send_json(handler,{'ok':True,**result})
    except (ValueError,OSError,KeyError,TypeError) as exc:
        return legacy._send_json(handler,{'ok':False,'error':str(exc) or 'Операция недоступна.'},400)


def http_post(handler,path,data):
    from noxis_core.server import _path_from_token
    from tgexport_core import server_dashboard as legacy
    try:
        if not isinstance(data,dict): raise ValueError('Требуется объект параметров.')
        if path.endswith('/configure'): result=install_windows(data.get('enabled') is True)
        elif path.endswith('/ack'): acknowledge(str(data.get('ticket') or ''));result={}
        elif path.endswith('/from-token'): result={'ticket':enqueue([_path_from_token(str(data.get('token') or ''))],'open')}
        elif path.endswith('/select'): result={'ticket':imported_files(data.get('items'),_path_from_token,str(data.get('action') or 'encrypt'))}
        elif path.endswith('/new'):
            result={'ticket':enqueue_new()}
        elif path.endswith('/view'): result={'index':view(str(data.get('ticket') or ''),selected_key(data))}
        elif path.endswith('/export-ready'): result={'export_token':prepare_native_export(str(data.get('job') or ''))}
        elif path.endswith('/start'): result={'id':start_job(str(data.get('operation') or ''),data,_path_from_token)}
        else: return legacy._send_json(handler,{'ok':False,'error':'Неизвестная операция.'},404)
        return legacy._send_json(handler,{'ok':True,**result})
    except (ValueError,OSError,KeyError,TypeError) as exc:
        return legacy._send_json(handler,{'ok':False,'error':str(exc) or 'Операция недоступна.'},400)
