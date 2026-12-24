"""Portable NOXIS6 archives inside image/video carriers, with atomic updates.

PNG uses a private ancillary chunk; MP4/MOV uses a free box. JPEG/GIF/BMP
keep their complete original byte stream and put the archive after it.
The encrypted archive never becomes plaintext while opening/editing a carrier.
"""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import zlib
import noxis_container as nx

MAGIC=b'NXHIDE1!'
FOOTER=struct.Struct('>8sB7xQQQ32s32s')
PNG=b'\x89PNG\r\n\x1a\n'
IEND=b'\x00\x00\x00\x00IEND\xaeB`\x82'
SUPPORTED=('.png','.jpg','.jpeg','.gif','.bmp','.mp4','.mov','.m4v')


def _stat(path):
    value=Path(path).stat()
    return value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns


def inspect(path):
    path=Path(path)
    if not path.is_file() or not nx._not_link(path): raise ValueError('Нужен обычный файл-носитель.')
    size=path.stat().st_size
    with path.open('rb') as f:
        for tail in (0,16):
            if size<FOOTER.size+tail: continue
            f.seek(size-tail-FOOTER.size);raw=f.read(FOOTER.size)
            if raw[:8]!=MAGIC: continue
            _,mode,base,start,length,base_hash,archive_hash=FOOTER.unpack(raw)
            if mode not in {0,1,2} or length<64 or base<8 or start<8 or start+length+FOOTER.size+tail!=size:
                raise ValueError('Повреждён скрытый контейнер NOXIS.')
            if mode==0 and (tail or start!=base): raise ValueError('Повреждён носитель.')
            if mode==1:
                if tail!=16 or start!=base-4: raise ValueError('Повреждён PNG-носитель.')
                f.seek(0)
                if f.read(8)!=PNG: raise ValueError('Повреждена сигнатура PNG.')
                f.seek(start-8)
                if f.read(8)!=struct.pack('>I4s',length+FOOTER.size,b'noXi'): raise ValueError('Повреждён блок PNG.')
                f.seek(-12,2)
                if f.read(12)!=IEND: raise ValueError('Повреждён конец PNG.')
            if mode==2:
                if tail or start-base not in {8,16}: raise ValueError('Повреждён MP4-носитель.')
                f.seek(base);box=f.read(start-base)
                expected=struct.pack('>I4s',length+FOOTER.size+8,b'free') if start-base==8 else struct.pack('>I4sQ',1,b'free',length+FOOTER.size+16)
                if box!=expected: raise ValueError('Повреждён блок MP4.')
            return {'mode':mode,'base_size':base,'start':start,'length':length,'base_hash':base_hash,'archive_hash':archive_hash,'footer':raw}
    return None


def _copy(source,destination,start,length,digest=None,crc=None):
    source.seek(start)
    while length:
        block=source.read(min(length,nx.CHUNK))
        if not block: raise ValueError('Файл-носитель обрезан.')
        if destination is not None: destination.write(block)
        if digest is not None: digest.update(block)
        if crc is not None: crc=zlib.crc32(block,crc)
        length-=len(block)
    return crc


def _base(path,out,info=None):
    digest=hashlib.sha256()
    with Path(path).open('rb') as source:
        if info and info['mode']==1:
            _copy(source,out,0,info['base_size']-12,digest)
            if out is not None: out.write(IEND)
            digest.update(IEND)
        else: _copy(source,out,0,info['base_size'] if info else Path(path).stat().st_size,digest)
    return digest.digest()


def validate(path,info=None):
    info=info or inspect(path)
    if info is None: raise ValueError('Скрытый контейнер NOXIS не найден.')
    if _base(path,None,info)!=info['base_hash']: raise ValueError('Видимая часть носителя повреждена или изменена.')
    digest=hashlib.sha256()
    with Path(path).open('rb') as f:
        _copy(f,None,info['start'],info['length'],digest)
        if digest.digest()!=info['archive_hash']: raise ValueError('Скрытый контейнер повреждён.')
        if info['mode']==1:
            crc=zlib.crc32(b'noXi')
            crc=_copy(f,None,info['start'],info['length']+FOOTER.size,crc=crc)
            if struct.unpack('>I',f.read(4))[0]!=crc&0xffffffff: raise ValueError('Не совпадает контрольная сумма PNG.')
    return info


def _kind(path,info):
    if info: return info['mode']
    p=Path(path)
    if p.suffix.lower() not in SUPPORTED: raise ValueError('Носитель должен быть PNG, JPEG, GIF, BMP или MP4/MOV. Текстовые документы и другие форматы не изменяются.')
    with p.open('rb') as f:
        prefix=f.read(16)
        if prefix.startswith(PNG):
            # Require a well-formed PNG stream and preserve every original chunk.
            pos=8;size=p.stat().st_size
            while pos<size:
                f.seek(pos);header=f.read(8)
                if len(header)!=8: break
                length,kind=struct.unpack('>I4s',header)
                if length>0x7fffffff or pos+12+length>size: break
                crc=_copy(f,None,pos+8,length,crc=zlib.crc32(kind))
                if f.read(4)!=struct.pack('>I',crc&0xffffffff): break
                pos+=length+12
                if kind==b'IEND':
                    if length==0 and pos==size:return 1
                    break
            raise ValueError('PNG повреждён или уже содержит сторонний хвост. Сохраните чистую копию изображения.')
        if prefix[:2]==b'\xff\xd8' or prefix[:6] in {b'GIF87a',b'GIF89a'} or prefix[:2]==b'BM':return 0
        if prefix[4:8]==b'ftyp':return 2
    raise ValueError('Содержимое файла не соответствует поддерживаемому формату носителя.')


@contextmanager
def archive(path,temporary_root):
    before=_stat(path);info=validate(path)
    Path(temporary_root).mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='carrier-',dir=temporary_root) as directory:
        target=Path(directory)/'payload.noxisc'
        with Path(path).open('rb') as source,target.open('xb') as out:
            _copy(source,out,info['start'],info['length'])
        if _stat(path)!=before: raise ValueError('Носитель изменился во время чтения.')
        yield target


def pack(carrier,payload,destination,key,*,passwords=None,replace=False,expected_source=None):
    carrier=Path(carrier);payload=Path(payload);destination=Path(destination)
    if not nx._not_link(carrier) or not carrier.is_file(): raise ValueError('Нужен обычный файл-носитель.')
    before=_stat(carrier);info=inspect(carrier)
    if expected_source is not None and before!=expected_source: raise ValueError('Носитель изменился в другой программе.')
    if info: validate(carrier,info)
    mode=_kind(carrier,info)
    if destination.resolve()==carrier.resolve() and not replace: raise ValueError('Замена носителя требует подтверждения.')
    if replace and destination.resolve()!=carrier.resolve(): raise ValueError('Заменять можно только выбранный носитель.')
    if destination.exists() and not (replace and destination.resolve()==carrier.resolve()): raise FileExistsError('Выходной файл уже существует.')
    nx.verify(payload,key,passwords=passwords)
    length=payload.stat().st_size;base=info['base_size'] if info else before[2]
    if mode==1 and length+FOOTER.size>0x7fffffff: raise ValueError('Для PNG скрытый контейнер должен быть меньше 2 ГиБ.')
    base_hash=_base(carrier,None,info)
    with payload.open('rb') as f: archive_hash=hashlib.file_digest(f,'sha256').digest()
    destination.parent.mkdir(parents=True,exist_ok=True)
    fd,temporary=tempfile.mkstemp(prefix='.noxis-carrier-',suffix=carrier.suffix,dir=destination.parent)
    try:
        with os.fdopen(fd,'wb') as out,carrier.open('rb') as source,payload.open('rb') as encrypted:
            _copy(source,out,0,base-12 if mode==1 else base)
            crc=None
            if mode==1:
                out.write(struct.pack('>I4s',length+FOOTER.size,b'noXi'));crc=zlib.crc32(b'noXi')
            elif mode==2:
                total=length+FOOTER.size+8
                out.write(struct.pack('>I4s',total,b'free') if total<=0xffffffff else struct.pack('>I4sQ',1,b'free',total+8))
            start=out.tell();crc=_copy(encrypted,out,0,length,crc=crc)
            footer=FOOTER.pack(MAGIC,mode,base,start,length,base_hash,archive_hash);out.write(footer)
            if mode==1:
                crc=zlib.crc32(footer,crc);out.write(struct.pack('>I',crc&0xffffffff));out.write(IEND)
            out.flush();os.fsync(out.fileno())
        validate(temporary)
        if _stat(carrier)!=before: raise ValueError('Исходный носитель изменился во время записи.')
        if replace: os.replace(temporary,destination)
        else: nx._publish(temporary,destination)
        return destination
    finally: Path(temporary).unlink(missing_ok=True)
