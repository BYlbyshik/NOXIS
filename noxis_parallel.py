"""Shared native-crypto workers; bounded buffers rather than file-count caps."""
from __future__ import annotations
import ctypes
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from noxis_crypto_aead import ChaCha20Poly1305

_pool=None
_lock=threading.Lock()
_memory_value=0
_memory_at=0

def _read_available_memory():
    try:
        if os.name=='nt':
            class Memory(ctypes.Structure):
                _fields_=[('length',ctypes.c_ulong),('load',ctypes.c_ulong)]+[(name,ctypes.c_ulonglong) for name in ('total','available','page_total','page_available','virtual_total','virtual_available','extended')]
            memory=Memory();memory.length=ctypes.sizeof(memory)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):return int(memory.available)
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):return int(line.split()[1])*1024
    except (OSError,ValueError,AttributeError):pass
    return 512*1024*1024

def available_memory():
    global _memory_value,_memory_at
    now=time.monotonic()
    if now-_memory_at>.5 or not _memory_value:
        _memory_value=_read_available_memory();_memory_at=now
    return _memory_value

def index_budget():
    # The index is authenticated before JSON parsing; leave room for ciphertext,
    # UTF-8 decoding and Python objects. EVP itself accepts signed-int lengths.
    return min(0x7FFFFF00,max(1024*1024,available_memory()//8))

def worker_count():
    count=(getattr(os,'process_cpu_count',os.cpu_count)() or 1)
    try:count=min(count,len(os.sched_getaffinity(0)))
    except (AttributeError,OSError):pass
    try:count=min(count,max(1,int(os.environ.get('NOXIS_CRYPTO_WORKERS',count))))
    except ValueError:pass
    if ChaCha20Poly1305.__name__.startswith('PurePython'):return 1
    return max(1,min(count,max(1,available_memory()//8//(3*1024*1024))))

def pipeline_window():
    # Three blocks cover input, compressed data and authenticated output.
    return max(2,min(worker_count()*2,max(2,min(512*1024*1024,available_memory()//8)//(3*1024*1024))))

def executor():
    global _pool
    with _lock:
        if _pool is None:_pool=ThreadPoolExecutor(max_workers=worker_count(),thread_name_prefix='noxis-crypto')
        return _pool

def info():
    name=ChaCha20Poly1305.__name__
    return {'workers':worker_count(),'backend':'OpenSSL EVP' if name.startswith('OpenSSL') else 'Python' if name.startswith('PurePython') else 'cryptography / OpenSSL','native':not name.startswith('PurePython')}
