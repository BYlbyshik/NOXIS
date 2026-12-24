"""Cloud key envelopes. Secret material never reaches the bot in plaintext."""
from __future__ import annotations
import base64
import hashlib
import json
import re
import secrets
from urllib.parse import urlsplit
from noxis_crypto_aead import ChaCha20Poly1305

PART_BYTES = 1_000_000_000

def b64(raw):
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')

def unb64(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_-]*',value):
        raise ValueError('Некорректные данные ключа.')
    return base64.urlsafe_b64decode(value+'='*((-len(value))%4))

def seal(secret, value, context):
    salt=secrets.token_bytes(16);nonce=secrets.token_bytes(12)
    key=hashlib.scrypt(str(secret).encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
    raw=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
    return {'v':1,'s':b64(salt),'n':b64(nonce),'c':b64(ChaCha20Poly1305(key).encrypt(nonce,raw,context.encode()))}

def open_envelope(secret, envelope, context):
    try:
        if envelope['v']==3:
            key=unb64(secret);nonce=unb64(envelope['n']);raw=unb64(envelope['c'])
            if len(key)!=32 or len(nonce)!=12 or len(raw)>256*1024:raise ValueError()
            return json.loads(ChaCha20Poly1305(key).decrypt(nonce,raw,context.encode()))
        if envelope['v']!=1:raise ValueError()
        salt=unb64(envelope['s']);nonce=unb64(envelope['n']);raw=unb64(envelope['c'])
        if len(salt)!=16 or len(nonce)!=12 or len(raw)>256*1024:raise ValueError()
        key=hashlib.scrypt(str(secret).encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
        return json.loads(ChaCha20Poly1305(key).decrypt(nonce,raw,context.encode()))
    except Exception as exc:
        raise ValueError('Ключ или пароль не подходит.') from exc

def seal_key(secret,value,context):
    """Random 256-bit vault keys need no password KDF for every catalogue row."""
    key=unb64(secret);nonce=secrets.token_bytes(12)
    if len(key)!=32:raise ValueError('Некорректный ключ Cloud.')
    raw=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
    return {'v':3,'n':b64(nonce),'c':b64(ChaCha20Poly1305(key).encrypt(nonce,raw,context.encode()))}

def recovery_code():
    return '-'.join(re.findall('.{1,8}',base64.b32encode(secrets.token_bytes(32)).decode().rstrip('=')))

def make_link(bot,share_id,token,secret_payload):
    bot=bot.lstrip('@')
    if not re.fullmatch(r'[A-Za-z0-9_]{5,32}',bot) or not re.fullmatch(r'[a-f0-9]{32}',share_id):
        raise ValueError('Некорректный адрес Cloud.')
    payload=b64(json.dumps({'t':token,**secret_payload},separators=(',',':')).encode())
    return f'noxis://cloud/{bot}/{share_id}#{payload}'

def parse_link(value):
    if len(str(value))>16384:raise ValueError('Ссылка слишком длинная.')
    u=urlsplit(str(value).strip());parts=u.path.strip('/').split('/')
    if u.scheme!='noxis' or u.netloc!='cloud' or len(parts)!=2 or u.query:
        raise ValueError('Ожидается ссылка noxis://cloud/…')
    bot,share_id=parts
    if not re.fullmatch(r'[A-Za-z0-9_]{5,32}',bot) or not re.fullmatch(r'[a-f0-9]{32}',share_id):raise ValueError('Некорректная ссылка.')
    try:payload=json.loads(unb64(u.fragment))
    except Exception as exc:raise ValueError('Повреждена ссылка Cloud.') from exc
    if not isinstance(payload,dict) or not re.fullmatch(r'[A-Za-z0-9_-]{43}',str(payload.get('t') or '')):raise ValueError('Повреждена ссылка Cloud.')
    return bot,share_id,payload
