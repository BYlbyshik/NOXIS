"""Correlated RPC replies on one live Telegram client; no automatic resends."""
from __future__ import annotations
import asyncio,contextlib,io,time
from typing import Any,Callable
from noxis_bridge_protocol import (PacketReassembler,decode_chunk,decode_file_packet,FILE_CAPTION,MAX_FILE_PACKET_BYTES)


class _BoundedBuffer(io.BytesIO):
    def write(self,data):
        if self.tell()+len(data)>MAX_FILE_PACKET_BYTES+64:
            raise ValueError('Telegram control document exceeds the protocol limit')
        return super().write(data)


class ReplyBroker:
    def __init__(self,client:Any,bot:Any):
        from telethon import events
        self.client=client;self.bot=bot;self.bot_id=int(bot.id)
        self.pending={};self.reassembler=PacketReassembler(ttl_seconds=60)
        self.fragments={};self.fragment_bytes=0;self.history_task=None
        self.downloads=set();self.media_slots=asyncio.Semaphore(2)
        self.cleanup_ids=set();self.cleanup_task=None
        self.handler=self._on_message
        client.add_event_handler(self.handler,events.NewMessage(chats=bot,incoming=True))

    def queue_cleanup(self,callback,ids):
        self.cleanup_ids.update(int(mid) for mid in ids if int(mid)>0)
        if self.cleanup_task is None or self.cleanup_task.done():
            async def drain():
                await asyncio.sleep(.1)
                while self.cleanup_ids:
                    batch=sorted(self.cleanup_ids)[:100];self.cleanup_ids.difference_update(batch)
                    with contextlib.suppress(Exception):await asyncio.wait_for(callback(self.client,self.bot,batch),2)
            self.cleanup_task=asyncio.create_task(drain())

    async def _on_message(self,event):
        if not self.pending:return
        message=getattr(event,'message',None)
        if message is None:return
        sender=int(getattr(message,'sender_id',0) or getattr(event,'sender_id',0) or 0)
        chat=int(getattr(event,'chat_id',0) or getattr(message,'chat_id',0) or 0)
        if sender!=self.bot_id or chat!=self.bot_id:return
        try:await self._ingest(message)
        except asyncio.CancelledError:raise
        except Exception:return

    async def _ingest(self,message):
        mid=int(getattr(message,'id',0) or 0)
        raw=str(getattr(message,'raw_text','') or getattr(message,'message','') or '').strip()
        ids={mid};packet=None
        if getattr(message,'media',None) is not None and raw==FILE_CAPTION:
            if mid in self.downloads:return
            size=int(getattr(getattr(message,'file',None),'size',0) or 0)
            if size>MAX_FILE_PACKET_BYTES+64:return
            self.downloads.add(mid)
            try:
                async with self.media_slots:
                    buffer=_BoundedBuffer()
                    await self.client.download_media(message,file=buffer)
                    packet=decode_file_packet(buffer.getvalue())
            finally:self.downloads.discard(mid)
        else:
            chunk=decode_chunk(raw)
            if chunk:
                now=time.monotonic()
                expired=[key for key,row in self.fragments.items() if now-row['time']>60]
                for key in expired:self.fragment_bytes-=self.fragments.pop(key)['bytes']
                if len(self.fragments)>=32 or self.fragment_bytes+len(raw)>24*1024*1024:
                    self.fragments.clear();self.reassembler.clear();self.fragment_bytes=0
                key=chunk['packet_id']
                row=self.fragments.setdefault(key,{'ids':set(),'time':now,'bytes':0})
                if mid not in row['ids']:row['ids'].add(mid);row['bytes']+=len(raw);self.fragment_bytes+=len(raw)
                row['time']=now
            packet=self.reassembler.feed(raw)
            if packet is not None and chunk:
                row=self.fragments.pop(chunk['packet_id'],None)
                if row:ids=row['ids'];self.fragment_bytes-=row['bytes']
        if isinstance(packet,dict):self._dispatch(mid,packet,ids)

    def _dispatch(self,mid,packet,ids):
        row=self.pending.get(str(packet.get('request_id') or ''))
        if row is None or row['future'].done():return
        if str(packet.get('type') or '') not in row['expected']:return
        if row['floor'] and int(mid)<=row['floor']:return
        row['future'].set_result((packet,set(ids)))

    async def _recover(self,history):
        # Event delivery is primary. A sparse history check repairs missed
        # updates without resending the command or polling every fraction of a second.
        await asyncio.sleep(2)
        while self.pending:
            floors=[row['floor'] for row in self.pending.values() if row['floor']]
            if floors:
                try:
                    packets,_,_=await asyncio.wait_for(history(self.client,self.bot,min_id=min(floors),limit=500,include_cloud=True),5)
                    for mid,packet,message in packets:
                        self._dispatch(mid,packet,{mid})
                except asyncio.CancelledError:raise
                except Exception:pass
            await asyncio.sleep(3)

    async def exchange(self,packet,expected,send,history,timeout):
        rid=str(packet.get('request_id') or '')
        if not rid:raise ValueError('A correlated Telegram request_id is required')
        if rid in self.pending:raise RuntimeError('A Telegram request with this id is already pending')
        if len(self.pending)>=32:raise RuntimeError('Слишком много одновременных запросов. Повторите немного позже.')
        future=asyncio.get_running_loop().create_future()
        row={'future':future,'expected':set(expected),'floor':0};self.pending[rid]=row
        try:
            # Arm the event receiver BEFORE send: a fast reply can arrive before
            # send_message itself returns its outgoing message id.
            floor=await send(self.client,self.bot,packet)
            row['floor']=int(floor or 0)
            if self.history_task is None or self.history_task.done():
                self.history_task=asyncio.create_task(self._recover(history))
            try:reply,ids=await asyncio.wait_for(future,max(.01,float(timeout)))
            except asyncio.TimeoutError as exc:
                raise TimeoutError('Сервер NOXIS не ответил. Команда повторно не отправлялась; проверьте связь и её результат.') from exc
            return reply,{int(floor or 0),*ids}
        finally:
            self.pending.pop(rid,None)
            if not future.done():future.cancel()
            if not self.pending:
                if self.history_task is not None:
                    self.history_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):await self.history_task
                    self.history_task=None
                self.fragments.clear();self.reassembler.clear();self.fragment_bytes=0


def broker(client,bot):
    cache=getattr(client,'_noxis_reply_brokers',None)
    if cache is None:cache={};setattr(client,'_noxis_reply_brokers',cache)
    key=int(bot.id)
    if key not in cache:cache[key]=ReplyBroker(client,bot)
    return cache[key]


class LiveClientProxy:
    """Run Cloud network I/O on the live loop; local crypto stays on its worker."""
    def __init__(self,live,session):self.live=live;self.session=session;self.closed=False
    def is_connected(self):
        state=self.live.status()
        return not self.closed and bool(state.get('connected')) and state.get('connected_session')==self.session and not state.get('paused')
    async def disconnect(self):self.closed=True
    async def _call(self,name,*args,**kwargs):
        if self.closed:raise ConnectionError('Telegram connection lease is closed')
        async def perform(client,session):return await getattr(client,name)(*args,**kwargs)
        future=self.live.submit_with_client(perform,session_name=self.session)
        timeout=3600 if name in {'send_file','download_media'} else 90
        return await asyncio.wait_for(asyncio.wrap_future(future),timeout)
    def __getattr__(self,name):
        if name.startswith('_'):raise AttributeError(name)
        async def call(*args,**kwargs):return await self._call(name,*args,**kwargs)
        return call
    async def iter_messages(self,*args,**kwargs):
        async def collect(client,session):return [message async for message in client.iter_messages(*args,**kwargs)]
        if self.closed:raise ConnectionError('Telegram connection lease is closed')
        future=self.live.submit_with_client(collect,session_name=self.session)
        rows=await asyncio.wait_for(asyncio.wrap_future(future),90)
        for row in rows:yield row


async def cloud_live_client(session):
    if not session:return None
    from tgexport_core.telegram_live import manager
    live=manager()
    if not hasattr(live,'submit_with_client'):return None
    # A Cloud link must not silently switch a different active Telegram account.
    if live.desired_session() and live.desired_session()!=session:return None
    live.ensure_session(session)
    if not await asyncio.to_thread(live.wait_until_ready,session,2):return None
    return LiveClientProxy(live,session)
