from __future__ import annotations
import asyncio,concurrent.futures,threading,time
from types import SimpleNamespace
import pytest
import noxis_bridge_client as bridge
from noxis_bridge_protocol import encode_packet,encode_packet_messages,decode_packet,encode_file_packet,FILE_CAPTION,MAX_FILE_PACKET_BYTES
from noxis_telegram_rpc import ReplyBroker,LiveClientProxy,cloud_live_client
from tgexport_core import telegram_live

BOT=SimpleNamespace(id=70001,bot=True,username='fixture_bot')
def message(packet,mid=102,sender=70001,chat=70001):
    return SimpleNamespace(id=mid,sender_id=sender,chat_id=chat,message=encode_packet(packet),media=None)

class Client:
    def __init__(self):self.handlers=[];self.connected=True;self.send_count=0;self.disconnect_count=0;self.lookups=[];self.deleted=[]
    def add_event_handler(self,callback,*args):self.handlers.append(callback)
    def is_connected(self):return self.connected
    async def disconnect(self):self.disconnect_count+=1;self.connected=False
    async def emit(self,row):
        for callback in self.handlers:await callback(SimpleNamespace(message=row,chat_id=row.chat_id,sender_id=row.sender_id))
    async def get_entity(self,name):self.lookups.append(name);return BOT if name=='@fixture_bot' else SimpleNamespace(id=70002,bot=True)
    async def get_me(self):return SimpleNamespace(id=1,username='fixture',first_name='Fixture',last_name='Account')
    async def delete_messages(self,bot,ids,**kwargs):self.deleted.extend(ids)
    async def send_message(self,bot,text,**kwargs):
        self.send_count+=1;packet=decode_packet(text)
        await self.emit(message({'type':'result','request_id':packet['request_id']},1000+self.send_count))
        return SimpleNamespace(id=100+self.send_count)

async def no_history(*args,**kwargs):raise AssertionError('Event reply must not poll history')
async def sender(client,bot,packet):return (await client.send_message(bot,encode_packet(packet))).id

def test_fast_reply_is_armed_before_send_and_warm_requests_share_one_receiver():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT)
        start=time.monotonic()
        rows=await asyncio.gather(*(receiver.exchange({'type':'test','request_id':str(i)},{'result'},sender,no_history,1) for i in range(100)))
        assert [row[0]['request_id'] for row in rows]==[str(i) for i in range(100)]
        assert len(client.handlers)==1 and client.send_count==100 and client.disconnect_count==0
        assert not receiver.pending and receiver.history_task is None
        return time.monotonic()-start
    assert asyncio.run(run())<2

def test_reply_requires_exact_bot_chat_request_id_and_expected_type():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT)
        async def send(*args):return 100
        task=asyncio.create_task(receiver.exchange({'request_id':'one'},{'result'},send,no_history,1));await asyncio.sleep(0)
        for row in [message({'request_id':'one','type':'result'},sender=999),message({'request_id':'one','type':'result'},chat=999),message({'request_id':'other','type':'result'}),message({'request_id':'one','type':'unexpected'})]:
            await client.emit(row);assert not task.done()
        await client.emit(message({'request_id':'one','type':'result'}));assert (await task)[0]['request_id']=='one'
    asyncio.run(run())

def test_fragmented_reply_recovers_out_of_order_and_cleans_only_its_fragments():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT);payload={'request_id':'chunks','type':'result','text':'data'*3000}
        async def send(*args):return 100
        task=asyncio.create_task(receiver.exchange({'request_id':'chunks'},{'result'},send,no_history,1));await asyncio.sleep(0)
        texts=encode_packet_messages(payload);ids=[]
        for i,text in reversed(list(enumerate(texts))):
            row=message({},mid=200+i);row.message=text;ids.append(row.id);await client.emit(row)
        result,cleanup=await task
        assert result==payload and cleanup=={100,*ids} and not receiver.fragments
    asyncio.run(run())

def test_binary_reply_is_bounded_and_unrelated_document_is_not_accepted():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT)
        async def send(*args):return 100
        task=asyncio.create_task(receiver.exchange({'request_id':'binary'},{'result'},send,no_history,1));await asyncio.sleep(0)
        count=0
        async def download(row,file):
            nonlocal count
            count+=1;file.write(encode_file_packet({'request_id':'binary','type':'result','items':list(range(1000))}))
        client.download_media=download
        row=message({});row.message=FILE_CAPTION;row.media=object();row.file=SimpleNamespace(size=MAX_FILE_PACKET_BYTES+100)
        await client.emit(row);assert count==0 and not task.done()
        row.file.size=1000;await client.emit(row)
        assert len((await task)[0]['items'])==1000 and count==1
    asyncio.run(run())

def test_missed_event_recovers_from_history_without_resending():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT);sent=0;scans=0
        async def send(*args):
            nonlocal sent
            sent+=1;return 100
        async def history(*args,**kwargs):
            nonlocal scans
            scans+=1;return [(102,{'type':'result','request_id':'gap'},None)],102,[]
        result,_=await receiver.exchange({'request_id':'gap'},{'result'},send,history,3)
        assert result['request_id']=='gap' and sent==1 and scans==1
    asyncio.run(run())

def test_timeout_removes_pending_reply_and_never_replays_command():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT);sends=[]
        async def send(*args):sends.append(1);return 100
        with pytest.raises(TimeoutError,match='повторно не отправлялась'):
            await receiver.exchange({'request_id':'timeout'},{'result'},send,no_history,.02)
        assert len(sends)==1 and not receiver.pending and receiver.history_task is None
    asyncio.run(run())

@pytest.fixture
def running_live(monkeypatch):
    live=telegram_live.TelegramLiveManager();loop=asyncio.new_event_loop();client=Client()
    client.disconnected=loop.create_future()
    live._loop=loop;live._client=client;live._connected_session='main';live._desired_session='main';live._client_generation=live._generation=1
    thread=threading.Thread(target=loop.run_forever,daemon=True);thread.start()
    monkeypatch.setattr(telegram_live,'manager',lambda:live)
    monkeypatch.setattr(live,'ensure_session',lambda name:1)
    monkeypatch.setattr(live,'wait_until_ready',lambda *args:True)
    yield live,client,loop
    async def close():
        tasks=[task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
        for task in tasks:task.cancel()
        if tasks:await asyncio.gather(*tasks,return_exceptions=True)
    asyncio.run_coroutine_threadsafe(close(),loop).result(3);loop.call_soon_threadsafe(loop.stop);thread.join(3);loop.close()

def test_rpc_and_cloud_upload_share_live_client_without_pausing_or_blocking_control(monkeypatch,running_live):
    live,client,loop=running_live;gate=concurrent.futures.Future();started=threading.Event()
    async def upload(*args,**kwargs):started.set();await asyncio.wrap_future(gate);return 'uploaded'
    client.send_file=upload
    monkeypatch.setattr(bridge,'settings',lambda:{'session':'main','bot_username':'fixture_bot'})
    monkeypatch.setattr(bridge,'_process_packet',lambda *args:None)
    async def forbidden(*args):raise AssertionError('A warm request opened a temporary client')
    monkeypatch.setattr(bridge,'_telegram_client_exact',forbidden)
    async def run():
        import noxis_cloud
        async with noxis_cloud.Session() as session:
            assert isinstance(session.client,LiveClientProxy)
            task=asyncio.create_task(session.client.send_file(BOT,'file'))
            assert await asyncio.to_thread(started.wait,1)
            start=time.monotonic();reply=await bridge._rpc_exchange({'type':'test','request_id':'control'},{'result'},session_name='main',timeout=2)
            assert reply['request_id']=='control' and time.monotonic()-start<.5 and not task.done()
            gate.set_result(True);assert await task=='uploaded'
        assert client.connected and not client.disconnect_count and live.status()['pause_count']==0
    asyncio.run(run())

def test_cancelled_live_rpc_cancels_only_the_operation_not_the_connection(running_live):
    live,client,loop=running_live;cancelled=threading.Event();started=threading.Event()
    async def wait(client,session):
        started.set()
        try:await asyncio.sleep(60)
        finally:cancelled.set()
    async def run():
        task=asyncio.create_task(bridge._run_on_unified_live('main',wait,timeout=60))
        assert await asyncio.to_thread(started.wait,1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):await task
        assert await asyncio.to_thread(cancelled.wait,1)
        assert client.connected and not client.disconnected.cancelled()
    asyncio.run(run())

def test_disconnect_finishes_request_without_replaying_on_a_second_connection(running_live):
    live,client,loop=running_live;started=threading.Event();calls=[]
    async def operation(client,session):calls.append(1);started.set();await asyncio.sleep(60)
    async def run():
        task=asyncio.create_task(bridge._run_on_unified_live('main',operation,timeout=60))
        assert await asyncio.to_thread(started.wait,1)
        loop.call_soon_threadsafe(client.disconnected.set_result,True)
        with pytest.raises(ConnectionError,match='unconfirmed'):await task
        assert len(calls)==1
    asyncio.run(run())

def test_callback_exception_after_handoff_does_not_enable_fallback(running_live):
    async def operation(client,session):raise telegram_live.LiveUnavailableError('after send')
    with pytest.raises(telegram_live.LiveUnavailableError):asyncio.run(bridge._run_on_unified_live('main',operation,timeout=1))


def test_import_error_inside_an_owned_request_is_not_mistaken_for_missing_live_support(running_live):
    async def operation(client,session):raise ImportError('after send')
    with pytest.raises(ImportError):asyncio.run(bridge._run_on_unified_live('main',operation,timeout=1))


def test_cold_live_connection_uses_temporary_transport_once_before_send(monkeypatch,running_live):
    import noxis_telegram_transport
    live,_,_=running_live;monkeypatch.setattr(live,'wait_until_ready',lambda *args:False);calls=[]
    class Temporary:
        def __init__(self,**kwargs):assert kwargs['session_name']=='main'
        async def start(self):calls.append('start')
        async def send(self,packet,**kwargs):calls.append('send');return 100
        async def wait_for(self,predicate,**kwargs):
            reply={'type':'result','request_id':'cold'};assert predicate(reply);return reply
        async def stop(self):calls.append('stop')
    monkeypatch.setattr(noxis_telegram_transport,'TelegramTransport',Temporary)
    result=asyncio.run(bridge._rpc_exchange({'type':'test','request_id':'cold'},{'result'},session_name='main'))
    assert result['request_id']=='cold' and calls==['start','send','stop']


def test_cleanup_is_batched_and_does_not_delay_the_response():
    async def run():
        client=Client();receiver=ReplyBroker(client,BOT);deleted=[]
        async def cleanup(client,bot,ids):deleted.extend(ids);await asyncio.sleep(.1)
        start=time.monotonic()
        for i in range(3):
            _,ids=await receiver.exchange({'request_id':str(i)},{'result'},sender,no_history,1)
            receiver.queue_cleanup(cleanup,ids)
        assert time.monotonic()-start<.1 and not deleted
        await receiver.cleanup_task
        assert set(deleted)=={101,102,103,1001,1002,1003}
    asyncio.run(run())

def test_session_mismatch_does_not_switch_selected_account(monkeypatch,running_live):
    live,client,loop=running_live
    async def forbidden(*args):raise AssertionError('Wrong session was used')
    used,_,name=asyncio.run(bridge._run_on_unified_live('other',forbidden))
    assert not used and name=='other' and live.desired_session()=='main'

def test_timeout_in_synchronous_live_bridge_cancels_its_coroutine(running_live):
    live,client,loop=running_live;cancelled=threading.Event()
    async def wait(*args):
        try:await asyncio.sleep(60)
        finally:cancelled.set()
    with pytest.raises(TimeoutError):live.run_with_client(wait,session_name='main',timeout=1)
    assert cancelled.wait(1) and client.connected and not client.disconnected.cancelled()

def test_persistent_bot_cache_is_scoped_to_username(monkeypatch):
    monkeypatch.setattr(bridge,'settings',lambda:{'bot_username':'fixture_bot'})
    async def run():
        client=Client();first=await bridge._bot_entity(client);other=await bridge._bot_entity(client,'@other_bot')
        assert first.id!=other.id and (await bridge._bot_entity(client,'FIXTURE_BOT')).id==first.id
        assert len(client.lookups)==2
    asyncio.run(run())
