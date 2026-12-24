import asyncio
from types import SimpleNamespace
import pytest
import noxis_bridge_client as bridge
from tgexport_core.network_resilience import telegram_retry_delay, telegram_error_message


def test_floodwait_is_not_shortened_and_permanent_errors_do_not_retry():
    FloodWaitError = type('FloodWaitError', (Exception,), {})
    exc=FloodWaitError(); exc.seconds=5
    assert telegram_retry_delay(exc,1)==6
    exc.seconds=60
    assert telegram_retry_delay(exc,1) is None
    assert '60' in telegram_error_message(exc)
    assert telegram_retry_delay(ValueError('invalid peer'),1) is None


def test_cancel_is_never_replayed():
    class Client:
        calls=0
        async def send_message(self,*a,**kw):
            self.calls+=1
            raise asyncio.CancelledError()
    client=Client()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(bridge._send_packet(client,None,{'type':'sync_request'}))
    assert client.calls==1


def test_transient_send_retries_and_permanent_error_stops(monkeypatch):
    async def no_sleep(*a): pass
    monkeypatch.setattr(asyncio,'sleep',no_sleep)
    class Client:
        calls=0
        async def send_message(self,*a,**kw):
            self.calls+=1
            if self.calls==1: raise ConnectionResetError('reset')
            return SimpleNamespace(id=17)
    client=Client()
    assert asyncio.run(bridge._send_packet(client,None,{'type':'sync_request'}))==17
    assert client.calls==2
    class Forbidden:
        calls=0
        async def send_message(self,*a,**kw):
            self.calls+=1
            raise ValueError('invalid peer')
    client=Forbidden()
    with pytest.raises(ValueError): asyncio.run(bridge._send_packet(client,None,{'type':'sync_request'}))
    assert client.calls==1
