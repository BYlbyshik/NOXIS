import http.client
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode
import pytest
import noxis_container as nx
import noxis_integration as integration
import noxis_quick as quick

KEY='73'*32


def complete(identifier):
    for _ in range(500):
        result=integration.job_status(identifier)
        if result['state'] in {'done','error'}:return result
        time.sleep(.01)
    pytest.fail('Job timeout')


@pytest.fixture
def isolated(monkeypatch,tmp_path):
    app=tmp_path/'app';app.mkdir();monkeypatch.setattr(integration,'root',lambda:app)
    return tmp_path


@pytest.mark.parametrize('custom',[True,False])
def test_new_container_publishes_in_native_folder_with_selected_key(isolated,monkeypatch,custom):
    from tgexport_core import config
    monkeypatch.setattr(config,'load_config',lambda:SimpleNamespace(raw={'encryption_key':KEY}))
    folder=isolated/'Рабочий стол';folder.mkdir()
    identifier=integration.enqueue_new(folder/'default.noxisc')
    job=integration.start_job('new',{'ticket':identifier,'name':'Пустой архив','custom_key':custom,'key':KEY if custom else 'invalid ignored'})
    result=complete(job);assert result['state']=='done',result
    output=folder/'Пустой архив.noxisc';assert integration.result_file(job)==output
    assert nx.public_index(output,KEY)['entries']==[]
    with pytest.raises(ValueError):nx.public_index(output,'32'*32)
    assert not list(folder.glob('*.tmp'))


def test_new_container_no_overwrite_and_failure_atomicity(isolated,monkeypatch):
    folder=isolated/'target';folder.mkdir();target=folder/'Existing.noxisc';target.write_bytes(b'preserve')
    identifier=integration.enqueue_new(folder)
    options={'ticket':identifier,'custom_key':True,'key':KEY,'name':'Existing'}
    assert complete(integration.start_job('new',options))['state']=='error'
    assert target.read_bytes()==b'preserve'
    def fail(*a,**k):raise ValueError('Integrity check failed')
    monkeypatch.setattr(nx,'verify',fail)
    assert complete(integration.start_job('new',{**options,'name':'Failure'}))['state']=='error'
    assert sorted(p.name for p in folder.iterdir())==['Existing.noxisc']


@pytest.mark.parametrize('name',['../escape','nested/file','C:\\bad','CON','.noxisc'])
def test_new_container_rejects_invalid_names(isolated,name):
    identifier=integration.enqueue_new(isolated)
    result=complete(integration.start_job('new',{'ticket':identifier,'name':name,'custom_key':True,'key':KEY}))
    assert result['state']=='error'
    assert not list(isolated.glob('*.noxisc'))


def test_browser_cannot_change_native_destination(isolated):
    identifier=integration.enqueue_new()
    foreign=isolated/'foreign';foreign.mkdir()
    job=integration.start_job('new',{'ticket':identifier,'custom_key':True,'key':KEY,'name':'Local','destination':str(foreign)})
    assert complete(job)['state']=='done'
    assert not list(foreign.iterdir())
    assert integration.result_file(job).parent==integration.root()/'zerotrace/integration'
    with pytest.raises(ValueError):integration.start_job('encrypt',{'ticket':identifier,'custom_key':True,'key':KEY})


def test_native_quick_requests_are_not_stolen_by_main_polling(isolated):
    identifier=integration.enqueue_new(isolated)
    path=integration.inbox()/(identifier+'.json');data=json.loads(path.read_text());data['quick']=True;path.write_text(json.dumps(data))
    assert integration.pending()==[]
    assert integration.public_ticket(identifier)['action']=='new'


def test_quick_preference_defaults_on_and_off_persists_without_registry(isolated,monkeypatch):
    monkeypatch.setattr(quick.sys,'frozen',False,raising=False)
    assert quick.enabled({})
    assert not quick.enabled({'noxis_quick_background':False})
    quick.apply_preference({'noxis_quick_background':False})
    assert json.loads((integration.root()/'runtime/quick_preferences.json').read_text())=={'background':False}


def test_quick_login_returns_to_ticket_and_has_no_heavy_app_assets(monkeypatch):
    from noxis_core import server
    from tgexport_core import server_dashboard as legacy
    monkeypatch.setattr(legacy,'_setup_required',lambda:False)
    monkeypatch.setattr(legacy,'_state_pin',lambda **k:'testing-1234')
    monkeypatch.setattr(legacy,'_require_state',lambda:SimpleNamespace(pin='testing-1234'))
    httpd=server.NoxisHTTPServer(('127.0.0.1',0),server.NoxisHandler)
    thread=threading.Thread(target=httpd.serve_forever,kwargs={'poll_interval':.02},daemon=True);thread.start()
    target='/quick?ticket='+'a'*32
    def request(method,url,body=None,cookie=None):
        conn=http.client.HTTPConnection('127.0.0.1',httpd.server_address[1],timeout=3)
        headers={'Content-Type':'application/x-www-form-urlencoded'}
        if cookie:headers['Cookie']=cookie
        conn.request(method,url,body,headers);res=conn.getresponse();result=(res.status,dict(res.getheaders()),res.read().decode());conn.close();return result
    try:
        status,headers,page=request('GET',target)
        assert status==200 and 'name="pin"' in page and target.replace('&','&amp;') in page
        status,headers,page=request('POST','/login',urlencode({'csrf':'expired','pin':'testing-1234','return_to':target}))
        assert status==403 and 'name="pin"' in page and target in page
        status,headers,page=request('POST','/login',urlencode({'csrf':server._WEB_CSRF_TOKEN,'pin':'wrong','return_to':target}))
        assert status==403 and 'Неверный' in page and target in page
        body=urlencode({'csrf':server._WEB_CSRF_TOKEN,'pin':'testing-1234','return_to':target})
        status,headers,page=request('POST','/login',body)
        assert status==303 and headers['Location']==target
        cookie=headers['Set-Cookie'].split(';')[0]
        status,headers,page=request('GET',target,cookie=cookie)
        assert status==200 and 'quick.js' in page and 'explorer.js' in page
        assert 'app.js' not in page and 'noxis_bridge.js' not in page and '{{CSRF}}' not in page
        assert server._WEB_CSRF_TOKEN in page
        assert '{{VERSION}}' not in page and '{{BUILD}}' not in page
        assert quick.return_url('//evil.example')=='/'
        assert quick.return_url('/quick?ticket=../../escape')=='/'
        main='/#integration?ticket='+'a'*32+'&send=1'
        status,headers,page=request('POST','/login',urlencode({'csrf':server._WEB_CSRF_TOKEN,'pin':'testing-1234','return_to':main}))
        assert status==303 and headers['Location']==main
        assert quick.return_url(main)==main
        assert quick.return_url(main+'&redirect=https://evil.example')=='/'
    finally:httpd.shutdown();httpd.server_close();thread.join(2)


def test_named_encryption_and_container_download_have_no_messenger_size_limit(isolated):
    source=isolated/'large.bin';source.write_bytes(b'X'*(9*1024*1024))
    identifier=integration.enqueue([source])
    job=integration.start_job('encrypt',{'ticket':identifier,'custom_key':True,'key':KEY,'compression':'none','output_name':'Мой файл'})
    result=complete(job);assert result['state']=='done',result
    output=integration.result_file(job)
    assert output.name=='Мой файл.noxis'
    assert integration.container_file(result['ticket'])==output
    with pytest.raises(ValueError):integration.attachment_file(result['ticket'],0)
    with pytest.raises(ValueError):integration.container_file(identifier)
    bad=complete(integration.start_job('encrypt',{'ticket':identifier,'custom_key':True,'key':KEY,'output_name':'../escape'}))
    assert bad['state']=='error'


def test_folder_download_preserves_paths_but_selected_file_remains_direct(isolated):
    import zipfile
    folder=isolated/'folder';(folder/'nested').mkdir(parents=True)
    (folder/'nested/one.txt').write_bytes(b'one nested file')
    archive=isolated/'folder.noxisc';nx.create([folder],archive,KEY)
    ticket=integration.enqueue([archive],'open')
    options={'ticket':ticket,'custom_key':True,'key':KEY}
    folder_job=integration.start_job('extract',{**options,'selection':['nested']})
    assert complete(folder_job)['state']=='done'
    with zipfile.ZipFile(integration.result_file(folder_job)) as bundle:
        assert bundle.read('nested/one.txt')==b'one nested file'
    file_job=integration.start_job('extract',{**options,'selection':['nested/one.txt']})
    assert complete(file_job)['state']=='done'
    assert integration.result_file(file_job).read_bytes()==b'one nested file'


def test_android_native_route_accepts_only_known_integration_commands():
    import re
    source=(Path(__file__).resolve().parents[1]/'android/java/com/kgstudio/noxis/NoxisActivity.java').read_text(encoding='utf-8')
    literal=re.search(r'route\.matches\("([^"\n]+)"\)',source).group(1)
    pattern=json.loads('"'+literal+'"')
    target='integration?ticket='+'a'*32
    assert re.fullmatch(pattern,target)
    assert re.fullmatch(pattern,target+'&send=1')
    for invalid in [target+'&send=2',target+'&redirect=evil','https://evil.example','integration?ticket=../escape']:
        assert not re.fullmatch(pattern,invalid)
