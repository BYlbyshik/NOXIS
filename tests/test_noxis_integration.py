import time
from pathlib import Path
import pytest
import noxis_container as nx
import noxis_integration as integration

KEY='ac'*32


def wait(identifier):
    end=time.monotonic()+10
    while time.monotonic()<end:
        result=integration.job_status(identifier)
        if result['state'] in {'done','error'}:return result
        time.sleep(.01)
    raise AssertionError('Job did not finish')


def setup(monkeypatch,tmp_path):
    app=tmp_path/'app';app.mkdir();monkeypatch.setattr(integration,'root',lambda:app)


def test_encrypt_delete_only_after_full_verification(monkeypatch,tmp_path):
    setup(monkeypatch,tmp_path)
    source=tmp_path/'source.txt';source.write_text('original content')
    ticket=integration.enqueue([source],can_delete=True)
    job=integration.start_job('encrypt',{'ticket':ticket,'custom_key':True,'key':KEY,'delete_source':True,'delete_confirm':'DELETE_SOURCE'})
    result=wait(job);assert result['state']=='done',result
    assert not source.exists()
    output=integration.result_file(job);nx.extract(output,tmp_path/'restored',KEY)
    assert (tmp_path/'restored/source.txt').read_text()=='original content'
    assert result['source_cleanup']['deleted']==1


def test_failed_verification_never_deletes_original(monkeypatch,tmp_path):
    setup(monkeypatch,tmp_path)
    source=tmp_path/'source.txt';source.write_text('must remain')
    ticket=integration.enqueue([source],can_delete=True)
    def fail(*a,**kw):raise ValueError('verification failed')
    monkeypatch.setattr(nx,'verify',fail)
    result=wait(integration.start_job('encrypt',{'ticket':ticket,'custom_key':True,'key':KEY,'delete_source':True,'delete_confirm':'DELETE_SOURCE'}))
    assert result['state']=='error'
    assert source.read_text()=='must remain'


def test_changed_original_is_preserved(monkeypatch,tmp_path):
    setup(monkeypatch,tmp_path)
    source=tmp_path/'source.txt';source.write_text('old content')
    ticket=integration.enqueue([source],can_delete=True)
    original=nx.verify
    def changed(*a,**kw):
        result=original(*a,**kw);source.write_text('new content after encryption');return result
    monkeypatch.setattr(nx,'verify',changed)
    result=wait(integration.start_job('encrypt',{'ticket':ticket,'custom_key':True,'key':KEY,'delete_source':True,'delete_confirm':'DELETE_SOURCE'}))
    assert result['state']=='done'
    assert source.read_text()=='new content after encryption'
    assert result['source_cleanup']['preserved']==['source.txt']


def test_android_copy_cannot_delete_provider_original(monkeypatch,tmp_path):
    setup(monkeypatch,tmp_path)
    source=tmp_path/'source.txt';source.write_text('keep')
    ticket=integration.enqueue([source],can_delete=False)
    with pytest.raises(ValueError,match='подтверждения'):
        integration.start_job('encrypt',{'ticket':ticket,'custom_key':True,'key':KEY,'delete_source':True,'delete_confirm':'DELETE_SOURCE'})


def test_pending_acknowledgement_and_token_validation(monkeypatch,tmp_path):
    setup(monkeypatch,tmp_path)
    source=tmp_path/'source.txt';source.write_text('data')
    ticket=integration.enqueue([source],'send')
    assert integration.pending()[0]['id']==ticket
    assert 'paths' not in integration.public_ticket(ticket)
    integration.acknowledge(ticket);assert not integration.pending()
    with pytest.raises(ValueError):integration.ticket('../escape')


def test_empty_container_can_be_extracted(tmp_path):
    folder=tmp_path/'empty';folder.mkdir();path=tmp_path/'empty.noxisc'
    nx.create([folder],path,KEY)
    assert nx.extract(path,tmp_path/'out',KEY)==[]
    assert (tmp_path/'out').is_dir()


def test_legacy_container_view_verify_convert_and_preserve_original(monkeypatch,tmp_path):
    from crypto4_core import encrypt_path_to_container
    setup(monkeypatch,tmp_path)
    source=tmp_path/'legacy.txt';source.write_bytes(b'legacy compatibility')
    result=encrypt_path_to_container(str(source),str(tmp_path/'old'),KEY,temp_dir=str(tmp_path/'temp'))
    assert result.ok,result.error
    legacy=next((tmp_path/'old').glob('*.zerotrace'));before=legacy.read_bytes()
    ticket=integration.enqueue([legacy],'open')
    assert integration.view(ticket,KEY)['entries'][0]['name']=='legacy.txt'
    options={'ticket':ticket,'custom_key':True,'key':KEY}
    assert wait(integration.start_job('verify',options))['state']=='done'
    assert not list((integration.root()/'runtime/integration_verify').iterdir())
    converted=integration.start_job('convert',options)
    completed=wait(converted);assert completed['state']=='done',completed
    nx.extract(integration.result_file(converted),tmp_path/'converted',KEY)
    assert (tmp_path/'converted/legacy.txt').read_bytes()==source.read_bytes()
    assert legacy.read_bytes()==before


def test_add_to_locked_folder_requires_its_password(tmp_path):
    folder=tmp_path/'folder';(folder/'private').mkdir(parents=True)
    (folder/'private/a.txt').write_text('secret')
    path=tmp_path/'folder.noxisc';nx.create([folder],path,KEY,passwords={'private':'password123'})
    extra=tmp_path/'extra.txt';extra.write_text('additional')
    before=path.read_bytes()
    with pytest.raises(ValueError):nx.edit(path,KEY,add=[(extra,'private/b.txt')])
    assert path.read_bytes()==before
    nx.edit(path,KEY,add=[(extra,'private/b.txt')],passwords={'private':'password123'})
    nx.extract(path,tmp_path/'out',KEY,passwords={'private':'password123'})
    assert (tmp_path/'out/private/b.txt').read_text()=='additional'


def test_shell_argument_is_a_ticket_not_a_path_in_the_url(monkeypatch,tmp_path):
    import io
    import json
    setup(monkeypatch,tmp_path)
    source=tmp_path/'a & b.txt';source.write_text('selected')
    (tmp_path/'app/runtime').mkdir()
    (tmp_path/'app/runtime/integration_server.json').write_text(json.dumps({'port':12345,'pid':77}))
    monkeypatch.setattr(integration.urllib.request,'urlopen',lambda *a,**kw:io.StringIO('{"app":"NOXIS","pid":77}'))
    opened=[];monkeypatch.setattr(integration.webbrowser,'open',opened.append)
    assert integration.handle_cli(['NOXIS.exe','--integration','encrypt','--',str(source)])==0
    assert len(opened)==1 and 'ticket=' in opened[0]
    assert str(source) not in opened[0]
    assert integration.pending()[0]['items'][0]['name']=='a & b.txt'


def test_windows_registration_and_removal_preserve_unrelated_settings(monkeypatch,tmp_path):
    import os
    import sys
    from types import SimpleNamespace
    if os.name!='nt':pytest.skip('Windows registry contract')
    storage={}
    class Handle:
        def __init__(self,path):self.path=path
        def __enter__(self):return self
        def __exit__(self,*a):pass
    def create(hive,path):
        parts=path.split('\\')
        for i in range(1,len(parts)+1):storage.setdefault('\\'.join(parts[:i]),{})
        return Handle(path)
    def open_key(hive,path,*a):
        if path not in storage:raise FileNotFoundError(path)
        return Handle(path)
    def query(handle,name):
        if name not in storage[handle.path]:raise FileNotFoundError(name)
        return storage[handle.path][name],1
    def enum(handle,index):
        prefix=handle.path+'\\';children=sorted({name[len(prefix):].split('\\')[0] for name in storage if name.startswith(prefix)})
        if index>=len(children):raise OSError('no more keys')
        return children[index]
    def delete_value(handle,name):
        if name not in storage[handle.path]:raise FileNotFoundError(name)
        del storage[handle.path][name]
    fake=SimpleNamespace(HKEY_CURRENT_USER=1,REG_SZ=1,KEY_READ=1,KEY_WRITE=2,CreateKey=create,OpenKey=open_key,QueryValueEx=query,
        SetValueEx=lambda h,n,r,t,v:storage[h.path].__setitem__(n,v),EnumKey=enum,
        DeleteKey=lambda hive,path:storage.pop(path),DeleteValue=delete_value)
    monkeypatch.setitem(sys.modules,'winreg',fake)
    monkeypatch.setattr(sys,'frozen',True,raising=False)
    monkeypatch.setattr(sys,'executable',str(tmp_path/'App With Spaces'/'NOXIS.exe'))
    monkeypatch.setattr(integration.ctypes,'windll',SimpleNamespace(shell32=SimpleNamespace(SHChangeNotify=lambda *a:None)))
    unrelated=r'Software\Classes\*\shell\OtherApp';storage[unrelated]={'':'keep'}
    assert integration.install_windows(True)['enabled']
    command=storage[r'Software\Classes\*\shell\NOXIS\shell\01encrypt\command']['']
    assert storage[r'Software\Classes\*\shell\NOXIS']['MUIVerb']=='NOXIS'
    assert storage[r'Software\Classes\*\shell\NOXIS']['SubCommands']==''
    assert '--integration embed -- "%1"' in storage[r'Software\Classes\*\shell\NOXIS\shell\03embed\command']['']
    assert command.endswith('--integration encrypt -- "%1"')
    assert command.startswith('"')
    assert integration.install_windows(False)['enabled'] is False
    assert storage[unrelated]=={'':'keep'}
