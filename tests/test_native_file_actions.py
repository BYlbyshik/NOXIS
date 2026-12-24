import json
import time
from pathlib import Path

import pytest
import noxis_container as nx
import noxis_integration as integration

KEY='ac'*32

def complete(identifier):
    end=time.monotonic()+15
    while time.monotonic()<end:
        result=integration.job_status(identifier)
        if result['state'] in {'done','error'}:
            assert result['state']=='done',result
            return result
        time.sleep(.01)
    pytest.fail('File action timed out')

@pytest.fixture
def archive(tmp_path,monkeypatch):
    data=tmp_path/'app';data.mkdir();monkeypatch.setattr(integration,'root',lambda:data)
    source=tmp_path/'source';(source/'private').mkdir(parents=True)
    (source/'a.txt').write_bytes(b'first');(source/'b.txt').write_bytes(b'second')
    path=tmp_path/'test.noxisc';nx.create([source],path,KEY,passwords={'private':'password123'})
    return path

def test_mkdir_password_and_conflicts_are_atomic(archive,tmp_path):
    before=archive.read_bytes()
    for name in ['../escape','a.txt/child','private/new']:
        with pytest.raises(ValueError):nx.edit(archive,KEY,mkdir=[name])
        assert archive.read_bytes()==before
    nx.edit(archive,KEY,mkdir=['private/new/empty'],passwords={'private':'password123'})
    result=nx.public_index(archive,KEY)
    assert set(result['directories'])=={'private','private/new','private/new/empty'}
    nx.extract(archive,tmp_path/'out',KEY,passwords={'private':'password123'})
    assert (tmp_path/'out/private/new/empty').is_dir()

def test_bulk_password_roundtrip_and_independent_removal(archive,tmp_path):
    nx.edit(archive,KEY,lock_changes={'a.txt':'separate123','b.txt':'separate123'})
    before=archive.read_bytes()
    with pytest.raises(ValueError):nx.edit(archive,KEY,lock_changes={'a.txt':'','b.txt':''},passwords={'a.txt':'separate123'})
    assert archive.read_bytes()==before
    nx.edit(archive,KEY,lock_changes={'a.txt':''},passwords={'a.txt':'separate123'})
    nx.extract(archive,tmp_path/'one',KEY,selection=['a.txt'])
    with pytest.raises(ValueError):nx.extract(archive,tmp_path/'two',KEY,selection=['b.txt'])
    nx.extract(archive,tmp_path/'two',KEY,selection=['b.txt'],passwords={'b.txt':'separate123'})
    assert (tmp_path/'two/b.txt').read_bytes()==b'second'

def test_native_add_folder_keeps_empty_dirs_and_requires_native_ticket(archive,tmp_path):
    source=tmp_path/'Новая папка';(source/'empty').mkdir(parents=True);(source/'large.bin').write_bytes(b'native'*50000)
    target=integration.enqueue([archive],'open')
    options={'ticket':target,'custom_key':True,'key':KEY}
    imported=integration.enqueue([source],can_delete=False)
    with pytest.raises(ValueError,match='Windows'):integration.start_job('edit',{**options,'native_add':imported})
    native=integration.enqueue([source],can_delete=True)
    complete(integration.start_job('edit',{**options,'native_add':native,'add_prefix':'private','passwords':{'private':'password123'}}))
    nx.extract(archive,tmp_path/'out',KEY,passwords={'private':'password123'})
    assert (tmp_path/'out/private/Новая папка/empty').is_dir()
    assert (tmp_path/'out/private/Новая папка/large.bin').read_bytes()==(source/'large.bin').read_bytes()

def test_native_export_grant_contains_only_completed_selected_tree(archive):
    target=integration.enqueue([archive],'open')
    options={'ticket':target,'custom_key':True,'key':KEY}
    wrong=integration.start_job('verify',options);complete(wrong)
    with pytest.raises(ValueError):integration.prepare_native_export(wrong)
    identifier=integration.start_job('extract',{**options,'selection':['private','a.txt'],'passwords':{'private':'password123'},'native_export':True})
    result=complete(identifier)
    assert result['files']==[] and result['file_count']==1
    assert not any(name.startswith('_') for name in result)
    token=integration.prepare_native_export(identifier)
    grant=json.loads((integration.root()/'runtime/integration_exports'/f'{token}.json').read_text(encoding='utf-8'))
    assert grant['id']==token and grant['job']==identifier
    assert {item['name'] for item in grant['entries']}=={'private','a.txt'}
    assert Path(grant['root'])==integration.root()/'downloads/integration'/identifier
    assert 'password123' not in json.dumps(grant)
    with pytest.raises(ValueError):integration.prepare_native_export('../escape')

def test_windows_launch_uses_own_exe_and_retains_route(monkeypatch,tmp_path):
    import os
    import noxis_quick
    import noxis_webview_entry as entry
    if os.name!='nt':pytest.skip('Windows native launcher')
    helper=tmp_path/'NOXIS.Quick.exe';helper.write_bytes(b'placeholder')
    monkeypatch.setattr(noxis_quick,'helper_path',lambda:helper)
    launched=[]
    monkeypatch.setattr(entry.subprocess,'Popen',lambda command,**kw:launched.append(command) or 'process')
    monkeypatch.setattr(entry.webbrowser,'open',lambda *a:pytest.fail('Internal application opened in browser'))
    assert entry.open_window('http://127.0.0.1:8090/#crypto-text',browser=True)==('native','process')
    assert launched==[[str(helper),'--app','--route','#crypto-text']]
    helper.unlink()
    with pytest.raises(RuntimeError):entry.open_window('http://127.0.0.1:8090/')
