from pathlib import Path
import json
import os
import sqlite3
import sys

import pytest
import yaml

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1])]
import setup_helper as helper
from noxis_data_transfer import create_archive
from noxis_cloud_crypto import open_envelope,seal


def config(**updates):
    return dict(lan_pin='fixture-PIN',encryption_key='ab'*32,api_id=0,api_hash='',
                noxis_bridge_bot_username='@fixture_noxis_bot',noxis_setup_complete=True,**updates)


@pytest.fixture
def folders(tmp_path,monkeypatch):
    root=tmp_path/'profile'
    root.mkdir()
    workspace=helper.private_dir(tmp_path/'staging')
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'local'))
    return root,workspace,tmp_path/'installed'


def request(root,mode='new',**updates):
    return dict(data_root=str(root),mode=mode,settings=config(),background=False,**updates)


def test_new_profile_prepares_without_touching_data_then_loads_in_actual_app(folders,monkeypatch):
    root,workspace,install=folders
    helper.prepare(request(root),workspace)
    assert not (root/'config.yaml').exists()
    helper.commit(workspace,install,isolated=True)
    raw=helper.read_config(root/'config.yaml')
    assert raw['encryption_key']==raw['zerotrace_message_key']=='ab'*32
    assert raw['noxis_setup_complete'] is True
    assert raw['noxis_quick_background'] is False
    assert raw['crypto_workers']<=32
    monkeypatch.setenv('TGEXPORT_DATA_ROOT',str(root))
    monkeypatch.setenv('TGEXPORT_CONFIG',str(root/'config.yaml'))
    from tgexport_core.config import load_config
    runtime=load_config(root/'config.yaml')
    assert runtime.encryption_key==raw['encryption_key'] and runtime.raw['lan_pin']=='fixture-PIN'


def test_fresh_key_is_generated(folders):
    root,workspace,_=folders
    req=request(root)
    req['settings']['encryption_key']=''
    helper.prepare(req,workspace)
    assert len(helper.read_config(workspace/'profile/config.yaml')['encryption_key'])==64


def test_existing_profile_not_reinitialized(folders):
    root,workspace,_=folders
    helper.atomic_config(root/'config.yaml',config())
    before=(root/'config.yaml').read_bytes()
    with pytest.raises(helper.SetupError):helper.prepare(request(root),workspace)
    assert (root/'config.yaml').read_bytes()==before


def test_keep_preserves_settings_and_creates_backup(folders):
    root,workspace,install=folders
    helper.atomic_config(root/'config.yaml',config(custom_value={'a':True}))
    original=(root/'config.yaml').read_bytes()
    helper.prepare(request(root,'keep'),workspace)
    result=helper.commit(workspace,install,isolated=True)
    assert helper.read_config(root/'config.yaml')['custom_value']=={'a':True}
    assert (Path(result['backup'])/'config.yaml').read_bytes()==original


@pytest.mark.parametrize('suffix',['.yaml','.json'])
def test_config_only_import_leaves_sessions_and_databases_and_preserves_cloud_key_history(folders,suffix):
    root,workspace,install=folders
    old=config()
    helper.atomic_config(root/'config.yaml',old)
    (root/'sessions').mkdir()
    (root/'sessions/kept.session').write_bytes(b'untouched own fixture')
    cloud=root/'noxis_cloud'
    cloud.mkdir()
    (cloud/'key-history.json').write_text(json.dumps(seal(old['encryption_key'],{'keys':['cd'*32]},'NOXIS Cloud key history')),'utf-8')
    imported=config()
    imported['encryption_key']='ef'*32
    imported['vk_client_id']='removed'
    source=workspace.parent/('settings'+suffix)
    source.write_text(json.dumps(imported) if suffix=='.json' else yaml.safe_dump(imported),'utf-8')
    helper.prepare(request(root,'config',source=str(source),pin=''),workspace)
    result=helper.commit(workspace,install,isolated=True)
    assert helper.read_config(root/'config.yaml')['encryption_key']=='ef'*32
    assert 'vk_client_id' not in helper.read_config(root/'config.yaml')
    assert (root/'sessions/kept.session').read_bytes()==b'untouched own fixture'
    history=json.loads((cloud/'key-history.json').read_text('utf-8'))
    assert open_envelope('ef'*32,history['envelopes'][0],'NOXIS Cloud key history')['keys']==['ab'*32,'cd'*32]
    assert Path(result['backup'],'config.yaml').is_file()


def test_config_with_missing_pin_can_receive_new_pin(folders):
    root,workspace,install=folders
    source=workspace.parent/'config.json'
    source.write_text(json.dumps({'api_id':0,'encryption_key':'12'*32}),'utf-8')
    helper.prepare(request(root,'config',source=str(source),pin='chosen-pin'),workspace)
    helper.commit(workspace,install,isolated=True)
    assert helper.read_config(root/'config.yaml')['lan_pin']=='chosen-pin'


@pytest.mark.parametrize('text',[
    '!!python/object/apply:os.system [invalid]',
    'lan_pin: &x [test]\nfoo: *x',
    '[not, a, config]',
    'unrelated: true',
    '{broken json',
])
def test_invalid_settings_never_replace_user_config(folders,text):
    root,workspace,_=folders
    helper.atomic_config(root/'config.yaml',config())
    before=(root/'config.yaml').read_bytes()
    source=workspace.parent/'invalid.yaml'
    source.write_text(text,'utf-8')
    with pytest.raises(helper.SetupError):helper.prepare(request(root,'config',source=str(source)),workspace)
    assert (root/'config.yaml').read_bytes()==before


@pytest.mark.parametrize('updates',[{'encryption_key':'1234'},{'lan_pin':'a'},{'api_id':'not a number'}, {'api_id':100,'api_hash':''}, {'noxis_bridge_bot_username':'bad!bot'}])
def test_bad_setup_fields_rejected(folders,updates):
    root,workspace,_=folders
    req=request(root)
    req['settings'].update(updates)
    with pytest.raises(helper.SetupError):helper.prepare(req,workspace)
    assert not (root/'config.yaml').exists()


def make_archive(root):
    helper.atomic_config(root/'config.yaml',config())
    with sqlite3.connect(root/'fixture.db') as con:
        con.execute('CREATE TABLE messages (text TEXT)')
        con.execute('INSERT INTO messages VALUES (?)',('fixture message',))
    (root/'contacts.json').write_text('{"own_fixture":true}','utf-8')
    return create_archive(root)


def test_full_archive_roundtrip(folders):
    root,workspace,install=folders
    source=workspace.parent/'old-device'
    source.mkdir()
    exported=make_archive(source)
    helper.prepare(request(root,'full',source=exported['path'],pin=exported['pin']),workspace)
    assert not (root/'fixture.db').exists()
    helper.commit(workspace,install,isolated=True)
    with sqlite3.connect(root/'fixture.db') as con:
        assert con.execute('SELECT text FROM messages').fetchone()[0]=='fixture message'
    assert json.loads((root/'contacts.json').read_text('utf-8'))['own_fixture']
    assert helper.read_config(root/'config.yaml')['encryption_key']=='ab'*32
    assert not (root/'.noxis_transfer_pending').exists()


def test_archive_wrong_pin_and_tamper_do_not_change_existing_profile(folders):
    root,workspace,_=folders
    helper.atomic_config(root/'config.yaml',config())
    before=(root/'config.yaml').read_bytes()
    source=workspace.parent/'old-device'
    source.mkdir()
    exported=make_archive(source)
    with pytest.raises(ValueError):helper.prepare(request(root,'full',source=exported['path'],pin='000000'),workspace)
    path=Path(exported['path'])
    damaged=bytearray(path.read_bytes());damaged[-1]^=1;path.write_bytes(damaged)
    with pytest.raises(ValueError):helper.prepare(request(root,'full',source=str(path),pin=exported['pin']),workspace)
    assert (root/'config.yaml').read_bytes()==before


def test_staged_tamper_is_rejected_before_data_write(folders):
    root,workspace,install=folders
    helper.prepare(request(root),workspace)
    (workspace/'profile/config.yaml').write_text('lan_pin: changed','utf-8')
    with pytest.raises(helper.SetupError):helper.commit(workspace,install,isolated=True)
    assert not (root/'config.yaml').exists()


def test_user_changes_during_install_are_not_overwritten(folders):
    root,workspace,install=folders
    helper.atomic_config(root/'config.yaml',config())
    helper.prepare(request(root,'keep'),workspace)
    changed=config()
    changed['lan_pin']='changed while installing'
    helper.atomic_config(root/'config.yaml',changed)
    with pytest.raises(helper.SetupError):helper.commit(workspace,install,isolated=True)
    assert helper.read_config(root/'config.yaml')['lan_pin']=='changed while installing'


def test_failed_apply_rolls_back_config_and_sqlite(folders,monkeypatch):
    root,workspace,install=folders
    helper.atomic_config(root/'config.yaml',config())
    original=(root/'config.yaml').read_bytes()
    source=workspace.parent/'old-device'
    source.mkdir()
    exported=make_archive(source)
    helper.prepare(request(root,'full',source=exported['path'],pin=exported['pin']),workspace)
    original_replace=os.replace
    def fail_one(src,dest):
        if Path(dest)==root/'fixture.db' and '.noxis_transfer_pending' in str(src):
            raise OSError('own simulated disk failure')
        return original_replace(src,dest)
    monkeypatch.setattr(os,'replace',fail_one)
    with pytest.raises(OSError):helper.commit(workspace,install,isolated=True)
    assert (root/'config.yaml').read_bytes()==original
    assert not (root/'fixture.db').exists()


def test_link_destination_rejected(folders):
    root,workspace,install=folders
    outside=workspace.parent/'outside'
    outside.mkdir()
    try:(root/'config.yaml').symlink_to(outside/'config.yaml')
    except OSError:pytest.skip('Symlinks unavailable to this Windows token')
    helper.prepare(request(root,'keep'),workspace)
    with pytest.raises(helper.SetupError):helper.commit(workspace,install,isolated=True)
