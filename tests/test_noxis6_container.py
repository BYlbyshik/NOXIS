import os
from pathlib import Path
import pytest
import noxis_container as nx

KEY='ac'*32


def test_stream_roundtrip_binary_metadata_hidden_and_empty_dirs(tmp_path):
    source=tmp_path/'private';source.mkdir();(source/'empty').mkdir()
    content=os.urandom(nx.CHUNK+73)
    (source/'secret-name.bin').write_bytes(content)
    (source/'text.txt').write_text('Здравствуйте!\n'*3000,encoding='utf-8')
    target=tmp_path/'test.noxisc';nx.create([source],target,KEY)
    data=target.read_bytes();assert data.startswith(nx.MAGIC)
    assert b'secret-name.bin' not in data
    assert 'Здравствуйте'.encode('utf-8') not in data
    nx.verify(target,KEY)
    nx.extract(target,tmp_path/'out',KEY)
    assert (tmp_path/'out/secret-name.bin').read_bytes()==content
    assert (tmp_path/'out/empty').is_dir()


def test_nested_passwords_are_additional_to_main_key(tmp_path):
    source=tmp_path/'src';(source/'docs').mkdir(parents=True)
    (source/'docs/a.txt').write_text('protected')
    target=tmp_path/'test.noxisc'
    nx.create([source],target,KEY,passwords={'docs':'folder-password','docs/a.txt':'file-password'})
    for passwords in [{},{'docs':'wrong-password'},{'docs':'folder-password'}]:
        with pytest.raises(ValueError):nx.extract(target,tmp_path/'bad',KEY,passwords=passwords)
        assert not (tmp_path/'bad').exists()
    nx.extract(target,tmp_path/'good',KEY,passwords={'docs':'folder-password','docs/a.txt':'file-password'})
    assert (tmp_path/'good/docs/a.txt').read_text()=='protected'
    with pytest.raises(ValueError):nx.read_index(target,'bb'*32)


def test_atomic_edit_add_delete_and_change_password_without_reencrypting_data(tmp_path):
    source=tmp_path/'src';source.mkdir();(source/'a.txt').write_text('first');(source/'b.txt').write_text('second')
    target=tmp_path/'test.noxisc';nx.create([source],target,KEY)
    _,before,*_=nx.read_index(target,KEY);entry=before['entries'][0]
    offset,length,*_=entry['chunks'][0];cipher=target.read_bytes()[offset:offset+length]
    nx.edit(target,KEY,lock_changes={'a.txt':'new-password'})
    _,after,*_=nx.read_index(target,KEY);updated=next(e for e in after['entries'] if e['name']=='a.txt')
    offset,length,*_=updated['chunks'][0]
    assert target.read_bytes()[offset:offset+length]==cipher
    with pytest.raises(ValueError):nx.extract(target,tmp_path/'bad',KEY)
    add=tmp_path/'c.txt';add.write_text('third')
    nx.edit(target,KEY,add=[(add,'sub/c.txt')],delete=['b.txt'],passwords={'a.txt':'new-password'})
    nx.edit(target,KEY,lock_changes={'a.txt':''},passwords={'a.txt':'new-password'})
    nx.extract(target,tmp_path/'out',KEY)
    assert not (tmp_path/'out/b.txt').exists()
    assert (tmp_path/'out/sub/c.txt').read_text()=='third'
    assert (tmp_path/'out/a.txt').read_text()=='first'


def test_failed_edit_preserves_original_container(monkeypatch,tmp_path):
    source=tmp_path/'one.txt';source.write_text('keep')
    target=tmp_path/'one.noxis';nx.create([source],target,KEY)
    original=target.read_bytes()
    def fail(*a):raise OSError('simulated replace failure')
    monkeypatch.setattr(nx.os,'replace',fail)
    with pytest.raises(OSError):nx.edit(target,KEY,lock_changes={'one.txt':'password123'})
    assert target.read_bytes()==original


@pytest.mark.parametrize('which',['data','index','truncate','trailing'])
def test_tamper_or_incomplete_archive_never_publishes_plaintext(tmp_path,which):
    source=tmp_path/'one.txt';source.write_text('authenticated data')
    target=tmp_path/'one.noxis';nx.create([source],target,KEY)
    data=bytearray(target.read_bytes())
    if which=='data':data[nx.HEADER.size+2]^=1
    if which=='index':data[-nx.FOOTER.size-2]^=1
    if which=='truncate':data=data[:-1]
    if which=='trailing':data+=b'X'
    target.write_bytes(data)
    with pytest.raises(ValueError):nx.extract(target,tmp_path/'out',KEY)
    assert not (tmp_path/'out').exists()


@pytest.mark.parametrize('name',['../escape','/absolute','C:/path','a/../b','a\\..\\b','CON.txt','x:stream','a./b','a//b'])
def test_unsafe_names_rejected(name):
    with pytest.raises(ValueError):nx.safe_name(name)


def test_existing_output_never_overwritten(tmp_path):
    source=tmp_path/'one.txt';source.write_text('original')
    target=tmp_path/'one.noxis';target.write_bytes(b'keep')
    with pytest.raises(FileExistsError):nx.create([source],target,KEY)
    assert target.read_bytes()==b'keep'
def test_atomic_publication_without_hardlink_permission(tmp_path,monkeypatch):
    import errno,os
    if os.name=='nt': pytest.skip('Linux/Android no-hardlink publication')
    source=tmp_path/'publish.tmp';source.write_bytes(b'authenticated container')
    destination=tmp_path/'published.noxisc'
    def deny(*args,**kwargs): raise PermissionError(errno.EPERM,'SELinux denies hard links')
    monkeypatch.setattr(nx.os,'link',deny)
    nx._publish(source,destination)
    assert destination.read_bytes()==b'authenticated container'
    second=tmp_path/'second.tmp';second.write_bytes(b'must not overwrite')
    with pytest.raises(FileExistsError):nx._publish(second,destination)
    assert destination.read_bytes()==b'authenticated container'
    assert second.read_bytes()==b'must not overwrite'

