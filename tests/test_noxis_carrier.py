import hashlib
import os
from pathlib import Path
import struct
import pytest
from PIL import Image
import noxis_container as nx
import noxis_carrier as hc
import noxis_integration as integration

KEY='ac'*32


def image(path):
    Image.new('RGB',(80,60),(80,25,180)).save(path)
    return path.read_bytes()


def payload(tmp_path):
    source=tmp_path/'documents';(source/'private').mkdir(parents=True)
    (source/'private/message.txt').write_bytes(b'secret contents')
    archive=tmp_path/'payload.noxisc'
    nx.create([source],archive,KEY,passwords={'private':'folder-password'})
    return archive


@pytest.mark.parametrize('extension',['png','jpg','gif','bmp'])
def test_visible_image_and_original_preserved_with_editable_archive(tmp_path,extension):
    source=tmp_path/('image.'+extension);original=image(source)
    with Image.open(source) as im: pixels=im.convert('RGB').tobytes()
    archive=payload(tmp_path);carrier=tmp_path/('carrier.'+extension)
    hc.pack(source,archive,carrier,KEY,passwords={'private':'folder-password'})
    assert source.read_bytes()==original
    assert b'message.txt' not in carrier.read_bytes()
    with Image.open(carrier) as im:
        im.load();assert im.convert('RGB').tobytes()==pixels
    info=hc.validate(carrier)
    assert info['mode']==(1 if extension=='png' else 0)
    recovered=tmp_path/'recovered'
    with recovered.open('wb') as out: hc._base(carrier,out,info)
    assert recovered.read_bytes()==original
    before_size=carrier.stat().st_size
    with hc.archive(carrier,tmp_path/'cache') as embedded:
        extra=tmp_path/'extra.txt';extra.write_bytes(b'added')
        nx.edit(embedded,KEY,add=[(extra,'private/extra.txt')],passwords={'private':'folder-password'})
        hc.pack(carrier,embedded,carrier,KEY,passwords={'private':'folder-password'},replace=True)
    with Image.open(carrier) as im: assert im.convert('RGB').tobytes()==pixels
    with hc.archive(carrier,tmp_path/'cache') as embedded:
        nx.extract(embedded,tmp_path/'restored',KEY,passwords={'private':'folder-password'})
        assert nx.public_index(embedded,KEY)['entries'][0]['name']=='private/message.txt'
    assert (tmp_path/'restored/private/extra.txt').read_bytes()==b'added'
    assert not list((tmp_path/'cache').iterdir())


def test_mp4_uses_valid_free_box_and_preserves_existing_atoms(tmp_path):
    source=tmp_path/'video.mp4';original=struct.pack('>I4s4sI4s',20,b'ftyp',b'isom',0,b'isom')
    source.write_bytes(original);archive=payload(tmp_path);carrier=tmp_path/'carrier.mp4'
    hc.pack(source,archive,carrier,KEY,passwords={'private':'folder-password'})
    data=carrier.read_bytes();assert data[:len(original)]==original
    length,kind=struct.unpack('>I4s',data[len(original):len(original)+8])
    assert kind==b'free' and length==len(data)-len(original)
    assert hc.validate(carrier)['mode']==2


def test_failed_password_or_publication_never_modifies_carrier(tmp_path,monkeypatch):
    source=tmp_path/'image.png';image(source);archive=payload(tmp_path)
    carrier=tmp_path/'carrier.png';hc.pack(source,archive,carrier,KEY,passwords={'private':'folder-password'})
    original=carrier.read_bytes()
    with pytest.raises(ValueError):hc.pack(carrier,archive,carrier,KEY,passwords={},replace=True)
    assert carrier.read_bytes()==original
    def fail(*a):raise OSError('simulated full disk or antivirus lock')
    monkeypatch.setattr(hc.os,'replace',fail)
    with pytest.raises(OSError):hc.pack(carrier,archive,carrier,KEY,passwords={'private':'folder-password'},replace=True)
    assert carrier.read_bytes()==original
    assert not list(tmp_path.glob('.noxis-carrier-*'))


@pytest.mark.parametrize('where',['base','archive','footer','crc','trailing'])
def test_corruption_is_rejected_before_export(tmp_path,where):
    source=tmp_path/'image.png';image(source);archive=payload(tmp_path)
    carrier=tmp_path/'carrier.png';hc.pack(source,archive,carrier,KEY,passwords={'private':'folder-password'})
    data=bytearray(carrier.read_bytes());info=hc.inspect(carrier)
    if where=='trailing':data+=b'unknown'
    else:
        position={'base':20,'archive':info['start']+20,'footer':info['start']+info['length']+20,'crc':len(data)-13}[where]
        data[position]^=1
    carrier.write_bytes(data)
    with pytest.raises((ValueError,OSError)):
        with hc.archive(carrier,tmp_path/'cache'):pass


def test_unsupported_text_and_destination_collision_preserve_files(tmp_path):
    archive=payload(tmp_path);text=tmp_path/'text.txt';text.write_bytes(b'visible original')
    with pytest.raises(ValueError):hc.pack(text,archive,tmp_path/'new.txt',KEY,passwords={'private':'folder-password'})
    assert text.read_bytes()==b'visible original'
    source=tmp_path/'image.png';image(source);destination=tmp_path/'existing.png';destination.write_bytes(b'keep')
    with pytest.raises(FileExistsError):hc.pack(source,archive,destination,KEY,passwords={'private':'folder-password'})
    assert destination.read_bytes()==b'keep'


def test_integration_embed_view_add_lock_extract_and_delete(tmp_path,monkeypatch):
    from test_noxis_integration import wait
    app=tmp_path/'app';app.mkdir();monkeypatch.setattr(integration,'root',lambda:app)
    source=tmp_path/'image.png';original=image(source)
    ticket=integration.enqueue([source],'embed',can_delete=True)
    options={'ticket':ticket,'custom_key':True,'key':KEY,'passwords':{'':'root-password'}}
    job=integration.start_job('embed',options)
    completed=wait(job);assert completed['state']=='done',completed
    hidden=completed['ticket'];carrier=integration.result_file(job)
    assert integration.view(hidden,KEY)['carrier'] is True
    assert source.read_bytes()==original
    extra=tmp_path/'extra.txt';extra.write_bytes(b'added through integration')
    options.update(ticket=hidden,add=[{'token':'test','name':'private/extra.txt'}])
    result=wait(integration.start_job('edit',options,lambda token:extra));assert result['state']=='done',result
    options.pop('add');options['lock_changes']={'private':'extra-password'}
    assert wait(integration.start_job('edit',options))['state']=='done'
    options.pop('lock_changes');options['passwords']['private']='extra-password'
    extracted=integration.start_job('extract',options);assert wait(extracted)['state']=='done'
    import zipfile
    with zipfile.ZipFile(integration.result_file(extracted)) as bundle:
        assert bundle.read('private/extra.txt')==extra.read_bytes()
    single=integration.start_job('extract',{**options,'selection':['private/extra.txt']})
    assert wait(single)['state']=='done'
    assert integration.result_file(single).read_bytes()==extra.read_bytes()
    options['delete']=['private'];assert wait(integration.start_job('edit',options))['state']=='done'
    assert integration.view(hidden,KEY)['entries']==[]


def test_embed_replacing_original_requires_confirmation(tmp_path,monkeypatch):
    from test_noxis_integration import wait
    app=tmp_path/'app';app.mkdir();monkeypatch.setattr(integration,'root',lambda:app)
    source=tmp_path/'image.jpg';image(source)
    ticket=integration.enqueue([source],'embed',can_delete=True)
    options={'ticket':ticket,'custom_key':True,'key':KEY,'inplace':True}
    with pytest.raises(ValueError):integration.start_job('embed',options)
    options['inplace_confirm']='REPLACE_CARRIER'
    assert wait(integration.start_job('embed',options))['state']=='done'
    assert hc.validate(source)


def test_changed_carrier_is_not_overwritten_by_stale_editor(tmp_path):
    source=tmp_path/'image.jpg';image(source);archive=payload(tmp_path)
    target=tmp_path/'carrier.jpg';hc.pack(source,archive,target,KEY,passwords={'private':'folder-password'})
    original=hc._stat(target)
    changed=target.read_bytes()+b'external change';target.write_bytes(changed)
    with pytest.raises(ValueError):hc.pack(target,archive,target,KEY,passwords={'private':'folder-password'},replace=True,expected_source=original)
    assert target.read_bytes()==changed
