"""Build NOXIS's single Windows installer from an already verified client payload."""
from pathlib import Path
import argparse
import hashlib
import json
import math
import random
import subprocess
import sys

from PIL import Image,ImageDraw,ImageFont


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def artwork(project,dest):
    dest.mkdir(parents=True,exist_ok=True)
    width,height=656,1256
    image=Image.new('RGB',(width,height))
    pixels=image.load()
    for y in range(height):
        for x in range(width):
            glow=math.exp(-(((x-320)/340)**2+((y-410)/430)**2))
            pixels[x,y]=(int(11+16*glow),int(15+13*glow),int(31+41*glow))
    draw=ImageDraw.Draw(image)
    rng=random.Random(90)
    for _ in range(72):
        x,y=rng.randrange(width),rng.randrange(height)
        bright=rng.randrange(28,64)
        draw.ellipse((x,y,x+2,y+2),fill=(bright,bright,bright+25))
    for inset in [0,54,108]:
        draw.rounded_rectangle((105+inset,270+inset,550-inset,715-inset),radius=72-inset//3,outline=(40+inset//4,48+inset//4,83+inset//4),width=2)
    logo=Image.open(project/'assets/noxis_icon_512.png').convert('RGBA')
    logo.thumbnail((276,276),Image.Resampling.LANCZOS)
    image.paste(logo,((width-logo.width)//2,355),logo)
    draw=ImageDraw.Draw(image)
    font=lambda size,bold=False:ImageFont.truetype('C:/Windows/Fonts/segoeuib.ttf' if bold else 'C:/Windows/Fonts/segoeui.ttf',size)
    draw.text((54,70),'NØXIS',font=font(69,True),fill='#ecedff')
    draw.text((58,160),'ВАШЕ ПРОСТРАНСТВО',font=font(23),fill='#a8a5d0')
    features=[('01','Файлы и контейнеры'),('02','NOXIS Messenger'),('03','NOXIS Cloud')]
    for index,(number,title) in enumerate(features):
        y=830+index*79
        draw.rounded_rectangle((56,y,114,y+44),radius=12,fill='#222b49')
        draw.text((69,y+4),number,font=font(23,True),fill='#a6b6ff')
        draw.text((139,y+1),title,font=font(27),fill='#d5dcf5')
    draw.line((58,1117,596,1117),fill='#303750',width=2)
    draw.text((58,1145),'0.11.5  /  WINDOWS x64',font=font(22,True),fill='#abb5d7')
    image.save(dest/'sidebar.png')
    mark=Image.new('RGBA',(140,140),(0,0,0,0))
    small=Image.open(project/'assets/noxis_icon_512.png').convert('RGBA')
    small.thumbnail((130,130),Image.Resampling.LANCZOS)
    mark.alpha_composite(small,((140-small.width)//2,(140-small.height)//2))
    mark.save(dest/'mark.png')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--payload',type=Path,required=True)
    parser.add_argument('--compiler',type=Path,required=True)
    parser.add_argument('--webview-bootstrapper',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--skip-helper',action='store_true')
    args=parser.parse_args()
    here=Path(__file__).resolve().parent
    project=here.parents[1]
    build=args.work.resolve()
    payload=args.payload.resolve()
    output=args.output.resolve()
    build.mkdir(parents=True,exist_ok=True)
    output.mkdir(parents=True,exist_ok=True)
    if (payload/'package.json').is_file():
        package=json.loads((payload/'package.json').read_text('utf-8-sig'))
    else:
        # The normal Windows build writes its verified executable digest but
        # does not need the portable ZIP kit's additional package.json.
        names=['NOXIS.exe','NOXIS.exe.sha256','NOXIS.Quick.exe','NOXIS.ico','NOXIS.File.ico','NOXIS.Container.ico',
               'Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','WebView2Loader.dll','WebView2.LICENSE.txt']
        expected=(payload/'NOXIS.exe.sha256').read_text('ascii').strip().split()[0].lower()
        if digest(payload/'NOXIS.exe')!=expected:raise RuntimeError('Client executable digest does not match its build')
        package={'files':{name:digest(payload/name) for name in names}}
    for name,sha in package['files'].items():
        if digest(payload/name)!=sha:raise RuntimeError('Client checksum mismatch: '+name)
    artwork(project,build/'art')
    if not args.skip_helper:
        subprocess.run([sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onefile','--windowed',
            '--name','NOXIS.SetupHelper','--distpath',str(build/'helper-dist'),'--workpath',str(build/'helper-build'),
            '--specpath',str(build),'--paths',str(project),'--icon',str(payload/'NOXIS.ico'),
            '--collect-submodules','cryptography.hazmat.bindings','--exclude-module','tkinter',str(here/'setup_helper.py')],check=True)
    helper=build/'helper-dist/NOXIS.SetupHelper.exe'
    if not helper.is_file():raise RuntimeError('Installer helper was not built')
    hashes={name:sha for name,sha in package['files'].items() if name!='Uninstall.ps1'}
    hashes['NOXIS.SetupHelper.exe']=digest(helper)
    (build/'art/payload-hashes.txt').write_text(''.join(sha+'  '+name+'\n' for name,sha in hashes.items()),'ascii')
    command=[str(args.compiler.resolve()),'/DPayloadDir='+str(payload),'/DReleaseDir='+str(output),
        '/DArtDir='+str(build/'art'),'/DHelperFile='+str(helper),
        '/DWebViewBootstrapper='+str(args.webview_bootstrapper.resolve()),str(here/'NOXIS.iss')]
    subprocess.run(command,check=True)
    target=output/'NOXIS-0.11.5-20261224.1-Setup.exe'
    sha=digest(target)
    target.with_suffix(target.suffix+'.sha256').write_text(sha+'  '+target.name+'\n','ascii')
    (build/'build-result.json').write_text(json.dumps({'ok':True,'installer':str(target),'bytes':target.stat().st_size,
        'sha256':sha,'version':'0.11.5','build':'20261224.1','installer_revision':2,'files':hashes,
        'helper_source_sha256':digest(here/'setup_helper.py'),'script_sha256':digest(here/'NOXIS.iss'),
        'webview_bootstrapper_sha256':digest(args.webview_bootstrapper)},ensure_ascii=False,indent=2),'utf-8')
    print('NOXIS single-file installer built:',target,flush=True)


if __name__=='__main__':
    main()
