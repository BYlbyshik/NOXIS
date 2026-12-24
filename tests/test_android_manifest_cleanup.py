from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
HOOK_PATH = ROOT / "android" / "p4a_hook.py"
_spec = importlib.util.spec_from_file_location("noxis_p4a_hook_test", HOOK_PATH)
assert _spec and _spec.loader
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)

A = "{" + hook.ANDROID_NS + "}"


def test_manifest_hook_removes_legacy_extract_native_libs_and_duplicate_permissions(tmp_path):
    dist = tmp_path / "dist"
    manifest = dist / "src" / "main" / "AndroidManifest.xml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        '''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.kgstudio.noxis">
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.WAKE_LOCK" />
  <application android:extractNativeLibs="true">
    <activity android:name="org.kivy.android.PythonActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <service android:name="org.kivy.android.ServiceNoxiscore" />
  </application>
</manifest>
''',
        encoding="utf-8",
    )
    toolchain = SimpleNamespace(_dist=SimpleNamespace(dist_dir=str(dist)))
    hook._patch_manifest(toolchain)

    root = ET.parse(manifest).getroot()
    app = root.find("application")
    assert app is not None
    assert A + "extractNativeLibs" not in app.attrib
    permissions = [p.get(A + "name") for p in root.findall("uses-permission")]
    assert permissions.count("android.permission.INTERNET") == 1
    assert "android.permission.WAKE_LOCK" in permissions

    queries = root.find("queries")
    assert queries is not None
    children = list(root)
    assert children.index(queries) < children.index(app)
    intents = queries.findall("intent")
    assert any(
        any(a.get(A + "name") == "android.intent.action.MAIN" for a in intent.findall("action"))
        and any(c.get(A + "name") == "android.intent.category.LAUNCHER" for c in intent.findall("category"))
        for intent in intents
    )

    quick=hook._find_activity(app,"com.kgstudio.noxis.NoxisQuickActivity")
    assert quick is not None and quick.get(A+"exported")=="true"
    actions={a.get(A+"name") for f in quick.findall("intent-filter") for a in f.findall("action")}
    assert actions=={"android.intent.action.SEND","android.intent.action.SEND_MULTIPLE","android.intent.action.VIEW"}
    main=hook._find_activity(app,hook.CUSTOM_ACTIVITY)
    assert hook._is_launcher_activity(main)
    assert not any(a.get(A+"name")=="android.intent.action.SEND" for f in main.findall("intent-filter") for a in f.findall("action"))


def test_adaptive_icon_has_bounded_intrinsic_size_and_patch_is_idempotent(tmp_path):
    resources = tmp_path / 'src/main/res'
    adaptive = resources / 'mipmap-anydpi-v26/icon.xml'
    adaptive.parent.mkdir(parents=True)
    adaptive.write_text('''<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
        <background android:drawable="@mipmap/icon_background"/>
        <foreground android:drawable="@mipmap/icon_foreground"/>
    </adaptive-icon>''', encoding='utf-8')
    toolchain = SimpleNamespace(_dist=SimpleNamespace(dist_dir=str(tmp_path)))
    hook._patch_launcher_icon_size(toolchain)
    first = adaptive.read_bytes()
    hook._patch_launcher_icon_size(toolchain)
    assert adaptive.read_bytes() == first
    root = ET.parse(adaptive).getroot()
    for layer in ('background', 'foreground'):
        name = root.find(layer).get(A + 'drawable')
        assert name.startswith('@drawable/')
        wrapper = ET.parse(resources / (name[1:] + '.xml')).getroot()
        item = wrapper.find('item')
        assert item.get(A + 'width') == item.get(A + 'height') == '108dp'
        assert item.get(A + 'gravity') == 'fill'
        assert item.get(A + 'drawable') == '@mipmap/icon_' + layer
