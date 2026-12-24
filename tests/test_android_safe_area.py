"""Regression contracts for Pixel/Android 15+ edge-to-edge safe areas."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
JAVA = ROOT / "android/java/com/kgstudio/noxis/NoxisActivity.java"


def test_android_api36_activity_installs_insets_before_main_webview():
    source = JAVA.read_text(encoding="utf-8")
    on_create = source.split("protected void onCreate(Bundle savedInstanceState)", 1)[1].split("protected void onResume()", 1)[0]
    assert on_create.index("super.onCreate(savedInstanceState);") < on_create.index("applyAndroidEdgeToEdgeInsets();")
    assert on_create.index("applyAndroidEdgeToEdgeInsets();") < on_create.index("scheduleWebViewConfiguration();")
    assert "if (Build.VERSION.SDK_INT < 35) return;" in source
    assert "findViewById(android.R.id.content)" in source


def test_android_insets_keep_system_bars_and_cutouts_clear():
    source = JAVA.read_text(encoding="utf-8")
    handler = source.split("private void applyAndroidEdgeToEdgeInsets()", 1)[1].split("protected void onResume()", 1)[0]
    assert "WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()" in handler
    assert "initialTop + safe.top" in handler
    assert "initialBottom + safe.bottom" in handler
    assert "initialLeft + safe.left" in handler
    assert "initialRight + safe.right" in handler
    assert "view.setPadding(left, top, right, bottom);" in handler
    assert "return windowInsets;" in handler
    assert "content.requestApplyInsets();" in handler


def test_web_header_fixed_relative_to_native_safe_content_area():
    html = (ROOT / "noxis_frontend/index.html").read_text(encoding="utf-8")
    css = (ROOT / "noxis_frontend/styles.css").read_text(encoding="utf-8")
    spec = (ROOT / "buildozer.spec").read_text(encoding="utf-8")
    assert 'class="topbar"' in html
    assert ".topbar{height:68px;position:fixed;" in css
    assert "android.api = 36" in spec
    assert "fullscreen = 0" in spec
