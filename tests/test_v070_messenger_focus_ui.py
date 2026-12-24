from pathlib import Path
from noxis_version import VERSION

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_version_is_071_everywhere():
    server = _read("noxis_core/server.py")
    spec = _read("buildozer.spec")
    assert 'from noxis_version import VERSION as NOXIS_VERSION' in server
    assert f'server_version = "NOXIS/{VERSION}"' in server
    assert "version = " + VERSION in spec


def test_session_intelligence_table_renderer_exists_before_use():
    app = _read("noxis_frontend/app.js")
    helper = app.index("function table(headers,rows='')")
    first_use = app.index("return table(['ID','Username','Name','Phone','Cache date']")
    assert helper >= 0
    assert helper < first_use
    assert '<table class="db-table">' in app
    assert "window.noxisTable=table" in app


def test_telegram_messenger_is_adaptive_desktop_and_mobile():
    app = _read("noxis_frontend/app.js")
    css = _read("noxis_frontend/styles.css")
    assert "const NOXIS_ANDROID=/Android/i.test(navigator.userAgent)" in app
    assert "function isCompactMessengerLayout()" in app
    assert "NOXIS_ANDROID||window.matchMedia('(max-width:900px)').matches" in app
    assert "setMessengerFocus(true)" in app
    assert "composer-row" in app
    assert "@media (min-width:901px)" in css
    assert "html:not(.noxis-android) .messenger-shell" in css
    assert "grid-template-columns:minmax(280px,350px) minmax(0,1fr)" in css
    assert "html.noxis-android .messenger-shell:not(.chat-open) .messenger-main{display:none!important}" in css
    assert "html.noxis-android .messenger-shell.chat-open .messenger-sidebar{display:none!important}" in css


def test_noxis_messenger_is_adaptive_desktop_and_mobile():
    bridge = _read("noxis_frontend/noxis_bridge.js")
    css = _read("noxis_frontend/noxis_bridge.css")
    assert 'id="nx-messenger-shell" class="nx-messenger-shell nx-rise"' in bridge
    assert 'id="nx-m-back"' in bridge
    assert "backToContacts" in bridge
    assert "window.setMessengerFocus?.(true)" in bridge
    assert "nx-compose-row" in bridge
    assert "html:not(.noxis-android) .nx-messenger-shell" in css
    assert "grid-template-columns:minmax(300px,360px) minmax(0,1fr)" in css
    assert "html.noxis-android .nx-messenger-shell:not(.chat-open)>.nx-chat{display:none!important}" in css
    assert "html.noxis-android .nx-messenger-shell.chat-open>.nx-side-stack{display:none!important}" in css


def test_attachment_trays_are_horizontal_and_compact():
    styles = _read("noxis_frontend/styles.css")
    bridge = _read("noxis_frontend/noxis_bridge.css")
    assert ".attachment-tray{max-width:1120px" in styles
    assert ".nx-attach-tray{max-width:1120px" in bridge
    assert "flex-wrap:nowrap" in bridge


def test_hotfix_cache_busters_changed():
    index = _read("noxis_frontend/index.html")
    server = _read("noxis_core/server.py")
    assert "styles.css?v=090-ui1" in index
    assert "app.js?v=0114-releases" in index
    assert "noxis_bridge.css?v=070-ui2" in server
    assert "noxis_bridge.js?v=070-ui2" in server
