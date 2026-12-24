from types import SimpleNamespace

import noxis_ai


def _cfg(raw):
    return SimpleNamespace(raw=raw)


def test_resolve_engine_uses_explicit_remote_endpoint(monkeypatch):
    monkeypatch.setattr(noxis_ai, "load_config", lambda: _cfg({"ai_endpoint_url": "http://host:1234/v1", "ai_endpoint_model": "m1"}))
    seen = []
    monkeypatch.setattr(noxis_ai, "_probe_openai", lambda base, timeout=0: (seen.append((base, timeout)) or (True, "discovered")))
    base, model, mode = noxis_ai._resolve_engine({}, lambda _x: None)
    assert base == "http://host:1234/v1"
    assert model == "m1"
    assert mode == "configured-endpoint"
    assert seen


def test_resolve_engine_autodetects_external_runtime_only(monkeypatch):
    monkeypatch.setattr(noxis_ai, "load_config", lambda: _cfg({"ai_lmstudio_url": "http://lm:1234/v1", "ai_ollama_url": "http://ollama:11434/v1"}))
    calls = []
    def probe(base, timeout=0):
        calls.append(base)
        return (base.startswith("http://ollama"), "ollama-model" if base.startswith("http://ollama") else "")
    monkeypatch.setattr(noxis_ai, "_probe_openai", probe)
    base, model, mode = noxis_ai._resolve_engine({}, lambda _x: None)
    assert base == "http://ollama:11434/v1"
    assert model == "ollama-model"
    assert mode == "autodetect-ollama"
    assert calls == ["http://lm:1234/v1", "http://ollama:11434/v1"]


def test_external_model_switch_only_persists_selection(monkeypatch):
    monkeypatch.setattr(noxis_ai, "external_model_catalog", lambda: {
        "models": [{"provider": "lmstudio", "id": "model-a"}],
        "providers": [{"provider": "lmstudio", "endpoint": "http://pc:1234/v1"}],
    })
    writes = []
    monkeypatch.setattr(noxis_ai, "write_config_values", lambda values: writes.append(dict(values)))
    result = noxis_ai.switch_external_model("lmstudio", "model-a")
    assert result["ok"] is True
    assert result["managed"] is False
    assert writes[-1]["ai_endpoint_url"] == "http://pc:1234/v1"
    assert writes[-1]["ai_endpoint_model"] == "model-a"
