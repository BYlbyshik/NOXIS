from __future__ import annotations

from tgexport_core.config import _as_bool


def test_boolean_string_false_is_not_truthy() -> None:
    assert _as_bool("false", True) is False
    assert _as_bool("0", True) is False
    assert _as_bool("true", False) is True
