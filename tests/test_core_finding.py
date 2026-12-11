from __future__ import annotations

import pytest

from tracewire.core.finding import Finding, Severity, make_finding_id
from tracewire.core.redact import escape_invisible, redact_in_line, redact_secret, safe_snippet


def _finding(**overrides: object) -> Finding:
    base: dict[str, object] = {
        "id": "x",
        "rule_id": "TW-TST-001",
        "scanner": "test",
        "severity": Severity.HIGH,
        "confidence": 0.5,
        "file": "a.py",
        "line": 1,
        "snippet": "s",
        "description": "d",
        "remediation": "r",
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


def test_severity_ordering_and_parse() -> None:
    assert Severity.CRITICAL.at_least(Severity.HIGH)
    assert not Severity.LOW.at_least(Severity.MEDIUM)
    assert Severity.parse(" High ") is Severity.HIGH
    with pytest.raises(ValueError, match="invalid severity"):
        Severity.parse("urgent")


def test_finding_id_is_stable_and_whitespace_insensitive() -> None:
    a = make_finding_id("R", "f", 3, "foo   bar")
    assert a == make_finding_id("R", "f", 3, "foo bar")
    assert a != make_finding_id("R", "f", 4, "foo bar")
    assert len(a) == 16


def test_finding_validates_confidence_and_line() -> None:
    with pytest.raises(ValueError):
        _finding(confidence=1.5)
    with pytest.raises(ValueError):
        _finding(line=0)


def test_finding_to_dict_and_inventory_flag() -> None:
    f = _finding(severity=Severity.INFO, properties={"provider": "openai"})
    d = f.to_dict()
    assert d["severity"] == "info"
    assert d["properties"] == {"provider": "openai"}
    assert f.is_inventory


def test_escape_invisible() -> None:
    assert escape_invisible("a\u200bb") == "a<U+200B>b"
    assert escape_invisible("x\U000e0041") == "x<U+E0041>"
    assert escape_invisible("tab\tok") == "tab\tok"
    assert escape_invisible("héllo") == "héllo"


def test_redact_secret_never_reveals_more_than_a_third() -> None:
    secret = "sk-ant-api03-" + "A" * 40
    out = redact_secret(secret)
    assert out.startswith("sk-ant")
    assert "A" * 5 not in out
    assert redact_secret("abc") == "a...[REDACTED]"
    assert redact_secret("ab") == "...[REDACTED]"


def test_redact_in_line_and_safe_snippet() -> None:
    line = 'key = "sk-1234567890abcdef1234"'
    assert "1234567890" not in redact_in_line(line, "sk-1234567890abcdef1234")
    assert len(safe_snippet("x" * 500)) == 200
