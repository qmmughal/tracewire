from __future__ import annotations

import json
from pathlib import Path

import pytest

from tracewire.core.engine import Engine, ScanConfig
from tracewire.core.finding import Finding, Severity
from tracewire.core.rules import load_rules
from tracewire.core.source import SourceFile
from tracewire.scanners.secrets import SecretsScanner


@pytest.fixture(scope="module")
def scanner() -> SecretsScanner:
    return SecretsScanner(load_rules().for_scanner("secrets"))


def _scan(scanner: SecretsScanner, rel: str, text: str) -> list[Finding]:
    return list(scanner.scan(SourceFile.from_text(rel, text)))


def _assert_redacted(findings: list[Finding], secret: str) -> None:
    assert findings
    for f in findings:
        serialized = json.dumps(f.to_dict())
        assert secret not in serialized
        assert secret[-10:] not in serialized
        assert "...[REDACTED]" in f.snippet
        assert "...[REDACTED]" in f.properties["redacted_prefix"]


def test_openai_and_anthropic_keys_detected_and_redacted(scanner: SecretsScanner) -> None:
    openai_key = "sk-proj-" + "Xy9Z1aBc" * 5
    ant_key = "sk-ant-api03-" + "QwEr5678" * 4
    findings = _scan(scanner, "cfg.py", f'K1 = "{openai_key}"\nK2 = "{ant_key}"\n')
    assert [(f.rule_id, f.properties["provider"]) for f in findings] == [
        ("TW-SEC-001", "openai"),
        ("TW-SEC-002", "anthropic"),
    ]
    _assert_redacted([findings[0]], openai_key)
    _assert_redacted([findings[1]], ant_key)
    assert all(f.severity is Severity.CRITICAL for f in findings)


def test_other_ai_provider_keys(scanner: SecretsScanner) -> None:
    hf_tok = "hf_" + "AbCdEfGh1234" * 3
    google_key = "AIza" + "SyB9xYz1234567890AbCdEfGhIjKlMnOpQr"
    groq_key = "gsk_" + "LmNoPqRs9876" * 3
    aws_key = "AKIA" + "IOSFODNN7ZX92Q1A"
    text = f'HF = "{hf_tok}"\nGEM = "{google_key}"\nGROQ = "{groq_key}"\nAWS = "{aws_key}"\n'
    findings = _scan(scanner, "env.py", text)
    assert [f.rule_id for f in findings] == ["TW-SEC-005", "TW-SEC-006", "TW-SEC-007", "TW-SEC-004"]
    for finding, secret in zip(findings, [hf_tok, google_key, groq_key, aws_key], strict=True):
        _assert_redacted([finding], secret)


def test_azure_openai_key_requires_context(scanner: SecretsScanner) -> None:
    hex_key = "0123456789abcdef0123456789abcdef"
    assert _scan(scanner, "other.py", f'api_key = "{hex_key}"\n') == []
    with_ctx = f'ENDPOINT = "https://my.openai.azure.com"\nazure_openai_key = "{hex_key}"\n'
    findings = _scan(scanner, "az.py", with_ctx)
    assert [f.rule_id for f in findings] == ["TW-SEC-003"]
    _assert_redacted(findings, hex_key)


def test_multi_secret_same_line_redacts_both(scanner: SecretsScanner) -> None:
    k1 = "hf_" + "AbCdEfGh1234" * 3
    k2 = "gsk_" + "ZyXwVuTs4321" * 3
    findings = _scan(scanner, "two.py", f'A="{k1}"; B="{k2}"\n')
    assert len(findings) == 2
    for f in findings:
        assert k1 not in f.snippet and k2 not in f.snippet


def test_placeholders_not_flagged(scanner: SecretsScanner) -> None:
    text = (
        'K1 = os.environ["OPENAI_API_KEY"]\n'
        'K2 = "sk-' + "x" * 40 + '"\n'
        'K3 = "sk-proj-YOUR_OPENAI_KEY_HERE_1234567890"\n'
        'K4 = "hf_' + "0" * 30 + '"\n'
    )
    assert _scan(scanner, "sample.py", text) == []


def test_fixture_repos(clean_repo: Path, poisoned_repo: Path) -> None:
    assert Engine(ScanConfig(root=clean_repo, scanners=("secrets",))).run().findings == []
    findings = Engine(ScanConfig(root=poisoned_repo, scanners=("secrets",))).run().findings
    assert [(f.file, f.rule_id, f.properties["provider"]) for f in findings] == [
        ("src/app.py", "TW-SEC-001", "openai")
    ]
    assert "tRaCeWiReFaKeExAmPlE" not in findings[0].snippet
    assert "...[REDACTED]" in findings[0].snippet
