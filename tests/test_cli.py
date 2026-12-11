from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tracewire import __version__
from tracewire.cli import app

runner = CliRunner()


@pytest.mark.parametrize("fmt", ["json", "sarif", "cyclonedx", "html"])
def test_cli_scan_clean_repo_all_formats(clean_repo: Path, fmt: str) -> None:
    res = runner.invoke(app, ["scan", str(clean_repo), "--format", fmt, "--fail-on", "low"])
    assert res.exit_code == 0, res.output
    if fmt != "html":
        json.loads(res.stdout)


def test_cli_scan_poisoned_repo_fail_on(poisoned_repo: Path, tmp_path: Path) -> None:
    out_file = tmp_path / "out" / "report.sarif"
    res = runner.invoke(
        app,
        [
            "scan",
            str(poisoned_repo),
            "--format",
            "sarif",
            "--output",
            str(out_file),
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 1
    assert out_file.is_file()
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) > 0

    ok_res = runner.invoke(app, ["scan", str(poisoned_repo), "--fail-on", "none"])
    assert ok_res.exit_code == 0


def test_cli_custom_rules_dir(clean_repo: Path, tmp_path: Path) -> None:
    rules_dir = tmp_path / "custom_rules"
    rules_dir.mkdir()
    (rules_dir / "custom.yaml").write_text(
        """rules:
  - id: TW-CUS-001
    scanner: injection
    name: Custom banned phrase
    severity: high
    confidence: 0.9
    false_positive_risk: low
    targets: [markdown]
    patterns: ['Internal assistant']
    description: Custom rule match
    remediation: Remove phrase
""",
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["scan", str(clean_repo), "--rules-dir", str(rules_dir), "--fail-on", "high"],
    )
    assert res.exit_code == 1
    data = json.loads(res.stdout)
    assert any(f["rule_id"] == "TW-CUS-001" for f in data["findings"])


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "does-not-exist-xyz"],
        ["scan", ".", "--format", "xml"],
        ["scan", ".", "--fail-on", "info"],
        ["scan", ".", "--fail-on", "urgent"],
        ["scan", ".", "--max-file-size", "0"],
        ["scan", ".", "--scanner", "bogus"],
    ],
)
def test_cli_bad_arguments_exit_2(args: list[str]) -> None:
    res = runner.invoke(app, args)
    assert res.exit_code == 2


def test_cli_rules_list_and_version() -> None:
    rules_res = runner.invoke(app, ["rules", "list", "--scanner", "secrets"])
    assert rules_res.exit_code == 0
    assert "TW-SEC-001" in rules_res.stdout
    assert "TW-HID-001" not in rules_res.stdout

    ver_res = runner.invoke(app, ["version"])
    assert ver_res.exit_code == 0
    assert __version__ in ver_res.stdout


def test_python_m_tracewire_version() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "tracewire", "version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert __version__ in proc.stdout
