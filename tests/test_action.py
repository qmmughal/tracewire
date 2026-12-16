from __future__ import annotations

import re
from importlib import resources
from pathlib import Path

import yaml


def test_action_yml_valid_and_safe() -> None:
    action_path = Path(__file__).resolve().parent.parent / "action.yml"
    doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))

    assert doc["name"] == "tracewire"
    assert doc["runs"]["using"] == "composite"

    inputs = doc["inputs"]
    assert {"path", "format", "output", "fail-on", "rules-dir", "max-file-size"} <= set(inputs)
    assert inputs["format"]["default"] == "sarif"
    assert inputs["fail-on"]["default"] == "high"

    outputs = doc["outputs"]
    assert {"report-path", "exit-code"} <= set(outputs)

    steps = doc["runs"]["steps"]
    assert any(step.get("id") == "run-tracewire" for step in steps)
    for step in steps:
        run_script = step.get("run", "")
        assert not re.search(r"\$\{\{\s*inputs\.", run_script), (
            "avoid interpolating inputs directly in run scripts; pass via env:"
        )


def test_ci_workflow_valid() -> None:
    ci_path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
    doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    assert {"test", "lint", "dogfood"} <= set(doc["jobs"])


def test_release_workflow_valid() -> None:
    rel_path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
    doc = yaml.safe_load(rel_path.read_text(encoding="utf-8"))
    job = doc["jobs"]["build-and-publish"]
    assert job["permissions"]["id-token"] == "write"
    assert any(
        str(step.get("uses", "")).startswith("pypa/gh-action-pypi-publish@")
        for step in job["steps"]
    )


def test_package_data_present() -> None:
    pkg = resources.files("tracewire")
    assert (pkg / "py.typed").is_file()
    assert (pkg / "reporters" / "templates" / "report.html").is_file()
    rule_files = {entry.name for entry in (pkg / "rules").iterdir()}
    assert {
        "hidden_text.yaml",
        "rules_files.yaml",
        "ai_inventory.yaml",
        "secrets.yaml",
        "injection.yaml",
    } <= rule_files
