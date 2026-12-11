from __future__ import annotations

import re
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
