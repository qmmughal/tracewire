from __future__ import annotations

import json
import re
from pathlib import Path

from tracewire.core.engine import Engine, ScanConfig
from tracewire.reporters import REPORTERS, get_reporter


def test_json_reporter_clean_and_poisoned(clean_repo: Path, poisoned_repo: Path) -> None:
    clean_res = Engine(ScanConfig(root=clean_repo)).run()
    clean_doc = json.loads(get_reporter("json").render(clean_res))
    assert clean_doc["schema_version"] == "1.0"
    assert clean_doc["tool"]["name"] == "tracewire"
    assert clean_doc["summary"]["security_findings"] == 0
    assert clean_doc["summary"]["inventory_items"] > 0
    assert clean_doc["findings"] == []

    bad_res = Engine(ScanConfig(root=poisoned_repo)).run()
    bad_doc = json.loads(get_reporter("json").render(bad_res))
    assert bad_doc["summary"]["security_findings"] > 0
    assert len(bad_doc["findings"]) == bad_doc["summary"]["security_findings"]


def test_sarif_reporter_shape_and_levels(poisoned_repo: Path) -> None:
    res = Engine(ScanConfig(root=poisoned_repo)).run()
    sarif = json.loads(get_reporter("sarif").render(res))
    assert sarif["version"] == "2.1.0"
    assert "sarif-schema-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "tracewire"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert {f.rule_id for f in res.findings} == rule_ids

    results = run["results"]
    assert len(results) == len(res.findings)
    info_results = [r for r in results if r.get("kind") == "informational"]
    assert len(info_results) == len(res.inventory)
    for item in results:
        assert item["level"] in {"error", "warning", "note"}
        assert "primaryLocationLineHash" in item["partialFingerprints"]
        loc = item["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1
        assert "snippet" in loc["region"]


def test_cyclonedx_16_ml_bom(clean_repo: Path) -> None:
    res = Engine(ScanConfig(root=clean_repo)).run()
    bom = json.loads(get_reporter("cyclonedx").render(res))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["component"]["bom-ref"] == "root"

    components = bom["components"]
    ml_models = [c for c in components if c["type"] == "machine-learning-model"]
    libs = [c for c in components if c["type"] == "library"]
    assert {m["name"] for m in ml_models} >= {
        "gpt-4o",
        "llama3.1",
        "claude-sonnet-4-5",
        "anthropic.claude-3-5-sonnet-20240620-v1:0",
    }
    assert all("modelCard" in m for m in ml_models)
    purls = {c.get("purl") for c in libs if c.get("purl")}
    assert "pkg:pypi/openai@1.54.0" in purls
    assert "pkg:nuget/Microsoft.SemanticKernel@1.30.0" in purls
    assert all(c["evidence"]["occurrences"] for c in components)

    services = bom["services"]
    assert {s["name"] for s in services} == {"filesystem", "github"}
    assert bom["dependencies"][0]["ref"] == "root"
    assert len(bom["dependencies"][0]["dependsOn"]) == len(components)


def test_html_reporter_offline_and_escaped(poisoned_repo: Path) -> None:
    res = Engine(ScanConfig(root=poisoned_repo)).run()
    doc = get_reporter("html").render(res)
    assert doc.lstrip().startswith("<!DOCTYPE html>")
    assert not re.search(r"<(?:script|link|img)[^>]*(?:src|href)\s*=\s*[\"']https?://", doc, re.I)
    assert "&lt;|im_start|&gt;" in doc
    assert "&lt;U+E0049&gt;" in doc
    assert "Security Findings" in doc
    assert "AI Bill of Materials" in doc


def test_secret_never_leaks_in_any_format(poisoned_repo: Path) -> None:
    res = Engine(ScanConfig(root=poisoned_repo)).run()
    secret_marker = "tRaCeWiReFaKeExAmPlE"
    for fmt in REPORTERS:
        rendered = get_reporter(fmt).render(res)
        assert secret_marker not in rendered, f"secret leaked in {fmt} output"
