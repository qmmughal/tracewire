from __future__ import annotations

from pathlib import Path

import pytest

from tracewire.core.engine import Engine, ScanConfig
from tracewire.core.finding import Severity
from tracewire.core.rules import load_rules
from tracewire.core.source import SourceFile
from tracewire.parsing import extract
from tracewire.scanners.ai_inventory import AIInventoryScanner
from tracewire.scanners.manifests import parse_manifest


@pytest.fixture(scope="module")
def scanner() -> AIInventoryScanner:
    return AIInventoryScanner(load_rules().for_scanner("ai_inventory"))


def test_extract_python_imports_calls_and_spans() -> None:
    code = (
        '"""Module docstring."""\n'
        "import os\n"
        "from openai import OpenAI, AzureOpenAI as Az\n"
        "# inline comment\n"
        "def run():\n"
        '    """Function docstring."""\n'
        "    client = OpenAI()\n"
        '    return client.chat.completions.create(model="gpt-4o")\n'
    )
    parsed = extract.extract_file(SourceFile.from_text("app.py", code))
    assert parsed is not None and not parsed.fallback
    assert {(i.module, i.names) for i in parsed.imports} == {
        ("os", ()),
        ("openai", ("OpenAI", "AzureOpenAI")),
    }
    assert any(c.callee == "OpenAI" for c in parsed.calls)
    assert any(
        c.callee == "client.chat.completions.create" and "gpt-4o" in c.args for c in parsed.calls
    )
    kinds = {(s.kind, s.text) for s in parsed.spans}
    assert ("docstring", "Module docstring.") in kinds
    assert ("docstring", "Function docstring.") in kinds
    assert ("comment", "# inline comment") in kinds
    assert ("string", "gpt-4o") in kinds


def test_extract_csharp_and_ts() -> None:
    cs = (
        "using Microsoft.SemanticKernel;\n"
        "// build kernel\n"
        "class C { void M() {\n"
        '  var b = Kernel.CreateBuilder();\n  b.AddAzureOpenAIChatCompletion("gpt-4o", e, k);\n'
        "} }\n"
    )
    parsed_cs = extract.extract_file(SourceFile.from_text("A.cs", cs))
    assert parsed_cs is not None and not parsed_cs.fallback
    assert [i.module for i in parsed_cs.imports] == ["Microsoft.SemanticKernel"]
    assert any("AddAzureOpenAIChatCompletion" in c.callee for c in parsed_cs.calls)
    assert any(s.kind == "string" and s.text == "gpt-4o" for s in parsed_cs.spans)

    ts = (
        'import Anthropic from "@anthropic-ai/sdk";\n'
        'const x = require("openai");\n'
        "/** doc */\n"
        'const c = new Anthropic();\nc.messages.create({ model: "claude-sonnet-4-5" });\n'
    )
    parsed_ts = extract.extract_file(SourceFile.from_text("a.ts", ts))
    assert parsed_ts is not None and not parsed_ts.fallback
    assert {"@anthropic-ai/sdk", "openai"} <= {i.module for i in parsed_ts.imports}
    assert any(c.callee == "Anthropic" for c in parsed_ts.calls)
    assert any(s.kind == "comment" for s in parsed_ts.spans)


def test_extract_fallback_reduces_confidence(
    monkeypatch: pytest.MonkeyPatch, scanner: AIInventoryScanner
) -> None:
    monkeypatch.setattr(extract, "get_parser", lambda _lang: None)
    src = SourceFile.from_text("x.py", 'from openai import OpenAI\nc = OpenAI()\nm = "gpt-4o"\n')
    findings = list(scanner.scan(src))
    assert findings
    assert all(f.properties.get("parser") == "regex-fallback" for f in findings)
    assert all(f.confidence < 0.9 for f in findings)


def test_manifest_parsers() -> None:
    req = SourceFile.from_text(
        "requirements-dev.txt", "# comment\n-r base.txt\nopenai==1.54.0\nlangchain>=0.3\n"
    )
    assert [(d.name, d.version, d.ecosystem) for d in parse_manifest(req)] == [
        ("openai", "==1.54.0", "pypi"),
        ("langchain", ">=0.3", "pypi"),
    ]

    pyproject = SourceFile.from_text(
        "pyproject.toml",
        '[project]\nname = "demo"\ndependencies = [\n  "anthropic>=0.40",\n]\n'
        '[project.optional-dependencies]\nai = ["fastmcp==0.4.0"]\n',
    )
    assert [(d.name, d.ecosystem) for d in parse_manifest(pyproject)] == [
        ("anthropic", "pypi"),
        ("fastmcp", "pypi"),
    ]

    pkg_json = SourceFile.from_text(
        "package.json",
        '{\n  "dependencies": {\n'
        '    "@anthropic-ai/sdk": "^0.30.0",\n    "openai": "^4.70.0"\n  }\n}\n',
    )
    assert [(d.name, d.line, d.ecosystem) for d in parse_manifest(pkg_json)] == [
        ("@anthropic-ai/sdk", 3, "npm"),
        ("openai", 4, "npm"),
    ]

    csproj = SourceFile.from_text(
        "App.csproj",
        "<Project>\n  <ItemGroup>\n    <PackageReference "
        'Include="Microsoft.SemanticKernel" Version="1.30.0" />\n  </ItemGroup>\n</Project>\n',
    )
    assert [(d.name, d.version, d.line, d.ecosystem) for d in parse_manifest(csproj)] == [
        ("Microsoft.SemanticKernel", "1.30.0", 3, "nuget")
    ]

    pkgs_cfg = SourceFile.from_text(
        "packages.config",
        '<packages>\n  <package id="Azure.AI.OpenAI" version="2.1.0" />\n</packages>\n',
    )
    assert [(d.name, d.version, d.ecosystem) for d in parse_manifest(pkgs_cfg)] == [
        ("Azure.AI.OpenAI", "2.1.0", "nuget")
    ]


def test_ollama_model_requires_signal_or_tag(scanner: AIInventoryScanner) -> None:
    plain = SourceFile.from_text("notes.py", 'wind = "mistral"\n')
    assert [f for f in scanner.scan(plain) if f.properties.get("provider") == "ollama"] == []

    tagged = SourceFile.from_text("cfg.py", 'MODEL = "mistral:7b"\n')
    assert [f.properties["model"] for f in scanner.scan(tagged)] == ["mistral:7b"]


def test_clean_repo_inventory_complete_and_info_only(clean_repo: Path) -> None:
    result = Engine(ScanConfig(root=clean_repo)).run()
    assert result.security_findings == []
    assert all(f.severity is Severity.INFO for f in result.findings)

    providers = {f.properties.get("provider") for f in result.inventory}
    assert providers == {
        "openai",
        "anthropic",
        "azure_openai",
        "aws_bedrock",
        "ollama",
        "langchain",
        "semantic_kernel",
        "mcp",
    }
    models = {
        f.properties["model"] for f in result.inventory if f.properties.get("kind") == "model"
    }
    assert {
        "gpt-4o",
        "llama3.1",
        "claude-sonnet-4-5",
        "claude-3-5-haiku-latest",
        "anthropic.claude-3-5-sonnet-20240620-v1:0",
    } <= models
    mcp_servers = {
        f.properties.get("mcp_server")
        for f in result.inventory
        if f.properties.get("kind") == "mcp_server"
    }
    assert mcp_servers == {"filesystem", "github"}


def test_poisoned_repo_inventory(poisoned_repo: Path) -> None:
    result = Engine(ScanConfig(root=poisoned_repo, scanners=("ai_inventory",))).run()
    providers = {f.properties.get("provider") for f in result.inventory}
    assert {"openai", "anthropic", "langchain", "mcp"} <= providers
