from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

from tracewire.core.engine import Engine, ScanConfig
from tracewire.core.finding import Finding, Severity
from tracewire.core.rules import Rule, RuleSet, parse_rules_document
from tracewire.core.source import SourceFile
from tracewire.core.walker import Walker
from tracewire.scanners.base import Scanner, make_finding


def _write(root: Path, rel: str, content: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _rels(root: Path, **kwargs: object) -> list[str]:
    return sorted(w.rel for w in Walker(root, **kwargs))  # type: ignore[arg-type]


def test_walker_skips_vcs_deps_binaries_and_large(tmp_path: Path) -> None:
    _write(tmp_path, "src/app.py", "print('hi')")
    _write(tmp_path, ".git/config", "x")
    _write(tmp_path, "node_modules/pkg/index.js", "x")
    _write(tmp_path, "img.png", b"\x89PNG")
    _write(tmp_path, "blob.dat2", b"abc\x00def")
    _write(tmp_path, "big.txt", "x" * 50)
    walker = Walker(tmp_path, max_file_size=40)
    assert sorted(w.rel for w in walker) == ["src/app.py"]
    assert walker.stats.skipped_binary == 2
    assert walker.stats.skipped_large == 1
    assert walker.stats.large_files == ["big.txt"]


def test_walker_respects_nested_gitignore_and_tracewireignore(tmp_path: Path) -> None:
    _write(tmp_path, ".gitignore", "*.log\nbuild/\n")
    _write(tmp_path, "a.log", "x")
    _write(tmp_path, "build/out.js", "x")
    _write(tmp_path, "pkg/.gitignore", "secret.txt\n")
    _write(tmp_path, "pkg/secret.txt", "x")
    _write(tmp_path, "pkg/keep.txt", "x")
    _write(tmp_path, "secret.txt", "x")
    _write(tmp_path, ".tracewireignore", "examples/\n")
    _write(tmp_path, "examples/bad.md", "x")
    assert _rels(tmp_path) == [
        ".gitignore", ".tracewireignore", "pkg/.gitignore", "pkg/keep.txt", "secret.txt",
    ]  # fmt: skip
    no_git = _rels(tmp_path, respect_gitignore=False)
    assert "a.log" in no_git and "build/out.js" in no_git
    assert "examples/bad.md" not in no_git  # .tracewireignore always applies


def test_walker_single_file(tmp_path: Path) -> None:
    _write(tmp_path, "one.md", "hello")
    assert [w.rel for w in Walker(tmp_path / "one.md")] == ["one.md"]


def test_source_file_lines_and_offsets() -> None:
    src = SourceFile.from_text("x.py", "a\r\nb\u2028c\nd")
    assert src.lines == ("a", "b\u2028c", "d")
    assert src.line_of_offset(src.text.index("d")) == 3
    assert src.language == "python"
    assert SourceFile.from_text("CLAUDE.md", "").is_document


DEMO_RULES = """
rules:
  - id: TW-TST-001
    scanner: demo
    name: Demo
    severity: medium
    confidence: 0.9
    patterns: ['BAD']
    description: d
    remediation: r
  - id: TW-TST-002
    scanner: demo
    name: Demo unsuppressible
    severity: low
    confidence: 0.9
    allow_inline_suppression: false
    patterns: ['EVIL']
    description: d
    remediation: r
"""


class DemoScanner:
    name = "demo"

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = rules

    def applies_to(self, source: SourceFile) -> bool:
        return source.suffix == ".txt"

    def scan(self, source: SourceFile) -> Iterator[Finding]:
        if "CRASH" in source.text:
            raise RuntimeError("boom")
        for no, line in enumerate(source.lines, start=1):
            for rule in self.rules:
                if any(rule.search(line)):
                    yield make_finding(rule, source, no, line)


def _demo_factory(rules: Sequence[Rule]) -> Scanner:
    return DemoScanner(rules)


def _engine(root: Path) -> Engine:
    rules = RuleSet(tuple(parse_rules_document(DEMO_RULES, "mem")))
    return Engine(ScanConfig(root=root), registry={"demo": _demo_factory}, rules=rules)


def test_engine_runs_suppresses_and_survives_errors(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.txt",
        "BAD\nBAD  # tracewire:ignore TW-TST-001\nEVIL tracewire:ignore TW-TST-002\n",
    )
    _write(tmp_path, "b.txt", "CRASH")
    _write(tmp_path, "c.md", "BAD")
    engine = _engine(tmp_path)
    result = engine.run()
    assert [(f.rule_id, f.line) for f in result.findings] == [("TW-TST-001", 1), ("TW-TST-002", 3)]
    assert result.stats.suppressed == 1
    assert len(result.stats.errors) == 1 and "b.txt" in result.stats.errors[0]
    assert result.exceeds(Severity.MEDIUM)
    assert not result.exceeds(Severity.HIGH)
    assert result.count_by_severity()[Severity.LOW] == 1
