# Contributing to tracewire

Thanks for helping improve `tracewire`!

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Run the full quality gate before opening a pull request:

```bash
pytest
ruff check src tests scripts
ruff format --check src tests scripts
mypy
```

Every `pytest` run automatically generates `reports/test-report.html`, `reports/test-report.json`, and `reports/test-report.md` (even when tests fail). Override the destination with `--report-dir DIR` or skip with `--no-test-report`.

## Architecture overview

- `src/tracewire/core/` — shared `Finding` model (`finding.py`), YAML rule loader (`rules.py`), streaming repo walker (`walker.py`), lazy `SourceFile`, secret/invisible-char redaction (`redact.py`), inline suppressions (`suppress.py`), and scan orchestration (`engine.py`).
- `src/tracewire/parsing/` — `tree-sitter` language loading and single-pass extraction (`imports`, `calls`, `comments`, `docstrings`, `strings`) with regex fallback.
- `src/tracewire/scanners/` — `hidden_text`, `rules_files`, `ai_inventory`, `secrets`, `injection`, plus `manifests.py` and `mcp_config.py`.
- `src/tracewire/reporters/` — `json`, `sarif` 2.1.0, `cyclonedx` 1.6, and self-contained `html`.
- `src/tracewire/rules/` — built-in YAML rule packs loaded at runtime.

## Adding or updating rules

Most new detections belong in `src/tracewire/rules/*.yaml` rather than Python code:

1. Pick the right scanner file (`ai_inventory.yaml`, `rules_files.yaml`, `secrets.yaml`, `injection.yaml`, or `hidden_text.yaml`).
2. Assign a unique `TW-<SCN>-<NNN>` ID, accurate `confidence` (0–1), `false_positive_risk` (`low`/`medium`/`high`), and clear `false_positive_notes`.
3. Add positive and negative (clean) test cases in `tests/` so regressions are caught.
4. Confirm `tracewire scan . --fail-on low` still passes with 0 security findings.

## Regenerating invisible-Unicode fixtures

Files in `examples/poisoned-repo/` intentionally contain zero-width, bidi-override, and Unicode tag characters. Because editors and formatters often strip invisible codepoints, regenerate them via:

```bash
python scripts/gen_poisoned_fixtures.py
```

## Offline rule

`tracewire` must never make network calls. The test suite enforces this with an autouse `no_network` fixture in `tests/conftest.py` that blocks `socket.socket`.
