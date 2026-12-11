# Changelog

## 0.1.0 (2026-12-12)

Initial release of `tracewire`:

- Shared `Finding` model, YAML rule loader/validator, streaming repository walker (`.gitignore` + `.tracewireignore` + binary/size skipping), and inline `tracewire:ignore` suppression.
- `tree-sitter` AST extraction for Python, C#, JavaScript, and TypeScript/TSX with regex fallback, plus package manifest parsers (`requirements*.txt`, `pyproject.toml`, `package.json`, `*.csproj`, `packages.config`).
- Five scanners: `hidden_text`, `rules_files` (including structural MCP config checks and base64 decoding), `ai_inventory` (8 AI providers/frameworks), `secrets` (with strict prefix redaction), and `injection`.
- Four offline reporters: native JSON, SARIF 2.1.0, CycloneDX 1.6 ML-BOM, and single-file HTML.
- Typer CLI (`tracewire scan`, `tracewire rules list`, `tracewire version`) and composite GitHub Action (`action.yml`).
