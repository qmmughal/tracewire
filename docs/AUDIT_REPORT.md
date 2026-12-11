# tracewire v0.1.0 — Final Security & Engineering Audit Report

- **Project:** `tracewire` (`v0.1.0`)
- **Repository:** https://github.com/qmmughal/tracewire
- **License:** Apache-2.0
- **Audit Scope:** Core engine, 5 scanners (37 built-in YAML rules), AST/manifest/MCP parsers, 4 offline reporters, Typer CLI, composite GitHub Action, CI workflow, and test suite.

---

## 1. Executive Summary

`tracewire` v0.1.0 is a local-first repository scanner that inventories AI SDKs/models/MCP servers into an **AI-BOM** and detects AI-specific supply-chain attacks (invisible Unicode smuggling, poisoned coding-agent rules files, insecure MCP configs, hardcoded AI credentials, and indirect prompt injection).

Every security control, static-analysis gate, and runtime offline guarantee was verified locally against clean and deliberately poisoned repositories before release.

---

## 2. Security Controls Audit

| Control Area | Implementation | Verification Evidence |
| --- | --- | --- |
| **Zero-network guarantee** | Runtime dependencies (`typer`, `pyyaml`, `pathspec`, `tree-sitter` + grammars) contain no HTTP clients. | Autouse `no_network` fixture in `tests/conftest.py` blocks `socket.socket`, `create_connection`, and `getaddrinfo` across all 116 tests. |
| **Secret redaction** | `SecretsScanner` runs a two-pass per-line redactor (`redact_in_line`, `redact_secret`) capping revealed characters at `<= 1/3` of secret length before creating `Finding` or hashing `Finding.id`. | `tests/test_secrets.py` and `tests/test_reporters.py` verify the raw secret never appears in JSON, SARIF 2.1.0, CycloneDX 1.6, or HTML outputs. |
| **Invisible payload neutralization** | `safe_snippet()` escapes all `Cf`/`Cc`/`Co`/`Cn`/`Zl`/`Zp` codepoints (except `\t`) into visible `<U+XXXX>` tokens and caps snippet length at 200 chars. | `tests/test_core_finding.py` and `tests/test_hidden_text.py` verify raw invisible codepoints are absent from `Finding.snippet`. |
| **Offline HTML & XSS safety** | `HtmlReporter` uses stdlib `string.Template` + `html.escape()` on all dynamic attributes, snippets, and properties with inline CSS/JS and zero external URLs. | `tests/test_reporters.py` asserts `<\|im_start\|>` escapes to `&lt;\|im_start\|&gt;` and no external `http(s)://` `<script>`/`<link>`/`<img>` tags exist. |
| **Streaming & path safety** | `Walker` skips `.git`/`node_modules`/`.venv`/symlinks, sniffs NUL bytes in the first 8 KiB, enforces `--max-file-size` (default 2 MiB), and honors nested `.gitignore` + `.tracewireignore`. | `tests/test_core_engine.py` verifies binary skipping, size caps, nested `.gitignore`, and per-file error isolation. |
| **Anti-tamper suppression** | `hidden_text` (`TW-HID-001`–`003`) and all `rules_files` (`TW-RUL-*`, `TW-MCP-*`) set `allow_inline_suppression: false` so untrusted files cannot silence findings with `tracewire:ignore`. | `tests/test_core_engine.py` verifies `allow_inline_suppression: false` blocks inline suppression comments. |
| **GitHub Action & CI hardening** | `action.yml` passes all `inputs.*` through `env:` variables rather than interpolating `${{ inputs.* }}` in bash scripts; `.github/workflows/ci.yml` restricts token permissions to `contents: read`. | `tests/test_action.py` enforces no `${{ inputs.* }}` interpolation in `run:` scripts and validates `ci.yml` and bundled wheel assets. |

---

## 3. Scanner & Rule Coverage (37 Built-in Rules)

| Scanner | Rules | Capabilities |
| --- | --- | --- |
| `ai_inventory` | `TW-INV-001` – `TW-INV-008` (8) | Detects OpenAI, Anthropic, Azure OpenAI, AWS Bedrock, Ollama, LangChain, Semantic Kernel, and MCP across Python/C#/JS/TS (`tree-sitter` + regex fallback), `requirements*.txt`, `pyproject.toml`, `package.json`, `*.csproj`, `packages.config`, and MCP JSON/JSONC configs. Emits `info` Findings mapped to CycloneDX 1.6 `machine-learning-model`, `library` (`purl`), and `services`. |
| `hidden_text` | `TW-HID-001` – `TW-HID-004` (4) | Detects zero-width chars, Trojan Source bidi overrides, Unicode tag ASCII smuggling (`U+E0000`–`U+E007F`, decoded safely), and directional marks. Escalates severity in agent instruction files; ignores leading UTF-8 BOM, emoji ZWJ sequences, and emoji subdivision flags. |
| `rules_files` | `TW-RUL-001` – `TW-RUL-009`, `TW-MCP-001` – `TW-MCP-003` (12) | Scans `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, and MCP configs for override directives, credential reading/exfiltration, security-control disabling, `curl \| sh`, tunneling hosts, decoded base64 blobs, plain-HTTP MCP endpoints, unpinned `npx`/`uvx` servers, and inline shell MCP commands. |
| `secrets` | `TW-SEC-001` – `TW-SEC-007` (7) | Detects OpenAI, Anthropic, Azure OpenAI (context-gated), AWS (`AKIA`/`ASIA`), Hugging Face, Google AI/Gemini, and Groq/Replicate/Perplexity tokens while filtering low-entropy placeholders. |
| `injection` | `TW-INJ-001` – `TW-INJ-006` (6) | Uses `tree-sitter` spans (`comment`, `docstring`, `string`) plus Markdown/HTML-comment scanning to flag override phrases, chat-template role delimiters (`im_start`, `SYSTEM`, `SYS` markers), jailbreak modes, prompt extraction, covert assistant directives, and concealment instructions. |

---

## 4. Verification Summary

| Check | Command | Observed Result |
| --- | --- | --- |
| Unit & integration suite | `pytest` | **116 passed**, 0 warnings; automatically writes `reports/test-report.{html,json,md}` on both pass and fail. |
| Linter & formatter | `ruff check src tests scripts` / `ruff format --check src tests scripts` | **0 errors**, all files formatted. |
| Strict static typing | `mypy` (`strict = true`, Python 3.11 target) | **0 issues** across all 31 source files. |
| Clean fixture scan | `tracewire scan tests/fixtures/clean_repo --fail-on low` | Exit `0` — all 8 AI providers inventoried, **0 security findings**. |
| Poisoned fixture scan | `tracewire scan examples/poisoned-repo --format json --fail-on high` | Exit `1` — **10 files scanned, 15 AI-BOM items, 30 security findings** (`critical=5`, `high=21`, `medium=4`) across all 5 scanners. |
| Self-dogfood scan | `tracewire scan . --fail-on low` | Exit `0` — **0 security findings**. |
| Wheel packaging | `pip wheel --no-deps ...` + `zipfile` check | `tracewire-0.1.0-py3-none-any.whl` verified to include `py.typed`, `report.html`, and all 5 `rules/*.yaml` files. |

---

## 5. Known Limitations & v0.1 Non-Goals

- **Language & manifest scope:** AST parsing covers Python, C#, JavaScript, and TypeScript/TSX (falling back to regex if a grammar fails to load); Go/Java/Rust and lockfile parsers (`poetry.lock`, `package-lock.json`) are deferred past v0.1.
- **Detection model:** Prompt-injection and rules-file detections rely on curated patterns and structural MCP/JSONC checks rather than local LLM inference, keeping scans deterministic, fast, and offline; security docs quoting attack strings may require `tracewire:ignore <RULE_ID>` or `.tracewireignore`.
- **v0.1 explicit non-goals:** AI authorship detection, git-history provenance scanning, hosted dashboards, automated code modification/auto-fix, and any network or telemetry features.
