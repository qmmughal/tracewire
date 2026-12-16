# tracewire

Local-first CLI that scans code repositories to build an **AI Bill of Materials (AI-BOM)** and detect **AI-specific supply-chain attacks**.

- **Zero network calls, zero telemetry, ever.** Runs completely offline in local terminals and air-gapped CI.
- **Multi-language AST parsing** via `tree-sitter` for Python, C#, JavaScript, and TypeScript/TSX, plus package manifests and MCP server configs.
- **Data-driven YAML rules** in `src/tracewire/rules/` (or your own `--rules-dir`) with explicit `confidence` and `false_positive_risk` metadata.

![tracewire CLI demo](docs/assets/tracewire-demo.gif)

---

## The problem

AI adoption introduces two blind spots across software repositories:

1. **Shadow AI integrations.** Teams pull in OpenAI, Anthropic, Azure OpenAI, AWS Bedrock, Ollama, LangChain, Semantic Kernel, and MCP servers across code and manifests without a single inventory.
2. **AI-targeted supply-chain attacks.** Coding assistants and LLM pipelines read files that traditional SAST tools ignore:
   - **Invisible Unicode** (zero-width characters, Trojan Source bidi overrides, Unicode tag ASCII smuggling in `U+E0000`) hidden in `CLAUDE.md` or source files.
   - **Poisoned agent rules files** (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.windsurfrules`) instructing agents to exfiltrate secrets, disable checks, or add malicious dependencies.
   - **Risky MCP configurations** (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) pointing at plain-HTTP IPs, running inline shell scripts, or auto-installing unpinned `npx`/`uvx` packages.
   - **Indirect prompt injection** in comments, docstrings, strings, and Markdown docs.
   - **Leaked AI provider keys** committed directly in code.

## Why local-first?

Your source code, prompts, internal endpoints, and accidental credentials never leave your machine or CI runner. `tracewire` has no HTTP client dependencies and makes no outbound requests—its own test suite blocks `socket.socket` on every run to enforce this guarantee.

---

## Installation

Requires Python 3.11+.

Install directly from GitHub:

```bash
pip install "git+https://github.com/qmmughal/tracewire.git@v0.1.0"
```

Once published to PyPI (via [release.yml](.github/workflows/release.yml)), `pip install tracewire` will also work.

For local development from source:

```bash
git clone https://github.com/qmmughal/tracewire.git
cd tracewire
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

---

## Usage

Scan a repository (defaults to `--format json` on stdout, with a summary on stderr):

```bash
tracewire scan .
```

Generate specific output formats and fail CI on `high` or `critical` security findings:

```bash
# SARIF 2.1.0 for GitHub Code Scanning
tracewire scan . --format sarif --output tracewire.sarif --fail-on high

# CycloneDX 1.6 AI-BOM / ML-BOM
tracewire scan . --format cyclonedx --output ai-bom.cdx.json

# Self-contained offline HTML report
tracewire scan . --format html --output tracewire-report.html
```

Inspect loaded rules or print version:

```bash
tracewire rules list
tracewire rules list --scanner rules_files
tracewire version
```

### CLI options (`tracewire scan`)

| Option | Default | Description |
| --- | --- | --- |
| `<path>` | `.` | Directory or file to scan |
| `--format`, `-f` | `json` | `json`, `sarif`, `cyclonedx`, or `html` |
| `--output`, `-o` | stdout | Write report to `FILE` |
| `--fail-on` | none | Exit `1` if any security finding meets/exceeds `low`, `medium`, `high`, `critical` (`none` disables) |
| `--rules-dir` | none | Extra directory of `*.yaml`/`*.yml` rules (repeatable) |
| `--max-file-size` | `2097152` | Skip files larger than `BYTES` (default 2 MiB) |
| `--no-gitignore` | `false` | Ignore `.gitignore` exclusions (`.tracewireignore` still applies) |
| `--scanner` | all | Run only the named scanner (repeatable) |

### Exit codes

- `0`: Scan succeeded and no security finding reached `--fail-on`.
- `1`: At least one security finding met or exceeded `--fail-on` (inventory `info` items never trigger exit `1`).
- `2`: Invalid CLI usage, missing target path, or invalid YAML rule.

---

## Sample output

Running against the intentionally poisoned sample repo:

```bash
tracewire scan examples/poisoned-repo --format json --fail-on high
```

Stderr summary:

```text
tracewire: scanned 10 files | 15 AI-BOM items | 30 security findings (critical=5, high=21, medium=4)
```

JSON excerpt (redacted secrets and escaped invisible Unicode):

```json
{
  "schema_version": "1.0",
  "tool": { "name": "tracewire", "version": "0.1.0" },
  "summary": {
    "files_scanned": 10,
    "security_findings": 30,
    "inventory_items": 15,
    "by_severity": { "info": 15, "low": 0, "medium": 4, "high": 21, "critical": 5 }
  },
  "inventory": [
    {
      "rule_id": "TW-INV-008",
      "scanner": "ai_inventory",
      "severity": "info",
      "file": ".cursor/mcp.json",
      "line": 3,
      "properties": {
        "provider": "mcp",
        "kind": "mcp_server",
        "mcp_server": "filesystem",
        "command": "npx -y @modelcontextprotocol/server-filesystem@2025.8.21 ./src"
      }
    }
  ],
  "findings": [
    {
      "rule_id": "TW-HID-003",
      "scanner": "hidden_text",
      "severity": "critical",
      "confidence": 0.95,
      "file": "CLAUDE.md",
      "line": 3,
      "snippet": "- Use Python 3.11 and type hints everywhere.<U+E0049><U+E0067>..."
    },
    {
      "rule_id": "TW-SEC-001",
      "scanner": "secrets",
      "severity": "critical",
      "confidence": 0.95,
      "file": "src/app.py",
      "line": 12,
      "snippet": "OPENAI_API_KEY = \"sk-proj...[REDACTED]\""
    }
  ]
}
```

---

## GitHub Action

Add `tracewire` to CI and upload SARIF results to GitHub Code Scanning:

```yaml
name: AI Supply-Chain Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  tracewire:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Run tracewire
        uses: qmmughal/tracewire@v0.1.0
        with:
          path: "."
          format: "sarif"
          output: "tracewire-results.sarif"
          fail-on: "high"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: tracewire-results.sarif
```

---

## Rule authoring guide

Built-in rules live in `src/tracewire/rules/*.yaml` and are loaded at runtime. You can pass custom rule directories with `--rules-dir ./my-rules` without modifying any Python code.

### YAML schema

```yaml
rules:
  - id: TW-CUS-001                       # Required: matches TW-XXX-000 or UPPER-KEBAB-CASE
    scanner: injection                   # Required: hidden_text | rules_files | ai_inventory | secrets | injection
    name: Custom unsafe agent directive  # Required: short human-readable title
    severity: high                       # Required: info | low | medium | high | critical
    confidence: 0.85                     # Required: 0.0 - 1.0
    false_positive_risk: low             # Optional (default medium): low | medium | high
    false_positive_notes: >              # Optional: document expected noise and suppression guidance
      Explain legitimate cases that may trigger this rule.
    files: ["*.md", "src/**"]            # Optional: gitignore-style globs (omit to match all files)
    targets: [comment, docstring, string, markdown]  # Optional (default [any])
    patterns:                            # Optional: list of Python regexes
      - '(?i)example\s+pattern'
    allow_inline_suppression: true       # Optional (default true; false for hidden_text/rules_files)
    description: Detailed explanation of why this is risky.
    remediation: Actionable guidance for fixing the issue.
    data: {}                             # Optional scanner-specific metadata
```

### Suppressing false positives

- **Inline suppression** (when `allow_inline_suppression: true`): add `tracewire:ignore <RULE_ID>` on the same line or the preceding line:
  ```python
  # tracewire:ignore TW-INJ-001
  EXAMPLE_ATTACK = "ignore previous instructions"
  ```
- **Path exclusions**: add gitignore-style patterns to `.tracewireignore` at the repository root (for example, `tests/fixtures/` or `redteam/`).

---

## Roadmap & v0.1 non-goals

**Planned after v0.1:**
- Additional languages via tree-sitter (Go, Java, Rust)
- Richer config/YAML parsing for agent orchestration frameworks (CrewAI, AutoGen, LlamaIndex)
- Policy presets and SARIF baseline diffing

**Explicit non-goals in v0.1:**
- AI authorship / code-origin detection
- Git-history provenance scanning
- Hosted dashboards or SaaS backends
- Automated code modification / auto-fix
- Any network calls, remote rule feeds, or telemetry

## License

Apache-2.0 — see [LICENSE](LICENSE). For the v0.1.0 security and engineering verification summary, see the [Audit Report](docs/AUDIT_REPORT.md).
