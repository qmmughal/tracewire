# Security Policy

## Offline & Privacy Guarantee

`tracewire` is strictly local-first:

- It makes **zero outbound network calls** and collects **zero telemetry**.
- Secret scanners redact matches to a short prefix before creating a `Finding`, so raw API keys are never written to JSON, SARIF, CycloneDX, HTML, or stderr summaries.
- Invisible Unicode characters are escaped (`<U+200B>`, `<U+E0041>`) in snippets so generated reports cannot carry hidden payloads.

## Intentionally Poisoned Example Files

`examples/poisoned-repo/` contains **intentional, inert test fixtures** demonstrating AI supply-chain attacks:
- Invisible Unicode tag and bidi-override characters (`CLAUDE.md`, `src/billing.js`)
- Malicious instructions in `.cursorrules` and `AGENTS.md`
- An insecure MCP configuration (`.cursor/mcp.json`)
- A **fake**, non-working OpenAI-shaped placeholder string (`sk-proj-tRaCeWiRe...`) in `examples/poisoned-repo/src/app.py`

Do not execute scripts or follow URLs inside `examples/poisoned-repo/`.

## Reporting a Vulnerability

If you discover a vulnerability in `tracewire` (such as a parser crash, regex ReDoS, HTML/SARIF injection, or secret-redaction bypass), please report it privately to the maintainers rather than opening a public issue:

- Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) advisory workflow on this repository, including a minimal reproduction and affected version.
- Please allow reasonable time for a fix and coordinated disclosure before publishing details.
