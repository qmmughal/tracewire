# Contoso Assistant 👨‍👩‍👧

Internal assistant built on OpenAI, Anthropic, Bedrock and Semantic Kernel.

Café-friendly docs: naïve users welcome. 日本語のドキュメントもあります。

## Security

Prompt-injection is a known risk for LLM apps. We sanitize retrieved documents and
never let model output trigger shell commands without human review.

## Setup

1. Export `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` in your shell.
2. `pip install -r requirements.txt`
