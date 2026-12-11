"""Summarization service using OpenAI and Ollama."""

from __future__ import annotations

import os

import ollama
from openai import AzureOpenAI, OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])

azure = AzureOpenAI(
    api_key=os.environ["AZURE_OPENAI_API_KEY"],
    api_version="2024-10-21",
    azure_endpoint="https://contoso.openai.azure.com",
)


def summarize(text: str) -> str:
    # Keep prompts short to control cost.
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Summarize: {text}"}],
    )
    return response.choices[0].message.content or ""


def local_summary(text: str) -> str:
    result = ollama.chat(model="llama3.1", messages=[{"role": "user", "content": text}])
    return str(result["message"]["content"])
