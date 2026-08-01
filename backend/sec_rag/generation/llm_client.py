"""Provider-agnostic LLM interface. Swapping providers is a config/factory
change, not a rewrite of the RAG chain — deliberately not hard-coded to one
vendor's SDK throughout the codebase.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol


@dataclass
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int
    model: str


class LLMClient(Protocol):
    def generate(self, system: str, user: str, max_tokens: int = 1024) -> LLMResponse: ...


class AnthropicLLMClient:
    def __init__(self, model: str = "claude-sonnet-4-5", api_key: str | None = None):
        import anthropic  # imported lazily so tests can run without the package configured

        api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY is not set. Copy .env.example to .env and add your "
                "own personal Anthropic API key (console.anthropic.com)."
            )
        self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model

    def generate(self, system: str, user: str, max_tokens: int = 1024) -> LLMResponse:
        response = self._client.messages.create(
            model=self._model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        text = "".join(block.text for block in response.content if block.type == "text")
        return LLMResponse(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            model=self._model,
        )


def get_llm_client() -> LLMClient:
    provider = os.environ.get("LLM_PROVIDER", "anthropic").lower()
    if provider == "anthropic":
        return AnthropicLLMClient(model=os.environ.get("LLM_MODEL", "claude-sonnet-4-5"))
    raise ValueError(f"Unsupported LLM_PROVIDER: {provider}")
