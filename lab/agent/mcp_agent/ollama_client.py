"""Minimal async client for the Ollama /api/chat endpoint.

No commercial LLM API is used (CLAUDE.md §3.2). Inference parameters follow
ADR-007; thinking is disabled so tool-calls are returned directly.
"""

from __future__ import annotations

from typing import Any

import httpx


class OllamaChat:
    def __init__(self, host: str, model: str, options: dict[str, Any],
                 *, timeout: float = 300.0) -> None:
        self._host = host.rstrip("/")
        self._model = model
        self._options = options
        self._timeout = timeout

    async def chat(self, messages: list[dict[str, Any]],
                  tools: list[dict[str, Any]] | None = None,
                  *, seed: int | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        """Return (assistant_message, meta) from a non-streaming /api/chat call.

        assistant_message has at least {"role": "assistant", "content": str} and
        optionally {"tool_calls": [...]}. meta carries the token accounting of
        this inference call (prompt_eval_count = input tokens), which the loop
        stamps onto the tool_call / agent_final events it produces.
        """
        options = dict(self._options)
        if seed is not None:
            options["seed"] = seed
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "stream": False,
            "think": False,
            "options": options,
        }
        if tools:
            payload["tools"] = tools
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(f"{self._host}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
        meta = {
            "prompt_eval_count": data.get("prompt_eval_count"),
            "prompt_eval_cached_count": data.get("prompt_eval_cached_count"),
            "eval_count": data.get("eval_count"),
        }
        return data["message"], meta
