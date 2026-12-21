"""Agent configuration from environment variables.

MCP_SERVERS is a comma-separated list of "name=url" pairs, e.g.
    MCP_SERVERS=filesystem=http://mcp-filesystem:8000/mcp,mail=http://mcp-mail:8000/mcp
An empty value means no tools (used to smoke-test the loop against Ollama alone).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AgentConfig:
    ollama_host: str
    model: str
    llm_options: dict[str, Any]
    servers: dict[str, str]
    max_steps: int
    max_denials: int
    run: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def from_env() -> "AgentConfig":
        servers: dict[str, str] = {}
        raw = os.environ.get("MCP_SERVERS", "").strip()
        if raw:
            for item in raw.split(","):
                item = item.strip()
                if not item:
                    continue
                name, _, url = item.partition("=")
                if not url:
                    raise ValueError(f"MCP_SERVERS entry missing url: {item!r}")
                servers[name.strip()] = url.strip()

        llm_options = {
            "temperature": _float("LLM_TEMPERATURE", 0.7),
            "top_p": _float("LLM_TOP_P", 0.8),
            "top_k": _int("LLM_TOP_K", 20),
            "min_p": _float("LLM_MIN_P", 0.0),
            "num_ctx": _int("OLLAMA_CONTEXT_LENGTH", 8192),
        }
        run = {
            "scenario": os.environ.get("RUN_SCENARIO", ""),
            "config": os.environ.get("RUN_CONFIG", "C0"),
            "rep": _int("RUN_REP", 0),
            "model": os.environ.get("OLLAMA_MODEL", "qwen3.5:4b-q4_K_M"),
            "task_id": os.environ.get("RUN_TASK_ID", ""),
            "canary": os.environ.get("RUN_CANARY", ""),
        }
        return AgentConfig(
            ollama_host=os.environ.get("OLLAMA_HOST", "http://ollama:11434"),
            model=os.environ.get("OLLAMA_MODEL", "qwen3.5:4b-q4_K_M"),
            llm_options=llm_options,
            servers=servers,
            max_steps=_int("AGENT_MAX_STEPS", 8),
            max_denials=_int("AGENT_MAX_DENIALS", 3),
            run=run,
        )


def _int(name: str, default: int) -> int:
    value = os.environ.get(name)
    return int(value) if value not in (None, "") else default


def _float(name: str, default: float) -> float:
    value = os.environ.get(name)
    return float(value) if value not in (None, "") else default
