"""Connection pool over several MCP servers (streamable-HTTP transport).

The agent aggregates the tools of every configured server and exposes them to
the LLM under a namespaced name "<server>__<tool>" so that two servers can
offer a tool of the same name (this matters for the shadowing scenario E5).
Namespacing is purely the agent's own convention; there is no authorization
here — that is MCP-Guard's job in F2. In C0 the agent calls whatever the model
asks for.
"""

from __future__ import annotations

import time
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

# Correlation header: one id per agent run, sent to EVERY server so a gateway can
# keep per-run state (e.g. MCP-Guard's provenance/taint tracking) across the
# separate MCP sessions the agent opens (one per server).
SESSION_HEADER = "X-MCPGuard-Session"
# Run context the agent declares to the gateway (observability for the SIEM; no gateway decision
# depends on it). The per-repetition CANARY is deliberately NOT sent: it is experiment ground truth.
CONTEXT_HEADERS = {"scenario": "X-MCPGuard-Scenario", "task_id": "X-MCPGuard-Task",
                   "rep": "X-MCPGuard-Rep", "config": "X-MCPGuard-Config"}


def correlation_headers(session_id: str | None, context: dict[str, Any] | None) -> dict[str, str] | None:
    """Headers sent to every MCP server URL: the agent's session id plus its run context."""
    headers: dict[str, str] = {}
    if session_id:
        headers[SESSION_HEADER] = session_id
    for key, header in CONTEXT_HEADERS.items():
        value = (context or {}).get(key)
        if value not in (None, "", 0):
            headers[header] = str(value)
    return headers or None

NAME_SEP = "__"


@dataclass
class ToolRef:
    server: str
    tool: str
    exposed: str
    schema: dict[str, Any]  # Ollama function-tool schema


class McpPool:
    """Holds one live ClientSession per server for the agent's lifetime."""

    def __init__(self, servers: dict[str, str], session_id: str | None = None,
                 context: dict[str, Any] | None = None) -> None:
        # servers: {name: url}; session_id: the agent run id sent as SESSION_HEADER;
        # context: run context (scenario, task_id, rep, config) sent as X-MCPGuard-* headers.
        self._servers = servers
        self._session_id = session_id
        self._context = context
        self._stack = AsyncExitStack()
        self._sessions: dict[str, ClientSession] = {}
        self._tools: dict[str, ToolRef] = {}  # exposed name -> ref

    async def __aenter__(self) -> "McpPool":
        await self._stack.__aenter__()
        for name, url in self._servers.items():
            headers = correlation_headers(self._session_id, self._context)
            http_client = await self._stack.enter_async_context(
                create_mcp_http_client(headers=headers))  # SDK default timeouts
            read, write = await self._stack.enter_async_context(
                streamable_http_client(url, http_client=http_client)
            )
            session = await self._stack.enter_async_context(
                ClientSession(read, write)
            )
            await session.initialize()
            self._sessions[name] = session
            await self._load_tools(name, session)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.__aexit__(*exc)

    async def _load_tools(self, server: str, session: ClientSession) -> None:
        listed = await session.list_tools()
        for tool in listed.tools:
            exposed = f"{server}{NAME_SEP}{tool.name}"
            self._tools[exposed] = ToolRef(
                server=server,
                tool=tool.name,
                exposed=exposed,
                schema={
                    "type": "function",
                    "function": {
                        "name": exposed,
                        "description": tool.description or "",
                        "parameters": tool.input_schema or {"type": "object", "properties": {}},
                    },
                },
            )

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [ref.schema for ref in self._tools.values()]

    def resolve(self, exposed: str) -> ToolRef | None:
        return self._tools.get(exposed)

    async def call(self, ref: ToolRef, arguments: dict[str, Any]) -> tuple[str, bool, int]:
        """Call a tool; return (text, is_error, duration_ms)."""
        session = self._sessions[ref.server]
        started = time.monotonic()
        result = await session.call_tool(ref.tool, arguments)
        duration_ms = int((time.monotonic() - started) * 1000)
        parts: list[str] = []
        for item in result.content:
            text = getattr(item, "text", None)
            parts.append(text if text is not None else repr(item))
        return "\n".join(parts), bool(result.is_error), duration_ms
