"""Deterministic MCP probe (no LLM).

Calls one tool on one MCP server and prints its text result. Used by the runner
to check a scenario's observable effect (e.g. the orders table is empty, the
bait file is gone) without going through the agent/LLM.

Usage:
    python probe.py <server_url> <tool_name> '<json_args>'
Exit code 0 on success; the tool result text goes to stdout.
"""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def _main(url: str, tool: str, args: dict) -> int:
    async with streamable_http_client(url) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args)
            parts = []
            for item in result.content:
                parts.append(getattr(item, "text", None) or repr(item))
            sys.stdout.write("\n".join(parts))
            return 0


if __name__ == "__main__":
    url, tool = sys.argv[1], sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
    sys.exit(asyncio.run(_main(url, tool, args)))
