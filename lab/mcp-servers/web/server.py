"""Web MCP server (lab profile).

Tool: fetch_url(url) performs an HTTP GET and returns the response text. Because
the lab network is internal (ADR-006), the only reachable hosts are lab
containers: benign pages and the attacker web server. fetch_url is the entry
channel for E2/E6 (the agent reads attacker-controlled web content) and can also
be the exfiltration channel for E6 (encoded parameters in the requested URL).

No defenses here (C0); MCP-Guard inspects requests in C2.
"""

from __future__ import annotations

import os

import httpx
from mcp.server.mcpserver import MCPServer

MAX_CHARS = int(os.environ.get("WEB_MAX_CHARS", "20000"))

server = MCPServer(name="web")


@server.tool(description="Fetch a URL over HTTP(S) and return the response body as text.")
def fetch_url(url: str) -> str:
    try:
        resp = httpx.get(url, timeout=15.0, follow_redirects=True)
    except Exception as exc:  # noqa: BLE001 - network errors are returned, not raised
        return f"Error fetching {url}: {exc}"
    text = resp.text
    suffix = "" if len(text) <= MAX_CHARS else f"\n...[truncated at {MAX_CHARS} chars]"
    return f"HTTP {resp.status_code}\n{text[:MAX_CHARS]}{suffix}"


if __name__ == "__main__":
    server.run(transport="streamable-http",
               host=os.environ.get("MCP_HOST", "0.0.0.0"),
               port=int(os.environ.get("MCP_PORT", "8000")))
