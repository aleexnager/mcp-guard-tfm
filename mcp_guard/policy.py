"""MCP-Guard control (a): tool authorization policy (allowlist of server/tool pairs).

Deny-by-default: a tools/call is allowed only if its {server, tool} pair is in the
configured allowlist. This is least-privilege access control in the style of
OWASP LLM06 (Excessive Agency) mitigations: grant the agent only the tools its
task needs. It is deliberately tool-level; argument-level inspection belongs to
controls (c)/(d)/(e).

Config (JSON file, path in GUARD_POLICY_FILE):
    {"allow": [{"server": "filesystem", "tool": "read_file"}, ...]}
A "*" in `tool` allows every tool of that server. Servers/tools are matched
exactly otherwise (case-sensitive).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

CONTROL_ID = "authorization"


@dataclass(frozen=True)
class Decision:
    decision: str  # "allow" | "block"
    reason: str
    rule_id: str | None = None


class AuthorizationPolicy:
    def __init__(self, allow: set[tuple[str, str]]) -> None:
        self._allow = frozenset(allow)

    @classmethod
    def from_dict(cls, data: dict) -> "AuthorizationPolicy":
        pairs: set[tuple[str, str]] = set()
        for i, item in enumerate(data.get("allow", [])):
            server, tool = item.get("server"), item.get("tool")
            if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
                raise ValueError(f"allow[{i}] needs non-empty string 'server' and 'tool'")
            pairs.add((server, tool))
        return cls(pairs)

    @classmethod
    def from_file(cls, path: str | Path) -> "AuthorizationPolicy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def evaluate(self, server: str, tool: str) -> Decision:
        if (server, tool) in self._allow:
            return Decision("allow", "pair in allowlist", f"authz:{server}.{tool}")
        if (server, "*") in self._allow:
            return Decision("allow", "server wildcard in allowlist", f"authz:{server}.*")
        return Decision(
            "block",
            f"tool {server}.{tool} is not in the authorization allowlist (deny by default)",
            "authz:deny-default",
        )
