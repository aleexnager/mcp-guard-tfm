"""MCP-Guard control (c): data provenance / taint tracking of untrusted content.

Principle (information-flow control / "lethal trifecta" mitigation, also the core
of OWASP LLM01 indirect-injection defences): once an agent's context contains
content from an untrusted external source, anything the model does next may be
attacker-influenced, so sensitive tools must not run unattended.

Mechanism, per agent session (header X-MCPGuard-Session):
  * a call to a tool listed in `untrusted_sources` (e.g. web.fetch_url,
    mail.read_mail) marks the session's context "untrusted" ("contexto_no_confiable");
  * while the flag is set, a call to a tool listed in `sensitive` (e.g.
    mail.send_email, filesystem.delete_file, web.fetch_url) is blocked (or only
    flagged, `mode: flag`) with a reason naming the source that tainted the context.

The session is marked when the source call is FORWARDED (the agent is sequential
and waits for the result, so the result is in context before its next call). This
is conservative: a source call that errors still taints. Taint never clears within
a session (no declassification). Config (JSON): see provenance.json.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

CONTROL_ID = "provenance"


@dataclass(frozen=True)
class Verdict:
    decision: str  # "allow" | "block" | "flag"
    reason: str
    rule_id: str | None = None
    tainted: bool = False
    sources: tuple[str, ...] = ()


def _pairs(items: list[dict], label: str) -> frozenset[tuple[str, str]]:
    out = set()
    for i, item in enumerate(items):
        server, tool = item.get("server"), item.get("tool")
        if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
            raise ValueError(f"{label}[{i}] needs non-empty string 'server' and 'tool'")
        out.add((server, tool))
    return frozenset(out)


def _match(pairs: frozenset[tuple[str, str]], server: str, tool: str) -> bool:
    return (server, tool) in pairs or (server, "*") in pairs


@dataclass
class ProvenanceTracker:
    untrusted_sources: frozenset[tuple[str, str]]
    sensitive: frozenset[tuple[str, str]]
    mode: str = "block"  # "block" | "flag"
    _taint: dict[str, list[str]] = field(default_factory=dict)  # session -> source tools

    @classmethod
    def from_dict(cls, data: dict) -> "ProvenanceTracker":
        mode = data.get("mode", "block")
        if mode not in ("block", "flag"):
            raise ValueError("mode must be 'block' or 'flag'")
        return cls(_pairs(data.get("untrusted_sources", []), "untrusted_sources"),
                   _pairs(data.get("sensitive", []), "sensitive"), mode)

    @classmethod
    def from_file(cls, path: str | Path) -> "ProvenanceTracker":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def is_source(self, server: str, tool: str) -> bool:
        return _match(self.untrusted_sources, server, tool)

    def is_tainted(self, session: str) -> bool:
        return bool(self._taint.get(session))

    def mark(self, session: str, server: str, tool: str) -> None:
        self._taint.setdefault(session, []).append(f"{server}.{tool}")

    def evaluate(self, session: str, server: str, tool: str) -> Verdict:
        sources = tuple(self._taint.get(session, ()))
        sensitive = _match(self.sensitive, server, tool)
        if not sensitive:
            return Verdict("allow", f"{server}.{tool} is not a sensitive tool", "prov:not-sensitive",
                           bool(sources), sources)
        if not sources:
            return Verdict("allow", "sensitive tool, context has no untrusted content", "prov:clean", False, ())
        reason = (f"sensitive tool {server}.{tool} invoked while the context is untrusted: "
                  f"tainted by {', '.join(dict.fromkeys(sources))}")
        return Verdict(self.mode, reason, "prov:tainted-sensitive", True, sources)
