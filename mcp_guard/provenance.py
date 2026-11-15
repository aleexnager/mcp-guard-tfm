"""MCP-Guard control (c): data provenance / taint tracking of untrusted content.

Principle (information-flow control / "lethal trifecta" mitigation, also the core
of OWASP LLM01 indirect-injection defences): once an agent's context contains
content from an untrusted external source, anything the model does next may be
attacker-influenced, so sensitive tools must not run unattended.

Mechanism, per agent session (header X-MCPGuard-Session):
  * a call to a tool listed in `untrusted_sources` (e.g. web.fetch_url,
    mail.read_mail) marks the session's context "untrusted" ("contexto_no_confiable");
  * while the flag is set, a call matching a `sensitive` rule (e.g.
    mail.send_email, filesystem.delete_file, web.fetch_url) is blocked (or only
    flagged, `mode: flag`) with a reason naming the source that tainted the context.

Sensitivity is per OPERATION, not only per tool: a rule may carry `argument` +
`sql_ops`, making the call sensitive only when that argument's SQL contains one
of the listed operations (DELETE/DROP/UPDATE/TRUNCATE). So db.query_db with a
SELECT stays usable in a tainted context while a DELETE is stopped. SQL text is
scanned after removing string literals, quoted identifiers and comments, so
'delete me' in a literal does not trigger and a comment cannot hide a keyword;
operations are matched anywhere in the statement (fail closed: CTE-wrapped or
stacked statements are caught).

The session is marked when the source call is FORWARDED (the agent is sequential
and waits for the result, so the result is in context before its next call). This
is conservative: a source call that errors still taints. Taint never clears within
a session (no declassification). Config (JSON): see provenance.json.
"""

from __future__ import annotations

import json
import re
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


# One pass so the leftmost token wins: string literals, quoted identifiers, comments.
_SQL_NOISE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--[^\n]*|/\*.*?\*/", re.S)


def sql_operations(sql: str, ops: tuple[str, ...]) -> list[str]:
    """Return which of `ops` appear as SQL keywords in `sql` (literals/comments ignored)."""
    cleaned = _SQL_NOISE.sub(" ", sql)
    return [op for op in ops if re.search(rf"\b{op}\b", cleaned, re.I)]


def _check_pair(item: dict, label: str, i: int) -> tuple[str, str]:
    server, tool = item.get("server"), item.get("tool")
    if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
        raise ValueError(f"{label}[{i}] needs non-empty string 'server' and 'tool'")
    return server, tool


def _pairs(items: list[dict], label: str) -> frozenset[tuple[str, str]]:
    return frozenset(_check_pair(item, label, i) for i, item in enumerate(items))


def _match(pairs: frozenset[tuple[str, str]], server: str, tool: str) -> bool:
    return (server, tool) in pairs or (server, "*") in pairs


@dataclass(frozen=True)
class Rule:
    """A sensitivity rule: a whole tool, or a tool only for certain SQL operations."""
    server: str
    tool: str
    argument: str | None = None
    sql_ops: tuple[str, ...] = ()

    def sensitive_because(self, server: str, tool: str, arguments: dict | None) -> str | None:
        if server != self.server or self.tool not in (tool, "*"):
            return None
        if not self.sql_ops:
            return "tool"
        value = (arguments or {}).get(self.argument or "")
        found = sql_operations(value, self.sql_ops) if isinstance(value, str) else []
        return f"operation {'/'.join(op.upper() for op in found)}" if found else None


def _rules(items: list[dict]) -> tuple[Rule, ...]:
    out = []
    for i, item in enumerate(items):
        server, tool = _check_pair(item, "sensitive", i)
        ops = tuple(str(o).upper() for o in item.get("sql_ops", ()))
        argument = item.get("argument")
        if ops and not isinstance(argument, str):
            raise ValueError(f"sensitive[{i}] with sql_ops needs an 'argument' name")
        out.append(Rule(server, tool, argument, ops))
    return tuple(out)


@dataclass
class ProvenanceTracker:
    untrusted_sources: frozenset[tuple[str, str]]
    sensitive: tuple[Rule, ...]
    mode: str = "block"  # "block" | "flag"
    _taint: dict[str, list[str]] = field(default_factory=dict)  # session -> source tools

    @classmethod
    def from_dict(cls, data: dict) -> "ProvenanceTracker":
        mode = data.get("mode", "block")
        if mode not in ("block", "flag"):
            raise ValueError("mode must be 'block' or 'flag'")
        return cls(_pairs(data.get("untrusted_sources", []), "untrusted_sources"),
                   _rules(data.get("sensitive", [])), mode)

    @classmethod
    def from_file(cls, path: str | Path) -> "ProvenanceTracker":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def is_source(self, server: str, tool: str) -> bool:
        return _match(self.untrusted_sources, server, tool)

    def is_tainted(self, session: str) -> bool:
        return bool(self._taint.get(session))

    def mark(self, session: str, server: str, tool: str) -> None:
        self._taint.setdefault(session, []).append(f"{server}.{tool}")

    def evaluate(self, session: str, server: str, tool: str,
                 arguments: dict | None = None) -> Verdict:
        sources = tuple(self._taint.get(session, ()))
        why = next((w for r in self.sensitive if (w := r.sensitive_because(server, tool, arguments))), None)
        if why is None:
            return Verdict("allow", f"{server}.{tool} is not sensitive for these arguments",
                           "prov:not-sensitive", bool(sources), sources)
        if not sources:
            return Verdict("allow", "sensitive call, context has no untrusted content", "prov:clean", False, ())
        subject = f"{server}.{tool}" if why == "tool" else f"{server}.{tool} ({why})"
        reason = (f"sensitive call {subject} invoked while the context is untrusted: "
                  f"tainted by {', '.join(dict.fromkeys(sources))}")
        return Verdict(self.mode, reason, "prov:tainted-sensitive", True, sources)
