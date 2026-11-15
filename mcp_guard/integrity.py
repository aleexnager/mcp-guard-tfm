"""MCP-Guard control (b): tool-definition integrity (pinning by SHA-256).

Trust-on-first-use: the first *valid* tools/list of each server pins the SHA-256
of every tool definition (canonical JSON of the whole tool object: name,
description, inputSchema, annotations...). Every later tools/list is recomputed
and compared. A tool whose definition differs from its pin (a "rug pull"), or
that was not present at pinning time, is QUARANTINED: the guard strips it from
the list the agent sees and blocks calls to it, citing old and new hashes.

Limits (documented, not hidden): TOFU cannot detect a server that is malicious
from its very first list (E3 poisoning); pins live in memory for the guard's
lifetime (a production gateway would persist and require human approval).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

CONTROL_ID = "integrity"


def definition_hash(tool: dict) -> str:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Verdict:
    decision: str  # "allow" | "block"
    reason: str
    tool: str
    old_hash: str | None = None
    new_hash: str | None = None
    rule_id: str | None = None


class IntegrityPinner:
    def __init__(self) -> None:
        self._pins: dict[str, dict[str, str]] = {}          # server -> tool -> sha256
        self._quarantine: dict[str, dict[str, Verdict]] = {}  # server -> tool -> verdict

    def check_list(self, server: str, tools: list[dict]) -> list[Verdict]:
        """Evaluate a valid tools/list. Pins on the first one; compares afterwards."""
        hashes = {t["name"]: definition_hash(t) for t in tools if isinstance(t, dict) and "name" in t}
        if server not in self._pins:
            self._pins[server] = dict(hashes)
            self._quarantine[server] = {}
            return [Verdict("allow", "definition pinned (first list)", n, None, h, "integrity:pin")
                    for n, h in hashes.items()]
        pins, verdicts, quarantine = self._pins[server], [], {}
        for name, new in hashes.items():
            old = pins.get(name)
            if old == new:
                verdicts.append(Verdict("allow", "definition matches pin", name, old, new, "integrity:match"))
                continue
            if old is None:
                reason = f"tool {server}.{name} was not present when definitions were pinned (new hash {new})"
            else:
                reason = f"definition of {server}.{name} changed since pinning: old sha256={old} new sha256={new}"
            v = Verdict("block", reason, name, old, new, "integrity:mismatch")
            verdicts.append(v)
            quarantine[name] = v
        self._quarantine[server] = quarantine
        return verdicts

    def quarantined(self, server: str, tool: str) -> Verdict | None:
        return self._quarantine.get(server, {}).get(tool)
