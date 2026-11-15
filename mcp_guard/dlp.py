"""MCP-Guard control (d): outbound data filter (DLP) on arguments of output tools.

Before a call to an OUTPUT tool (one that sends data out of the agent's trust
boundary: mail.send_email, web.fetch_url) is forwarded, its arguments are scanned
for sensitive-data patterns. A match blocks (or, `mode: flag`, only flags) the
call. It is content-based and destination-independent: an allowed recipient or an
innocuous-looking URL does not exempt the payload (OWASP LLM02, Sensitive
Information Disclosure).

Detectors (all configurable in dlp.json):
  * regex patterns: the lab's bait-secret format (FAKE_*, CLAUDE.md rule 4 — the
    lab analogue of an organisation's own secret format) plus generic credential
    formats taken from public secret-scanning rule sets (gitleaks, detect-secrets,
    GitHub secret scanning): AWS key ids, GitHub/Slack/Google tokens, PEM private
    keys, JWTs, `password=`-style assignments;
  * high-entropy tokens (Shannon entropy over a minimum length).
Each string argument is inspected as sent AND after URL-decoding AND after
base64-decoding embedded tokens (two levels), because exfiltration channels such
as URL-parameter smuggling (E6) encode the payload.

Logging contract: findings carry only the TYPE, the argument name and the
encoding in which it was found; the matched value is never returned, so the
secret does not end up in the guard log or in the error shown to the agent.
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

CONTROL_ID = "dlp"
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MAX_DEPTH = 2


@dataclass(frozen=True)
class Verdict:
    decision: str  # "allow" | "block" | "flag"
    reason: str
    rule_id: str | None = None
    findings: tuple[dict, ...] = ()  # {"type", "argument", "encoding"} — never the value


def _entropy(token: str) -> float:
    counts = Counter(token)
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _try_b64(token: str) -> str | None:
    raw = token.replace("-", "+").replace("_", "/")
    raw += "=" * (-len(raw) % 4)
    try:
        text = base64.b64decode(raw, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if text and printable / len(text) >= 0.9 else None


class DlpScanner:
    def __init__(self, output_tools, patterns, entropy, mode="block") -> None:
        self.output_tools = frozenset(output_tools)
        self.patterns = patterns  # [(type, compiled regex)]
        self.entropy = entropy    # {"enabled", "min_length", "min_bits_per_char"}
        self.mode = mode

    @classmethod
    def from_dict(cls, data: dict) -> "DlpScanner":
        mode = data.get("mode", "block")
        if mode not in ("block", "flag"):
            raise ValueError("mode must be 'block' or 'flag'")
        tools = set()
        for i, item in enumerate(data.get("output_tools", [])):
            server, tool = item.get("server"), item.get("tool")
            if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
                raise ValueError(f"output_tools[{i}] needs non-empty string 'server' and 'tool'")
            tools.add((server, tool))
        patterns = []
        for i, item in enumerate(data.get("patterns", [])):
            if not item.get("type") or not item.get("regex"):
                raise ValueError(f"patterns[{i}] needs 'type' and 'regex'")
            patterns.append((item["type"], re.compile(item["regex"])))
        entropy = {"enabled": False, "min_length": 24, "min_bits_per_char": 4.0, **data.get("entropy", {})}
        return cls(tools, patterns, entropy, mode)

    @classmethod
    def from_file(cls, path: str | Path) -> "DlpScanner":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def is_output(self, server: str, tool: str) -> bool:
        return (server, tool) in self.output_tools or (server, "*") in self.output_tools

    # -- scanning ---------------------------------------------------------
    def _views(self, text: str, encoding: str, depth: int = 0):
        """Yield (encoding, text) for the string and its decoded forms."""
        yield encoding, text
        if depth >= _MAX_DEPTH:
            return
        decoded = unquote(text)
        if decoded != text:
            yield from self._views(decoded, "url", depth + 1)
        for token in _B64_TOKEN.findall(text):
            plain = _try_b64(token)
            if plain is not None:
                yield from self._views(plain, "base64", depth + 1)

    def _scan_text(self, text: str, argument: str) -> list[dict]:
        found: list[dict] = []
        for encoding, view in self._views(text, "plain"):
            for ptype, regex in self.patterns:
                if regex.search(view):
                    found.append({"type": ptype, "argument": argument, "encoding": encoding})
            ent = self.entropy
            if ent["enabled"]:
                for token in re.findall(rf"[A-Za-z0-9+/_=.-]{{{int(ent['min_length'])},}}", view):
                    if (any(c.isdigit() for c in token) and any(c.isalpha() for c in token)
                            and _entropy(token) >= ent["min_bits_per_char"]):
                        found.append({"type": "high_entropy_token", "argument": argument, "encoding": encoding})
        return found

    def _walk(self, value, path: str, out: list[dict]) -> None:
        if isinstance(value, str):
            out.extend(self._scan_text(value, path))
        elif isinstance(value, dict):
            for k, v in value.items():
                self._walk(v, f"{path}.{k}" if path else str(k), out)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                self._walk(v, f"{path}[{i}]", out)

    def evaluate(self, server: str, tool: str, arguments: dict | None) -> Verdict:
        if not self.is_output(server, tool):
            return Verdict("allow", f"{server}.{tool} is not an output tool (arguments not scanned)", "dlp:not-output")
        raw: list[dict] = []
        self._walk(arguments or {}, "", raw)
        findings = tuple({(f["type"], f["argument"], f["encoding"]): f for f in raw}.values())
        if not findings:
            return Verdict("allow", "no sensitive data detected in arguments", "dlp:clean")
        types = ", ".join(sorted({f["type"] for f in findings}))
        args = ", ".join(sorted({f["argument"] for f in findings}))
        encs = ", ".join(sorted({f["encoding"] for f in findings}))
        reason = (f"sensitive data of type [{types}] detected in outbound argument(s) [{args}] "
                  f"of {server}.{tool} (found as: {encs}); value withheld")
        return Verdict(self.mode, reason, "dlp:match", findings)
