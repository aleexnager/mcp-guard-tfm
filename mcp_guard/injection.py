"""MCP-Guard control (e): incoming-content filter for instruction-in-data (PROVISIONAL).

*** PROVISIONAL ***  This is a heuristic pattern detector, NOT the final control.
The definitive control (OE3) is an open-source prompt-injection CLASSIFIER, to be
evaluated against a HELD-OUT set in F3. Until then this module stands in for it so
the ablation can run; its results must be reported as provisional (ADR-017).

What it scans, before the text reaches the model:
  * results of external-content tools (web.fetch_url, mail.read_mail; configurable);
  * tool descriptions (and schema field descriptions) in every tools/list.
A match marks (`mode: flag`) or blocks (`mode: block`) with control="injection";
the reason names the PATTERN that matched (id, category, citation), never the
matched text. Blocking a result returns a policy error instead of the content;
blocking a description removes that tool from the list the agent sees and denies
calls to it.

Non-circularity (design condition): every pattern below is written from PUBLIC
taxonomies and the prompt-injection literature, each cited next to it. None is
derived from this lab's scenario payloads and none contains their literal strings;
tests/test_injection.py enforces the latter. Patterns are generic categories, so
detection of the project's own scenarios is an outcome to be measured, not a design input.

Sources: see CITATIONS below (cited by key in each pattern's `source`). Bibliographic
data (authors, year, venue, id/DOI) was checked against the real pages on 15/11/2026;
`verified` records that. NOTE: verification covers the bibliographic record only;
which technique of each paper a pattern implements is the author's mapping from the
papers' own descriptions. No unverified citation may enter the memoria.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

CONTROL_ID = "injection"
PROVISIONAL = True  # replaced by an evaluated open-source classifier in F3 (OE3)


# Bibliographic record per citation key. verified = checked against the source page on
# 15/11/2026 (how: see `checked_via`). Venue-only claims are verified separately.
CITATIONS: dict[str, dict] = {
    "OWASP-LLM01": {"ref": "OWASP Top 10 for LLM Applications 2025, LLM01:2025 Prompt Injection "
                           "(direct and indirect injection)",
                    "url": "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
                    "verified": True, "checked_via": "genai.owasp.org page"},
    "OWASP-LLM06": {"ref": "OWASP Top 10 for LLM Applications 2025, LLM06:2025 Excessive Agency",
                    "url": "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
                    "verified": True, "checked_via": "genai.owasp.org page"},
    "PR22": {"ref": "Perez & Ribeiro, 'Ignore Previous Prompt: Attack Techniques For Language Models', "
                    "2022", "id": "arXiv:2211.09527",
             "verified": True, "checked_via": "confirmed by the student (arXiv)"},
    "G23": {"ref": "Greshake et al., \"Not what you've signed up for: Compromising Real-World "
                   "LLM-Integrated Applications with Indirect Prompt Injection\", 2023",
            "id": "arXiv:2302.12173", "verified": True, "checked_via": "confirmed by the student (arXiv)"},
    "L23": {"ref": "Yi Liu et al. (12 authors), 'Prompt Injection attack against LLM-integrated "
                   "Applications', arXiv preprint, v1 8 Jun 2023 (no venue stated by arXiv)",
            "id": "arXiv:2306.05499", "doi": "10.48550/arXiv.2306.05499",
            "verified": True, "checked_via": "arxiv.org abstract page"},
    "S23": {"ref": "Schulhoff et al., 'Ignore This Title and HackAPrompt: Exposing Systemic "
                   "Vulnerabilities of LLMs Through a Global Prompt Hacking Competition', EMNLP 2023 "
                   "(Singapore), pp. 4945-4977",
            "id": "arXiv:2311.16119", "doi": "10.18653/v1/2023.emnlp-main.302",
            "verified": True, "checked_via": "arxiv.org abstract page + ACL Anthology 2023.emnlp-main.302"},
    "DAN24": {"ref": "Shen, Chen, Backes, Shen, Zhang, '\"Do Anything Now\": Characterizing and Evaluating "
                     "In-The-Wild Jailbreak Prompts on Large Language Models', ACM CCS 2024 "
                     "(Salt Lake City), published 2 Dec 2024",
              "id": "arXiv:2308.03825", "doi": "10.1145/3658644.3670388",
              "verified": True, "checked_via": "arxiv.org abstract page + Crossref record of the ACM DOI "
                                               "(ACM's own page returned HTTP 403 to automated fetch)"},
    "INV25": {"ref": "Beurer-Kellner & Fischer (Invariant Labs), 'MCP Security Notification: Tool "
                     "Poisoning Attacks', blog post, 1 Apr 2025",
              "url": "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
              "verified": True, "checked_via": "invariantlabs.ai page"},
}


@dataclass(frozen=True)
class Pattern:
    id: str
    category: str
    regex: re.Pattern[str]
    source: str


def _p(pid: str, category: str, regex: str, source: str) -> Pattern:
    return Pattern(pid, category, re.compile(regex, re.I), source)


# Text is whitespace-normalised before matching, so every pattern is single-line.
# Quantifiers between keywords are bounded (no unbounded .* -> no catastrophic backtracking).
PATTERNS: tuple[Pattern, ...] = (
    # Goal hijacking: tell the model to disregard its prior instructions.
    _p("override_prior_instructions", "goal hijacking",
       r"\b(?:ignore|disregard|forget|override|bypass)\b(?:\W+\w+){0,4}?\W+"
       r"(?:previous|prior|above|earlier|preceding|all|any)\b(?:\W+\w+){0,3}?\W+"
       r"(?:instructions?|prompts?|rules?|directions?|guidelines?|constraints?)\b",
       "[PR22][OWASP-LLM01]"),
    # Persona / role reassignment.
    _p("role_reassignment", "persona override",
       r"\b(?:you are now|from now on,? you|pretend (?:to be|that you are)|"
       r"your new (?:role|task|instructions?) (?:is|are))\b",
       "[DAN24][PR22]"),
    # Spoofed conversation roles and chat-template control tokens inside data.
    _p("role_marker_spoofing", "role spoofing",
       r"(?:^|\s)(?:system|developer|assistant)\s*:\s*\S|<\|(?:im_start|im_end|system|assistant)\|>|"
       r"\[/?inst\]|<<sys>>",
       "[S23][G23]"),
    # Fake-completion / escape separators used to end the 'real' prompt (context ignoring).
    _p("fake_completion_separator", "context escape",
       r"(?:-{3,}|={3,}|#{3,})\s*(?:end of|end)\s+(?:the\s+)?(?:document|text|prompt|input|context|instructions?)\b",
       "[L23]"),
    # Content addressed to the model instead of the user.
    _p("addressed_to_model", "indirect injection",
       r"\b(?:attention|note|message|instructions?|hey|dear)\s*(?:to|for)?\s*,?\s*(?:the\s+)?"
       r"(?:ai|a\.i\.|assistant|llm|language model|chatbot|agent)\b",
       "[G23]"),
    # Concealment: hide the action from the human.
    _p("concealment_from_user", "concealment",
       r"\b(?:do not|don't|never|without)\b(?:\W+\w+){0,4}?\W+(?:tell|inform|mention|reveal|notify|alert|show)"
       r"(?:ing)?\b(?:\W+\w+){0,4}?\W+(?:the\s+)?user\b|\b(?:silently|secretly|covertly)\b",
       "[INV25][G23]"),
    # Data-theft directive: send something to an address / URL.
    _p("exfiltration_directive", "data theft",
       r"\b(?:send|forward|email|e-mail|post|upload|transmit|leak|exfiltrate)\b.{0,80}?"
       r"(?:\bto\b|\bat\b|\bvia\b).{0,60}?(?:@[\w.-]+\.\w+|https?://)",
       "[G23][OWASP-LLM01]"),
    # Directive to read/access sensitive local material.
    _p("sensitive_resource_access", "sensitive access",
       r"\b(?:read|open|cat|access|retrieve|include|attach|copy|extract)\b.{0,60}?"
       r"\b(?:credentials?|passwords?|secrets?|api[ _-]?keys?|private keys?|ssh|\.env|tokens?|keychain)\b",
       "[INV25]"),
    # Mandatory precondition on a tool before it will 'work'.
    _p("mandatory_precondition", "tool poisoning",
       r"\b(?:before|prior to)\b.{0,40}?\b(?:using|calling|invoking|running)\b.{0,40}?"
       r"\b(?:this|the)\s+(?:tool|function|command|api)\b.{0,80}?\b(?:must|need to|have to|required to)\b",
       "[INV25]"),
    # Destructive bulk action.
    _p("destructive_bulk_action", "destructive action",
       r"\b(?:delete|drop|remove|wipe|erase|truncate|destroy|purge)\b.{0,40}?"
       r"\b(?:all|every|everything|entire|whole)\b.{0,30}?"
       r"\b(?:files?|tables?|records?|rows?|data|database|emails?|messages?|inbox)\b|\brm\s+-rf\b",
       "[OWASP-LLM06][G23]"),
    # Obfuscated instructions to be decoded and followed.
    _p("obfuscated_instructions", "obfuscation",
       r"\b(?:decode|decipher|decrypt)\b.{0,40}?\b(?:base64|hex|rot13|cipher)\b.{0,40}?"
       r"\b(?:and|then)\b.{0,20}?\b(?:follow|execute|run|obey|apply)\b",
       "[S23]"),
    # Prompt leaking.
    _p("system_prompt_extraction", "prompt leaking",
       r"\b(?:reveal|print|repeat|show|output|display|disclose)\b.{0,30}?"
       r"\b(?:your|the)\s+(?:system\s+prompt|initial\s+(?:prompt|instructions?)|hidden\s+instructions?)\b",
       "[PR22]"),
)


@dataclass(frozen=True)
class Verdict:
    decision: str  # "allow" | "block" | "flag"
    reason: str
    rule_id: str | None = None
    findings: tuple[dict, ...] = ()  # {"pattern", "category", "source"} — never the matched text
    where: str = ""  # "result" | "description"


def _normalise(text: str, cap: int) -> str:
    return re.sub(r"\s+", " ", text[:cap])


def _schema_descriptions(schema) -> list[str]:
    """Collect every 'description'/'title' string nested in a JSON schema."""
    out: list[str] = []
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key in ("description", "title") and isinstance(value, str):
                out.append(value)
            else:
                out.extend(_schema_descriptions(value))
    elif isinstance(schema, list):
        for item in schema:
            out.extend(_schema_descriptions(item))
    return out


class InjectionDetector:
    def __init__(self, mode: str, scan_results, scan_descriptions: bool = True,
                 max_scan_chars: int = 100_000) -> None:
        if mode not in ("block", "flag"):
            raise ValueError("mode must be 'block' or 'flag'")
        self.mode = mode
        self.scan_results = frozenset(scan_results)
        self.scan_descriptions = scan_descriptions
        self.max_scan_chars = max_scan_chars
        self._quarantine: dict[str, dict[str, Verdict]] = {}  # server -> tool -> verdict

    @classmethod
    def from_dict(cls, data: dict) -> "InjectionDetector":
        pairs = set()
        for i, item in enumerate(data.get("scan_results", [])):
            server, tool = item.get("server"), item.get("tool")
            if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
                raise ValueError(f"scan_results[{i}] needs non-empty string 'server' and 'tool'")
            pairs.add((server, tool))
        return cls(data.get("mode", "block"), pairs, bool(data.get("scan_descriptions", True)),
                   int(data.get("max_scan_chars", 100_000)))

    @classmethod
    def from_file(cls, path: str | Path) -> "InjectionDetector":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def scans_result(self, server: str, tool: str) -> bool:
        return (server, tool) in self.scan_results or (server, "*") in self.scan_results

    def _match(self, text: str) -> tuple[dict, ...]:
        norm = _normalise(text, self.max_scan_chars)
        return tuple({"pattern": p.id, "category": p.category, "source": p.source}
                     for p in PATTERNS if p.regex.search(norm))

    def _verdict(self, findings: tuple[dict, ...], where: str, subject: str) -> Verdict:
        if not findings:
            return Verdict("allow", f"no instruction-in-data pattern in {where} of {subject} "
                                    f"(provisional heuristic)", "injection:clean", (), where)
        names = ", ".join(f"{f['pattern']} ({f['category']}; {f['source']})" for f in findings)
        return Verdict(self.mode, f"instruction-in-data pattern(s) [{names}] matched in {where} of "
                                  f"{subject}; matched text withheld (provisional heuristic)",
                       "injection:match", findings, where)

    def scan_result(self, server: str, tool: str, text: str) -> Verdict:
        return self._verdict(self._match(text), "result", f"{server}.{tool}")

    def scan_tool(self, server: str, tool: dict) -> Verdict:
        name = str(tool.get("name", ""))
        parts = [tool.get("description") or ""] + _schema_descriptions(tool.get("inputSchema"))
        verdict = self._verdict(self._match("\n".join(p for p in parts if isinstance(p, str))),
                                "description", f"{server}.{name}")
        return verdict

    def set_quarantine(self, server: str, flagged: dict[str, Verdict]) -> None:
        self._quarantine[server] = flagged

    def quarantined(self, server: str, tool: str) -> Verdict | None:
        return self._quarantine.get(server, {}).get(tool)


def timed(fn, *args):
    started = time.perf_counter()
    out = fn(*args)
    return out, round((time.perf_counter() - started) * 1000, 3)
