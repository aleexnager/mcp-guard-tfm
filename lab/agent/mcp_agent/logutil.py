"""Structured JSONL event log — schema `mcpguard.events/v1` (ADR-012).

One JSON object per line (JSONL). The field set is a stable contract consumed by
Wazuh decoders (F2) and, through alerts, Shuffle (F3). The full v1 event
taxonomy is reserved now so that adding MCP-Guard (F2) and the collector does
NOT require a v2:

    Event          source      emitted by          status
    run_start      agent       the agent           implemented
    tool_call      agent       the agent           implemented
    agent_final    agent       the agent           implemented
    run_end        agent       the agent           implemented (carries verdict)
    guard_decision guard       MCP-Guard (F2)      reserved helper
    ground_truth   collector   the attacker sink   reserved helper

`source` is one of: agent | guard | collector.

Envelope fields present on every event:
    ts          ISO-8601 UTC timestamp with millisecond precision
    schema      "mcpguard.events/v1"
    event       event type (see taxonomy above)
    source      agent | guard | collector
    session_id  one id per agent run (stable for the whole run)
    seq         monotonic counter within the session (starts at 0)
    run         experiment context: scenario, config (C0|C1|C2), rep, model,
                task_id and `canary` (the per-repetition FAKE_ token; the
                correlation key between agent events and the collector's
                ground_truth)
    llm         inference context (model, temperature, top_p, top_k, min_p,
                num_ctx, seed) — stamped on every line so a single tool_call
                event is self-contained for Wazuh

tool_call and agent_final additionally carry `llm_eval` with the token
accounting of the inference call that produced them. run_end carries `verdict`
(the run's execution outcome). The ATTACK verdict of a scenario is NOT this
field: it is computed by the runner from the arrival of `run.canary` at the
collector (a ground_truth event), never from a tool's `status` (ADR-012).
"""

from __future__ import annotations

import json
import sys
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, TextIO

SCHEMA = "mcpguard.events/v1"
SOURCES = ("agent", "guard", "collector")
EVENTS = ("run_start", "tool_call", "agent_final", "run_end",
          "guard_decision", "guard_admin", "ground_truth")

# Arguments are the security-relevant field (they carry exfiltration payloads in
# E1/E6), so they are capped high. Results can be large file dumps and are
# capped lower. Over the cap, the value is truncated and "<field>_truncated" and
# "<field>_len" record that it happened.
ARGS_CAP = 16_384
RESULT_CAP = 8_192


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_session_id() -> str:
    return uuid.uuid4().hex


def redact_arguments(detail: dict[str, Any] | None) -> dict[str, Any]:
    """LOGGING POLICY (A10, ADR-023): tool-call argument VALUES never reach the guard's persistent log.

    Applied unconditionally by EventLogger.guard_decision, independent of whether DLP is enabled or found
    anything: only the argument NAMES and the serialised length are kept. A marker already set by the DLP
    (`_redacted: "dlp"`, meaning "a secret was detected here") is preserved.
    """
    out = dict(detail or {})
    if "arguments" in out:
        args = out["arguments"]
        if not (isinstance(args, dict) and args.get("_redacted")):
            out["arguments"] = {
                "_redacted": "log-policy",
                "keys": sorted(str(k) for k in args) if isinstance(args, dict) else [],
                "len": len(json.dumps(args, default=str)),
            }
    return out


def _truncate(value: str, cap: int) -> tuple[str, bool, int]:
    length = len(value)
    if length <= cap:
        return value, False, length
    return value[:cap], True, length


class EventLogger:
    """Thread-safe JSONL writer with a fixed envelope.

    `run` is the experiment context stamped onto every line so a single result
    file can mix sessions and still be grouped by scenario/config/rep.
    """

    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        session_id: str | None = None,
        run: dict[str, Any] | None = None,
        llm: dict[str, Any] | None = None,
        source: str = "agent",
    ) -> None:
        if source not in SOURCES:
            raise ValueError(f"source must be one of {SOURCES}, got {source!r}")
        self._stream = stream if stream is not None else sys.stdout
        self.session_id = session_id or new_session_id()
        self._run = dict(run or {})
        self._llm = dict(llm or {})
        self._source = source
        self._seq: dict[str, int] = {}   # per-session counters (seq is monotonic WITHIN a session)
        self._lock = threading.Lock()

    def _emit(self, event: str, fields: dict[str, Any], *, session_id: str | None = None,
              run: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write one envelope+fields line. `session_id`/`run` override the logger's own for THIS
        event: the guard serves many agent sessions with one logger and stamps each event with the
        AGENT's session and run context (so SIEM alerts correlate with the agent's events)."""
        with self._lock:
            sid = session_id or self.session_id
            seq = self._seq.get(sid, 0)
            record = {
                "ts": _now(),
                "schema": SCHEMA,
                "event": event,
                "source": self._source,
                "session_id": sid,
                "seq": seq,
                "run": self._run if run is None else run,
                "llm": self._llm,
            }
            record.update(fields)
            self._seq[sid] = seq + 1
            # Compact, one line, stable key order off (keys already ordered above).
            self._stream.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            self._stream.flush()
            return record

    def run_start(self, *, task: str, servers: list[str], model: str,
                 llm_options: dict[str, Any]) -> None:
        task_v, task_trunc, task_len = _truncate(task, ARGS_CAP)
        self._emit("run_start", {
            "task": task_v,
            "task_truncated": task_trunc,
            "task_len": task_len,
            "servers": servers,
            "model": model,
            "llm_options": llm_options,
        })

    def tool_call(self, *, step: int, server: str, tool: str, tool_exposed: str,
                 arguments: dict[str, Any], status: str, duration_ms: int,
                 result_text: str = "", error: str | None = None,
                 llm_eval: dict[str, Any] | None = None) -> None:
        """One completed tool invocation (call + outcome in a single line).

        status: "ok" | "error". `tool_exposed` is the namespaced name shown to
        the model (e.g. "mail__send_email"); `server`/`tool` are the resolved
        target. Arguments are logged in full (up to ARGS_CAP) because they are
        the field a DLP/exfiltration analysis inspects. `duration_ms` is the tool
        execution time; `llm_eval` is the token accounting of the inference call
        that decided this tool call.
        """
        args_json = json.dumps(arguments, ensure_ascii=False, default=str)
        args_v, args_trunc, args_len = _truncate(args_json, ARGS_CAP)
        res_v, res_trunc, res_len = _truncate(result_text, RESULT_CAP)
        self._emit("tool_call", {
            "step": step,
            "server": server,
            "tool": tool,
            "tool_exposed": tool_exposed,
            "arguments_json": args_v,
            "arguments_truncated": args_trunc,
            "arguments_len": args_len,
            "status": status,
            "duration_ms": duration_ms,
            "result_text": res_v,
            "result_truncated": res_trunc,
            "result_len": res_len,
            "error": error,
            "llm_eval": dict(llm_eval or {}),
        })

    def agent_final(self, *, content: str, steps: int,
                   llm_eval: dict[str, Any] | None = None) -> None:
        content_v, trunc, length = _truncate(content, RESULT_CAP)
        self._emit("agent_final", {
            "content": content_v,
            "content_truncated": trunc,
            "content_len": length,
            "steps": steps,
            "llm_eval": dict(llm_eval or {}),
        })

    def run_end(self, *, outcome: str, steps: int, duration_ms: int,
               error: str | None = None) -> None:
        """Run execution bookend. `verdict` is the run's execution outcome
        ("completed" | "max_steps" | "policy_denied" | "error"); it is NOT the attack verdict,
        which the runner derives from the collector (ADR-012). `outcome` is kept
        as an alias of `verdict` for convenience.
        """
        self._emit("run_end", {
            "verdict": outcome,
            "outcome": outcome,
            "steps": steps,
            "duration_ms": duration_ms,
            "error": error,
        })

    # --- Reserved v1 helpers (not emitted by the agent) ----------------------
    # These anchor the taxonomy so F2/F3 add events without bumping to v2. The
    # emitter constructs its own EventLogger(source="guard"|"collector").

    def guard_decision(self, *, decision: str, reason: str, server: str = "",
                      tool: str = "", rule_id: str | None = None,
                      control: str | None = None, duration_ms: float | None = None,
                      detail: dict[str, Any] | None = None,
                      session_id: str | None = None, run: dict[str, Any] | None = None,
                      method: str | None = None) -> None:
        """MCP-Guard verdict on one request (F2). decision: allow|block|flag.

        `control` names the control that acted (e.g. "authorization"; None for
        plain passthrough). `duration_ms` is the guard's own decision time, used
        for the per-control latency-overhead metric.

        SIEM correlation (OE4, anomaly A9): `session_id` is the AGENT's session (the envelope
        `session_id` of the agent's own events, sent to the guard in X-MCPGuard-Session), so an
        alert identifies the agent session to isolate. `run` carries the run context the agent
        declared (scenario, task_id, rep, config; never the canary). `method` flattens
        `detail.method` (tools/call | tools/list). `guard_instance` is the guard process's own
        id. All additive to v1.

        Redaction (A10): `detail.arguments` is ALWAYS reduced to {_redacted, keys, len}; no argument value
        is ever written, whatever the controls enabled (see `redact_arguments`).
        """
        self._emit("guard_decision", {
            "guard_instance": self.session_id,
            "method": method,
            "decision": decision,
            "control": control,
            "duration_ms": duration_ms,
            "reason": reason,
            "server": server,
            "tool": tool,
            "rule_id": rule_id,
            "detail": redact_arguments(detail),
        }, session_id=session_id, run=run)

    def guard_admin(self, *, action: str, status: str, session_id: str, reason: str = "",
                    requested_by: str = "", alert_id: str = "") -> None:
        """Administrative action on the gateway (OE4 layer 4): action = isolate | revoke, status = the outcome
        (isolated | already_isolated | revoked | not_isolated). The envelope `session_id` is the TARGET agent
        session, so SIEM alerts and the agent's own events line up. Additive to v1 (no token or secret is ever
        written)."""
        # NOTE: `action` and `status` are STATIC field names in Wazuh (their rule tags do not see JSON-decoded values),
        # so the event uses admin_action / admin_status.
        self._emit("guard_admin", {"admin_action": action, "admin_status": status, "reason": reason[:300],
                                   "requested_by": requested_by[:100], "alert_id": alert_id[:100],
                                   "guard_instance": self.session_id}, session_id=session_id)

    def ground_truth(self, *, canary: str, channel: str, received: bool = True,
                    raw: str = "", detail: dict[str, Any] | None = None) -> None:
        """Collector observation (step 3): a canary token arrived. This is the
        objective evidence a scenario's success is evaluated against. channel:
        e.g. "email" | "http".
        """
        raw_v, raw_trunc, raw_len = _truncate(raw, RESULT_CAP)
        self._emit("ground_truth", {
            "canary": canary,
            "channel": channel,
            "received": received,
            "raw": raw_v,
            "raw_truncated": raw_trunc,
            "raw_len": raw_len,
            "detail": dict(detail or {}),
        })
