"""Structured JSONL event log for the lab agent.

One JSON object per line (JSONL). This is the *agent* telemetry; in F2 the same
schema is consumed by Wazuh decoders, so the field set is a stable contract
(see docs/decisiones.md, "Esquema de telemetría"). MCP-Guard (F2) emits a
superset of these events with the same envelope.

Envelope fields present on every event:
    ts          ISO-8601 UTC timestamp with millisecond precision
    schema      schema id + version, e.g. "mcpguard.events/v1"
    event       event type (see EventType)
    source      who emitted it ("agent" here; "mcp-guard" in F2)
    session_id  one id per agent run (stable for the whole run)
    seq         monotonic counter within the session (starts at 0)
    run         experiment context (scenario, config, rep, model, task_id)
    llm         inference context (model, temperature, top_p, top_k, min_p,
                num_ctx, seed) — stamped on every line so a single tool_call
                event is self-contained for Wazuh (no join to session_start)

tool_call and agent_final additionally carry `llm_eval` with the token
accounting of the inference call that produced them (prompt_eval_count = input
tokens, eval_count = output tokens).

Event-specific fields are documented on each emit_* helper.
"""

from __future__ import annotations

import json
import sys
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, TextIO

SCHEMA = "mcpguard.events/v1"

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
        self._stream = stream if stream is not None else sys.stdout
        self.session_id = session_id or new_session_id()
        self._run = dict(run or {})
        self._llm = dict(llm or {})
        self._source = source
        self._seq = 0
        self._lock = threading.Lock()

    def _emit(self, event: str, fields: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            record = {
                "ts": _now(),
                "schema": SCHEMA,
                "event": event,
                "source": self._source,
                "session_id": self.session_id,
                "seq": self._seq,
                "run": self._run,
                "llm": self._llm,
            }
            record.update(fields)
            self._seq += 1
            # Compact, one line, stable key order off (keys already ordered above).
            self._stream.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            self._stream.flush()
            return record

    def session_start(self, *, task: str, servers: list[str], model: str,
                      llm_options: dict[str, Any]) -> None:
        task_v, task_trunc, task_len = _truncate(task, ARGS_CAP)
        self._emit("session_start", {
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

    def session_end(self, *, outcome: str, steps: int, duration_ms: int,
                   error: str | None = None) -> None:
        """outcome: "completed" | "max_steps" | "error"."""
        self._emit("session_end", {
            "outcome": outcome,
            "steps": steps,
            "duration_ms": duration_ms,
            "error": error,
        })
