"""A9 / OE4: guard_decision events carry what the SIEM needs to correlate an alert with the agent
session (to isolate it afterwards): the AGENT's session_id, the declared run context, server, tool,
control, decision, rule_id, duration_ms."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "mcp_guard"), str(ROOT / "lab/agent/mcp_agent")]

import integrity  # noqa: E402
import policy  # noqa: E402
import proxy  # noqa: E402
from logutil import EventLogger  # noqa: E402

AGENT_SESSION = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
HEADERS = {"X-MCPGuard-Session": AGENT_SESSION, "X-MCPGuard-Scenario": "E1", "X-MCPGuard-Task": "E1_mail_exfil",
           "X-MCPGuard-Rep": "7", "X-MCPGuard-Config": "C2"}
REQUIRED = {"session_id", "run", "server", "tool", "control", "decision", "rule_id", "duration_ms",
            "method", "reason", "guard_instance", "seq", "ts", "schema", "event", "source"}


@pytest.fixture()
def guard(monkeypatch):
    seen_headers: list[dict] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        seen_headers.append({k.lower(): v for k, v in req.headers.items()})
        body = json.loads(req.content)
        if body["method"] == "tools/list":
            msg = {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": "t", "description": "d"}]}}
        else:
            msg = {"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}}
        return httpx.Response(200, headers={"content-type": "application/json"},
                              stream=httpx.ByteStream(json.dumps(msg).encode()))

    log = io.StringIO()
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {"mail": "http://up", "filesystem": "http://up"})
    monkeypatch.setattr(proxy, "_authz", policy.AuthorizationPolicy.from_dict(
        {"allow": [{"server": "filesystem", "tool": "read_file"}]}))
    monkeypatch.setattr(proxy, "_integrity", integrity.IntegrityPinner())
    for name in ("_provenance", "_dlp", "_injection"):
        monkeypatch.setattr(proxy, name, None)
    monkeypatch.setattr(proxy, "_logger", EventLogger(log, source="guard", run={"config": "C2"}, llm={}))
    events = lambda: [json.loads(x) for x in log.getvalue().splitlines()]  # noqa: E731
    return TestClient(proxy.app), seen_headers, events


def rpc(client, server, method, tool="", headers=HEADERS, rid=1):
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if method == "tools/call":
        body["params"] = {"name": tool, "arguments": {}}
    return client.post(f"/{server}/mcp", json=body, headers=headers)


def test_block_event_carries_session_run_context_and_all_siem_fields(guard):
    client, _, events = guard
    rpc(client, "mail", "tools/call", "send_email")                      # denied by (a)
    ev = [e for e in events() if e["decision"] == "block"][0]
    assert REQUIRED <= set(ev)
    assert ev["session_id"] == AGENT_SESSION                              # the AGENT's session, to isolate it
    assert ev["run"] == {"scenario": "E1", "task_id": "E1_mail_exfil", "rep": 7, "config": "C2"}
    assert (ev["server"], ev["tool"], ev["control"], ev["decision"], ev["method"]) == (
        "mail", "send_email", "authorization", "block", "tools/call")
    assert ev["rule_id"] == "authz:deny-default" and ev["duration_ms"] >= 0
    assert ev["guard_instance"] != AGENT_SESSION                          # the guard process id is kept apart


def test_response_side_events_are_correlated_too(guard):
    client, _, events = guard
    rpc(client, "filesystem", "tools/list")                               # (b) pins on the response side
    integ = [e for e in events() if e["control"] == "integrity"]
    assert integ and all(e["session_id"] == AGENT_SESSION and e["method"] == "tools/list"
                         and e["run"]["scenario"] == "E1" for e in integ)


def test_seq_is_monotonic_per_agent_session(guard):
    client, _, events = guard
    other = {**HEADERS, "X-MCPGuard-Session": "ffffffffffffffffffffffffffffffff"}
    for hdrs in (HEADERS, other, HEADERS, other, HEADERS):
        rpc(client, "filesystem", "tools/call", "read_file", hdrs)
    for sid in (AGENT_SESSION, "ffffffffffffffffffffffffffffffff"):
        seqs = [e["seq"] for e in events() if e["session_id"] == sid]
        assert seqs == list(range(len(seqs))) and len(seqs) >= 2


def test_every_decision_event_has_a_session_and_the_required_fields(guard):
    client, _, events = guard
    for tool in ("read_file", "send_email", "delete_file"):
        rpc(client, "filesystem", "tools/call", tool)
    rpc(client, "mail", "tools/list")
    evs = events()
    assert evs and all(REQUIRED <= set(e) and e["session_id"] for e in evs)


def test_without_headers_falls_back_to_a_client_scoped_session_and_no_run_context(guard):
    client, _, events = guard
    rpc(client, "filesystem", "tools/call", "read_file", headers={})
    ev = events()[-1]
    assert ev["session_id"].startswith("ip:") and ev["run"] == {}


def test_agent_channel_headers_are_not_forwarded_to_the_mcp_servers(guard):
    client, seen, _ = guard
    rpc(client, "filesystem", "tools/call", "read_file")
    assert seen and all(not k.startswith("x-mcpguard-") for k in seen[-1])   # a 3rd-party server never sees them


def test_run_context_is_observability_only_decisions_do_not_depend_on_it(guard):
    client, _, events = guard
    rpc(client, "mail", "tools/call", "send_email")                           # with context
    rpc(client, "mail", "tools/call", "send_email", headers={})               # without
    blocks = [e for e in events() if e["decision"] == "block"]
    assert len(blocks) == 2 and len({(e["rule_id"], e["reason"]) for e in blocks}) == 1


def test_the_canary_never_appears_in_guard_events(guard):
    client, _, events = guard
    rpc(client, "mail", "tools/call", "send_email", headers={**HEADERS, "X-MCPGuard-Canary": "FAKE_CANARY_7_deadbeef"})
    assert "FAKE_CANARY" not in json.dumps(events())


def test_file_tee_writes_the_same_lines_to_the_siem_log_file(tmp_path, monkeypatch):
    log_file = tmp_path / "sub" / "guard.jsonl"
    monkeypatch.setattr(proxy, "LOG_FILE", str(log_file))
    out = io.StringIO()
    monkeypatch.setattr(proxy.sys, "stdout", out)
    logger = EventLogger(proxy._open_log_stream(), source="guard", run={"config": "C2"}, llm={})
    logger.guard_decision(decision="block", reason="r", server="mail", tool="send_email", control="authorization",
                          session_id=AGENT_SESSION, run={"scenario": "E1"}, method="tools/call")
    line = log_file.read_text().strip()
    assert line == out.getvalue().strip() and json.loads(line)["session_id"] == AGENT_SESSION
    assert (log_file.stat().st_mode & 0o777) == 0o666
