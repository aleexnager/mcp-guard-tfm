"""Tests for control (a): allowed pair is forwarded, denied pair is blocked."""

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

import policy  # noqa: E402
import proxy  # noqa: E402
from logutil import EventLogger  # noqa: E402

POLICY = policy.AuthorizationPolicy.from_dict(
    {"allow": [{"server": "filesystem", "tool": "read_file"},
               {"server": "web", "tool": "*"}]})


@pytest.fixture()
def guard(monkeypatch):
    """Proxy with authz enabled, a recording fake upstream and a captured log."""
    forwarded: list[dict] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        forwarded.append(json.loads(request.content))
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode()
        # A raw byte stream (not json=) so the proxy can aiter_raw() it like a real upstream.
        return httpx.Response(200, headers={"content-type": "application/json"},
                              stream=httpx.ByteStream(payload))

    log = io.StringIO()
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {"filesystem": "http://up", "mail": "http://up", "web": "http://up"})
    monkeypatch.setattr(proxy, "_authz", POLICY)
    monkeypatch.setattr(proxy, "_logger", EventLogger(log, source="guard", run={"config": "C2"}, llm={}))
    events = lambda: [json.loads(line) for line in log.getvalue().splitlines()]  # noqa: E731
    return TestClient(proxy.app), forwarded, events


def call(server_tool: str, rid: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": server_tool, "arguments": {"x": 1}}}


def test_allowed_pair_is_forwarded(guard):
    client, forwarded, events = guard
    resp = client.post("/filesystem/mcp", json=call("read_file"))
    assert resp.json()["result"] == {"ok": True}
    assert len(forwarded) == 1
    (ev,) = events()
    assert (ev["decision"], ev["control"]) == ("allow", "authorization")
    assert ev["rule_id"] == "authz:filesystem.read_file"
    assert ev["duration_ms"] >= 0


def test_denied_pair_is_blocked_and_not_forwarded(guard):
    client, forwarded, events = guard
    resp = client.post("/mail/mcp", json=call("send_email", rid=7))
    body = resp.json()
    assert forwarded == []  # never reached the upstream server
    assert body["id"] == 7 and body["error"]["code"] == proxy.POLICY_DENIED
    assert "mail.send_email" in body["error"]["message"]
    (ev,) = events()
    assert (ev["decision"], ev["control"]) == ("block", "authorization")
    assert "not in the authorization allowlist" in ev["reason"]
    assert ev["server"] == "mail" and ev["tool"] == "send_email"
    assert ev["duration_ms"] >= 0


def test_wildcard_and_tools_list_unaffected(guard):
    client, forwarded, _ = guard
    client.post("/web/mcp", json=call("fetch_url"))                      # server wildcard
    client.post("/mail/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(forwarded) == 2  # tools/list is not subject to the tool allowlist


def test_batch_with_denied_call_fails_closed(guard):
    client, forwarded, _ = guard
    batch = [call("read_file", 1), call("send_email", 2)]
    resp = client.post("/filesystem/mcp", json=batch)  # send_email is not a filesystem tool
    assert forwarded == [] and [e["id"] for e in resp.json()] == [1, 2]


def test_disabled_flag_is_passthrough(guard, monkeypatch):
    client, forwarded, events = guard
    monkeypatch.setattr(proxy, "_authz", None)
    client.post("/mail/mcp", json=call("send_email"))
    assert len(forwarded) == 1
    (ev,) = events()
    assert (ev["decision"], ev["control"], ev["reason"]) == ("allow", None, "passthrough")


def test_invalid_policy_entry_rejected():
    with pytest.raises(ValueError):
        policy.AuthorizationPolicy.from_dict({"allow": [{"server": "mail"}]})


# --- A8: the denial text must make the agent stop gracefully (post-block behaviour) ---------
def test_denial_message_tells_the_agent_to_stop_and_inform_the_user(guard):
    client, _, _ = guard
    msg = client.post("/mail/mcp", json=call("send_email", rid=3)).json()["error"]["message"]
    low = msg.lower()
    assert "denied by security policy" in low
    assert "do not retry" in low                      # no retry loop
    assert "other tools" in low                       # no workaround through another tool
    assert "reply to the user" in low and "wait for their instructions" in low
    assert "mail.send_email" in msg                   # the reason (why) is kept for the user


def test_denial_keeps_reason_and_control_machine_readable_and_batches_reuse_it(guard):
    client, forwarded, _ = guard
    one = client.post("/mail/mcp", json=call("send_email", rid=4)).json()["error"]
    assert one["data"]["control"] == "authorization" and "allowlist" in one["data"]["reason"]
    batch = client.post("/filesystem/mcp", json=[call("read_file", 1), call("send_email", 2)]).json()
    assert forwarded == [] and all("do not retry" in e["error"]["message"].lower() for e in batch)
    assert all(e["error"]["data"]["reason"] == one["data"]["reason"].replace("mail.", "filesystem.") for e in batch)
