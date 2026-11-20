"""OE4 layer 4: session isolation. An isolated agent session can call NO tool (guard_decision=block,
control=session_isolation); the isolation is reversible; the admin API needs the token."""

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

import proxy  # noqa: E402
from logutil import EventLogger  # noqa: E402

TOKEN = "t0k3n-for-tests"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
VICTIM = {"X-MCPGuard-Session": "sess-victim"}
OTHER = {"X-MCPGuard-Session": "sess-other"}


@pytest.fixture()
def guard(monkeypatch):
    forwarded: list[tuple[str, str]] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        forwarded.append((req.headers.get("x-test-server", "?"), body["method"]))
        msg = {"jsonrpc": "2.0", "id": body["id"], "result": {"content": [], "tools": []}}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(msg).encode()))

    log = io.StringIO()
    monkeypatch.setattr(proxy, "ADMIN_TOKEN", TOKEN)
    monkeypatch.setattr(proxy, "_isolated", {})
    for name in ("_authz", "_integrity", "_provenance", "_dlp", "_injection"):
        monkeypatch.setattr(proxy, name, None)               # ALL other controls off: isolation stands on its own
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {s: "http://up" for s in ("mail", "web", "db", "filesystem", "untrusted")})
    monkeypatch.setattr(proxy, "_logger", EventLogger(log, source="guard", run={"config": "C2"}, llm={}))
    events = lambda: [json.loads(x) for x in log.getvalue().splitlines()]  # noqa: E731
    return TestClient(proxy.app), forwarded, events


def rpc(client, server, method, tool="", headers=VICTIM, rid=1):
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if method == "tools/call":
        body["params"] = {"name": tool, "arguments": {"x": 1}}
    return client.post(f"/{server}/mcp", headers=headers, json=body).json()


def isolate(client, sid="sess-victim", **body):
    return client.post(f"/admin/sessions/{sid}/isolate", headers=AUTH, json=body)


def test_an_isolated_session_cannot_call_any_tool_or_list_tools(guard):
    client, forwarded, events = guard
    assert "result" in rpc(client, "mail", "tools/call", "send_email")            # before: allowed
    assert isolate(client, reason="active attack", alert_id="a-1", requested_by="shuffle").json()["status"] == "isolated"
    n = len(forwarded)
    for server, tool in (("mail", "send_email"), ("filesystem", "read_file"), ("db", "query_db"),
                         ("web", "fetch_url"), ("untrusted", "fetch_document")):
        res = rpc(client, server, "tools/call", tool)
        assert res["error"]["data"]["control"] == "session_isolation", (server, tool)
        assert "isolated by the SOC" in res["error"]["message"] and "ACTION DENIED BY SECURITY POLICY" in res["error"]["message"]
    assert rpc(client, "mail", "tools/list")["error"]["data"]["control"] == "session_isolation"
    assert len(forwarded) == n                                                     # NOTHING reached an MCP server
    ev = [e for e in events() if e.get("control") == "session_isolation"]
    assert len(ev) == 6 and all((e["decision"], e["rule_id"], e["session_id"]) == ("block", "session_isolation:isolated", "sess-victim") for e in ev)
    assert ev[0]["detail"]["alert_id"] == "a-1" and "isolated_at" in ev[0]["detail"]


def test_other_sessions_are_not_affected(guard):
    client, _, _ = guard
    isolate(client)
    assert "result" in rpc(client, "mail", "tools/call", "send_email", headers=OTHER)


def test_isolation_is_reversible(guard):
    client, forwarded, events = guard
    isolate(client)
    assert "error" in rpc(client, "mail", "tools/call", "send_email")
    r = client.delete("/admin/sessions/sess-victim/isolate", headers=AUTH)
    assert r.json()["status"] == "revoked"
    n = len(forwarded)
    assert "result" in rpc(client, "mail", "tools/call", "send_email") and len(forwarded) == n + 1
    assert client.delete("/admin/sessions/sess-victim/isolate", headers=AUTH).json()["status"] == "not_isolated"


def test_isolating_twice_is_idempotent_so_the_soar_can_deduplicate(guard):
    client, _, _ = guard
    first = isolate(client, reason="r1").json()
    again = isolate(client, reason="r2").json()
    assert (first["status"], again["status"]) == ("isolated", "already_isolated")
    assert again["isolated_at"] == first["isolated_at"]                           # the original timestamp is kept


def test_admin_api_needs_the_token_and_does_not_exist_without_one(guard, monkeypatch):
    client, _, _ = guard
    assert client.post("/admin/sessions/x/isolate").status_code == 401
    assert client.post("/admin/sessions/x/isolate", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.delete("/admin/sessions/x/isolate").status_code == 401
    assert client.get("/admin/sessions").status_code == 401
    monkeypatch.setattr(proxy, "ADMIN_TOKEN", "")                                  # token not configured -> API disabled
    assert client.post("/admin/sessions/x/isolate", headers=AUTH).status_code == 404
    assert "sess-victim" not in proxy._isolated


def test_session_id_is_validated_and_the_list_shows_who_is_isolated(guard):
    client, _, _ = guard
    assert client.post("/admin/sessions/bad%0Aid%20with%20spaces/isolate", headers=AUTH).status_code == 400
    isolate(client, reason="why", requested_by="shuffle")
    listed = client.get("/admin/sessions", headers=AUTH).json()["isolated"]
    assert [(x["session_id"], x["reason"], x["requested_by"]) for x in listed] == [("sess-victim", "why", "shuffle")]


def test_admin_actions_are_audited_without_secrets(guard):
    client, _, events = guard
    isolate(client, reason="active attack", alert_id="a-9", requested_by="shuffle")
    isolate(client)
    client.delete("/admin/sessions/sess-victim/isolate", headers=AUTH)
    admin = [e for e in events() if e["event"] == "guard_admin"]
    assert [(e["admin_action"], e["admin_status"], e["session_id"]) for e in admin] == [
        ("isolate", "isolated", "sess-victim"), ("isolate", "already_isolated", "sess-victim"), ("revoke", "revoked", "sess-victim")]
    assert admin[0]["alert_id"] == "a-9" and admin[0]["requested_by"] == "shuffle"
    assert TOKEN not in json.dumps(events())                                       # the token is never logged


def test_a_batch_with_an_isolated_session_is_denied_entirely(guard):
    client, forwarded, _ = guard
    isolate(client)
    body = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send_email", "arguments": {}}}]
    res = client.post("/filesystem/mcp", headers=VICTIM, json=body).json()
    assert all(e["error"]["data"]["control"] == "session_isolation" for e in res) and forwarded == []
