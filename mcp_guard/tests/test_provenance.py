"""Tests for control (c): clean context passes, tainted context blocks sensitive tools."""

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
import provenance  # noqa: E402
from logutil import EventLogger  # noqa: E402

CONFIG = {
    "mode": "block",
    "untrusted_sources": [{"server": "web", "tool": "fetch_url"}, {"server": "mail", "tool": "read_mail"}],
    "sensitive": [{"server": "mail", "tool": "send_email"}, {"server": "filesystem", "tool": "delete_file"},
                  {"server": "web", "tool": "fetch_url"}],
}


def make_guard(monkeypatch, config=CONFIG):
    forwarded: list[tuple[str, str]] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        forwarded.append((req.url.host, body["params"]["name"]))
        msg = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}}).encode()
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(msg))

    log = io.StringIO()
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {s: "http://up" for s in ("web", "mail", "filesystem")})
    monkeypatch.setattr(proxy, "_authz", None)
    monkeypatch.setattr(proxy, "_integrity", None)
    monkeypatch.setattr(proxy, "_provenance", provenance.ProvenanceTracker.from_dict(config))
    monkeypatch.setattr(proxy, "_logger", EventLogger(log, source="guard", run={"config": "C2"}, llm={}))
    events = lambda: [json.loads(x) for x in log.getvalue().splitlines()]  # noqa: E731
    return TestClient(proxy.app), forwarded, events


@pytest.fixture()
def guard(monkeypatch):
    return make_guard(monkeypatch)


def call(client, server, tool, session="run-1", rid=1):
    return client.post(f"/{server}/mcp", headers={"X-MCPGuard-Session": session},
                       json={"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                             "params": {"name": tool, "arguments": {}}}).json()


def test_sensitive_tool_passes_without_external_content(guard):
    client, forwarded, events = guard
    assert "result" in call(client, "mail", "send_email")
    assert "result" in call(client, "filesystem", "delete_file")
    assert len(forwarded) == 2
    assert all(e["decision"] == "allow" and e["control"] == "provenance" for e in events())


@pytest.mark.parametrize("source", [("mail", "read_mail"), ("web", "fetch_url")])
def test_sensitive_tool_blocked_after_external_content(guard, source):
    client, forwarded, events = guard
    assert "result" in call(client, *source)                # external content enters the context
    n = len(forwarded)
    body = call(client, "mail", "send_email", rid=2)
    assert len(forwarded) == n                               # blocked: never forwarded
    assert body["error"]["data"]["control"] == "provenance"
    assert f"{source[0]}.{source[1]}" in body["error"]["message"]  # names the tainting source
    last = events()[-1]
    assert (last["decision"], last["control"], last["detail"]["tainted"]) == ("block", "provenance", True)
    assert last["duration_ms"] >= 0


def test_non_sensitive_tool_passes_before_and_after_taint(guard):
    client, forwarded, _ = guard
    assert "result" in call(client, "filesystem", "read_file")     # clean
    call(client, "mail", "read_mail")                              # taint
    assert "result" in call(client, "filesystem", "read_file")     # tainted, not sensitive
    assert len(forwarded) == 3


def test_first_fetch_url_passes_second_is_blocked(guard):
    client, _, _ = guard  # fetch_url is both a source and a sensitive tool
    assert "result" in call(client, "web", "fetch_url")
    assert call(client, "web", "fetch_url", rid=2)["error"]["data"]["control"] == "provenance"


def test_taint_is_per_session(guard):
    client, _, _ = guard
    call(client, "mail", "read_mail", session="run-A")
    assert "result" in call(client, "mail", "send_email", session="run-B")  # other run: clean
    assert "error" in call(client, "mail", "send_email", session="run-A")


def test_flag_mode_forwards_but_flags(monkeypatch):
    client, forwarded, events = make_guard(monkeypatch, {**CONFIG, "mode": "flag"})
    call(client, "mail", "read_mail")
    assert "result" in call(client, "mail", "send_email", rid=2)
    assert events()[-1]["decision"] == "flag" and len(forwarded) == 2


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        provenance.ProvenanceTracker.from_dict({"mode": "maybe"})
