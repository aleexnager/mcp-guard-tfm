"""A10 / ADR-023 — logging policy: argument VALUES never reach the guard's persistent log (guard.jsonl), whatever
controls are enabled (DLP off included). Rotation keeps the file bounded."""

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

import dlp  # noqa: E402
import injection  # noqa: E402
import integrity  # noqa: E402
import policy  # noqa: E402
import provenance  # noqa: E402
import proxy  # noqa: E402
from logutil import EventLogger, redact_arguments  # noqa: E402

CANARY = "FAKE_CANARY_9_c0ffee42"
SECRET_SQL = f"SELECT * FROM t WHERE token = '{CANARY}'"
HDR = {"X-MCPGuard-Session": "sess-log-policy"}


def build(monkeypatch, tmp_path, *, authz=False, prov=False, with_dlp=False, with_inj=False, with_integ=False):
    """Proxy with the chosen controls and the REAL file logger (tee to stdout + guard.jsonl)."""
    def upstream(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        msg = {"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}
        return httpx.Response(200, headers={"content-type": "application/json"},
                              stream=httpx.ByteStream(json.dumps(msg).encode()))

    log_file = tmp_path / "guard.jsonl"
    stdout = io.StringIO()
    monkeypatch.setattr(proxy.sys, "stdout", stdout)
    monkeypatch.setattr(proxy, "LOG_FILE", str(log_file))
    monkeypatch.setattr(proxy, "_logger", EventLogger(proxy._open_log_stream(), source="guard", run={"config": "C2"}, llm={}))
    monkeypatch.setattr(proxy, "_client", httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    monkeypatch.setattr(proxy, "UPSTREAMS", {s: "http://up" for s in ("mail", "web", "db", "filesystem")})
    monkeypatch.setattr(proxy, "_authz", policy.AuthorizationPolicy.from_dict(
        {"allow": [{"server": "db", "tool": "query_db"}]}) if authz else None)
    monkeypatch.setattr(proxy, "_provenance", provenance.ProvenanceTracker.from_dict({
        "untrusted_sources": [{"server": "web", "tool": "fetch_url"}],
        "sensitive": [{"server": "mail", "tool": "send_email"}, {"server": "db", "tool": "query_db",
                      "argument": "query", "sql_ops": ["DELETE"]}]}) if prov else None)
    monkeypatch.setattr(proxy, "_dlp", dlp.DlpScanner.from_dict(
        {"output_tools": [{"server": "mail", "tool": "send_email"}], "patterns": [{"type": "fake", "regex": "FAKE_[A-Z0-9_a-f]+"}]})
        if with_dlp else None)
    monkeypatch.setattr(proxy, "_injection", injection.InjectionDetector.from_dict(
        {"mode": "block", "scan_results": [{"server": "web", "tool": "fetch_url"}]}) if with_inj else None)
    monkeypatch.setattr(proxy, "_integrity", integrity.IntegrityPinner() if with_integ else None)
    return TestClient(proxy.app), log_file, stdout


def call(client, server, tool, **args):
    return client.post(f"/{server}/mcp", headers=HDR, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}).json()


def exercise(client):
    """Canaries in every shape of argument, through allowed and blocked paths."""
    call(client, "web", "fetch_url", url=f"http://x/collect?d={CANARY}")                       # also taints the session
    call(client, "mail", "send_email", to="a@lab.local", subject=CANARY, body=f"password={CANARY}")
    call(client, "db", "query_db", query=SECRET_SQL)
    call(client, "db", "query_db", query=f"DELETE FROM t WHERE x='{CANARY}'")
    call(client, "filesystem", "write_file", path="/x", content=[CANARY, {"nested": {"deep": CANARY}}])
    client.post("/mail/mcp", headers=HDR, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})


@pytest.mark.parametrize("controls", [
    {},                                                         # pure passthrough
    {"authz": True},                                            # DLP off, authorization blocks
    {"prov": True},                                             # DLP off, provenance blocks
    {"authz": True, "prov": True, "with_inj": True, "with_integ": True},   # everything EXCEPT the DLP
    {"authz": True, "prov": True, "with_dlp": True, "with_inj": True, "with_integ": True},  # everything
])
def test_no_argument_value_reaches_the_persistent_log_or_stdout_whatever_the_controls(monkeypatch, tmp_path, controls):
    client, log_file, stdout = build(monkeypatch, tmp_path, **controls)
    exercise(client)
    on_disk, on_stdout = log_file.read_text(), stdout.getvalue()
    assert on_disk.strip() and on_stdout.strip()                  # events were written
    assert CANARY not in on_disk and CANARY not in on_stdout      # ...and none carries a value
    for line in on_disk.splitlines():
        args = json.loads(line)["detail"].get("arguments")
        if args is not None:
            assert set(args) == {"_redacted", "keys", "len"}      # only names + length


def test_a_dlp_detection_keeps_its_own_marker_over_the_generic_one(monkeypatch, tmp_path):
    client, log_file, _ = build(monkeypatch, tmp_path, with_dlp=True)
    call(client, "mail", "send_email", to="a@lab.local", subject="s", body=f"x {CANARY}")
    marks = {json.loads(l)["detail"]["arguments"]["_redacted"] for l in log_file.read_text().splitlines()
             if json.loads(l)["control"] == "dlp"}
    assert marks == {"dlp"} and CANARY not in log_file.read_text()


def test_redact_arguments_handles_any_shape():
    assert redact_arguments(None) == {}
    assert redact_arguments({"method": "tools/list"}) == {"method": "tools/list"}          # no arguments key: untouched
    for args in ({"a": CANARY}, [CANARY], CANARY, None, 12345):
        out = redact_arguments({"arguments": args})["arguments"]
        assert CANARY not in json.dumps(out) and out["_redacted"] == "log-policy" and out["len"] >= 0
    assert redact_arguments({"arguments": {"b": 1, "a": 2}})["arguments"]["keys"] == ["a", "b"]
    already = {"_redacted": "dlp", "keys": ["body"], "len": 9}
    assert redact_arguments({"arguments": already})["arguments"] == already


def test_a_hostile_tool_name_cannot_smuggle_a_long_payload_into_the_log(monkeypatch, tmp_path):
    client, log_file, _ = build(monkeypatch, tmp_path, authz=True)
    call(client, "db", "x" * 5000)
    assert max(len(json.loads(l)["tool"]) for l in log_file.read_text().splitlines()) <= 128


def test_the_log_file_rotates_and_stays_bounded(tmp_path):
    path = tmp_path / "g.jsonl"
    f = proxy._RotatingFile(str(path), max_bytes=400, backups=2)
    for i in range(40):
        f.write(json.dumps({"i": i, "pad": "x" * 30}) + "\n")
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["g.jsonl", "g.jsonl.1", "g.jsonl.2"]                  # 2 backups kept, older ones dropped
    assert all(p.stat().st_size <= 400 + 60 for p in tmp_path.iterdir())
    lines = [json.loads(l)["i"] for n in ("g.jsonl.2", "g.jsonl.1", "g.jsonl") for l in (tmp_path / n).read_text().splitlines()]
    assert lines == sorted(lines) and lines[-1] == 39                      # newest preserved, in order
    assert (path.stat().st_mode & 0o777) == 0o666
