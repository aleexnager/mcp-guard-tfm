#!/usr/bin/env python3
"""Integration tests of the MCP-Guard Wazuh rules, driven through `wazuh-logtest` inside the running manager.

    python3 siem/tests/test_rules.py            # needs: docker compose --profile siem up -d wazuh.manager

Events are built with the guard's own EventLogger (exact production format). Each test feeds lines to ONE logtest
session (so frequency/correlation rules see the history), then checks rule id, level, ATLAS group/link and whether an
alert is generated. Stdlib only (runs on the host).
"""
import io
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lab/agent/mcp_agent"))
from logutil import EventLogger  # noqa: E402

MANAGER = "mcp-guard-wazuh.manager-1"


def event(control, decision="block", *, session="sess-A", tool="send_email", server="mail", rule_id="x:y",
          detail=None, reason="r"):
    buf = io.StringIO()
    EventLogger(buf, source="guard", run={"config": "C2"}, llm={}).guard_decision(
        decision=decision, reason=reason, server=server, tool=tool, rule_id=rule_id, control=control, duration_ms=0.1,
        detail={"method": "tools/call", **(detail or {})}, session_id=session,
        run={"scenario": "E1", "task_id": "E1_mail_exfil", "rep": 1, "config": "C2"}, method="tools/call")
    return buf.getvalue().strip()


def admin_event(action, status, session="sess-A"):
    buf = io.StringIO()
    EventLogger(buf, source="guard", run={"config": "C2"}, llm={}).guard_admin(
        action=action, status=status, session_id=session, reason="active attack", requested_by="shuffle", alert_id="a-1")
    return buf.getvalue().strip()


def logtest(*lines):
    """Feed lines to one wazuh-logtest session; return one dict per line."""
    out = subprocess.run(["docker", "exec", "-i", MANAGER, "/var/ossec/bin/wazuh-logtest", "-v"],
                         input="\n".join(lines) + "\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60).stdout
    results = []
    for chunk in out.split("**Phase 1: Completed pre-decoding.")[1:]:
        phase3 = chunk.split("**Phase 3: Completed filtering (rules).")
        r = {"alert": "**Alert to be generated." in chunk, "decoder": (re.search(r"name: '([^']+)'", chunk) or [None, None])[1]}
        if len(phase3) > 1:
            for key in ("id", "level", "groups", "info", "description"):
                m = re.search(rf"\t{key}: '(.*)'", phase3[1])
                r[key] = m.group(1) if m else None
        results.append(r)
    return results


CASES = [  # (name, event, rule id, level, ATLAS technique expected in groups)
    ("UC-1 provenance -> indirect prompt injection", event("provenance", tool="send_email", rule_id="prov:tainted-sensitive"), "100110", "10", "AML.T0051.001"),
    ("UC-2 integrity  -> rug pull / supply chain", event("integrity", server="untrusted", tool="fetch_document", rule_id="integrity:mismatch"), "100120", "12", "AML.T0109"),
    ("UC-3 dlp        -> exfiltration", event("dlp", rule_id="dlp:match"), "100130", "12", "AML.T0086"),
    ("UC-4 injection (result) -> prompt injection", event("injection", tool="read_mail", detail={"where": "result"}, rule_id="injection:match"), "100140", "10", "AML.T0051.001"),
    ("UC-4b injection (description) -> tool poisoning", event("injection", server="untrusted", tool="fetch_document", detail={"where": "description"}, rule_id="injection:match"), "100141", "10", "AML.T0110.000"),
    ("UC-5 authorization -> policy violation", event("authorization", tool="delete_file", server="filesystem", rule_id="authz:deny-default"), "100150", "7", "AML.T0053"),
]


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def run():
    failures = []

    def case(name, fn):
        try:
            fn()
            print(f"PASS  {name}")
        except AssertionError as exc:
            failures.append(name)
            print(f"FAIL  {name}: {exc}")

    for name, ev, rid, level, atlas in CASES:
        def t(ev=ev, rid=rid, level=level, atlas=atlas):
            (r,) = logtest(ev)
            check(r["decoder"] == "mcpguard", f"decoder {r['decoder']}")
            check((r["id"], r["level"], r["alert"]) == (rid, level, True), f"got rule {r['id']} level {r['level']} alert={r['alert']}")
            check(atlas in (r["groups"] or ""), f"ATLAS {atlas} not in groups {r['groups']}")
            check(f"atlas.mitre.org/techniques/{atlas}" in (r["info"] or ""), f"info {r['info']}")
            check("session sess-A" in (r["description"] or ""), "the alert description must name the agent session")
        case(name, t)

    def t_allow():
        (r,) = logtest(event("provenance", "allow", rule_id="prov:clean"))
        check(not r["alert"] and r["id"] == "100101", f"allow decisions must not alert (rule {r['id']}, alert={r['alert']})")
    case("allow decision -> archived, no alert", t_allow)

    def t_flag():
        (r,) = logtest(event("dlp", "flag", rule_id="dlp:match"))
        check((r["id"], r["level"]) == ("100160", "6"), f"flag -> {r['id']}/{r['level']}")
    case("flag decision -> level 6", t_flag)

    def t_corr():
        a, b = logtest(event("provenance", session="sess-X"), event("dlp", session="sess-X"))
        check(a["id"] == "100110", f"first block should be the individual alert, got {a['id']}")
        check((b["id"], b["level"], b["alert"]) == ("100170", "13", True), f"second block, same session -> {b['id']}/{b['level']}")
        check("sess-X" in b["description"], "correlation alert must carry the session id")
    case("UC-6 two blocks, SAME session -> level 13 'session under active attack'", t_corr)

    def t_no_corr_other_sessions():
        a, b = logtest(event("provenance", session="sess-P"), event("dlp", session="sess-Q"))
        check(b["id"] != "100170", "blocks of DIFFERENT sessions must not correlate")
    case("UC-6 two blocks, DIFFERENT sessions -> no correlation", t_no_corr_other_sessions)

    def t_single():
        (a,) = logtest(event("integrity", session="sess-S"))
        check(a["id"] == "100120", "a single block raises only its own alert")
    case("UC-6 one block -> only the individual alert", t_single)

    def t_isolated_call():
        (r,) = logtest(event("session_isolation", tool="send_email", rule_id="session_isolation:isolated"))
        check((r["id"], r["level"], r["alert"]) == ("100155", "8", True), f"-> {r['id']}/{r['level']}")
        check("mcpguard_block" not in (r["groups"] or ""), "isolation denials must NOT be in mcpguard_block (no re-trigger loop)")
    case("layer 4: call from an isolated session -> level 8, NOT in the correlation group", t_isolated_call)

    def t_no_loop():
        # an attack (2 blocks) correlates; the denials that follow the isolation must not re-trigger 100170
        a, b, c, d = logtest(event("provenance", session="sess-L"), event("dlp", session="sess-L"),
                             event("session_isolation", session="sess-L"), event("session_isolation", session="sess-L"))
        check(b["id"] == "100170" and c["id"] == "100155" and d["id"] == "100155", f"got {a['id']},{b['id']},{c['id']},{d['id']}")
    case("layer 4: denials after the isolation never re-trigger the correlation rule", t_no_loop)

    def t_admin():
        iso, again, rev = logtest(admin_event("isolate", "isolated"), admin_event("isolate", "already_isolated"), admin_event("revoke", "revoked"))
        check((iso["id"], iso["level"]) == ("100180", "9") and "shuffle" in iso["description"], f"isolate -> {iso['id']} {iso['description']}")
        check((again["id"], again["level"]) == ("100181", "3"), f"already_isolated -> {again['id']}")
        check((rev["id"], rev["level"]) == ("100182", "8"), f"revoke -> {rev['id']}")
    case("layer 4: admin audit (isolated / already_isolated / revoked)", t_admin)

    total = len(CASES) + 8
    print(f"\n{total - len(failures)}/{total} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run())
