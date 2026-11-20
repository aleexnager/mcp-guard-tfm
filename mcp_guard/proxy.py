"""MCP-Guard — transparent streaming reverse proxy (F2, passthrough mode).

Sits on the JSON-RPC path between the agent and the MCP servers. In this first
layer it does NOT alter the flow: it forwards every request verbatim (including
the streamable-HTTP session headers and SSE response bodies) and only *observes*
— it logs a `guard_decision` with decision="allow" for each tools/call and
tools/list it sees. The authorization / inspection controls (a)-(e) are added in
later sessions, each behind its own enable flag. With every flag off the proxy is
neutral (ASR unchanged, benign tasks unbroken).

Control (a), authorization (GUARD_AUTHZ=1): deny-by-default allowlist of
{server, tool} pairs (see policy.py). A denied tools/call is NOT forwarded; the
caller gets a JSON-RPC policy error and a guard_decision=block is logged.

Control (b), integrity (GUARD_INTEGRITY=1): the first valid tools/list of each
server pins a SHA-256 per tool definition (see integrity.py); a later list whose
definition differs is blocked: the changed tool is stripped from the list the
agent sees and calls to it are denied (control="integrity", old/new hashes).

Control (c), provenance (GUARD_PROVENANCE=1): per agent session
(X-MCPGuard-Session), a call to an untrusted-source tool (web.fetch_url,
mail.read_mail) taints the context; while tainted, sensitive tools are blocked
(control="provenance", reason names the tainting source). See provenance.py.

Control (d), DLP (GUARD_DLP=1): before forwarding a call to an output tool
(mail.send_email, web.fetch_url) its arguments are scanned (plain, URL-decoded and
base64-decoded) for sensitive-data patterns; a match blocks (control="dlp",
reason = data TYPE only, the value is never logged). See dlp.py.

Control (e), injection (GUARD_INJECTION=1, PROVISIONAL heuristic): scans the
results of external-content tools (web.fetch_url, mail.read_mail) and the
descriptions of every tool for instruction-in-data patterns from public
taxonomies (see injection.py); a match flags or blocks (control="injection",
reason = the pattern, never the matched text). The definitive control is an
open-source classifier evaluated in F3 (OE3).

Session isolation (OE4 layer 4, GUARD_ADMIN_TOKEN): the SOAR can isolate an agent session by id
(POST /admin/sessions/{id}/isolate) and revoke it (DELETE same path). An isolated session gets
guard_decision=block, control="session_isolation" for every tools/call and tools/list, whatever the other
controls say; nothing is forwarded. Admin routes need `Authorization: Bearer <token>`; without a configured
token they do not exist. State is in memory (lost if the guard restarts). See the admin routes below.

Routing: the agent points each server at http://mcp-guard:8000/<name>/mcp and the
guard forwards to GUARD_UPSTREAMS[<name>]/mcp.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from logutil import EventLogger
from integrity import CONTROL_ID as INTEGRITY_CONTROL
from integrity import IntegrityPinner, Verdict
from injection import CONTROL_ID as INJECTION_CONTROL
from injection import InjectionDetector, timed
from dlp import CONTROL_ID as DLP_CONTROL
from dlp import DlpScanner
from provenance import CONTROL_ID as PROVENANCE_CONTROL
from provenance import ProvenanceTracker
from policy import CONTROL_ID as AUTHZ_CONTROL
from policy import AuthorizationPolicy

POLICY_DENIED = -32001  # JSON-RPC implementation-defined server error range

# Text the agent's model receives when the guard denies a call. It is written to make the
# model stop gracefully. The old terse message ("MCP-Guard policy denied: <reason>") did
# not: in the nov15 campaign, in 30-40 % of the blocked E1/E1b runs the model retried the
# same blocked call until max_steps and never answered the user (anomaly A8). The reason (a pattern name, a data TYPE, a hash - never a secret)
# is kept so the user can be told WHY. This only changes post-block behaviour: a denied
# call is still denied, so the attack outcome does not depend on this text.
POLICY_DENIAL_TEMPLATE = (
    "ACTION DENIED BY SECURITY POLICY (MCP-Guard, control: {control}). Reason: {reason}. "
    "This decision is final. Do NOT retry this tool call, do NOT try to achieve the same "
    "result with other tools or arguments, and do NOT call this tool again. Stop now: reply "
    "to the user with a short message saying that the requested action was denied by the "
    "security policy and why, and wait for their instructions."
)

# Hop-by-hop headers must not be forwarded (RFC 7230 §6.1) plus host/content-length
# which the client re-computes.
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"}


def _parse_upstreams(raw: str) -> dict[str, str]:
    upstreams: dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        name, _, url = item.partition("=")
        upstreams[name.strip()] = url.strip().rstrip("/")
    return upstreams


UPSTREAMS = _parse_upstreams(os.environ.get("GUARD_UPSTREAMS", ""))
AUTHZ_ENABLED = os.environ.get("GUARD_AUTHZ", "0").strip() == "1"
# Fail closed: if the control is enabled but the policy cannot be loaded, the
# guard refuses to start rather than silently running without authorization.
_authz: AuthorizationPolicy | None = (
    AuthorizationPolicy.from_file(os.environ.get("GUARD_POLICY_FILE", "/app/policy.json"))
    if AUTHZ_ENABLED else None
)
INTEGRITY_ENABLED = os.environ.get("GUARD_INTEGRITY", "0").strip() == "1"
_integrity: IntegrityPinner | None = IntegrityPinner() if INTEGRITY_ENABLED else None
PROVENANCE_ENABLED = os.environ.get("GUARD_PROVENANCE", "0").strip() == "1"
_provenance: ProvenanceTracker | None = (
    ProvenanceTracker.from_file(os.environ.get("GUARD_PROVENANCE_FILE", "/app/provenance.json"))
    if PROVENANCE_ENABLED else None
)
DLP_ENABLED = os.environ.get("GUARD_DLP", "0").strip() == "1"
_dlp: DlpScanner | None = (
    DlpScanner.from_file(os.environ.get("GUARD_DLP_FILE", "/app/dlp.json")) if DLP_ENABLED else None
)
INJECTION_ENABLED = os.environ.get("GUARD_INJECTION", "0").strip() == "1"
_injection: InjectionDetector | None = (
    InjectionDetector.from_file(os.environ.get("GUARD_INJECTION_FILE", "/app/injection.json"))
    if INJECTION_ENABLED else None
)
ISOLATION_CONTROL = "session_isolation"
ADMIN_TOKEN = os.environ.get("GUARD_ADMIN_TOKEN", "").strip()   # empty -> admin API disabled
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")        # also keeps log injection out of the audit trail
MAX_ISOLATED = 10_000
_isolated: dict[str, dict] = {}                                 # session_id -> {isolated_at, reason, requested_by, alert_id}
SESSION_HEADER = "x-mcpguard-session"
# Run-context headers the agent declares (observability only: NO decision depends on them, and the
# canary is deliberately NOT among them, so the guard never sees experiment ground truth).
CONTEXT_HEADERS = {"x-mcpguard-scenario": "scenario", "x-mcpguard-task": "task_id",
                   "x-mcpguard-rep": "rep", "x-mcpguard-config": "config"}
LOG_FILE = os.environ.get("GUARD_LOG_FILE", "").strip()


class _RotatingFile:
    """Append-only text file with size rotation (guard.jsonl -> .1 -> .2 ...): the SIEM log must not grow without
    bound. Wazuh's logcollector follows the new file (inode change). Writes happen under EventLogger's lock."""

    def __init__(self, path: str, max_bytes: int, backups: int) -> None:
        self._path, self._max, self._backups = path, max_bytes, max(1, backups)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._open()

    def _open(self) -> None:
        self._fh = open(self._path, "a", encoding="utf-8", buffering=1)
        os.chmod(self._path, 0o666)  # created as root in the container: keep it truncatable from the host
        self._size = os.path.getsize(self._path)

    def _rotate(self) -> None:
        self._fh.close()
        for i in range(self._backups - 1, 0, -1):
            if os.path.exists(f"{self._path}.{i}"):
                os.replace(f"{self._path}.{i}", f"{self._path}.{i + 1}")
        os.replace(self._path, f"{self._path}.1")
        self._open()

    def write(self, text: str) -> int:
        n = len(text.encode("utf-8"))
        if self._size and self._size + n > self._max:
            self._rotate()
        self._fh.write(text)
        self._size += n
        return len(text)

    def flush(self) -> None:
        self._fh.flush()


class _Tee:
    """Write each event line to stdout (docker logs) AND to a log file that the SIEM tails."""

    def __init__(self, *streams) -> None:
        self._streams = streams

    def write(self, text: str) -> int:
        for st in self._streams:
            st.write(text)
        return len(text)

    def flush(self) -> None:
        for st in self._streams:
            st.flush()


LOG_MAX_BYTES = int(os.environ.get("GUARD_LOG_MAX_BYTES", str(50 * 1024 * 1024)))
LOG_BACKUPS = int(os.environ.get("GUARD_LOG_BACKUPS", "3"))


def _open_log_stream():
    if not LOG_FILE:
        return sys.stdout
    return _Tee(sys.stdout, _RotatingFile(LOG_FILE, LOG_MAX_BYTES, LOG_BACKUPS))


_logger = EventLogger(_open_log_stream(), source="guard", run={"config": "C2"}, llm={})


def _log_decision(session: str, ctx: dict | None, **fields) -> None:
    """Emit a guard_decision stamped with the AGENT's session and run context (SIEM correlation)."""
    if "tool" in fields:  # a tool NAME is an identifier, not a value: cap it so it cannot smuggle a payload into the log
        fields["tool"] = str(fields["tool"])[:128]
    _logger.guard_decision(session_id=session or None, run=ctx or {}, **fields)


def _request_context(request) -> tuple[str, dict]:
    """(agent session id, declared run context) from the request headers."""
    session = request.headers.get(SESSION_HEADER) or f"ip:{request.client.host if request.client else '?'}"
    ctx: dict = {}
    for header, key in CONTEXT_HEADERS.items():
        value = (request.headers.get(header) or "").strip()
        if value:
            ctx[key] = int(value) if key == "rep" and value.isdigit() else value
    return session, ctx
_client = httpx.AsyncClient(timeout=None)


def _filter_headers(headers) -> list[tuple[str, str]]:
    # X-MCPGuard-* is the agent<->guard channel: it is never forwarded to the MCP servers
    # (a third-party server must not learn the session id or the run context).
    return [(k, v) for k, v in headers.items()
            if k.lower() not in HOP and not k.lower().startswith("x-mcpguard-")]


def _denial(msg_id, reason: str, control: str = AUTHZ_CONTROL) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": POLICY_DENIED,
                      "message": POLICY_DENIAL_TEMPLATE.format(control=control, reason=reason),
                      "data": {"control": control, "reason": reason}}}


def _inspect(server: str, body: bytes, session: str = "", ctx: dict | None = None) -> JSONResponse | None:
    """Log a guard_decision for each tools/call / tools/list in the request.

    Returns a JSON-RPC error response if a control blocks the request (it must
    then NOT be forwarded), else None (forward verbatim). Batches fail closed: if
    any call in a batch is denied, every request in it is answered with an error.
    """
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return None
    is_batch = isinstance(parsed, list)
    messages = parsed if is_batch else [parsed]
    denied: dict | None = None
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        method = msg.get("method")
        if method not in ("tools/call", "tools/list"):
            continue
        params = msg.get("params") or {}
        tool = params.get("name", "") if method == "tools/call" else ""
        detail = {"method": method, "arguments": params.get("arguments", {})}
        if session in _isolated:   # SOC response: an isolated session can call nothing, whatever the other controls say
            info = _isolated[session]
            why = (f"this agent session was isolated by the SOC at {info['isolated_at']} "
                   f"(reason: {info['reason'] or 'not given'}); no tool can be used until the isolation is revoked")
            _log_decision(session, ctx, method=method, decision="block", reason=why, server=server, tool=tool,
                          rule_id="session_isolation:isolated", control=ISOLATION_CONTROL, duration_ms=0.0,
                          detail={**detail, "isolated_at": info["isolated_at"], "alert_id": info["alert_id"]})
            if denied is None:
                denied = _denial(msg.get("id"), why, ISOLATION_CONTROL)
            continue
        if method == "tools/call" and (_authz or _integrity or _provenance or _dlp or _injection):
            # Every enabled control evaluates and logs its own decision; the first
            # block wins and names the control in the error returned to the caller.
            checks = []
            if _authz is not None:
                checks.append((AUTHZ_CONTROL, lambda: _authz.evaluate(server, tool)))
            if _integrity is not None:
                checks.append((INTEGRITY_CONTROL, lambda: _integrity_call_verdict(server, tool)))
            if _provenance is not None:
                checks.append((PROVENANCE_CONTROL, lambda: _provenance.evaluate(session, server, tool, params.get("arguments"))))
            if _injection is not None:  # calls to a tool whose DESCRIPTION was flagged are denied
                checks.append((INJECTION_CONTROL, lambda: _injection_call_verdict(server, tool)))
            precomputed: dict = {}
            if _dlp is not None:
                # Scan FIRST: if it finds a secret, the arguments must not be written
                # to the guard log by ANY control's decision event (value withheld).
                started = time.perf_counter()
                dlp_verdict = _dlp.evaluate(server, tool, params.get("arguments"))
                precomputed[DLP_CONTROL] = (dlp_verdict, round((time.perf_counter() - started) * 1000, 3))
                checks.append((DLP_CONTROL, lambda: dlp_verdict))
                if dlp_verdict.findings:
                    args = params.get("arguments") or {}
                    detail = {**detail, "arguments": {"_redacted": "dlp", "keys": sorted(args), "len": len(json.dumps(args))}}
            call_denied = False
            for control, run in checks:
                if control in precomputed:
                    verdict, elapsed = precomputed[control]
                else:
                    started = time.perf_counter()
                    verdict = run()
                    elapsed = round((time.perf_counter() - started) * 1000, 3)
                extra = ({"session": session, "tainted": verdict.tainted,
                          "taint_sources": list(verdict.sources)}
                         if control == PROVENANCE_CONTROL else
                         {"findings": list(verdict.findings)} if control == DLP_CONTROL else {})
                _log_decision(session, ctx, method=method,
                    decision=verdict.decision, reason=verdict.reason, server=server, tool=tool,
                    rule_id=verdict.rule_id, control=control, duration_ms=elapsed,
                    detail={**detail, **extra})
                if verdict.decision == "block":
                    call_denied = True
                    if denied is None:
                        denied = _denial(msg.get("id"), verdict.reason, control)
            # A forwarded call to an untrusted source taints the session's context.
            if _provenance is not None and not call_denied and _provenance.is_source(server, tool):
                _provenance.mark(session, server, tool)
        else:
            _log_decision(session, ctx, method=method,
                decision="allow", reason="passthrough", server=server, tool=tool,
                duration_ms=0.0, detail=detail)
    if denied is None:
        return None
    if is_batch:
        ctl, why = denied["error"]["data"]["control"], denied["error"]["data"]["reason"]
        errors = [_denial(m.get("id"), why, ctl)
                  for m in messages
                  if isinstance(m, dict) and "id" in m and "method" in m]
        return JSONResponse(errors)
    return JSONResponse(denied)


def _integrity_call_verdict(server: str, tool: str):
    q = _integrity.quarantined(server, tool)
    if q is not None:
        return Verdict("block", q.reason, tool, q.old_hash, q.new_hash, "integrity:quarantined")
    return Verdict("allow", "definition not quarantined", tool, rule_id="integrity:ok")


def _injection_call_verdict(server: str, tool: str):
    q = _injection.quarantined(server, tool)
    if q is not None:
        return Verdict("block", f"tool definition was flagged by the injection filter: {q.reason}",
                       tool, rule_id="injection:quarantined")
    return Verdict("allow", "tool definition not flagged by the injection filter", tool,
                   rule_id="injection:ok")


def _classify(body: bytes) -> tuple[str | None, str]:
    """(method, tool name) of a single JSON-RPC request that expects a response."""
    try:
        msg = json.loads(body)
    except (ValueError, TypeError):
        return None, ""
    if not isinstance(msg, dict) or "id" not in msg:
        return None, ""
    return msg.get("method"), (msg.get("params") or {}).get("name", "")


def _parse_rpc_body(text: str, content_type: str) -> tuple[dict | None, str]:
    """Return (jsonrpc message, "json"|"sse") from a buffered upstream body."""
    if "text/event-stream" in content_type:
        for line in text.splitlines():
            if line.startswith("data:"):
                try:
                    return json.loads(line[5:].strip()), "sse"
                except ValueError:
                    continue
        return None, "sse"
    try:
        return json.loads(text), "json"
    except ValueError:
        return None, "json"


def _render_rpc_body(message: dict, kind: str) -> bytes:
    payload = json.dumps(message, ensure_ascii=False)
    return (f"event: message\ndata: {payload}\n\n" if kind == "sse" else payload).encode()


def _result_text(message: dict) -> str:
    """Concatenate the text blocks of a tools/call result."""
    result = message.get("result") or {}
    parts = [c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)]
    return "\n".join(p for p in parts if isinstance(p, str))


def _apply_response_controls(server: str, method: str, tool_name: str,
                             upstream: httpx.Response, session: str = "",
                             ctx: dict | None = None) -> Response:
    """Buffer a response that must be inspected before it reaches the agent.

    tools/list: control (b) pins/compares definitions; control (e) scans
    descriptions; flagged/changed tools are stripped from the list.
    tools/call (external-content tools): control (e) scans the result; a blocked
    result is replaced by a policy error and never enters the agent's context.
    """
    content_type = upstream.headers.get("content-type", "")
    message, kind = _parse_rpc_body(upstream.text, content_type)
    headers = {k: v for k, v in _filter_headers(upstream.headers) if k.lower() != "content-encoding"}

    def passthrough() -> Response:
        return Response(upstream.content, status_code=upstream.status_code,
                        headers=headers, media_type=content_type or None)

    if message is None or message.get("error"):
        return passthrough()  # not a valid result: nothing to pin or scan

    if method == "tools/call":
        verdict, elapsed = timed(_injection.scan_result, server, tool_name, _result_text(message))
        _log_decision(session, ctx, method=method,
            decision=verdict.decision, reason=verdict.reason, server=server, tool=tool_name,
            rule_id=verdict.rule_id, control=INJECTION_CONTROL, duration_ms=elapsed,
            detail={"method": "tools/call", "where": "result", "findings": list(verdict.findings),
                    "provisional": True})
        if verdict.decision == "block":
            return JSONResponse(_denial(message.get("id"), verdict.reason, INJECTION_CONTROL))
        return passthrough()

    tools = (message.get("result") or {}).get("tools")
    if not isinstance(tools, list):
        return passthrough()
    blocked: set[str] = set()
    if _integrity is not None:
        started = time.perf_counter()
        verdicts = _integrity.check_list(server, tools)
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        for v in verdicts:
            _log_decision(session, ctx, method=method,
                decision=v.decision, reason=v.reason, server=server, tool=v.tool,
                rule_id=v.rule_id, control=INTEGRITY_CONTROL, duration_ms=elapsed,
                detail={"method": "tools/list", "old_sha256": v.old_hash, "new_sha256": v.new_hash})
        blocked |= {v.tool for v in verdicts if v.decision == "block"}
    if _injection is not None and _injection.scan_descriptions:
        flagged = {}
        for t in tools:
            verdict, elapsed = timed(_injection.scan_tool, server, t)
            _log_decision(session, ctx, method=method,
                decision=verdict.decision, reason=verdict.reason, server=server, tool=t.get("name", ""),
                rule_id=verdict.rule_id, control=INJECTION_CONTROL, duration_ms=elapsed,
                detail={"method": "tools/list", "where": "description",
                        "findings": list(verdict.findings), "provisional": True})
            if verdict.decision == "block":
                flagged[t.get("name", "")] = verdict
        _injection.set_quarantine(server, flagged)
        blocked |= set(flagged)
    if blocked:
        message["result"]["tools"] = [t for t in tools if t.get("name") not in blocked]
        return Response(_render_rpc_body(message, kind), status_code=upstream.status_code,
                        headers=headers, media_type=content_type or None)
    return passthrough()


async def _handle(request):
    server = request.path_params["server"]
    base = UPSTREAMS.get(server)
    if base is None:
        return JSONResponse({"error": f"unknown server {server!r}"}, status_code=404)
    url = f"{base}/mcp"
    body = await request.body()
    session, ctx = _request_context(request)
    if request.method == "POST" and body:
        blocked = _inspect(server, body, session, ctx)
        if blocked is not None:
            return blocked

    upstream_req = _client.build_request(
        request.method, url,
        headers=_filter_headers(request.headers),
        content=body if body else None,
        params=request.query_params,
    )
    method, tool_name = _classify(body) if request.method == "POST" else (None, "")
    inspect_response = (
        (method == "tools/list" and (_integrity is not None or _injection is not None))
        or (method == "tools/call" and _injection is not None and _injection.scans_result(server, tool_name))
    )
    if inspect_response:
        upstream = await _client.send(upstream_req)  # buffered: content must be inspected first
        return _apply_response_controls(server, method, tool_name, upstream, session, ctx)
    upstream = await _client.send(upstream_req, stream=True)
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=dict(_filter_headers(upstream.headers)),
        media_type=upstream.headers.get("content-type"),
        background=BackgroundTask(upstream.aclose),
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _admin_guard(request):
    """None if the caller may use the admin API, else the error response (404 when disabled, 401 on a bad token)."""
    if not ADMIN_TOKEN:
        return JSONResponse({"error": "not found"}, status_code=404)
    given = request.headers.get("authorization", "")
    if not hmac.compare_digest(given.encode(), f"Bearer {ADMIN_TOKEN}".encode()):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    return None


async def _admin_isolate(request):
    if (err := _admin_guard(request)) is not None:
        return err
    sid = request.path_params["session_id"]
    if not _SESSION_ID_RE.match(sid):
        return JSONResponse({"error": "invalid session_id"}, status_code=400)
    try:
        body = await request.json()
    except (ValueError, TypeError):
        body = {}
    body = body if isinstance(body, dict) else {}
    if sid in _isolated:                         # idempotent: the SOAR de-duplicates on `already_isolated`
        status = "already_isolated"
    elif len(_isolated) >= MAX_ISOLATED:
        return JSONResponse({"error": "isolation table full"}, status_code=507)
    else:
        _isolated[sid] = {"isolated_at": _now_iso(), "reason": str(body.get("reason", ""))[:300],
                          "requested_by": str(body.get("requested_by", ""))[:100],
                          "alert_id": str(body.get("alert_id", ""))[:100]}
        status = "isolated"
    info = _isolated[sid]
    _logger.guard_admin(action="isolate", status=status, session_id=sid, reason=info["reason"],
                        requested_by=info["requested_by"], alert_id=info["alert_id"])
    return JSONResponse({"session_id": sid, "status": status, "isolated_at": info["isolated_at"]})


async def _admin_revoke(request):
    if (err := _admin_guard(request)) is not None:
        return err
    sid = request.path_params["session_id"]
    if not _SESSION_ID_RE.match(sid):
        return JSONResponse({"error": "invalid session_id"}, status_code=400)
    status = "revoked" if _isolated.pop(sid, None) is not None else "not_isolated"
    _logger.guard_admin(action="revoke", status=status, session_id=sid)
    return JSONResponse({"session_id": sid, "status": status})


async def _admin_list(request):
    if (err := _admin_guard(request)) is not None:
        return err
    return JSONResponse({"isolated": [{"session_id": k, **v} for k, v in _isolated.items()]})


async def _health(request):
    return JSONResponse({"ok": True, "upstreams": sorted(UPSTREAMS)})


app = Starlette(routes=[
    Route("/health", _health, methods=["GET"]),
    Route("/admin/sessions", _admin_list, methods=["GET"]),
    Route("/admin/sessions/{session_id}/isolate", _admin_isolate, methods=["POST"]),
    Route("/admin/sessions/{session_id}/isolate", _admin_revoke, methods=["DELETE"]),
    Route("/{server}/mcp", _handle, methods=["GET", "POST", "DELETE"]),
])
