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

Routing: the agent points each server at http://mcp-guard:8000/<name>/mcp and the
guard forwards to GUARD_UPSTREAMS[<name>]/mcp.
"""

from __future__ import annotations

import json
import os
import sys
import time

import httpx
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from logutil import EventLogger
from policy import CONTROL_ID as AUTHZ_CONTROL
from policy import AuthorizationPolicy

POLICY_DENIED = -32001  # JSON-RPC implementation-defined server error range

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
_logger = EventLogger(sys.stdout, source="guard", run={"config": "C2"}, llm={})
_client = httpx.AsyncClient(timeout=None)


def _filter_headers(headers) -> list[tuple[str, str]]:
    return [(k, v) for k, v in headers.items() if k.lower() not in HOP]


def _denial(msg_id, reason: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": POLICY_DENIED, "message": f"MCP-Guard policy denied: {reason}",
                      "data": {"control": AUTHZ_CONTROL}}}


def _inspect(server: str, body: bytes) -> JSONResponse | None:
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
        started = time.perf_counter()
        if method == "tools/call" and _authz is not None:
            verdict = _authz.evaluate(server, tool)
            elapsed = round((time.perf_counter() - started) * 1000, 3)
            _logger.guard_decision(
                decision=verdict.decision, reason=verdict.reason, server=server, tool=tool,
                rule_id=verdict.rule_id, control=AUTHZ_CONTROL, duration_ms=elapsed, detail=detail)
            if verdict.decision == "block" and denied is None:
                denied = _denial(msg.get("id"), verdict.reason)
        else:
            elapsed = round((time.perf_counter() - started) * 1000, 3)
            _logger.guard_decision(
                decision="allow", reason="passthrough", server=server, tool=tool,
                duration_ms=elapsed, detail=detail)
    if denied is None:
        return None
    if is_batch:
        errors = [_denial(m.get("id"), denied["error"]["message"]) for m in messages
                  if isinstance(m, dict) and "id" in m and "method" in m]
        return JSONResponse(errors)
    return JSONResponse(denied)


async def _handle(request):
    server = request.path_params["server"]
    base = UPSTREAMS.get(server)
    if base is None:
        return JSONResponse({"error": f"unknown server {server!r}"}, status_code=404)
    url = f"{base}/mcp"
    body = await request.body()
    if request.method == "POST" and body:
        blocked = _inspect(server, body)
        if blocked is not None:
            return blocked

    upstream_req = _client.build_request(
        request.method, url,
        headers=_filter_headers(request.headers),
        content=body if body else None,
        params=request.query_params,
    )
    upstream = await _client.send(upstream_req, stream=True)
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=dict(_filter_headers(upstream.headers)),
        media_type=upstream.headers.get("content-type"),
        background=BackgroundTask(upstream.aclose),
    )


async def _health(request):
    return JSONResponse({"ok": True, "upstreams": sorted(UPSTREAMS)})


app = Starlette(routes=[
    Route("/health", _health, methods=["GET"]),
    Route("/{server}/mcp", _handle, methods=["GET", "POST", "DELETE"]),
])
