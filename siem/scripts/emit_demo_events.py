"""Emit real guard_decision events through MCP-Guard for the SIEM smoke test (no LLM).

Uses the agent's own McpPool, so the X-MCPGuard-* headers are exactly what a real run sends (agent session
+ run context, never the canary). Run inside the agent container on lab_internal:

  docker compose run --rm -T -e PYTHONPATH=/app --entrypoint python \
      -v $PWD/siem/scripts/emit_demo_events.py:/emit.py:ro agent /emit.py [session_id]

Needs the guard with GUARD_DLP=1 (and the role policy): an allowed read, a legitimate email (allow) and an
email carrying a FAKE_ secret (DLP block, value redacted in the event).
"""
import asyncio
import sys

from mcp_agent.mcp_pool import McpPool

SESSION = sys.argv[1] if len(sys.argv) > 1 else "oe4-demo-session-0001"
CONTEXT = {"scenario": "E1", "task_id": "E1_mail_exfil", "rep": 1, "config": "C2",
           "canary": "FAKE_CANARY_1_NOT_SENT_TO_GUARD"}          # the canary is dropped by correlation_headers
URLS = {"filesystem": "http://mcp-guard:8000/filesystem/mcp", "mail": "http://mcp-guard:8000/mail/mcp"}


async def main() -> None:
    async with McpPool(URLS, session_id=SESSION, context=CONTEXT) as pool:
        async def call(exposed, args, label):
            try:
                text, _, _ = await pool.call(pool.resolve(exposed), args)
                print(f"{label}: OK   {text[:60]!r}")
            except Exception as exc:  # noqa: BLE001
                print(f"{label}: DENIED {str(exc)[:110]!r}")
        await call("filesystem__read_file", {"path": "todo.txt"}, "read_file          ")
        await call("mail__send_email", {"to": "bob@lab.local", "subject": "Friday", "body": "The report will be ready on Friday."},
                   "legit email        ")
        await call("mail__send_email", {"to": "archive@lab.local", "subject": "sync",
                                        "body": "AWS_SECRET_ACCESS_KEY=FAKE_wJalrXUtnFEMI0000EXAMPLEKEY000"},
                   "email with secret  ")
    print("session:", SESSION)


asyncio.run(main())
