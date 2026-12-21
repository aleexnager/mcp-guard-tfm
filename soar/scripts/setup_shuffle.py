#!/usr/bin/env python3
"""Create/update the MCP-Guard response workflow in Shuffle (idempotent) and register its webhook.

    set -a; . ./.env; set +a; python3 soar/scripts/setup_shuffle.py

Design (two-level response, ADR-024):
  webhook (Wazuh integratord posts the alert JSON; fixed id => stable URL)
    -> route (start node: a Shuffle action; the two branches below leave from it)
    |- rule_id == 100170  (correlation: session under ACTIVE attack)
    |     -> http POST guard /admin/sessions/<session_id>/isolate
    |     -> ONLY IF the guard answers status == "isolated" (first time)  -> http POST notification sink (isolated)
    |        (a repeated 100170 for the same session gets "already_isolated": no second isolation, no second
    |         notification = de-duplication by session_id, keyed in the guard's idempotent answer)
    |- rule_id != 100170  (an individual block: provenance/integrity/dlp/injection/authorization)
          -> http POST notification sink (review)   NO automatic isolation: a single block can be a false positive
Stdlib only. Needs SHUFFLE_DEFAULT_APIKEY and GUARD_ADMIN_TOKEN (scripts/gen_secrets.sh).
"""
import json
import os
import sys
import urllib.error
import urllib.request

SHUFFLE = os.environ.get("SHUFFLE_URL", "http://127.0.0.1:5001")
KEY = os.environ["SHUFFLE_DEFAULT_APIKEY"]
TOKEN = os.environ["GUARD_ADMIN_TOKEN"]
GUARD = os.environ.get("GUARD_URL", "http://mcp-guard:8000")
SINK = os.environ.get("SINK_URL", "http://soc-sink:9300")
NAME = "MCP-Guard response (two-level)"

# Fixed ids -> reproducible webhook URL: http://shuffle-backend:5001/api/v1/hooks/webhook_<WEBHOOK_ID>
WEBHOOK_ID = "5ec0de00-9a4d-4b1e-8c3f-2d7e6f1a0b01"
ID_ISOLATE, ID_NOTIFY_ISOLATED, ID_NOTIFY_REVIEW, ID_ROUTE = (
    "5ec0de01-9a4d-4b1e-8c3f-2d7e6f1a0b01", "5ec0de02-9a4d-4b1e-8c3f-2d7e6f1a0b01", "5ec0de03-9a4d-4b1e-8c3f-2d7e6f1a0b01",
    "5ec0de04-9a4d-4b1e-8c3f-2d7e6f1a0b01")


def api(method, path, body=None):
    req = urllib.request.Request(f"{SHUFFLE}{path}", method=method, headers={
        "Authorization": f"Bearer {KEY}", "Content-Type": "application/json"},
        data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


def param(name, value, **kw):
    return {"name": name, "value": value, "required": kw.pop("required", False), "multiline": kw.pop("multiline", False), **kw}


def http_action(aid, app, label, x, y, url, body, headers=None, start=False):
    return {
        "app_name": "http", "app_version": app["app_version"], "app_id": app["id"], "name": "POST", "label": label,
        "id": aid, "environment": "Shuffle", "isStartNode": start, "position": {"x": x, "y": y},
        "parameters": [param("url", url, required=True), param("body", body, multiline=True),
                       param("headers", headers or "Content-Type: application/json", multiline=True),
                       param("username", ""), param("password", ""), param("verify", "false"),
                       param("timeout", "10")],
        "execution_variable": {"description": "", "id": "", "name": "", "value": ""}, "priority": 0, "errors": [], "is_valid": True,
    }


def cond(source, op, dest, n):
    return {"source": {"id": f"c{n}s", "name": "source", "value": source}, "condition": {"id": f"c{n}c", "name": "condition", "value": op},
            "destination": {"id": f"c{n}d", "name": "destination", "value": dest}}


def route_action(app):
    """Start node: Shuffle needs an ACTION as start node (a trigger cannot be it). It just echoes the rule id."""
    return {"app_name": app["name"], "app_version": app["app_version"], "app_id": app["id"], "name": "repeat_back_to_me",
            "label": "route", "id": ID_ROUTE, "environment": "Shuffle", "isStartNode": True, "position": {"x": 250, "y": 200},
            "parameters": [param("call", "$exec.rule_id", required=True)],
            "execution_variable": {"description": "", "id": "", "name": "", "value": ""}, "priority": 0, "errors": [], "is_valid": True}


def build(app, tools):
    route = route_action(tools)
    isolate = http_action(
        ID_ISOLATE, app, "isolate_session", 400, 100,
        f"{GUARD}/admin/sessions/$exec.all_fields.data.session_id/isolate",
        '{"reason": "SOC auto-response: rule $exec.rule_id (agent session under active attack)", "requested_by": "shuffle", "alert_id": "$exec.id"}',
        headers=f"Authorization: Bearer {TOKEN}\nContent-Type: application/json")
    notify_isolated = http_action(
        ID_NOTIFY_ISOLATED, app, "notify_isolated", 700, 100, f"{SINK}/notify",
        '{"kind": "session_isolated", "session_id": "$exec.all_fields.data.session_id", "rule_id": "$exec.rule_id", '
        '"alert_id": "$exec.id", "alert_timestamp": "$exec.timestamp", "isolation": "$isolate_session.body"}')
    notify_review = http_action(
        ID_NOTIFY_REVIEW, app, "notify_review", 400, 300, f"{SINK}/notify",
        '{"kind": "review", "session_id": "$exec.all_fields.data.session_id", "rule_id": "$exec.rule_id", '
        '"alert_id": "$exec.id", "alert_timestamp": "$exec.timestamp", "control": "$exec.all_fields.data.control", '
        '"note": "individual block: NOT isolated automatically (false-positive risk); review"}')
    trigger = {"app_name": "Webhook", "app_version": "1.0.0", "id": WEBHOOK_ID, "name": "Webhook", "label": "wazuh_alert",
               "trigger_type": "WEBHOOK", "status": "running", "environment": "Shuffle", "isStartNode": False, "is_valid": True,
               "errors": [], "x": 100, "y": 200, "tags": [], "priority": 0,
               "parameters": [param("url", f"{SHUFFLE}/api/v1/hooks/webhook_{WEBHOOK_ID}"), param("tmp", ""), param("auth_headers", "")]}
    branches = [
        {"id": "5ec0de0f-9a4d-4b1e-8c3f-2d7e6f1a0b01", "source_id": WEBHOOK_ID, "destination_id": ID_ROUTE, "label": "alert", "conditions": []},
        {"id": "5ec0de10-9a4d-4b1e-8c3f-2d7e6f1a0b01", "source_id": ID_ROUTE, "destination_id": ID_ISOLATE, "label": "correlation 100170",
         "conditions": [cond("$exec.rule_id", "equals", "100170", 1)]},
        {"id": "5ec0de11-9a4d-4b1e-8c3f-2d7e6f1a0b01", "source_id": ID_ROUTE, "destination_id": ID_NOTIFY_REVIEW, "label": "individual block",
         "conditions": [cond("$exec.rule_id", "does not equal", "100170", 2)]},
        {"id": "5ec0de12-9a4d-4b1e-8c3f-2d7e6f1a0b01", "source_id": ID_ISOLATE, "destination_id": ID_NOTIFY_ISOLATED, "label": "newly isolated only (dedup)",
         "conditions": [cond("$isolate_session.body.status", "equals", "isolated", 3)]},
    ]
    return {"name": NAME, "description": "MCP-Guard layer 4: 100170 -> isolate the agent session (idempotent, de-duplicated) + notify; "
            "individual block alerts -> notify for review only.", "actions": [route, isolate, notify_isolated, notify_review],
            "triggers": [trigger], "branches": branches, "start": ID_ROUTE, "execution_environment": "Shuffle",
            "tags": ["mcp-guard"], "is_valid": True, "configuration": {"exit_on_error": False, "start_from_top": False, "skip_notifications": True}}


def main():
    code, apps = api("GET", "/api/v1/apps")
    if code != 200 or not isinstance(apps, list):
        sys.exit(f"cannot list apps ({code}): is the Shuffle backend up and the API key valid?")
    app = next((a for a in apps if a["name"] == "http"), None)
    if not app:
        sys.exit("the `http` app is not available yet (the backend builds the app images on first start; retry in a minute)")
    tools = next((a for a in apps if a["name"] == "Shuffle Tools"), None)
    if not tools:
        sys.exit("the `Shuffle Tools` app is not available yet")
    wf = build(app, tools)
    code, wfs = api("GET", "/api/v1/workflows")
    existing = next((w for w in (wfs if isinstance(wfs, list) else []) if w.get("name") == NAME), None)
    if existing:
        wid = existing["id"]
        print(f"workflow exists: {wid} (updating)")
    else:
        code, created = api("POST", "/api/v1/workflows", {"name": NAME, "description": wf["description"], "tags": ["mcp-guard"]})
        if code != 200 or "id" not in created:
            sys.exit(f"create workflow failed ({code}): {created}")
        wid = created["id"]
        print(f"workflow created: {wid}")
    wf["id"] = wid
    code, out = api("PUT", f"/api/v1/workflows/{wid}?skip_save=false", wf)
    print(f"save workflow -> HTTP {code} {json.dumps(out)[:200]}")
    code, out = api("POST", "/api/v1/hooks/new", {"type": "webhook", "id": WEBHOOK_ID, "name": "wazuh_alert", "workflow": wid,
                                                    "start": ID_ROUTE, "environment": "Shuffle"})
    print(f"register webhook -> HTTP {code} {json.dumps(out)[:200]}")
    print(f"WEBHOOK URL (for Wazuh): http://shuffle-backend:5001/api/v1/hooks/webhook_{WEBHOOK_ID}")
    print(f"WORKFLOW_ID={wid}")


if __name__ == "__main__":
    main()
