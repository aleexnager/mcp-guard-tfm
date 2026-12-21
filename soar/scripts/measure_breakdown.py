#!/usr/bin/env python3
"""MTTR breakdown per stage, with millisecond marks, for the isolation runs of a response-trial campaign.

    python3 soar/scripts/measure_breakdown.py <campaign> [--json]

Marks (one host clock; every one of them has at least millisecond resolution):
  t_alert    Wazuh alert 100170 `timestamp`            (manager alerts.json)
  t_arrival  Shuffle backend log line "Execution: should execute onprem" of the execution  (`docker logs -t`)
  t_worker   Orborus creates and starts the worker container  (`docker inspect` Created / StartedAt)
  t_call0    the `http` app container logs "Running function 'POST'" for the isolate action (start of the call to /admin/sessions)
  t_call1    same container, "Starting to send result" (end of the call; the response has been received)
  t_guard    guard_admin `isolate` event of the session  (runtime/guard-logs/guard.jsonl)
Stages: alert->arrival, arrival->worker, worker->call start, call (start->end), alert->guard (= MTTR).

Only timestamps are read: the app container logs contain the request headers (Authorization), so no line is ever printed or stored.
Shuffle's own execution record keeps 1-second resolution only, which is why these Docker marks are used.
"""
import json
import re
import statistics
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = "e3d6efd3-676a-40c7-8ed0-a43da101ccf8"
ISOLATE_ACTION = "5ec0de01-9a4d-4b1e-8c3f-2d7e6f1a0b01"
BACKEND = "mcp-guard-shuffle-backend-1"
MANAGER = "mcp-guard-wazuh.manager-1"


def ts_docker(s: str) -> float:  # 2026-12-21T14:06:29.694145916Z
    s = s.strip()
    head, frac = s[:-1].split(".")
    return datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + float("0." + frac)


def ts_z(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def ts_wazuh(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def sh(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout + r.stderr   # container logs go to stderr for several of these programs


def env_key() -> str:
    for line in open(ROOT / ".env"):
        if line.startswith("SHUFFLE_DEFAULT_APIKEY="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("SHUFFLE_DEFAULT_APIKEY missing")


def executions() -> dict[str, str]:
    """session_id of the alert -> execution_id, for executions started by rule 100170."""
    req = urllib.request.Request(f"http://127.0.0.1:5001/api/v1/workflows/{WORKFLOW}/executions", headers={"Authorization": "Bearer " + env_key()})
    out = {}
    for e in json.load(urllib.request.urlopen(req, timeout=60)):
        arg = e.get("execution_argument") or ""
        m = re.search(r'"rule_id":\s*"(\d+)"', arg)
        s = re.search(r'"session_id":\s*"([0-9a-f]{32})"', arg)
        if m and s and m.group(1) == "100170":
            out.setdefault(s.group(1), e["execution_id"])
    return out


def stats(xs: list[float]):
    if not xs:
        return None
    xs = sorted(xs)
    q = lambda p: xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]  # noqa: E731
    return {"n": len(xs), "min": round(xs[0], 3), "median": round(statistics.median(xs), 3), "p90": round(q(0.9), 3), "max": round(xs[-1], 3)}


def main() -> None:
    campaign = sys.argv[1]
    sessions = [json.loads(l) for l in open(ROOT / f"soar/trials/{campaign}/sessions.jsonl")]
    execs = executions()
    guard = {}
    for line in open(ROOT / "runtime/guard-logs/guard.jsonl"):
        e = json.loads(line)
        if e.get("event") == "guard_admin" and e.get("admin_status") == "isolated":
            guard.setdefault(e["session_id"], ts_z(e["ts"]))
    alerts = {}
    for line in subprocess.run(["docker", "exec", MANAGER, "cat", "/var/ossec/logs/alerts/alerts.json"], capture_output=True, text=True).stdout.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        sid = (a.get("data") or {}).get("session_id")
        if sid and a["rule"]["id"] == "100170":
            alerts.setdefault(sid, ts_wazuh(a["timestamp"]))
    backend = {}
    for line in sh(["docker", "logs", "-t", BACKEND]).splitlines():
        m = re.match(r"(\S+) .*\[INFO\]\[([0-9a-f-]{36})\] Execution: should execute onprem", line)
        if m:
            backend.setdefault(m.group(2), ts_docker(m.group(1)))

    rows, series = [], {k: [] for k in ("alert_to_arrival", "arrival_to_worker", "worker_to_call", "call", "alert_to_guard_MTTR")}
    for s in sessions:
        sid = s["session_id"]
        ex = execs.get(sid)
        if not (ex and sid in guard and sid in alerts):
            continue
        t_alert, t_guard, t_arr = alerts[sid], guard[sid], backend.get(ex)
        wk = sh(["docker", "inspect", f"worker-{ex}", "--format", "{{.State.StartedAt}}"]).strip()
        t_worker = ts_docker(wk) if wk and not wk.startswith("0001") else None
        t_c0 = t_c1 = None
        out = sh(["docker", "logs", "-t", f"http_1-4-0_{ISOLATE_ACTION}_{ex}"])
        for line in out.splitlines():
            if t_c0 is None and "Running function 'POST'" in line:
                t_c0 = ts_docker(line.split(" ", 1)[0])
            if t_c1 is None and "Starting to send result" in line:
                t_c1 = ts_docker(line.split(" ", 1)[0])
        del out
        if None in (t_arr, t_worker, t_c0, t_c1):
            rows.append({"scenario": s["scenario"], "session_id": sid, "incomplete": True})
            continue
        r = {"scenario": s["scenario"], "session_id": sid, "alert_to_arrival": t_arr - t_alert, "arrival_to_worker": t_worker - t_arr,
             "worker_to_call": t_c0 - t_worker, "call": t_c1 - t_c0, "alert_to_guard_MTTR": t_guard - t_alert,
             "guard_event_inside_call": t_c0 <= t_guard <= t_c1 + 0.05}
        for k in series:
            r[k] = round(r[k], 3)
            series[k].append(r[k])
        rows.append(r)
    out = {"campaign": campaign, "n_isolations": len([r for r in rows if "call" in r]), "incomplete": len([r for r in rows if r.get("incomplete")]),
           "stats_seconds": {k: stats(v) for k, v in series.items()}, "sessions": rows}
    (ROOT / f"soar/trials/{campaign}/breakdown.json").write_text(json.dumps(out, indent=1))
    if "--json" in sys.argv:
        print(json.dumps(out, indent=1))
        return
    print(f"campaign {campaign}: {out['n_isolations']} isolations with all marks ({out['incomplete']} incomplete)")
    for r in rows:
        if "call" in r:
            print("  " + r["scenario"].ljust(4) + r["session_id"][:8] + " " + " ".join(f"{k}={r[k]}" for k in series) + f" guard_in_call={r['guard_event_inside_call']}")
    print("\nseconds (min / median / p90 / max, n):")
    for k, v in out["stats_seconds"].items():
        print(f"  {k:<22}" + (f"{v['min']} / {v['median']} / {v['p90']} / {v['max']}  n={v['n']}" if v else "no data"))


if __name__ == "__main__":
    main()
