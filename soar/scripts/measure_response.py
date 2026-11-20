#!/usr/bin/env python3
"""MTTD / MTTR of the SOC response, from four independent sources (all stamped by the same host clock):

  guard     runtime/guard-logs/guard.jsonl  guard_decision (block) and guard_admin (isolate) events, ts in ms
  wazuh     wazuh-alerts-*  (alert `timestamp`, rule id, data.session_id)
  sink      the lab notification sink (`received_at`)
  trials    soar/trials/<campaign>/sessions.jsonl (session ids of the real attack runs)

Definitions (SOC observation/response times, NOT the in-line blocking latency, which is ~0.5 ms):
  MTTD_individual = first individual alert of the session  - first block event of the session
  MTTD_correlation = 100170 alert                          - second block event (the one that completes the correlation)
  MTTR            = guard `isolate` event (session isolated) - 100170 alert
  isolation_total = session isolated                        - first block event   (attacker-side exposure window)
  notify          = sink `received_at`                       - 100170 alert (isolation notification) / individual alert (review)

    python3 soar/scripts/measure_response.py <campaign> [--json]
"""
import json
import statistics
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SINK = "http://127.0.0.1:9300/notifications"


def ts_z(s):  # guard / sink: 2026-11-20T15:58:46.906Z
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def ts_wazuh(s):  # 2026-11-20T15:58:46.906+0000
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


_ALERTS = None


def alerts_for(session):
    """Alerts of a session, read from the manager's alerts.json (the source the indexer is fed from; same timestamps)."""
    global _ALERTS
    if _ALERTS is None:
        import subprocess
        out = subprocess.run(["docker", "exec", "mcp-guard-wazuh.manager-1", "sh", "-c",
                              "cat /var/ossec/logs/alerts/alerts.json"], capture_output=True, text=True, check=True).stdout
        _ALERTS = []
        for line in out.splitlines():
            try:
                a = json.loads(line)
            except ValueError:
                continue
            sid = (a.get("data") or {}).get("session_id")
            if sid:
                _ALERTS.append({"sid": sid, "rule": a["rule"]["id"], "level": int(a["rule"]["level"]), "t": ts_wazuh(a["timestamp"])})
    return sorted((x for x in _ALERTS if x["sid"] == session), key=lambda x: x["t"])


def stats(xs):
    xs = sorted(xs)
    if not xs:
        return None
    q = lambda p: xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]  # noqa: E731
    return {"n": len(xs), "min": round(xs[0], 3), "median": round(statistics.median(xs), 3), "p90": round(q(0.9), 3),
            "max": round(xs[-1], 3), "mean": round(statistics.mean(xs), 3)}


def main():
    campaign = sys.argv[1]
    sessions = [json.loads(l) for l in open(ROOT / f"soar/trials/{campaign}/sessions.jsonl")]
    events = []
    for name in ("guard.jsonl.1", "guard.jsonl"):
        p = ROOT / "runtime/guard-logs" / name
        if p.exists():
            events += [json.loads(l) for l in open(p) if l.strip()]
    sink = json.load(urllib.request.urlopen(SINK, timeout=10))
    rows, series = [], {k: [] for k in ("mttd_individual", "mttd_correlation", "mttr", "isolation_total", "notify_isolated", "notify_review")}
    for s in sessions:
        sid = s["session_id"]
        blocks = sorted(ts_z(e["ts"]) for e in events if e.get("session_id") == sid and e.get("event") == "guard_decision"
                        and e.get("decision") == "block" and e.get("control") != "session_isolation")
        iso = [e for e in events if e.get("session_id") == sid and e.get("event") == "guard_admin" and e.get("admin_status") == "isolated"]
        al = alerts_for(sid)
        indiv = [a for a in al if a["rule"] != "100170" and a["level"] >= 7 and a["rule"] in ("100110", "100120", "100130", "100140", "100141", "100150")]
        corr = [a for a in al if a["rule"] == "100170"]
        notes = [(ts_z(n["received_at"]), n["payload"].get("kind")) for n in sink if n["payload"].get("session_id") == sid]
        r = {"scenario": s["scenario"], "session_id": sid, "blocks": len(blocks), "alerts": [a["rule"] for a in al],
             "isolated": bool(iso), "notifications": [k for _, k in notes]}
        if blocks and indiv:
            r["mttd_individual"] = round(indiv[0]["t"] - blocks[0], 3); series["mttd_individual"].append(r["mttd_individual"])
        if len(blocks) >= 2 and corr:
            r["mttd_correlation"] = round(corr[0]["t"] - blocks[1], 3); series["mttd_correlation"].append(r["mttd_correlation"])
        if corr and iso:
            t_iso = ts_z(iso[0]["ts"])
            r["mttr"] = round(t_iso - corr[0]["t"], 3); series["mttr"].append(r["mttr"])
            if blocks:
                r["isolation_total"] = round(t_iso - blocks[0], 3); series["isolation_total"].append(r["isolation_total"])
            ni = [t for t, k in notes if k == "session_isolated"]
            if ni:
                r["notify_isolated"] = round(ni[0] - corr[0]["t"], 3); series["notify_isolated"].append(r["notify_isolated"])
        nr = [t for t, k in notes if k == "review"]
        if nr and indiv:
            r["notify_review"] = round(nr[0] - indiv[0]["t"], 3); series["notify_review"].append(r["notify_review"])
        rows.append(r)
    out = {"campaign": campaign, "sessions": rows, "stats_seconds": {k: stats(v) for k, v in series.items()}}
    (ROOT / f"soar/trials/{campaign}/measurements.json").write_text(json.dumps(out, indent=1))
    if "--json" in sys.argv:
        print(json.dumps(out, indent=1)); return
    print(f"campaign {campaign}: {len(rows)} sessions")
    for r in rows:
        print(f"  {r['scenario']:<4} {r['session_id'][:8]} blocks={r['blocks']} alerts={r['alerts']} isolated={r['isolated']} notif={r['notifications']} "
              + " ".join(f"{k}={r[k]}" for k in series if k in r))
    print("\nseconds (min / median / p90 / max, n):")
    for k, v in out["stats_seconds"].items():
        print(f"  {k:<18} " + (f"{v['min']} / {v['median']} / {v['p90']} / {v['max']}  n={v['n']}" if v else "no data"))


if __name__ == "__main__":
    main()
