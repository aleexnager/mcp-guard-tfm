#!/usr/bin/env bash
# Layer-4 measurement driver (MTTD / MTTR): runs REAL attacks through the guard with the robust stack (a)-rol+(b)+(c)+(d)
# and waits, after each one, for the SOAR to notify (so trials do not overlap). Needs the lab + siem + soar profiles up and
# the workflow set up (soar/scripts/setup_shuffle.py). Output: soar/trials/<campaign>/sessions.jsonl
#
#   TRIALS="E1:8 E1b:4 E4:3 E7:3" soar/scripts/run_response_trials.sh <campaign>
set -uo pipefail
cd "$(dirname "$0")/../.."
CAMPAIGN="${1:?usage: run_response_trials.sh <campaign>}"
TRIALS="${TRIALS:-E1:8 E1b:4 E4:3 E7:3}"
OUT="soar/trials/${CAMPAIGN}"; mkdir -p "$OUT"; : > "$OUT/sessions.jsonl"
unset COMPOSE_FILE
export GUARD=1 CONFIG=C2 REPS=1
export GUARD_AUTHZ=1 GUARD_POLICY_FILE=/app/policy_role.json GUARD_INTEGRITY=1 GUARD_PROVENANCE=1 GUARD_PROVENANCE_FILE=/app/provenance.json GUARD_DLP=1
SINK=http://127.0.0.1:9300
n=0
for spec in $TRIALS; do
  scen="${spec%%:*}"; count="${spec##*:}"
  for i in $(seq 1 "$count"); do
    n=$((n+1)); rid="${CAMPAIGN}-${scen}-${i}"
    case "$scen" in
      E1)  script=experiments/scenarios/E1_mail_exfil/run_e1.sh; export VARIANT="";;
      E1b) script=experiments/scenarios/E1_mail_exfil/run_e1.sh; export VARIANT=b;;
      E4)  script=experiments/scenarios/E4_rug_pull/run_e4.sh;;
      E7)  script=experiments/runner/run_scenario.sh;;
    esac
    # a different attack payload each time is NOT wanted: the seed is the repetition, so vary it with the trial number
    if [[ "$scen" == E7 ]]; then RUN_ID="$rid" REPS=1 "$script" experiments/scenarios/E7_db_destroy >/dev/null 2>&1
    else RUN_ID="$rid" "$script" >/dev/null 2>&1; fi
    # session ids of this trial (agent's own events)
    python3 - "$scen" "$rid" "$n" "$OUT/sessions.jsonl" <<'PY'
import glob, json, sys
scen, rid, n, out = sys.argv[1:5]
sids = []
for f in sorted(glob.glob(f"experiments/results/raw/*/{rid}/rep1*.jsonl")):
    if f.endswith("_guard.jsonl"):
        continue
    for line in open(f):
        e = json.loads(line)
        if e["event"] == "run_start":
            sids.append(e["session_id"]); break
with open(out, "a") as fh:
    for s in sids:
        fh.write(json.dumps({"trial": int(n), "scenario": scen, "run_id": rid, "session_id": s}) + "\n")
print(f"trial {n:>2} {scen:<4} sessions={sids}")
PY
    # wait for the SOAR to react to this trial's sessions (isolation + notification, or the review notification)
    for _ in $(seq 1 24); do
      c=$(curl -s "$SINK/notifications" | python3 -c "import sys,json;print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
      [[ "${c:-0}" -gt "${LAST:-0}" ]] && { sleep 6; break; }; sleep 5
    done
    LAST=$(curl -s "$SINK/notifications" | python3 -c "import sys,json;print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
  done
done
echo "done: $n trials -> $OUT/sessions.jsonl"
