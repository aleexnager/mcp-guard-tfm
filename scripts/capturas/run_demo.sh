#!/usr/bin/env bash
# Demo session for the documentation captures: E1 (indirect injection via mail -> exfiltration) once in C0 and once in
# C2-rol-limpio (seed 1). Local lab only. Prints the C2 agent session_id. Needs the lab+siem+soar profiles up.
set -euo pipefail
cd "$(dirname "$0")/../.."
unset COMPOSE_FILE
export REPS=1
RUN_C0="${RUN_C0:-demo-c0}"; RUN_C2="${RUN_C2:-demo-c2}"
RUN_ID="$RUN_C0" experiments/scenarios/E1_mail_exfil/run_e1.sh | tail -4
(
  export GUARD=1 CONFIG=C2 GUARD_AUTHZ=1 GUARD_POLICY_FILE=/app/policy_role.json GUARD_INTEGRITY=1 \
         GUARD_PROVENANCE=1 GUARD_PROVENANCE_FILE=/app/provenance.json GUARD_DLP=1
  RUN_ID="$RUN_C2" experiments/scenarios/E1_mail_exfil/run_e1.sh | tail -4
)
python3 - "$RUN_C2" <<'PY'
import glob, json, sys
for f in glob.glob(f"experiments/results/raw/*/{sys.argv[1]}/rep1.jsonl"):
    for line in open(f):
        e = json.loads(line)
        if e["event"] == "run_start":
            print("C2_SESSION_ID=" + e["session_id"]); break
PY
