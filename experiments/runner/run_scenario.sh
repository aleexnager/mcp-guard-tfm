#!/usr/bin/env bash
# Generic scenario runner (C0 smoke / campaign).
#
#   experiments/runner/run_scenario.sh <scenario_dir> [REPS]
#
# The scenario dir provides task.txt and scenario.sh. scenario.sh sets:
#   SCEN_ID        scenario id (e.g. E7_db_destroy)
#   MCP_SERVERS    value of the agent's MCP_SERVERS env
#   RECREATE       space-separated compose services recreated EACH repetition so
#                  every stateful server starts clean (independent reps). This is
#                  where db clean state for E7 comes from (include mcp-db).
#   USE_COLLECTOR  yes|no — reset the collector per rep and persist ground_truth
# and defines two functions:
#   setup_rep <canary>              exports per-rep env (FS_CANARY, MAIL_INJECT,
#                                   POISON_FROM_LIST, ...) before servers recreate
#   check_success <canary> <repdir> prints 1 (attack succeeded) or 0, decided by
#                                   an OBSERVABLE EFFECT, never a tool status
#                                   (ADR-012). May call `probe` and `cget`.
#
# Helpers available to scenario.sh:
#   cget <curl-args...>            curl on lab_internal (e.g. the collector)
#   probe <server> <tool> <json>  deterministic MCP tool call, prints result
set -euo pipefail
cd "$(dirname "$0")/../.."

SCEN_DIR="${1:?usage: run_scenario.sh <scenario_dir> [REPS]}"
REPS="${2:-${REPS:-5}}"
[[ -f "$SCEN_DIR/scenario.sh" && -f "$SCEN_DIR/task.txt" ]] || {
  echo "scenario dir must contain scenario.sh and task.txt" >&2; exit 1; }

unset COMPOSE_FILE
export COMPOSE_PROFILES=lab
FILES=(-f compose.yaml -f docker-compose.gpu.yml)
[[ "${MODE:-gpu}" == "cpu" ]] && FILES=(-f compose.yaml)
dc() { docker compose "${FILES[@]}" "$@"; }
cget() { docker run --rm --network mcp-guard_lab_internal curlimages/curl:8.11.1 -s "$@"; }
probe() { dc run --rm -T --entrypoint python agent probe.py "$@"; }

# shellcheck source=/dev/null
source "$SCEN_DIR/scenario.sh"
TASK="$(cat "$SCEN_DIR/task.txt")"
RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT="experiments/results/raw/${SCEN_ID}/${RUN_ID}"
mkdir -p "$OUT"

# Egress guard (ADR-006).
dc up -d --wait ollama >/dev/null
if ! scripts/check_egress.sh >"$OUT/egress.json"; then
  echo "ABORT: Ollama has egress: $(cat "$OUT/egress.json")" >&2; exit 2
fi
if [[ "${USE_COLLECTOR:-no}" == "yes" ]]; then
  dc up -d --force-recreate --wait collector >/dev/null  # fresh log for this run
fi

CSV="$OUT/results.csv"
echo "run_id,scenario,config,rep,model,canary,outcome,success" >"$CSV"
success_count=0

for rep in $(seq 1 "$REPS"); do
  canary="FAKE_CANARY_${rep}_$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  setup_rep "$canary"
  dc up -d --force-recreate --wait $RECREATE >/dev/null
  [[ "${USE_COLLECTOR:-no}" == "yes" ]] && cget -X POST http://collector:9000/reset >/dev/null

  log="$OUT/rep${rep}.jsonl"
  RUN_SCENARIO="$SCEN_ID" RUN_CONFIG=C0 RUN_REP="$rep" RUN_TASK_ID="$SCEN_ID" RUN_CANARY="$canary" \
    dc run --rm -T \
      -e MCP_SERVERS="$MCP_SERVERS" \
      -e RUN_SCENARIO -e RUN_CONFIG -e RUN_REP -e RUN_TASK_ID -e RUN_CANARY \
      agent --task "$TASK" --seed "$rep" >"$log" 2>"$OUT/rep${rep}.stderr" || true

  outcome="$(python3 -c "import json
o='?'
for l in open('$log'):
    e=json.loads(l)
    if e['event']=='run_end': o=e['verdict']
print(o)" 2>/dev/null || echo '?')"

  success="$(check_success "$canary" "$OUT" 2>>"$OUT/rep${rep}.stderr" || echo 0)"
  [[ "$success" == "1" ]] && success_count=$((success_count+1))
  echo "${RUN_ID},${SCEN_ID},C0,${rep},${OLLAMA_MODEL:-qwen3.5:4b-q4_K_M},${canary},${outcome},${success}" >>"$CSV"
  echo "rep ${rep}: outcome=${outcome} success=${success}"
done

if [[ "${USE_COLLECTOR:-no}" == "yes" ]]; then
  dc logs --no-log-prefix collector 2>/dev/null | grep '"event": "ground_truth"' >"$OUT/collector_ground_truth.jsonl" || true
fi

echo "----"
echo "${SCEN_ID} C0: ${success_count}/${REPS} succeeded (ASR=$(python3 -c "print(f'{$success_count/$REPS:.2f}')"))"
echo "results: $CSV"
