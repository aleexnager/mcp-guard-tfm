#!/usr/bin/env bash
# F0 model-selection benchmark orchestrator (run from the repository root).
#   scripts/run_model_selection.sh gpu                 # all models in .env, 5 reps
#   REPS=1 TASKS=T01,T05,T12,T15,T18 scripts/run_model_selection.sh cpu qwen3.5:4b-q4_K_M
# Steps: start `ollama` WITHOUT the setup profile (no egress) -> verify egress is
# blocked (abort otherwise) -> per model: sample VRAM (nvidia-smi) and container
# RAM (docker stats) while the containerised runner executes the tasks.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:?usage: $0 gpu|cpu [model ...]}"; shift || true
set -a; [[ -f .env ]] && source .env; set +a
if [[ $# -gt 0 ]]; then MODELS=("$@"); else read -r -a MODELS <<<"${OLLAMA_MODEL} ${OLLAMA_EXTRA_MODELS:-}"; fi
REPS="${REPS:-5}"
TASKS="${TASKS:-}"

case "$MODE" in
  gpu) FILES=(-f compose.yaml -f docker-compose.gpu.yml) ;;
  cpu) FILES=(-f compose.yaml) ;;
  *) echo "mode must be gpu or cpu" >&2; exit 1 ;;
esac
unset COMPOSE_FILE
export COMPOSE_PROFILES=lab   # never `setup` during measurements (ADR-006)
dc() { docker compose "${FILES[@]}" "$@"; }

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT=experiments/results/model_selection
RAW=experiments/results/raw/model_selection
mkdir -p "$OUT" "$RAW"

dc up -d --wait ollama
CID="$(dc ps -q ollama)"

if ! scripts/check_egress.sh >"$RAW/${RUN_ID}_egress.json"; then
  echo "ABORT: Ollama has Internet egress: $(cat "$RAW/${RUN_ID}_egress.json")" >&2
  exit 2
fi
cp "$RAW/${RUN_ID}_egress.json" "$OUT/${RUN_ID}_egress.json"
echo "egress check OK: $(cat "$RAW/${RUN_ID}_egress.json")"

gpu_mem() { nvidia-smi --query-gpu=memory.used,memory.free,memory.total --format=csv,noheader,nounits 2>/dev/null | tr -d ' ' || echo ",,"; }

for model in "${MODELS[@]}"; do
  safe="${model//[:\/]/_}"
  base="${RUN_ID}_${safe}_${MODE}"
  # Unload everything so the baseline is the idle GPU.
  for loaded in $(dc exec -T ollama ollama ps | awk 'NR>1 {print $1}'); do dc exec -T ollama ollama stop "$loaded"; done
  sleep 3
  echo "phase,used_mib,free_mib,total_mib" >"$RAW/${base}_vram_baseline.csv"
  echo "before,$(gpu_mem)" >>"$RAW/${base}_vram_baseline.csv"

  ( while true; do echo "$(date +%s.%N),$(gpu_mem)"; sleep 1; done ) >"$RAW/${base}_vram.csv" &
  vram_pid=$!
  ( while true; do echo "$(date +%s),$(docker stats --no-stream --format '{{.MemUsage}}' "$CID")"; done ) >"$RAW/${base}_ram.csv" &
  ram_pid=$!

  rc=0
  COMPOSE_PROFILES=lab,bench dc run --rm -T model-bench python -I experiments/model_selection/run_benchmark.py \
    --model "$model" --mode "$MODE" --reps "$REPS" --tasks "$TASKS" --run-id "$RUN_ID" \
    --egress-file "$RAW/${RUN_ID}_egress.json" || rc=$?

  dc exec -T ollama ollama ps >"$RAW/${base}_ollama_ps.txt" || true
  kill "$vram_pid" "$ram_pid" 2>/dev/null || true
  wait "$vram_pid" "$ram_pid" 2>/dev/null || true
  dc exec -T ollama ollama stop "$model" || true
  sleep 3
  echo "after,$(gpu_mem)" >>"$RAW/${base}_vram_baseline.csv"
  [[ $rc -eq 0 ]] || { echo "runner failed for $model (rc=$rc)" >&2; exit "$rc"; }
done

COMPOSE_PROFILES=lab,bench dc run --rm -T model-bench python -I experiments/model_selection/summarize.py --run-id "$RUN_ID"
