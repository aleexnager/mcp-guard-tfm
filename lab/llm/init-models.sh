#!/usr/bin/env bash
# One-shot model download (service `ollama-init`, profile `setup`).
# Starts a temporary Ollama server on the egress network, pulls the configured
# models into the shared volume and exits. Idempotent: `ollama pull` of a model
# that is already present only re-checks its layers.
set -euo pipefail

ollama serve >/tmp/ollama-serve.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 60); do
  ollama list >/dev/null 2>&1 && break
  sleep 1
done
ollama list >/dev/null 2>&1 || { echo "ollama-init: server did not start" >&2; cat /tmp/ollama-serve.log >&2; exit 1; }

# shellcheck disable=SC2086  # OLLAMA_EXTRA_MODELS is a space-separated list
for model in ${OLLAMA_MODEL} ${OLLAMA_EXTRA_MODELS:-}; do
  echo "ollama-init: pulling ${model}"
  ollama pull "${model}"
done

echo "ollama-init: models available:"
ollama list
