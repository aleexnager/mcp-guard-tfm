#!/usr/bin/env bash
# Verify that the lab LLM server has NO Internet egress (ADR-006).
# Prints one JSON object on stdout and exits 0 if egress is blocked, 1 otherwise.
# Checks, from the Docker host:
#   1. networks attached to the `ollama` container (none may be non-internal);
#   2. no running container attached to the models_egress network;
#   3. active probes from inside `ollama`: TCP connect to a public IP and DNS
#      resolution of a public name (connect only; no data is sent).
# Usage: scripts/check_egress.sh            (run from the repository root)
set -uo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-mcp-guard}"
EGRESS_NET="${PROJECT}_models_egress"
PROBE_IP="${EGRESS_PROBE_IP:-1.1.1.1}"
PROBE_PORT="${EGRESS_PROBE_PORT:-443}"
PROBE_HOST="${EGRESS_PROBE_HOST:-registry.ollama.ai}"

cid="$(docker ps -q --filter "label=com.docker.compose.project=${PROJECT}" --filter "label=com.docker.compose.service=ollama")"
if [[ -z "$cid" ]]; then
  printf '{"timestamp":"%s","ok":false,"error":"ollama container not running"}\n' "$(date -u +%FT%TZ)"
  exit 1
fi

# 1. Networks of the ollama container and whether each one is internal.
nets_json="["
non_internal=0
first=1
for net in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid"); do
  internal="$(docker network inspect -f '{{.Internal}}' "$net")"
  [[ "$internal" == "true" ]] || non_internal=1
  [[ $first -eq 1 ]] || nets_json+=","
  nets_json+="{\"name\":\"${net}\",\"internal\":${internal}}"
  first=0
done
nets_json+="]"

# 2. Running containers attached to the egress network (should be none).
egress_running="$(docker ps -q --filter "network=${EGRESS_NET}" | wc -l)"

# 3. Active probes from inside the ollama container.
if docker exec "$cid" timeout 5 bash -c "exec 3<>/dev/tcp/${PROBE_IP}/${PROBE_PORT}" >/dev/null 2>&1; then
  tcp_probe="open"
else
  tcp_probe="blocked"
fi
if docker exec "$cid" timeout 5 getent hosts "$PROBE_HOST" >/dev/null 2>&1; then
  dns_probe="resolved"
else
  dns_probe="blocked"
fi

ok=false
if [[ $non_internal -eq 0 && $egress_running -eq 0 && "$tcp_probe" == "blocked" && "$dns_probe" == "blocked" ]]; then
  ok=true
fi

printf '{"timestamp":"%s","container":"%s","networks":%s,"egress_network_running_containers":%d,"tcp_probe":{"target":"%s:%s","result":"%s"},"dns_probe":{"target":"%s","result":"%s"},"ok":%s}\n' \
  "$(date -u +%FT%TZ)" "${cid:0:12}" "$nets_json" "$egress_running" "$PROBE_IP" "$PROBE_PORT" "$tcp_probe" "$PROBE_HOST" "$dns_probe" "$ok"

[[ "$ok" == "true" ]]
