#!/usr/bin/env bash
# Run a Playwright script inside the pinned capture image (scripts/capturas/Dockerfile), --network host so it reaches the
# lab UIs on 127.0.0.1. Credentials are read from .env AT RUN TIME and handed to the container only as environment
# variables (never printed, never written to disk; Playwright traces/videos/HAR are not enabled).
#   scripts/capturas/pw.sh scripts/capturas/web_captures.py [args...]
set -euo pipefail
cd "$(dirname "$0")/../.."
set -a; . ./.env; set +a
export CAP_DASH_USER="${INDEXER_USERNAME:-admin}" CAP_DASH_PASS="${INDEXER_PASSWORD:-SecretPassword}"
export CAP_SHUF_USER="${SHUFFLE_DEFAULT_USERNAME:-admin}" CAP_SHUF_PASS="${SHUFFLE_DEFAULT_PASSWORD:?}"
export CAP_LEAK_TOKENS="${GUARD_ADMIN_TOKEN:-}|${SHUFFLE_DEFAULT_APIKEY:-}|${SHUFFLE_DEFAULT_PASSWORD:-}"  # only for the in-script leak assertion (never printed)
docker image inspect mcp-guard/capturas:0.1.0 >/dev/null 2>&1 || docker build -q -t mcp-guard/capturas:0.1.0 scripts/capturas >/dev/null
EXTRA=()
[[ -n "${CAP_DEBUG_DIR:-}" ]] && EXTRA=(-v "$CAP_DEBUG_DIR":/dbg -e CAP_DEBUG_DIR=/dbg)
SCRIPT="$1"; shift
exec docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e CAP_DASH_USER -e CAP_DASH_PASS -e CAP_SHUF_USER -e CAP_SHUF_PASS -e CAP_LEAK_TOKENS \
  -v "$PWD":/w -w /w "${EXTRA[@]}" mcp-guard/capturas:0.1.0 python "$SCRIPT" "$@"
