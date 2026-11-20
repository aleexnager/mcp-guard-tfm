#!/usr/bin/env bash
# Generate the local secrets the SOAR layer needs and append them to .env (git-ignored) if missing. Idempotent:
# never overwrites a value that is already set. Run once after `cp .env.example .env`.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || cp .env.example .env
setvar() {  # name generator
  local name="$1" gen="$2"
  if grep -Eq "^${name}=.+" .env; then echo "keep   ${name}"; return; fi
  sed -i "/^${name}=\$/d" .env
  printf '%s=%s\n' "$name" "$(eval "$gen")" >> .env
  echo "set    ${name}"
}
setvar GUARD_ADMIN_TOKEN            'openssl rand -hex 24'
setvar SHUFFLE_DEFAULT_APIKEY       'python3 -c "import uuid;print(uuid.uuid4())"'
setvar SHUFFLE_DEFAULT_PASSWORD     'openssl rand -hex 12'
setvar SHUFFLE_ENCRYPTION_MODIFIER  'openssl rand -hex 24'
