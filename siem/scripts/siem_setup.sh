#!/bin/sh
# One-shot, idempotent SIEM setup (service `siem-setup`, curlimages/curl):
#   1. dashboard index patterns: wazuh-archives-* (guard telemetry) and wazuh-alerts-* (alerts);
#   2. RETENTION (OE4): ISM policies that delete indices after N days, attached to the indices that already
#      exist AND (via ism_template) to every future daily index.
# Env: INDEXER_USERNAME/PASSWORD, ARCHIVES_RETENTION_DAYS (default 7), ALERTS_RETENTION_DAYS (default 30).
set -u
IDX="https://wazuh.indexer:9200"; DASH="https://wazuh.dashboard:5601"
AUTH="${INDEXER_USERNAME:-admin}:${INDEXER_PASSWORD:-SecretPassword}"
ARCH_DAYS="${ARCHIVES_RETENTION_DAYS:-7}"; ALERT_DAYS="${ALERTS_RETENTION_DAYS:-30}"
J='content-type: application/json'

pattern() {  # id title
  code=$(curl -sk -u "$AUTH" -X POST -H 'osd-xsrf: true' -H "$J" "$DASH/api/saved_objects/index-pattern/$1" \
         -d "{\"attributes\":{\"title\":\"$2\",\"timeFieldName\":\"timestamp\"}}" -o /dev/null -w '%{http_code}')
  echo "index-pattern $2 -> HTTP $code (200 created, 409 already exists)"
}

policy() {  # name index_pattern days
  body="{\"policy\":{\"description\":\"MCP-Guard lab retention: delete $2 after $3 days\",\"default_state\":\"hot\",
    \"states\":[{\"name\":\"hot\",\"actions\":[],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"$3d\"}}]},
                {\"name\":\"delete\",\"actions\":[{\"delete\":{}}],\"transitions\":[]}],
    \"ism_template\":[{\"index_patterns\":[\"$2\"],\"priority\":100}]}}"
  cur=$(curl -sk -u "$AUTH" "$IDX/_plugins/_ism/policies/$1")
  seq=$(echo "$cur" | grep -o '"_seq_no":[0-9]*' | head -1 | cut -d: -f2)
  pt=$(echo "$cur" | grep -o '"_primary_term":[0-9]*' | head -1 | cut -d: -f2)
  if [ -n "$seq" ]; then q="?if_seq_no=$seq&if_primary_term=$pt"; else q=""; fi
  code=$(curl -sk -u "$AUTH" -X PUT -H "$J" "$IDX/_plugins/_ism/policies/$1$q" -d "$body" -o /dev/null -w '%{http_code}')
  echo "ISM policy $1 ($2, $3 d) -> HTTP $code"
  # attach to the indices that already exist (failures = already managed, fine)
  curl -sk -u "$AUTH" -X POST -H "$J" "$IDX/_plugins/_ism/add/$2" -d "{\"policy_id\":\"$1\"}" | head -c 160; echo
}

until curl -sk -u "$AUTH" -o /dev/null "$IDX/_cluster/health"; do sleep 3; done
pattern wazuh-archives-star 'wazuh-archives-*'
pattern 'wazuh-alerts-star' 'wazuh-alerts-*'
policy mcpguard-retention-archives 'wazuh-archives-*' "$ARCH_DAYS"
policy mcpguard-retention-alerts   'wazuh-alerts-*'   "$ALERT_DAYS"
