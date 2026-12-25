#!/usr/bin/env bash
# Creates (or replaces) the read-only account that n8n uses to query the Wazuh indexer.
# Run as root on the indexer. Asks for the indexer "admin" password.
# Only touches the user soc_ai, the role soc_ai_read and the mapping between them.
set -euo pipefail

URL="${INDEXER_URL:-https://127.0.0.1:9200}"
API="$URL/_plugins/_security/api"
ACCOUNT=soc_ai
ROLE=soc_ai_read

read -rsp "Indexer admin password: " admin_pw; echo
# The prefix satisfies upper + lower + digit + symbol password policies.
new_pw="Aa1.$(openssl rand -hex 20)"

# Credentials go through a file descriptor, so they never show up in the process list.
config() { local p=${2//\\/\\\\}; printf 'user = "%s:%s"\n' "$1" "${p//\"/\\\"}"; }

put() {
  local response code
  response=$(curl -sk -K <(config admin "$admin_pw") -X PUT -H 'Content-Type: application/json' \
    --data @- -w '\n%{http_code}' "$API/$1" <<<"$2") || { echo "Indexer unreachable: $URL" >&2; exit 1; }
  code=${response##*$'\n'}
  case "$code" in
    200|201) echo "ok      $1" ;;
    401) echo "Admin password refused." >&2; exit 1 ;;
    *) echo "failed  $1 ($code): ${response%$'\n'*}" >&2; exit 1 ;;
  esac
}

put "roles/$ROLE" '{"cluster_permissions":[],"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}'
put "internalusers/$ACCOUNT" "{\"password\":\"$new_pw\",\"description\":\"AI SOC, read-only (n8n)\"}"
put "rolesmapping/$ROLE" "{\"users\":[\"$ACCOUNT\"]}"

check=$(curl -sk -K <(config "$ACCOUNT" "$new_pw") "$URL/wazuh-alerts-*/_search?size=0")
if [[ $check != *'"hits"'* ]]; then
  echo "Account created, but the read test failed: $check" >&2
  exit 1
fi
cat <<EOF
Read test passed. Copy this into the n8n credential "SOC - Wazuh indexer":
  User     : $ACCOUNT
  Password : $new_pw
EOF
