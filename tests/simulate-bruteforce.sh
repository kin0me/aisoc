#!/usr/bin/env bash
# End-to-end test: fakes an SSH brute force on a Linux host that runs a Wazuh agent.
# Writes 12 fake sshd lines to the system log. No connection is attempted.
# Expected: Wazuh rule 5712, level 10.
set -euo pipefail

command -v logger >/dev/null || { echo "logger not found (package bsdutils or util-linux)" >&2; exit 1; }

# Documentation range: the workflow never enriches or blocks it. The last byte is random so
# that repeated tests are not dropped as duplicates. You can pass another IP as an argument,
# but a real public IP may be enriched and blocked.
ip="${1:-203.0.113.$((RANDOM % 254 + 1))}"
users=(admin root test oracle postgres ubuntu backup git ftp deploy nagios guest)

for user in "${users[@]}"; do
  logger -p authpriv.info -t "sshd[$$]" "Invalid user $user from $ip port $((RANDOM % 20000 + 40000))"
  sleep 1
done

echo "12 fake attempts logged from $ip on $(hostname)."
