# Configuration reference

## Triage: *Configuration* node

| Key | Default | Meaning |
|---|---|---|
| `min_level` | `10` | Minimum Wazuh level. Keep it equal to `<level>` in `ossec.conf` |
| `dedup_minutes` | `15` | Same rule, agent and source IP within this window: ignored |
| `cve_dedup_hours` | `24` | Same for CVE, agent and package |
| `cve_min_cvss` | `7.0` | CVEs below this score are ignored |
| `context_hours` | `24` | Wazuh history given to the model |
| `claude_url` | Anthropic API | Or the relay: `http://192.168.1.21:8787/v1/messages` |
| `model` | `claude-opus-5-6` | With the relay, also list it in `RELAY_MODELS` |
| `effort` | `medium` | `low` to `max`. Higher is slower and uses more tokens |
| `max_ai_calls_per_hour` | `10` | Beyond this, reports go out without analysis |
| `network_context` | example | What the model knows about your network. Mention your scanners |
| `actions` | see below | `auto`, `approval` or `off` for each action |
| `dry_run` | `true` | Simulates `auto` actions |
| `block_threshold` | `70` | Threat score that blocks a public IP on its own |
| `ai_block_min_score` | `40` | Threat score required when the AI proposes the block |
| `quarantine_min_confidence` | `80` | AI confidence required for `quarantine_host` and `disable_user` |
| `approval_timeout_hours` | `24` | Pending actions are then dropped |
| `whitelist` | `[]` | Public IPs or IPv4 ranges that are never blocked |
| `wazuh_indexer_url`, `wazuh_index` | example | Indexer |
| `mail_from`, `mail_to` | example | Email |

### Threat score

It only concerns public source IPs. AbuseIPDB gives up to 50 points (half its confidence score). VirusTotal gives up to 50 (10 per engine that says malicious, 5 per suspicious). From 70 the level is critical, from 40 high, from 15 moderate.

## Actions: *Validate action* node

| Key | Default | Meaning |
|---|---|---|
| `opnsense_url`, `wazuh_api_url`, `adguard_url` | example | Where to act |
| `blocklist_alias`, `quarantine_alias` | `soar_blocklist`, `soar_quarantine` | OPNsense aliases |
| `block_ttl_hours` | `168` | Blocks expire after 7 days |
| `max_actions_per_hour` | `10` | All actions together |
| `quarantine_cidrs` | example | Where quarantine is possible |
| `protected_cidrs`, `protected_hosts` | none, infrastructure | Never quarantined, never blocked on a host |
| `protected_users` | `root` | Never locked |
| `protected_domains` | Vendors and services | Never blocked, subdomains included |

## Changing the workflows

Edit the files in `workflows/src`, run `python3 scripts/build_workflows.py`, and import the result. A Code node can use the shared code in `workflows/src/lib`:

```js
// @include ip.js
```

If you edit in the n8n interface instead, copy your change back to `src`. The next build overwrites the JSON.

Importing a workflow again as a new one starts with an empty registry: IPs that are already blocked will no longer expire. Empty `soar_blocklist` first.
