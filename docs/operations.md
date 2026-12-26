# Operations

## Emergency stop

In *AI SOC - Triage*, set every entry of `actions` to `off` and publish. To stop everything at once, unpublish the workflow: Wazuh keeps its alerts either way.

Turning `dry_run` on is not enough, since approved actions still run.

## See what is blocked

```bash
curl -sk -u "$OPN_KEY:$OPN_SECRET" https://192.168.1.1:8443/api/firewall/alias_util/list/soar_blocklist
curl -sk -u "$OPN_KEY:$OPN_SECRET" https://192.168.1.1:8443/api/firewall/alias_util/list/soar_quarantine
```

## Undo an action

| Action | How |
|---|---|
| `block_ip` | Expires after 7 days, or use the command below |
| `quarantine_host` | The form linked in the confirmation email, with its code |
| `host_block_ip` | On the host: `iptables -D INPUT -s IP -j DROP` and `iptables -D FORWARD -s IP -j DROP` |
| `disable_user` | On the host: `passwd -u ACCOUNT` |
| `block_domain` | AdGuard Home, **Filters > Custom filtering rules**. Each rule follows a comment starting with `! ai-soc` |

```bash
curl -sk -u "$OPN_KEY:$OPN_SECRET" -X POST -H 'Content-Type: application/json' \
  -d '{"address":"IP"}' https://192.168.1.1:8443/api/firewall/alias_util/delete/soar_blocklist
```

n8n does not see manual changes. Until its own record expires, it refuses to block the same IP again. For quarantines the record does not expire, so prefer the form.

## After an OPNsense reboot

Both aliases are empty, while n8n still lists the blocks and quarantines as active and refuses to apply them again. Isolated hosts are back on the network, so start with them.

Check both aliases with the commands above. The reports tell you what was in them. Put back what still matters:

```bash
curl -sk -u "$OPN_KEY:$OPN_SECRET" -X POST -H 'Content-Type: application/json' \
  -d '{"address":"IP"}' https://192.168.1.1:8443/api/firewall/alias_util/add/soar_quarantine
```

For a block, use `soar_blocklist` instead. The records in n8n still apply, so blocks expire on their original date and the release form still works.

## Troubleshooting

| Symptom | Look at |
|---|---|
| No report at all | `/var/ossec/logs/integrations.log` on the manager, then the executions in n8n |
| 403 on the webhook | Token in `ossec.conf` and in *SOC - Wazuh webhook* |
| "AI analysis unavailable" | The reason is in the report. With the relay: `journalctl -u claude-relay`. Its token expires after a year |
| "Wazuh indexer" under enrichment errors | Role mapping of `soc_ai` |
| "VirusTotal" under enrichment errors | The free plan allows 4 requests per minute |
| Approval link points to `localhost` | `WEBHOOK_URL` in the n8n environment |
| `Invalid authorization header` on a Wazuh action | Credential of the *Wazuh token* node, see [the two Wazuh accounts](setup/5-wazuh.md#two-accounts-two-user-databases) |
| "Refused by guardrails" | The reason follows in brackets. Usually it is right |
