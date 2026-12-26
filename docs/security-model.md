# Security model

This system reads text written by attackers and can change a firewall. That deserves a careful look.

## What can go wrong, and what stops it

| Threat | Answer |
|---|---|
| **Prompt injection** in a log line, username or URL | The prompt marks this content as data, and `<` is escaped so that it cannot close its tags. That reduces the risk but does not remove it, so nothing downstream trusts the verdict alone |
| **The model invents a target,** or is talked into one | The target must be in the alert. Checked in [`response-policy.js`](../workflows/src/triage/response-policy.js) |
| **The model targets the infrastructure** | Protected networks, hosts, accounts and domains. Checked in [`validate-action.js`](../workflows/src/actions/validate-action.js), whoever the caller is |
| **Malformed input** reaches an API | IPs are parsed and rebuilt, account names and domains match strict patterns, agent IDs are numeric |
| **An alert storm** blocks half the Internet or burns the AI budget | Deduplication, 10 actions and 10 AI calls per hour, blocks that expire |
| **A mail scanner or a curious host opens the approval link** | The form requires a code. A wrong one cancels the actions, so it cannot be guessed by trying |
| **Forged alerts** sent to the webhook | Secret header, checked by n8n |
| **Stolen n8n credentials** | Narrow accounts: read-only on the indexer, alias content only on OPNsense, active response only on Wazuh |

## What an attacker can still do

- **Hide.** A convincing injection can turn a real incident into a "false positive". The email still goes out, and Wazuh keeps the alert. The score rule for public IPs does not help here: a false positive verdict also cancels the block, by design.
- **Get a third party blocked.** Someone who can spoof a source IP in a log can get that IP blocked, if it already has a bad reputation. Whitelist what you depend on.
- **Get their own host isolated.** That one is fine.
- **Use up the quota.** Ten distinct alerts in an hour, and later ones go out without analysis.

## Known limits

- **Established connections survive.** Adding an IP to an alias does not cut existing firewall states. After a quarantine, clear them in **Firewall > Diagnostics > States**.
- **Quarantine only covers traffic that crosses OPNsense.** Two machines on the same network can still reach each other directly.
- **Quarantine follows the IP.** A host that changes address escapes it. Use DHCP reservations.
- **A reboot of OPNsense empties both aliases.** Quarantined hosts are back on the network, while n8n still believes they are isolated. [What to do](operations.md#after-an-opnsense-reboot).
- **Active response is fire and forget.** Wazuh confirms that the command was sent, not that it worked.
- **AdGuard Home needs an administrator account.** It has no narrower role, which makes this the most powerful credential of the set.
- **TLS certificates are not verified** for OPNsense and Wazuh, because they are usually self-signed. Install your CA in n8n and turn off *Ignore SSL Issues* if you can.

## Data sent to third parties

- **Anthropic:** the alert (raw log cut at 4,000 characters), up to 30 related alerts, and your network description.
- **AbuseIPDB and VirusTotal:** public source IPs. VirusTotal also gets SHA-256 hashes, never files.
