# 2. OPNsense

> [!WARNING]
> A misplaced block rule can cut you off from the firewall or take down your whole network. Keep a console session open while you do this, and test with a host you do not mind losing.

## Aliases

In **Firewall > Aliases**, create:

| Name | Type | Content |
|---|---|---|
| `soar_blocklist` | External (advanced) | Empty, filled through the API |
| `soar_quarantine` | External (advanced) | Empty, filled through the API |
| `quarantine_allowed_hosts` | Host(s) | Wazuh and Velociraptor: `192.168.1.10`, `192.168.1.11` |
| `quarantine_allowed_ports` | Port(s) | `1514`, `1515` (Wazuh agent), plus your Velociraptor client port |

> [!IMPORTANT]
> An external alias lives in memory only. It survives a reload of the rules, but OPNsense [empties it on reboot](https://docs.opnsense.org/manual/aliases.html): every block is lifted and a quarantined host is back on the network. See [after a reboot](../operations.md#after-an-opnsense-reboot).

## Rules

Create five floating rules, in this order and ahead of every other rule, with *Quick* checked and direction *in*:

| | Action | Interfaces | Source | Destination | Log |
|---|---|---|---|---|---|
| 1 | Block | WAN and all internal | `soar_blocklist` | any | no |
| 2 | Block | WAN and all internal | any | `soar_blocklist` | yes |
| 3 | Pass, TCP | All internal | `soar_quarantine` | `quarantine_allowed_hosts`, ports `quarantine_allowed_ports` | no |
| 4 | Block | All internal | `soar_quarantine` | any | no |
| 5 | Block | WAN and all internal | any | `soar_quarantine` | no |

Rules 1 and 2 block malicious IPs. Rules 3 to 5 isolate a quarantined host, which keeps talking to Wazuh and Velociraptor so that you can still investigate it. As long as the aliases are empty, none of them has any effect.

Leave logging off on rules 4 and 5. If OPNsense sends its logs to Wazuh, an isolated host that keeps retrying triggers rule 87702 (18 blocks in 45 seconds), and the workflow analyzes a host it has already isolated.

OPNsense only sees the traffic that goes through it. Two machines on the same network can still reach each other directly.

## API user

In **System > Access > Users**, create `soar-n8n` with a single privilege: **Diagnostics: PF Table IP addresses**. That is the one that covers `api/firewall/alias_util/*`. The similarly named *Firewall: Alias: Edit* covers a different endpoint and would let the account change alias definitions.

Generate an API key. The downloaded file contains a `key` and a `secret`, which go into n8n in step 4.

## Check

```bash
curl -sk -u "$OPN_KEY:$OPN_SECRET" https://192.168.1.1:8443/api/firewall/alias_util/list/soar_blocklist
```

You should get an empty list. A 403 means the privilege is missing.

Then test the rules with an address reserved for documentation:

```bash
opn() { curl -sk -u "$OPN_KEY:$OPN_SECRET" -X POST -H 'Content-Type: application/json' \
  -d '{"address":"198.51.100.7"}' "https://192.168.1.1:8443/api/firewall/alias_util/$1/soar_blocklist"; }
opn add
curl -m 5 http://198.51.100.7
opn delete
```

The request fails either way, since nothing answers at that address. What matters is the entry for rule 2 in **Firewall > Log Files > Live View**.

Next: [Connect Claude](3-claude.md)
