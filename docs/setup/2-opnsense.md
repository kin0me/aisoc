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

An external alias lives in memory only. OPNsense [empties it on reboot](https://docs.opnsense.org/manual/aliases.html), so a reboot lifts every block and every quarantine.

## Rules

**Block malicious IPs.** In the floating rules, add two rules with *Quick* checked, on WAN and all internal interfaces, direction *in*:

1. Block, source `soar_blocklist`
2. Block, destination `soar_blocklist`

**Isolate a quarantined host.** At the very top of the rules of each internal interface, in this order:

1. Pass, TCP, source `soar_quarantine`, destination `quarantine_allowed_hosts`, ports `quarantine_allowed_ports`
2. Block, any protocol, source `soar_quarantine`, destination any

Then one more floating rule, *Quick*, direction *in*, on all interfaces: Block, destination `soar_quarantine`.

The quarantined host keeps talking to Wazuh and Velociraptor, so you can still investigate it.

OPNsense only sees the traffic that goes through it. Two machines on the same network can still reach each other directly.

## API user

In **System > Access > Users**, create `soar-n8n` with a single privilege: **Diagnostics: PF Table IP addresses**. That is the one that covers `api/firewall/alias_util/*`. The similarly named *Firewall: Alias: Edit* covers a different endpoint and would let the account change alias definitions.

Generate an API key. The downloaded file contains a `key` and a `secret`, which go into n8n in step 4.

## Check

```bash
curl -sk -u "$OPN_KEY:$OPN_SECRET" https://192.168.1.1:8443/api/firewall/alias_util/list/soar_blocklist
```

You should get an empty list. A 403 means the privilege is missing.

Next: [Connect Claude](3-claude.md)
