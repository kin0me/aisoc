# 1. Addresses and flows

The guide uses the same fictional addresses throughout. Write down your own equivalents before you start: you will need them in the *Configuration* and *Validate action* nodes.

| Host | Address |
|---|---|
| OPNsense, web interface on port 8443 | `192.168.1.1` |
| Hypervisors | `192.168.1.2`, `192.168.1.3` |
| VPN | `192.168.1.5` |
| Wazuh | `192.168.1.10` |
| Velociraptor | `192.168.1.11` |
| AdGuard Home | `192.168.1.12` |
| Greenbone | `192.168.1.13` |
| n8n | `192.168.1.20` |
| Claude relay, if you use it | `192.168.1.21` |

## Flows to allow

If a firewall sits between these machines, or runs on them, open these flows for that host and that port only.

| From | To | Port | Used for |
|---|---|---|---|
| Wazuh | n8n | 5678/TCP | Alerts (webhook) |
| n8n | Wazuh | 9200/TCP | Indexer, read-only |
| n8n | Wazuh | 55000/TCP | Active response |
| n8n | OPNsense | 8443/TCP | Aliases |
| n8n | AdGuard Home | 80/TCP | Blocking rules |
| n8n | Claude relay | 8787/TCP | Analysis, only if you use the relay |
| n8n | Internet | 443/TCP | AbuseIPDB, VirusTotal, Anthropic API |
| n8n | SMTP server | 587/TCP | Reports |
| Your workstation or VPN | n8n | 5678/TCP | Approval forms |

Do not expose n8n to the Internet. Nothing here needs it.

Next: [Prepare OPNsense](2-opnsense.md)
