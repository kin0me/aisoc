# 5. Wazuh

Three pieces: an account to read history, an account to run active responses, and the integration that sends alerts.

## Two accounts, two user databases

The indexer and the server API each have their own users. An account created in one does not exist in the other, and the dashboard manages them in two menus that look alike.

| | Indexer | Server API |
|---|---|---|
| Used for | Reading alert history | Reading agents, running active responses |
| Port | 9200/TCP | 55000/TCP |
| Dashboard menu | **Indexer management > Security** | **Server management > Security** |
| User | `soc_ai` | `soc-ai-response` |
| Role | `soc_ai_read` | `n8n_role`, with the policy `n8n_response` |
| n8n credential | *SOC - Wazuh indexer* | *SOC - Wazuh API* |
| n8n workflow and node | *AI SOC - Triage*, node *Wazuh history* | *AI SOC - Actions*, node *Wazuh token* |

## Read-only indexer account

On the indexer, as root:

```bash
bash wazuh/create-indexer-user.sh
```

It asks for the indexer `admin` password, creates `soc_ai` with read access to `wazuh-alerts-*` and nothing else, tests it, and prints the password for the *SOC - Wazuh indexer* credential.

If you prefer the dashboard, use **Indexer management > Security**. The user has to be listed under *Mapped users* of the role: a backend role alone grants nothing.

## API account for active response

Skip this if `host_block_ip` and `disable_user` are `off`. Without this account, triage and reports still work, but these two actions fail once approved.

> [!WARNING]
> This account can run a blocking command on every agent. Give it nothing more than the policy below, and never the `administrator` role.

In **Server management > Security**, create these in order:

| | Tab | Name | Content |
|---|---|---|---|
| 1 | Policies | `n8n_response` | Effect `allow`, actions `active-response:command` and `agent:read`, resource `agent:id:*` |
| 2 | Roles | `n8n_role` | Policy `n8n_response` |
| 3 | Users | `soc-ai-response` | Role `n8n_role`, a password of its own |

The password goes into *SOC - Wazuh API*. In *AI SOC - Actions*, select that credential in the *Wazuh token* node. The other two Wazuh nodes reuse the token it gets.

Check the account:

```bash
TOKEN=$(curl -sk -u soc-ai-response -X POST "https://192.168.1.10:55000/security/user/authenticate?raw=true")
curl -sk -H "Authorization: Bearer $TOKEN" "https://192.168.1.10:55000/agents?select=os.platform,status"
```

The first command stores a token, the second lists your agents. Neither tests `active-response:command`: only an approved action does.

| Message | Cause |
|---|---|
| `Invalid credentials` | The user is missing from *Server management > Security*, or the password is wrong |
| `Invalid authorization header`, in a report | n8n did not get a token, so the next request went out with an empty one. Check the credential of the *Wazuh token* node: the indexer account does not work there |
| 403, or an empty list of agents | Check that the user has the role, the role has the policy, and the policy covers `agent:id:*` |

The report labels the second one "Refused by guardrails". The guardrails are not involved: the workflow stopped because it could not read the agent.

## Integration

On the manager, as root. Wazuh starts Python integrations through a small launcher that runs `<its own name>.py`. The one shipped for Slack can be copied:

```bash
cp wazuh/custom-n8n.py /var/ossec/integrations/custom-n8n.py
cp /var/ossec/integrations/slack /var/ossec/integrations/custom-n8n
chown root:wazuh /var/ossec/integrations/custom-n8n*
chmod 750 /var/ossec/integrations/custom-n8n*
```

Add this to `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`, with the token of *SOC - Wazuh webhook*:

```xml
<integration>
  <name>custom-n8n</name>
  <hook_url>http://192.168.1.20:5678/webhook/wazuh-alert</hook_url>
  <api_key>WEBHOOK_TOKEN</api_key>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```

Restart the manager, which briefly interrupts event collection:

```bash
systemctl restart wazuh-manager
grep -i integratord /var/ossec/logs/ossec.log | tail
```

Failed deliveries are logged in `/var/ossec/logs/integrations.log`.

Next: [Test, tune, go live](6-go-live.md)
