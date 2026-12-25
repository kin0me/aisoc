# 5. Wazuh

Three pieces: an account to read history, an account to run active responses, and the integration that sends alerts.

## Read-only indexer account

On the indexer, as root:

```bash
bash wazuh/create-indexer-user.sh
```

It asks for the indexer `admin` password, creates `soc_ai` with read access to `wazuh-alerts-*` and nothing else, tests it, and prints the password for the *SOC - Wazuh indexer* credential.

If you prefer the dashboard, use **Indexer management > Security**, not *Server management*, which handles the API on port 55000. The user has to be listed under *Mapped users* of the role: a backend role alone grants nothing.

## API account for active response

Skip this if `host_block_ip` and `disable_user` are `off`.

In **Server management > Security**, create a policy that allows `active-response:command` and `agent:read` on `agent:id:*`, a role with that policy, and a user `soc-ai-response` mapped to the role. Its password goes into *SOC - Wazuh API*.

```bash
TOKEN=$(curl -sk -u soc-ai-response -X POST "https://192.168.1.10:55000/security/user/authenticate?raw=true")
curl -sk -H "Authorization: Bearer $TOKEN" "https://192.168.1.10:55000/agents?select=os.platform,status"
```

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
