# 6. Test, tune, go live

## Test the workflow

```bash
read -rs SOC_TOKEN   # paste the webhook token, it stays out of the shell history
curl -sS -X POST -H 'Content-Type: application/json' -H "X-SOC-Token: $SOC_TOKEN" \
  --data @tests/sample-alert.json http://192.168.1.20:5678/webhook/wazuh-alert
```

A report should arrive within a minute. The source IP belongs to a range reserved for documentation, so it is never enriched or blocked. Send the same alert again: nothing happens, because it is a duplicate.

## Test the whole chain

On a Linux host with a Wazuh agent, as root:

```bash
bash tests/simulate-bruteforce.sh
```

It writes 12 fake `sshd` lines to the system log without opening a connection. Wazuh should raise rule 5712 at level 10, and the report follows.

## Tune before you automate

An AI on top of a noisy SIEM is an expensive way to read noise. I went through 3,722 alerts from my own lab to find the noisiest rules, then fixed one more (87702) once reports started coming in:

| Wazuh rule | Cause |
|---|---|
| 510 (rootcheck) | `/dev/.lxc*` files in every LXC container, `launchd` temporary folders on macOS |
| 594, 750 (registry) | The Windows BAM service, which records every program launch |
| 2902, 2904 (dpkg) | Every `apt upgrade` |
| 533 (netstat) | Ephemeral ports on workstations |
| 87702 ("multiple firewall blocks") | Late TCP ACK and QUIC packets from closed sessions, reported as brute force |

I lowered their level in `local_rules.xml` instead of deleting them, so they stay searchable. For 87702, the fix was to stop its parent rule 87701 from matching leftovers of closed sessions. It still fires on blocked SYN packets.

Check your changes before you restart:

```bash
/var/ossec/bin/wazuh-analysisd -t
echo '<log line>' | /var/ossec/bin/wazuh-logtest
```

## Go live

Run in dry run for a week or two. Reports tagged `[DRY RUN]` show what would have been blocked. When none of them surprises you:

1. Add the public IPs you depend on to `whitelist`: DNS resolvers, your VPS, monitoring services.
2. Try one approved quarantine on a host that does not matter, then release it.
3. Set `dry_run` to `false`.

> [!WARNING]
> From here on, the workflow changes your firewall without asking. `dry_run` only covers `auto` actions: anything you approve through the form is executed, dry run or not.

Keep `quarantine_host` on `approval`. A wrong block is an annoyance, a wrong quarantine is an outage.
