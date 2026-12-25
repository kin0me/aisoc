# 3. Claude

The workflow speaks the [Messages API](https://platform.claude.com/docs/en/build-with-claude/working-with-messages) format. There are two ways to answer it.

| | Anthropic API | Relay |
|---|---|---|
| Runs on | Anthropic's servers | A small Linux container of yours, which runs Claude Code |
| Billing | Per token | Your Claude subscription limits |
| Setup | Paste a key | A container and a systemd service |
| Choose it if | You want the simple, supported path | You already pay for a subscription and only you use the lab |

For scale, the brute force alert I used for testing took 19 seconds, about 4,900 input tokens and 2,000 output tokens. See the [current prices](https://platform.claude.com/docs/en/about-claude/pricing).

Either way, the alert, a summary of recent Wazuh history and the network description you write in the *Configuration* node are sent to Anthropic.

## Option A: Anthropic API

Create a key in the [Claude Console](https://platform.claude.com/), ideally in a dedicated workspace with a spending limit. Keep it for step 4. The workflow already points to the API.

## Option B: relay

[`claude_relay.py`](../../relay/claude_relay.py) is a single Python file with no dependencies. It accepts the request, runs `claude -p`, and returns the answer in the API format. Claude Code runs without tools or MCP servers, in an empty directory, with a minimal environment.

> [!NOTE]
> Read the [Claude Code terms](https://code.claude.com/docs/en/legal-and-compliance) first. Subscriptions are meant for ordinary, individual use. Keep the relay to yourself, and use an API key for anything you offer to others.

In a Debian or Ubuntu container (unprivileged LXC works, 2 GB of memory), as root:

```bash
apt update && apt install -y python3 curl ca-certificates openssl
useradd --system --create-home --home-dir /var/lib/claude-relay --shell /usr/sbin/nologin claude-relay
cd /var/lib/claude-relay
runuser -u claude-relay -- env HOME=/var/lib/claude-relay bash -c 'curl -fsSL https://claude.ai/install.sh | bash'
```

Create a subscription token. The command prints a link to open in a browser, then a token that is valid for one year:

```bash
runuser -u claude-relay -- env HOME=/var/lib/claude-relay .local/bin/claude setup-token
```

From a copy of this repository, install the relay:

```bash
install -D -m 644 relay/claude_relay.py /opt/claude-relay/claude_relay.py
install -m 644 relay/claude-relay.service /etc/systemd/system/
install -m 600 relay/claude-relay.env.example /etc/claude-relay.env
```

Edit `/etc/claude-relay.env` with the two tokens and the IP of n8n, then start it:

```bash
systemctl daemon-reload && systemctl enable --now claude-relay
journalctl -u claude-relay -n 20
```

From the n8n host, this should answer `{"status": "ok"}`:

```bash
curl -s -H "x-api-key: $RELAY_TOKEN" http://192.168.1.21:8787/health
```

The log holds times, durations and token counts, never the content of alerts. Traffic between n8n and the relay is plain HTTP, so keep both on a network you trust or put a TLS proxy in front.

If the service fails to start in an LXC container, the systemd sandboxing may need `nesting=1`.

Next: [Import the n8n workflows](4-n8n.md)
