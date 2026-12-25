// The only node to edit. No secrets here: keys live in n8n credentials.
const config = {
  // Filtering
  min_level: 10,              // minimum Wazuh rule level (keep in line with <level> in ossec.conf)
  dedup_minutes: 15,          // alert dedup window: rule + agent + source IP
  cve_dedup_hours: 24,        // CVE dedup window: CVE + agent + package
  cve_min_cvss: 7.0,          // minimum CVSS score worth an analysis
  context_hours: 24,          // Wazuh history given to the model

  // AI: the Anthropic API, or the relay from relay/ (http://192.168.1.21:8787/v1/messages).
  // The "SOC - Claude" credential must match: API key or relay token.
  claude_url: 'https://api.anthropic.com/v1/messages',
  model: 'claude-opus-5-6',
  effort: 'medium',           // low | medium | high | xhigh | max
  max_ai_calls_per_hour: 10,  // above this, reports are sent without AI analysis

  // What the model should know about your network. Be specific: it decides what looks normal.
  network_context: [
    'OPNsense (192.168.1.1) is the gateway. Internal network: 192.168.1.0/24.',
    'Infrastructure: hypervisors (192.168.1.2, 192.168.1.3), VPN (192.168.1.5), n8n (192.168.1.20).',
    'Security tools: Wazuh (192.168.1.10), Velociraptor (192.168.1.11), AdGuard (192.168.1.12), Greenbone (192.168.1.13).',
    'Greenbone (vulnerability scanner), Velociraptor and Wazuh may trigger expected alerts (scans, collections).',
  ],

  // Response mode of each action: 'auto' runs without review, 'approval' waits for a human
  // (n8n form + emailed code), 'off' never runs. Hard guardrails live in "AI SOC - Actions".
  actions: {
    block_ip: 'auto',            // public IP -> OPNsense alias soar_blocklist (expires after 7 days)
    quarantine_host: 'approval', // internal host -> OPNsense alias soar_quarantine
    host_block_ip: 'approval',   // Wazuh active response: local firewall of the agent
    disable_user: 'approval',    // Wazuh active response: lock a local account (Linux)
    block_domain: 'approval',    // AdGuard Home blocking rule
  },
  dry_run: true,               // true: 'auto' actions are only simulated. Approved actions always run.
  block_threshold: 70,         // threat score (0-100) that is enough to block a public IP
  ai_block_min_score: 40,      // minimum score when the AI says true positive and proposes the block
  quarantine_min_confidence: 80, // minimum AI confidence for quarantine_host and disable_user
  approval_timeout_hours: 24,  // pending actions are dropped after this
  whitelist: [],               // public IPs or IPv4 CIDRs never proposed for blocking

  // Wazuh indexer (read-only account)
  wazuh_indexer_url: 'https://192.168.1.10:9200',
  wazuh_index: 'wazuh-alerts-*',

  // Email
  mail_from: 'soc@example.com',
  mail_to: 'you@example.com',
};

const input = $input.first().json || {};
const fromWebhook = typeof input.body === 'object' && input.body !== null;
return [{ json: { config, trigger: fromWebhook ? 'webhook' : 'schedule', alert: fromWebhook ? input.body : null } }];
