// ===================== GUARDRAILS =====================
// Validates ONE action, whoever the caller is. The caller cannot relax these rules.
// @include ip.js

const GUARD = {
  opnsense_url: 'https://192.168.1.1:8443',
  blocklist_alias: 'soar_blocklist',
  quarantine_alias: 'soar_quarantine',
  wazuh_api_url: 'https://192.168.1.10:55000',
  adguard_url: 'http://192.168.1.12',
  block_ttl_hours: 168,                      // block_ip expires after 7 days (hourly cleanup)
  max_actions_per_hour: 10,                  // all disruptive actions together
  quarantine_cidrs: ['192.168.1.0/24'],      // where a host may be quarantined
  // Never quarantined, never blocked on a host. Ranges first, then single hosts:
  // gateway, hypervisors, VPN, Wazuh, Velociraptor, AdGuard, Greenbone, n8n, Claude relay.
  protected_cidrs: [],
  protected_hosts: ['192.168.1.1', '192.168.1.2', '192.168.1.3', '192.168.1.5', '192.168.1.10', '192.168.1.11',
    '192.168.1.12', '192.168.1.13', '192.168.1.20', '192.168.1.21'],
  protected_users: ['root'],
  protected_domains: ['anthropic.com', 'claude.ai', 'virustotal.com', 'abuseipdb.com', 'wazuh.com', 'opnsense.org',
    'proxmox.com', 'debian.org', 'ubuntu.com', 'github.com', 'microsoft.com', 'windowsupdate.com', 'apple.com',
    'icloud.com', 'google.com', 'cloudflare.com', 'quad9.net'],
};

const inp = $input.first().json || {};
const a = inp.action || {};
const context = inp.context || {};
const type = String(a.type || '');
const sd = $getWorkflowStaticData('global');
sd.blocks = sd.blocks || {};
sd.quarantine = sd.quarantine || {};
const now = Date.now();
sd.actionTimes = (sd.actionTimes || []).filter((t) => now - t < 3600e3);

const ip = normIp(a.target);
const target = ip ? ip.ip : String(a.target ?? '').trim().slice(0, 253);
const refuse = (reason) => [{ json: { guard: GUARD, route: 'refused', reason, action: { type, target }, context } }];
const isProtected = (o) => GUARD.protected_hosts.includes(o.ip) || (o.v === 4 && GUARD.protected_cidrs.some((c) => inCidr4(o.ip, c)));
const DISRUPTIVE = ['block_ip', 'quarantine_host', 'host_block_ip', 'disable_user', 'block_domain'];
if (DISRUPTIVE.includes(type) && sd.actionTimes.length >= GUARD.max_actions_per_hour) {
  return refuse('Limit of ' + GUARD.max_actions_per_hour + ' actions per hour reached');
}

let out = null;
if (type === 'list_expired') {
  const ttl = GUARD.block_ttl_hours * 3600e3;
  const expired = Object.entries(sd.blocks).filter(([, b]) => now - b.at > ttl).map(([x]) => x);
  return [{ json: { guard: GUARD, route: 'registry', action: { type, target: '' }, context,
    result: { type, target: '', status: 'ok', expired, blocked: Object.keys(sd.blocks), quarantined: Object.keys(sd.quarantine) } } }];
} else if (type === 'block_ip') {
  if (!ip) return refuse('Invalid IP');
  if (!isPublic(ip)) return refuse('Not a public IP: never blocked at the firewall');
  if (sd.blocks[ip.ip]) return refuse('Already blocked since ' + new Date(sd.blocks[ip.ip].at).toISOString());
  out = { route: 'opnsense', op: 'add', alias: GUARD.blocklist_alias, address: ip.ip };
} else if (type === 'unblock_ip') {
  if (!ip) return refuse('Invalid IP');
  out = { route: 'opnsense', op: 'delete', alias: GUARD.blocklist_alias, address: ip.ip };
} else if (type === 'quarantine_host') {
  if (!ip || ip.v !== 4) return refuse('Internal IPv4 expected');
  if (!GUARD.quarantine_cidrs.some((c) => inCidr4(ip.ip, c))) return refuse('Outside the networks where quarantine is allowed');
  if (isProtected(ip)) return refuse('Protected host: never quarantined');
  if (sd.quarantine[ip.ip]) return refuse('Already quarantined since ' + new Date(sd.quarantine[ip.ip].at).toISOString());
  out = { route: 'opnsense', op: 'add', alias: GUARD.quarantine_alias, address: ip.ip };
} else if (type === 'release_quarantine') {
  if (!ip) return refuse('Invalid IP');
  out = { route: 'opnsense', op: 'delete', alias: GUARD.quarantine_alias, address: ip.ip };
} else if (type === 'host_block_ip') {
  const agent = String(a.agent_id || '');
  if (!ip) return refuse('Invalid IP');
  if (isProtected(ip)) return refuse('Protected IP (infrastructure or scanner)');
  if (!/^\d{3,5}$/.test(agent) || agent === '000') return refuse('Invalid Wazuh agent');
  out = { route: 'wazuh', kind: 'firewall-drop', agent_id: agent, ip: ip.ip };
} else if (type === 'disable_user') {
  const agent = String(a.agent_id || '');
  if (!/^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$/.test(target)) return refuse('Invalid account name');
  if (GUARD.protected_users.includes(target.toLowerCase())) return refuse('Protected account');
  if (!/^\d{3,5}$/.test(agent) || agent === '000') return refuse('Invalid Wazuh agent');
  out = { route: 'wazuh', kind: 'disable-account', agent_id: agent, user: target };
} else if (type === 'block_domain') {
  const dom = target.toLowerCase().replace(/\.$/, '');
  if (!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(dom)) return refuse('Invalid domain');
  if (GUARD.protected_domains.some((p) => dom === p || dom.endsWith('.' + p))) return refuse('Protected domain');
  out = { route: 'adguard', domain: dom };
} else {
  return refuse('Unknown action type: ' + type);
}

if (DISRUPTIVE.includes(type)) sd.actionTimes.push(now);
return [{ json: { guard: GUARD, action: { type, target, agent_id: a.agent_id || null }, context, ...out } }];
