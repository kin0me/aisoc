// Extracts the useful fields of the alert and strictly validates IP addresses.
// Only an IP validated here can ever reach the OPNsense API.
// @include ip.js

const { config, alert } = $input.first().json;
const a = alert || {};
const get = (o, path) => path.split('.').reduce((x, k) => (x == null ? undefined : x[k]), o);
const first = (...paths) => {
  for (const p of paths) { const v = get(a, p); if (v !== undefined && v !== null && v !== '') return v; }
  return null;
};
// Strips control characters and shell metacharacters, and caps the length.
const clean = (v, max = 200) => (v == null ? null : String(v).replace(/[\u0000-\u001f\u007f`$;|&<>\\]/g, ' ').trim().slice(0, max) || null);

function whitelisted(o) {
  if (!o) return false;
  return (config.whitelist || []).some((w) => {
    const e = String(w).trim().toLowerCase();
    if (o.v === 4) return e.includes('/') ? inCidr4(o.ip, e) : e === o.ip;
    return e === o.ip;
  });
}

const rule = a.rule || {};
const agent = a.agent || {};
const groups = Array.isArray(rule.groups) ? rule.groups : [];

let src = null;
for (const p of ['data.srcip', 'data.src_ip', 'data.srcIp', 'data.win.eventdata.ipAddress', 'data.aws.sourceIPAddress', 'data.client_ip']) {
  src = normIp(get(a, p));
  if (src) break;
}
let dst = null;
for (const p of ['data.dstip', 'data.dest_ip', 'data.dst_ip']) {
  dst = normIp(get(a, p));
  if (dst) break;
}

let hash = null;
for (const p of ['syscheck.sha256_after', 'data.virustotal.source.sha256', 'data.win.eventdata.hashes', 'data.sha256']) {
  const h = get(a, p);
  const m = h && String(h).match(/\b[a-fA-F0-9]{64}\b/);
  if (m) { hash = m[0].toLowerCase(); break; }
}

const vuln = get(a, 'data.vulnerability') || null;
const is_cve = groups.includes('vulnerability-detector') || !!(vuln && vuln.cve);
let cve = null;
if (is_cve && vuln) {
  const id = String(vuln.cve || '').toUpperCase();
  // The CVSS path differs between Wazuh versions.
  const raw = get(vuln, 'score.base') ?? get(vuln, 'cvss.cvss3.base_score') ?? get(vuln, 'cvss.cvss2.base_score');
  const cvss = raw === undefined || raw === null || raw === '' || isNaN(Number(raw)) ? null : Number(raw);
  cve = {
    id: /^CVE-\d{4}-\d{4,}$/.test(id) ? id : null,
    cvss,
    severity: clean(vuln.severity, 20),
    package: clean(get(vuln, 'package.name'), 100),
    version: clean(get(vuln, 'package.version'), 100),
    title: clean(vuln.title, 300),
    reference: clean(vuln.reference, 500),
    status: clean(vuln.status, 50),
  };
}

// Trimmed alert for the model, to bound the token cost.
const trimmed = JSON.parse(JSON.stringify(a));
if (typeof trimmed.full_log === 'string' && trimmed.full_log.length > 4000) trimmed.full_log = trimmed.full_log.slice(0, 4000) + ' [truncated]';
let alert_json = JSON.stringify(trimmed);
if (alert_json.length > 15000) alert_json = alert_json.slice(0, 15000) + ' [truncated]';

// Recent alerts from the same agent or the same source IP.
const should = [];
if (agent.name) should.push({ term: { 'agent.name': String(agent.name) } });
if (src) should.push({ term: { 'data.srcip': src.ip } });
const indexer_query = {
  size: 30,
  sort: [{ timestamp: { order: 'desc' } }],
  _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'agent.name', 'data.srcip', 'data.srcuser', 'data.dstuser', 'full_log'],
  query: {
    bool: {
      filter: [{ range: { timestamp: { gte: 'now-' + (Number(config.context_hours) || 24) + 'h' } } }],
      should: should.length ? should : [{ match_none: {} }],
      minimum_should_match: 1,
      must_not: a.id ? [{ term: { id: String(a.id) } }] : [],
    },
  },
  aggs: {
    by_rule: { terms: { field: 'rule.id', size: 10 } },
    by_srcip: { terms: { field: 'data.srcip', size: 10 } },
    by_agent: { terms: { field: 'agent.name', size: 10 } },
  },
};

const n = {
  alert_id: clean(a.id, 64),
  timestamp: clean(a.timestamp, 40),
  rule_id: clean(rule.id, 16),
  rule_level: Number(rule.level) || 0,
  rule_description: clean(rule.description, 300),
  rule_groups: groups.map((g) => clean(g, 50)),
  mitre_ids: Array.isArray(get(rule, 'mitre.id')) ? get(rule, 'mitre.id').map((x) => clean(x, 20)) : [],
  agent_id: clean(agent.id, 10),
  agent_name: clean(agent.name, 100) || 'unknown',
  agent_ip: (normIp(agent.ip) || {}).ip || null,
  location: clean(a.location, 200),
  decoder: clean(get(a, 'decoder.name'), 50),
  srcip: src ? src.ip : null,
  srcip_public: isPublic(src),
  srcip_whitelisted: whitelisted(src),
  dstip: dst ? dst.ip : null,
  user: clean(first('data.srcuser', 'data.dstuser', 'data.win.eventdata.targetUserName'), 100),
  hash,
  is_cve,
  cve,
  enrich_ip: !!src && isPublic(src),
  alert_json,
  indexer_query,
};
return [{ json: { config, n } }];
