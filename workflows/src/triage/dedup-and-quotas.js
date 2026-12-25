// Level filter, dedup by fingerprint, and hourly cap on AI calls.
// Static data only persists for production executions (active workflow).
const { config, n } = $input.first().json;
const sd = $getWorkflowStaticData('global');
sd.dedup = sd.dedup || {};
sd.dupCount = sd.dupCount || {};
const now = Date.now();
for (const [k, t] of Object.entries(sd.dedup)) {
  if (now - t > 7 * 24 * 3600e3) { delete sd.dedup[k]; delete sd.dupCount[k]; }
}

let skip = false;
let skip_reason = null;
if (n.rule_level < config.min_level) {
  skip = true; skip_reason = 'Level ' + n.rule_level + ' < ' + config.min_level;
} else if (n.is_cve && n.cve && n.cve.cvss !== null && n.cve.cvss < config.cve_min_cvss) {
  skip = true; skip_reason = 'CVSS ' + n.cve.cvss + ' < ' + config.cve_min_cvss;
}

const fingerprint = n.is_cve
  ? ['cve', n.cve && n.cve.id, n.agent_name, n.cve && n.cve.package].join('|')
  : ['alert', n.rule_id, n.agent_name, n.srcip || '-'].join('|');
const ttl = (n.is_cve ? config.cve_dedup_hours * 60 : config.dedup_minutes) * 60e3;
let duplicates_suppressed = 0;
if (!skip) {
  if (sd.dedup[fingerprint] && now - sd.dedup[fingerprint] < ttl) {
    skip = true; skip_reason = 'Duplicate';
    sd.dupCount[fingerprint] = (sd.dupCount[fingerprint] || 0) + 1;
  } else {
    sd.dedup[fingerprint] = now;
    duplicates_suppressed = sd.dupCount[fingerprint] || 0;
    sd.dupCount[fingerprint] = 0;
  }
}

sd.aiCalls = (sd.aiCalls || []).filter((t) => now - t < 3600e3);
const ai_allowed = !skip && sd.aiCalls.length < config.max_ai_calls_per_hour;
if (ai_allowed) sd.aiCalls.push(now);

return [{ json: { config, n, fingerprint, skip, skip_reason, ai_allowed, duplicates_suppressed } }];
