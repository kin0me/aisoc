// Turns the threat score and the AI proposals into actions, then sorts them by mode.
// The model proposes, this node decides. Hard guardrails are applied again in "AI SOC - Actions".
// @include code.js

const r = $input.first().json;
const { config, n, threat_score } = r;
const ai = r.ai_ok ? r.ai : null;
const proposals = [];
const rejected = [];
const alertIps = [n.srcip, n.agent_ip, n.dstip].filter(Boolean);
// Whole-name match: "evil.com" is not accepted because the alert mentions "notevil.com".
const domainInAlert = (d) => {
  const escaped = d.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp('(^|[^a-z0-9.-])' + escaped + '(?![a-z0-9-]|\\.[a-z0-9])').test(String(n.alert_json || '').toLowerCase());
};

// 1. Public IP: blocked on score alone, or on an AI proposal backed by a minimum score.
if (n.srcip && n.srcip_public && !n.srcip_whitelisted && !(ai && ai.verdict === 'false_positive')) {
  const aiWants = ai && ai.verdict === 'true_positive' && (ai.proposed_actions || []).some((p) => p.action === 'block_ip' && p.target === n.srcip);
  if (threat_score >= config.block_threshold) {
    proposals.push({ type: 'block_ip', target: n.srcip, source: 'rule', justification: 'Threat score ' + threat_score + ' >= ' + config.block_threshold });
  } else if (aiWants && threat_score >= config.ai_block_min_score) {
    proposals.push({ type: 'block_ip', target: n.srcip, source: 'AI', justification: 'True positive, proposed by the AI, score ' + threat_score + ' >= ' + config.ai_block_min_score });
  }
}

// 2. AI proposals: the target must come from the alert.
for (const p of (ai && ai.proposed_actions) || []) {
  const t = String(p.target || '').trim();
  const reject = (reason) => rejected.push({ type: p.action, target: t, reason });
  const accept = (extra = {}) => proposals.push({ type: p.action, target: t, source: 'AI', justification: p.justification, ...extra });
  const noAgent = !n.agent_id || n.agent_id === '000';
  const lowConfidence = ai.confidence < config.quarantine_min_confidence;
  if (ai.verdict !== 'true_positive') { reject('AI verdict is ' + ai.verdict); continue; }
  if (p.action === 'block_ip') {
    if (t !== n.srcip) reject('Target is not the source IP of the alert');
    else if (!n.srcip_public) reject('Not a public IP: use host_block_ip or quarantine_host');
    else if (n.srcip_whitelisted) reject('Whitelisted IP');
    else if (!proposals.some((x) => x.type === 'block_ip')) reject('Threat score ' + threat_score + ' < ' + config.ai_block_min_score);
  } else if (p.action === 'quarantine_host') {
    if (!alertIps.includes(t)) reject('IP not present in the alert');
    else if (lowConfidence) reject('Confidence ' + ai.confidence + ' < ' + config.quarantine_min_confidence);
    else if (!['high', 'critical'].includes(ai.severity)) reject('Severity ' + ai.severity + ' is too low');
    else accept();
  } else if (p.action === 'host_block_ip') {
    if (!n.srcip || t !== n.srcip) reject('Only the source IP of the alert can be blocked on the host');
    else if (noAgent) reject('No target agent (alert from the manager)');
    else accept({ agent_id: n.agent_id });
  } else if (p.action === 'disable_user') {
    if (!n.user || t !== n.user) reject('Account not present in the alert');
    else if (lowConfidence) reject('Confidence ' + ai.confidence + ' < ' + config.quarantine_min_confidence);
    else if (noAgent) reject('No target agent (alert from the manager)');
    else accept({ agent_id: n.agent_id });
  } else if (p.action === 'block_domain') {
    if (!t || !domainInAlert(t)) reject('Domain not present in the alert');
    else accept({ target: t.toLowerCase() });
  } else {
    reject('Unknown action');
  }
}

// 3. Remove duplicates, allow one quarantine per incident, then sort by mode.
const seen = new Set();
const unique = [];
for (const p of proposals) {
  const k = p.type + '|' + p.target;
  if (seen.has(k)) continue;
  if (p.type === 'quarantine_host' && unique.some((x) => x.type === 'quarantine_host')) { rejected.push({ ...p, reason: 'One quarantine per incident' }); continue; }
  seen.add(k);
  unique.push(p);
}
const exec_auto = [];
const simulated = [];
const pending = [];
for (const p of unique.slice(0, 6)) {
  const mode = (config.actions || {})[p.type] || 'off';
  if (mode === 'auto') (config.dry_run ? simulated : exec_auto).push(p);
  else if (mode === 'approval') pending.push(p);
  else rejected.push({ ...p, reason: 'Action disabled (mode off)' });
}
const approval_code = pending.length ? genCode() : null;
return [{ json: { ...r, response: { exec_auto, simulated, pending, rejected, approval_code } } }];
