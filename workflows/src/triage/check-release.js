// Checks the quarantine release form.
// @include nodes.js

const pol = $('Response policy').first().json;
const rel = (out('Execution report') || {}).release || (out('Incident report') || {}).release;
const f = $input.first().json || {};
const decision = f['Decision'];
let reason = null;
if (!rel) reason = 'No active quarantine';
else if (!decision) reason = 'No answer';
else if (decision !== 'Release') reason = 'Kept by the analyst';
else if (String(f['Confirmation code'] || '').trim() !== rel.code) reason = 'Wrong confirmation code';
return [{ json: {
  release: reason === null, reason, target: rel ? rel.target : null,
  action: reason === null ? { type: 'release_quarantine', target: rel.target } : null,
  context: { alert_id: pol.n.alert_id, rule_id: pol.n.rule_id, agent_name: pol.n.agent_name, stage: 'release' },
} }];
