// Checks the approval form: decision, code, timeout. One attempt only: a wrong code drops the actions.
const pol = $('Response policy').first().json;
const f = $input.first().json || {};
const decision = f['Decision'];
const code = String(f['Confirmation code'] || '').trim();
let approved = false;
let reason;
if (!decision) reason = 'Approval timed out (' + pol.config.approval_timeout_hours + ' h)';
else if (code !== pol.response.approval_code) reason = 'Wrong confirmation code';
else if (decision !== 'Approve') reason = 'Rejected by the analyst';
else approved = true;
const context = { alert_id: pol.n.alert_id, rule_id: pol.n.rule_id, agent_name: pol.n.agent_name, stage: 'approval' };
return [{ json: { approved, reason: reason || null, actions: approved ? pol.response.pending : [], context } }];
