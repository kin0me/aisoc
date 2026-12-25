// Report when pending actions are not executed.
// @include report.js
// @include actions.js

const pol = $('Response policy').first().json;
const v = $('Check decision').first().json;
const body = '<p>Reason: <b>' + esc(v.reason) + '</b></p>'
  + '<p>Incident: rule ' + esc(pol.n.rule_id) + ' on ' + esc(pol.n.agent_name) + ' (alert ' + esc(pol.n.alert_id) + ')</p>'
  + ul(pol.response.pending.map(actLine));
return [{ json: { config: pol.config, subject: subjectLine('[SOC] Actions not executed: ' + v.reason + ' (' + pol.n.agent_name + ')'), html: page('#6b7280', 'RESPONSE', 'Actions not executed', body) } }];
