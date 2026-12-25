// Outcome of the release request.
// @include nodes.js
// @include report.js
// @include actions.js

const pol = $('Response policy').first().json;
const v = $('Check release').first().json;
const r = out('Run action (release)');
const text = r ? resLine(r) : 'Quarantine of ' + (v.target || '?') + ' kept: ' + v.reason;
const body = '<p>' + esc(text) + '</p><p>Incident: rule ' + esc(pol.n.rule_id) + ' on ' + esc(pol.n.agent_name) + '</p>';
return [{ json: { config: pol.config, subject: subjectLine('[SOC] Quarantine ' + (v.target || '') + ': ' + (r ? 'release ' + r.status : 'kept')), html: page('#1d4ed8', 'RESPONSE', 'Quarantine release', body) } }];
