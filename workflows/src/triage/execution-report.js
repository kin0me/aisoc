// Report on the actions that ran after approval.
// @include nodes.js
// @include report.js
// @include actions.js
// @include code.js
// @include form-url.js

const pol = $('Response policy').first().json;
const results = (out('Approved results') || { results: [] }).results;
const q = results.find((x) => x.type === 'quarantine_host' && x.status === 'ok');
const prev = out('Incident report');
const release = q ? { target: q.target, code: genCode() } : (prev && prev.release) || null;
const done = results.filter((r) => r.status === 'ok').length;

let body = '<p>Incident: rule ' + esc(pol.n.rule_id) + ' on ' + esc(pol.n.agent_name) + ' (alert ' + esc(pol.n.alert_id) + ')</p>' + ul(results.map(resLine));
if (release) {
  body += box('<p><b>Quarantine active: ' + esc(release.target) + '</b></p><p>To release it, ' + formLink
    + ', choose "Release" and enter <b style="font-size:20px;letter-spacing:3px">' + esc(release.code) + '</b>.</p>');
}
const subject = subjectLine('[SOC][ACTION] ' + done + '/' + results.length + ' approved action(s) executed on ' + pol.n.agent_name);
return [{ json: { config: pol.config, subject, html: page('#1d4ed8', 'RESPONSE', 'Approved actions executed', body), release } }];
