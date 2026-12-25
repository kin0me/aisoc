// Incident report email, including the approval request when one is needed.
// @include nodes.js
// @include report.js
// @include actions.js
// @include code.js
// @include form-url.js

const d = $('Response policy').first().json;
const auto = out('Automatic results');
const autoResults = auto ? auto.results : [];
const { config, n, intel, threat_score, threat_level, related, enrichment_errors, ai, ai_error, ai_model, ai_usage, response, duplicates_suppressed } = d;

const fallbackSeverity = n.rule_level >= 13 ? 'critical' : n.rule_level >= 10 ? 'high' : 'medium';
const severity = ai ? ai.severity : fallbackSeverity;
const COLOR = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#15803d', info: '#475569' };
const VERDICT = { true_positive: 'True positive', false_positive: 'False positive', needs_investigation: 'Needs investigation' };
const title = ai ? ai.title : (n.rule_description || 'Wazuh alert');

// A quarantine that ran automatically needs a way back.
const q = autoResults.find((x) => x.type === 'quarantine_host' && x.status === 'ok');
const release = q ? { target: q.target, code: genCode() } : null;

let resp = '';
if (autoResults.length) resp += h3('Automatic actions') + ul(autoResults.map(resLine));
if (response.simulated.length) resp += h3('Simulated, not executed (dry_run)') + ul(response.simulated.map(actLine));
if (response.pending.length) {
  resp += box('<b>Approval needed</b>' + ul(response.pending.map(actLine))
    + '<p>Code: <b style="font-size:20px;letter-spacing:3px">' + esc(response.approval_code) + '</b> &nbsp; ' + formLink + '</p>'
    + '<p style="color:#6b7280;margin-bottom:0">Dropped after ' + esc(config.approval_timeout_hours) + ' h without a decision.</p>');
}
if (release) resp += box('<b>Release the quarantine of ' + esc(release.target) + '</b><p>' + formLink + ', code <b>' + esc(release.code) + '</b></p>');
if (response.rejected.length) resp += h3('Proposals rejected by policy') + ul(response.rejected.map((x) => (LABEL[x.type] || x.type) + ': ' + x.target + '. ' + x.reason));
if (!resp) resp = '<p>No response action.</p>';

const facts = [
  row('Wazuh rule', esc(n.rule_id) + ', level ' + esc(n.rule_level) + '<br>' + esc(n.rule_description)),
  row('Agent', esc(n.agent_name) + (n.agent_ip ? ' (' + esc(n.agent_ip) + ')' : '')),
  row('Time', esc(n.timestamp)),
  row('Source IP', esc(n.srcip || '-') + (n.srcip ? (n.srcip_public ? ' (public)' : ' (private or reserved)') : '')),
  row('User', esc(n.user || '-')),
  row('Threat score', '<b>' + esc(threat_score) + '/100</b> (' + esc(threat_level) + ')'),
];
if (intel.abuseipdb) facts.push(row('AbuseIPDB', esc(intel.abuseipdb.score) + '% confidence, ' + esc(intel.abuseipdb.total_reports) + ' reports, ' + esc(intel.abuseipdb.isp || '?') + ' (' + esc(intel.abuseipdb.country || '?') + ')'));
if (intel.virustotal_ip) facts.push(row('VirusTotal', esc(intel.virustotal_ip.malicious) + ' malicious, ' + esc(intel.virustotal_ip.suspicious) + ' suspicious, ' + esc(intel.virustotal_ip.engines) + ' engines'));
if (intel.virustotal_file) facts.push(row('VirusTotal file', esc(intel.virustotal_file.malicious) + ' malicious, ' + esc(intel.virustotal_file.label || intel.virustotal_file.name || 'no label')));
facts.push(row('Related alerts', esc(related.total) + ' in ' + esc(config.context_hours) + ' h, ' + esc(duplicates_suppressed || 0) + ' duplicates suppressed'));

let aiHtml;
if (ai) {
  aiHtml = '<p><b>' + esc(VERDICT[ai.verdict] || ai.verdict) + '</b>, confidence ' + esc(ai.confidence) + '%</p>'
    + '<p>' + esc(ai.summary) + '</p>'
    + h3('Reasoning') + '<p style="white-space:pre-wrap;margin-top:4px">' + esc(ai.analysis) + '</p>'
    + h3('MITRE ATT&CK') + ul((ai.mitre || []).map((m) => m.technique_id + ' ' + m.name + ' (' + m.tactic + ')'))
    + h3('Indicators') + ul((ai.iocs || []).map((i) => i.type + ': ' + i.value + '. ' + i.context))
    + h3('Affected assets') + ul(ai.affected_assets)
    + h3('Immediate actions') + ul(ai.immediate_actions)
    + h3('Long-term actions') + ul(ai.long_term_actions);
} else {
  aiHtml = warn('<b>AI analysis unavailable.</b> ' + esc(ai_error));
}

const body = table(facts) + h2('Response') + resp + h2('Analysis') + aiHtml
  + (enrichment_errors.length ? h3('Enrichment errors') + ul(enrichment_errors) : '');
const footer = 'Alert ' + (n.alert_id || '?') + ' | ' + (ai_model || 'no model')
  + (ai_usage ? ' | ' + ai_usage.input_tokens + ' tokens in, ' + ai_usage.output_tokens + ' out' : '');

const tags = [];
if (autoResults.some((x) => x.status === 'ok')) tags.push('[ACTION]');
if (response.simulated.length) tags.push('[DRY RUN]');
if (response.pending.length) tags.push('[APPROVAL]');
const subject = subjectLine('[SOC][' + severity.toUpperCase() + ']' + tags.join('') + ' ' + title + ' (' + n.agent_name + ')');
return [{ json: { config, subject, html: page(COLOR[severity] || COLOR.medium, severity.toUpperCase(), title, body, footer), release } }];
