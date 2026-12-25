// Result of the action, and update of the registry (blocks, quarantines).
// @include nodes.js

const v = $('Validate action').first().json;
const sd = $getWorkflowStaticData('global');
sd.blocks = sd.blocks || {};
sd.quarantine = sd.quarantine || {};
const short = (r) => String((r && r.error && (r.error.message || JSON.stringify(r.error))) || JSON.stringify(r || {})).slice(0, 200);
const base = { type: v.action.type, target: v.action.target, context: v.context };
let status = 'failed';
let detail = '';

if (v.route === 'registry') return [{ json: { ...base, ...v.result } }];
if (v.route === 'refused') return [{ json: { ...base, status: 'refused', detail: v.reason } }];

if (v.route === 'opnsense') {
  const r = out('OPNsense alias') || {};
  if (r.status === 'done') {
    status = 'ok';
    const rec = { at: Date.now(), alert_id: v.context.alert_id || null, agent: v.context.agent_name || null };
    if (v.action.type === 'block_ip') sd.blocks[v.address] = rec;
    if (v.action.type === 'unblock_ip') delete sd.blocks[v.address];
    if (v.action.type === 'quarantine_host') sd.quarantine[v.address] = rec;
    if (v.action.type === 'release_quarantine') delete sd.quarantine[v.address];
  } else detail = 'OPNsense: ' + short(r);
} else if (v.route === 'wazuh') {
  const prep = out('Prepare active response');
  if (prep && prep.skip_reason) { status = 'refused'; detail = prep.skip_reason; }
  else {
    const r = out('Wazuh active response') || {};
    if (r.error === 0 && r.data && r.data.total_affected_items > 0) { status = 'ok'; detail = prep.body.command + ' sent to the agent (' + prep.platform + ')'; }
    else detail = 'Wazuh: ' + short(r);
  }
} else if (v.route === 'adguard') {
  const prep = out('Add rule');
  if (prep && prep.skip_reason) detail = prep.skip_reason;
  else {
    const r = out('AdGuard save') || {};
    if (!r.error) { status = 'ok'; detail = prep.already ? 'rule already present' : 'rule ||' + v.domain + '^ added'; }
    else detail = 'AdGuard: ' + short(r);
  }
}
return [{ json: { ...base, status, detail } }];
