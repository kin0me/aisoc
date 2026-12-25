// Picks the active response command from the OS of the agent.
const v = $('Validate action').first().json;
const ag = $input.first().json || {};
const skip = (reason) => [{ json: { skip_reason: reason } }];
if (ag.error || !ag.data) return skip('Wazuh API unreachable or denied: ' + String((ag.error && ag.error.message) || JSON.stringify(ag).slice(0, 150)));
const it = (ag.data.affected_items || [])[0];
if (!it) return skip('Agent ' + v.agent_id + ' not found');
if (it.status && it.status !== 'active') return skip('Agent ' + v.agent_id + ' not connected (' + it.status + ')');
const platform = String((it.os && (it.os.platform || it.os.name)) || '').toLowerCase();
const windows = platform.includes('windows');
let body;
if (v.kind === 'firewall-drop') {
  body = { command: windows ? '!netsh.exe' : '!firewall-drop', arguments: [], alert: { data: { srcip: v.ip } } };
} else {
  if (windows) return skip('disable-account only exists on Linux');
  body = { command: '!disable-account', arguments: [], alert: { data: { dstuser: v.user } } };
}
return [{ json: { agent_id: v.agent_id, platform, body } }];
