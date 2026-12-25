const LABEL = {
  block_ip: 'Block IP at the firewall', unblock_ip: 'Unblock IP', quarantine_host: 'Quarantine host',
  release_quarantine: 'Release quarantine', host_block_ip: 'Block IP on the host (Wazuh)',
  disable_user: 'Lock account (Wazuh)', block_domain: 'Block domain (AdGuard)',
};
const STATUS = { ok: 'Done', failed: 'Failed', refused: 'Refused by guardrails' };
const actLine = (a) => (LABEL[a.type] || a.type) + ': ' + a.target + (a.justification ? '. ' + a.justification : '') + (a.source ? ' [' + a.source + ']' : '');
const resLine = (r) => (STATUS[r.status] || r.status) + ' - ' + (LABEL[r.type] || r.type) + ': ' + r.target + (r.detail ? ' (' + r.detail + ')' : '');
