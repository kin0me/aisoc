// One item per expired IP. No item means nothing to do.
const r = $input.first().json || {};
return (r.expired || []).map((ip) => ({ json: { action: { type: 'unblock_ip', target: ip }, context: { stage: 'expiry' } } }));
