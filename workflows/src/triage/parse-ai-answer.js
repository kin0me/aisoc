// @include nodes.js
// @include answer.js

const { claude_request, ...ctx } = $('Build context').first().json;
const p = parseClaude(out('Claude: incident'));
return [{ json: { ...ctx, ai_ok: p.ok, ai: p.ok ? p.data : null, ai_error: p.ok ? null : p.reason, ai_model: p.model || null, ai_usage: p.usage || null } }];
