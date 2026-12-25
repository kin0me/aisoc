// Formats the execution error of an AI SOC workflow.
// @include report.js

const MAIL_FROM = 'soc@example.com';
const MAIL_TO = 'you@example.com';

const e = $input.first().json || {};
const exec = e.execution || {};
const wf = e.workflow || {};
const err = exec.error || {};
const msg = String(err.message || 'Unknown error');
const body = table([
  row('Workflow', esc(wf.name)),
  row('Node', esc(exec.lastNodeExecuted || (err.node && err.node.name) || '?')),
  row('Execution', esc(exec.url || exec.id || '?')),
  row('Message', esc(msg)),
]) + (err.stack ? '<pre style="font-size:11px;background:#f3f4f6;padding:8px;overflow:auto">' + esc(String(err.stack).slice(0, 3000)) + '</pre>' : '');
return [{ json: { mail_from: MAIL_FROM, mail_to: MAIL_TO, subject: subjectLine('[SOC][ERROR] ' + (wf.name || '') + ': ' + msg), html: page('#b91c1c', 'ERROR', 'The AI SOC workflow failed', body) } }];
