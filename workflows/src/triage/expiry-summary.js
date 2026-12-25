// A failed unblock goes to the error workflow.
const res = $input.all().map((i) => i.json);
const failed = res.filter((r) => r.status !== 'ok');
if (failed.length) throw new Error('Unblock failed for: ' + failed.map((r) => r.target + ' (' + (r.detail || r.status) + ')').join(', '));
return [{ json: { unblocked: res.map((r) => r.target) } }];
