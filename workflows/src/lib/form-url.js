let formUrl = null;
try { formUrl = $execution.resumeFormUrl || null; } catch (e) { formUrl = null; }
const formLink = formUrl ? '<a href="' + esc(formUrl) + '">open the form</a>' : 'open the waiting execution in n8n';
