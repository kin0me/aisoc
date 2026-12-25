// One item per automatic action, for the "AI SOC - Actions" sub-workflow.
const p = $('Response policy').first().json;
const context = { alert_id: p.n.alert_id, rule_id: p.n.rule_id, agent_name: p.n.agent_name, stage: 'auto' };
return p.response.exec_auto.map((action) => ({ json: { action, context } }));
