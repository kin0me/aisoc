// One item per approved action.
const v = $('Check decision').first().json;
return v.actions.map((action) => ({ json: { action, context: v.context } }));
