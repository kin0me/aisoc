// "<" is escaped so that text inside a log line cannot close the XML-style tags around it.
const data = (v) => (typeof v === 'string' ? v : JSON.stringify(v, null, 1)).replace(/</g, '\\u003c');

function claudeRequest(config, system, schema, user) {
  return {
    model: config.model,
    max_tokens: 16000,
    fallbacks: 'default',
    output_config: { effort: config.effort, format: { type: 'json_schema', schema } },
    system,
    messages: [{ role: 'user', content: user }],
  };
}
