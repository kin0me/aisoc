// Appends the domain to the custom rules of AdGuard Home. Its API replaces the whole list.
const v = $('Validate action').first().json;
const st = $input.first().json || {};
if (st.error || !Array.isArray(st.user_rules)) {
  return [{ json: { skip_reason: 'AdGuard API unreachable or unexpected response: ' + String((st.error && st.error.message) || '').slice(0, 150) } }];
}
const rule = '||' + v.domain + '^$important';
const rules = st.user_rules.slice();
const already = rules.includes(rule);
if (!already) rules.push('! ai-soc ' + new Date().toISOString() + ' alert ' + (v.context.alert_id || '?'), rule);
return [{ json: { rules, already } }];
