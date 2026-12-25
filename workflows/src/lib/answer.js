// Never throws: a missing or broken answer becomes a reason that the report displays.
function parseClaude(resp) {
  if (!resp) return { ok: false, reason: 'AI not called (hourly limit reached)' };
  if (resp.error) return { ok: false, reason: 'Claude error: ' + String(resp.error.message || JSON.stringify(resp.error)).slice(0, 300) };
  if (resp.stop_reason !== 'end_turn') return { ok: false, reason: 'No usable answer (stop_reason: ' + resp.stop_reason + ')' };
  const text = (resp.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('');
  try {
    return { ok: true, data: JSON.parse(text), model: resp.model || null, usage: resp.usage || null };
  } catch (e) {
    return { ok: false, reason: 'Unreadable answer (invalid JSON): ' + text.slice(0, 200) };
  }
}
