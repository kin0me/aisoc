const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ul = (arr) => (Array.isArray(arr) && arr.length
  ? '<ul style="margin:6px 0 14px;padding-left:20px">' + arr.map((x) => '<li style="margin:3px 0">' + esc(x) + '</li>').join('') + '</ul>'
  : '<p style="color:#6b7280;margin:6px 0 14px">None.</p>');
const h2 = (t) => '<h2 style="font-size:16px;margin:24px 0 8px;padding-bottom:6px;border-bottom:1px solid #e5e7eb">' + esc(t) + '</h2>';
const h3 = (t) => '<h3 style="font-size:14px;margin:16px 0 4px">' + esc(t) + '</h3>';
const row = (k, v) => '<tr><td style="padding:3px 18px 3px 0;color:#6b7280;white-space:nowrap;vertical-align:top">' + esc(k) + '</td><td style="padding:3px 0">' + v + '</td></tr>';
const table = (rows) => '<table style="border-collapse:collapse;font-size:14px;margin:12px 0">' + rows.join('') + '</table>';
const box = (html) => '<div style="border:1px solid #d97706;border-left-width:4px;background:#fffbeb;padding:10px 16px;margin:10px 0">' + html + '</div>';
const warn = (html) => '<p style="color:#b45309">' + html + '</p>';
// title is plain text, body is HTML that the caller has already escaped.
const page = (color, tag, title, body, footer) => '<div style="font-family:Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;max-width:760px">'
  + '<div style="border-top:4px solid ' + color + ';padding:14px 0 4px"><span style="color:' + color + ';font-size:12px;font-weight:bold;letter-spacing:1px">' + esc(tag) + '</span>'
  + '<div style="font-size:20px;font-weight:bold;line-height:1.3">' + esc(title) + '</div></div>'
  + body
  + (footer ? '<p style="color:#9ca3af;font-size:12px;border-top:1px solid #e5e7eb;padding-top:10px;margin-top:24px">' + esc(footer) + '</p>' : '') + '</div>';
const subjectLine = (s) => s.replace(/[\r\n]+/g, ' ').slice(0, 200);
