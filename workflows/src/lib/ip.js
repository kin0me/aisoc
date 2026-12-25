const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
function isIPv6(s) {
  if (typeof s !== 'string' || s.length > 45 || !s.includes(':')) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const groups = [];
  for (const h of halves) if (h) groups.push(...h.split(':'));
  let extra = 0;
  if (groups.length && groups[groups.length - 1].includes('.')) {
    if (!IPV4.test(groups.pop())) return false;
    extra = 2;
  }
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const count = groups.length + extra;
  return halves.length === 2 ? count < 8 : count === 8;
}
const v4int = (ip) => ip.split('.').reduce((acc, o) => acc * 256 + Number(o), 0);
function inCidr4(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  if (!IPV4.test(base)) return false;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((v4int(ip) & mask) >>> 0) === ((v4int(base) & mask) >>> 0);
}
// Private, shared, loopback, link-local, documentation, benchmarking, multicast and reserved ranges.
const RESERVED_V4 = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
  '224.0.0.0/4', '240.0.0.0/4'];
function normIp(v) {
  if (v == null) return null;
  let s = String(v).trim();
  if (/^::ffff:/i.test(s) && IPV4.test(s.slice(7))) s = s.slice(7);
  if (IPV4.test(s)) return { ip: s, v: 4 };
  if (isIPv6(s)) return { ip: s.toLowerCase(), v: 6 };
  return null;
}
function isPublic(o) {
  if (!o) return false;
  if (o.v === 4) return !RESERVED_V4.some((c) => inCidr4(o.ip, c));
  const g = o.ip.split(':');
  const g0 = (g[0] || '0').padStart(4, '0');
  if (g0 === '0000') return false;                                               // ::, ::1, mapped addresses
  if (/^fe[89ab]/.test(g0) || /^f[cd]/.test(g0) || /^ff/.test(g0)) return false; // link-local, ULA, multicast
  if (g0 === '2001' && (g[1] || '').padStart(4, '0') === '0db8') return false;   // documentation
  return true;
}
