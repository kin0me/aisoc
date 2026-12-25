const genCode = () => {
  try { const b = new Uint32Array(1); globalThis.crypto.getRandomValues(b); return String(100000 + (b[0] % 900000)); }
  catch (e) { return String(100000 + Math.floor(Math.random() * 900000)); }
};
