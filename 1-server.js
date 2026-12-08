// Gym log API. No dependencies. Stores sets in a Supabase table via REST.
const http = require('http');
const crypto = require('crypto');

const PIN = process.env.GYM_PIN || '';
const SB_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SB_KEY = process.env.SUPABASE_SERVICE_KEY || '';
const TABLE = 'gym_sets';

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type, x-pin',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
};

function send(res, code, body) {
  res.writeHead(code, { ...cors, 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function pinOk(req) {
  const got = String(req.headers['x-pin'] || '');
  if (!PIN || !got) return false;
  const a = crypto.createHash('sha256').update(got).digest();
  const b = crypto.createHash('sha256').update(PIN).digest();
  return crypto.timingSafeEqual(a, b);
}

async function sb(path, opts = {}) {
  const r = await fetch(`${SB_URL}/rest/v1/${path}`, {
    ...opts,
    headers: { apikey: SB_KEY, Authorization: `Bearer ${SB_KEY}`, 'content-type': 'application/json', Prefer: 'return=representation', ...(opts.headers || {}) },
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`db ${r.status}: ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

const clip = (v, n) => String(v == null ? '' : v).slice(0, n);

// simple per-IP throttle on wrong pins
const fails = new Map();
function throttled(ip) {
  const f = fails.get(ip);
  return f && f.count >= 8 && Date.now() - f.t < 15 * 60 * 1000;
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/' || url.pathname === '/health') return send(res, 200, { ok: true });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  if (throttled(ip)) return send(res, 429, { error: 'too many tries, wait 15 minutes' });
  if (!pinOk(req)) {
    const f = fails.get(ip) || { count: 0, t: 0 };
    fails.set(ip, { count: f.count + 1, t: Date.now() });
    return send(res, 401, { error: 'wrong pin' });
  }
  fails.delete(ip);
  try {
    if (url.pathname === '/api/check' && req.method === 'GET') return send(res, 200, { ok: true });
    if (url.pathname === '/api/sets' && req.method === 'GET') {
      const rows = await sb(`${TABLE}?select=id,d,e,w,r,n&order=d.desc,id.desc&limit=2000`);
      return send(res, 200, rows);
    }
    if (url.pathname === '/api/sets' && req.method === 'POST') {
      let raw = '';
      for await (const c of req) { raw += c; if (raw.length > 5000) return send(res, 413, { error: 'too big' }); }
      const b = JSON.parse(raw || '{}');
      const row = { d: clip(b.d, 10), e: clip(b.e, 80), w: clip(b.w, 20), r: clip(b.r, 80), n: clip(b.n, 300) };
      if (!/^\d{4}-\d{2}-\d{2}$/.test(row.d) || !row.e.trim() || !row.r.trim()) return send(res, 400, { error: 'date, exercise and reps needed' });
      const out = await sb(TABLE, { method: 'POST', body: JSON.stringify(row) });
      return send(res, 200, out[0]);
    }
    const m = url.pathname.match(/^\/api\/sets\/(\d+)$/);
    if (m && req.method === 'DELETE') {
      await sb(`${TABLE}?id=eq.${m[1]}`, { method: 'DELETE' });
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'not found' });
  } catch (err) {
    console.error(err.message);
    return send(res, 500, { error: 'server error' });
  }
});

server.listen(process.env.PORT || 3000, () => console.log('gymlog api up'));
