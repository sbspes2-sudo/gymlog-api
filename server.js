// Gym log API. No dependencies. Stores sets in a Supabase table via REST.
const http = require('http');
const crypto = require('crypto');
const { dayNum, dailyLine } = require('./lines');
let webpush = null;
try { webpush = require('web-push'); } catch (e) { console.error('web-push missing'); }

const PIN = process.env.GYM_PIN || '';
const SB_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SB_KEY = process.env.SUPABASE_SERVICE_KEY || '';
const TABLE = 'gym_sets';
const VAPID_PUBLIC = process.env.VAPID_PUBLIC || '';
const VAPID_PRIVATE = process.env.VAPID_PRIVATE || '';
const CRON_TOKEN = process.env.CRON_TOKEN || '';
if (webpush && VAPID_PUBLIC && VAPID_PRIVATE) webpush.setVapidDetails('mailto:gymlog@example.com', VAPID_PUBLIC, VAPID_PRIVATE);

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type, x-pin, x-cron-token',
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

function safeEq(a, b) {
  if (!a || !b) return false;
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(), crypto.createHash('sha256').update(String(b)).digest());
}
async function readJson(req) {
  let raw = '';
  for await (const c of req) { raw += c; if (raw.length > 8000) throw new Error('too big'); }
  return JSON.parse(raw || '{}');
}
const istDate = () => new Date(Date.now() + 19800000).toISOString().slice(0, 10);

async function pushTo(sub, payload) {
  return webpush.sendNotification(sub, JSON.stringify(payload), { TTL: 6 * 3600, urgency: 'normal' });
}

// Sends the one daily push. The last-sent date is claimed atomically in the DB first, so it can never double-send.
async function sendDaily({ dry = false } = {}) {
  const today = istDate();
  const n = dayNum();
  const line = dailyLine(n);
  const subs = await sb('push_subs?select=endpoint,sub');
  if (dry) return { dry: true, today, kind: line.kind, line: line.text, subscribers: subs.length };
  if (!webpush || !VAPID_PUBLIC || !VAPID_PRIVATE) return { error: 'push not configured' };
  if (!subs.length) return { sent: 0, subscribers: 0, note: 'no subscribers' };
  await sb('push_state?on_conflict=k', { method: 'POST', headers: { Prefer: 'resolution=ignore-duplicates,return=minimal' }, body: JSON.stringify({ k: 'last_sent', v: '' }) });
  const claimed = await sb(`push_state?k=eq.last_sent&v=neq.${today}`, { method: 'PATCH', body: JSON.stringify({ v: today }) });
  if (!claimed || !claimed.length) return { skipped: 'already sent today', today };
  const payload = { title: 'Aaj gym gaya? 💪', body: line.text, url: '/?log=1' };
  let ok = 0, gone = 0, failed = 0;
  for (const row of subs) {
    try { await pushTo(row.sub, payload); ok++; }
    catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) { gone++; await sb(`push_subs?endpoint=eq.${encodeURIComponent(row.endpoint)}`, { method: 'DELETE' }).catch(() => {}); }
      else { failed++; console.error('push failed', e.statusCode); }
    }
  }
  if (!ok) await sb(`push_state?k=eq.last_sent`, { method: 'PATCH', body: JSON.stringify({ v: '' }) }).catch(() => {});
  return { today, kind: line.kind, sent: ok, removed: gone, failed };
}

// in-process scheduler: when awake between 19:00 and 21:59 IST, try (the DB claim stops repeats)
setInterval(() => {
  const h = new Date(Date.now() + 19800000).getUTCHours();
  if (h >= 19 && h < 22) sendDaily().then(r => { if (r && r.sent) console.log('daily push', JSON.stringify(r)); }).catch(e => console.error('daily', e.message));
}, 60 * 1000);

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
  if (url.pathname === '/api/cron/daily' && req.method === 'POST') {
    if (!safeEq(req.headers['x-cron-token'], CRON_TOKEN)) return send(res, 401, { error: 'bad token' });
    try { return send(res, 200, await sendDaily({ dry: url.searchParams.get('dry') === '1' })); }
    catch (e) { console.error(e.message); return send(res, 500, { error: 'server error' }); }
  }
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
    if (url.pathname === '/api/push/key' && req.method === 'GET') return send(res, 200, { key: VAPID_PUBLIC });
    if (url.pathname === '/api/push/subscribe' && req.method === 'POST') {
      const b = await readJson(req);
      const sub = b.subscription;
      if (!sub || typeof sub.endpoint !== 'string' || !sub.keys || !sub.keys.p256dh || !sub.keys.auth || !/^https:\/\//.test(sub.endpoint)) return send(res, 400, { error: 'bad subscription' });
      const row = { endpoint: sub.endpoint, sub: { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, device: clip(b.device, 120) };
      await sb('push_subs?on_conflict=endpoint', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify(row) });
      return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/push/unsubscribe' && req.method === 'POST') {
      const b = await readJson(req);
      if (typeof b.endpoint !== 'string') return send(res, 400, { error: 'endpoint needed' });
      await sb(`push_subs?endpoint=eq.${encodeURIComponent(b.endpoint)}`, { method: 'DELETE' });
      return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/push/test' && req.method === 'POST') {
      const b = await readJson(req);
      if (!webpush || !VAPID_PUBLIC || !VAPID_PRIVATE) return send(res, 503, { error: 'push not configured' });
      const rows = await sb(`push_subs?select=sub&endpoint=eq.${encodeURIComponent(String(b.endpoint || ''))}`);
      if (!rows.length) return send(res, 404, { error: 'not subscribed' });
      try { await pushTo(rows[0].sub, { title: 'Gym log', body: 'Test notification. Daily reminder roz 7 baje aayega.', url: '/?log=1' }); return send(res, 200, { ok: true }); }
      catch (e) { return send(res, 502, { error: 'push service said ' + (e.statusCode || 'error') }); }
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
