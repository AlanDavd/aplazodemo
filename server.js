// Signed, durable webhook delivery for Aplazo merchants.
// Registered endpoints, Standard Webhooks signing, ~24h retries, dead-letter queue, delivery log + replay.
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';

export const EVENT_TYPES = ['loan.approved', 'loan.declined', 'loan.abandoned', 'loan.cancelled', 'refund.requested', 'refund.completed'];
// 5s, 30s, 2m, 10m, 30m, 1h, 2h, 4h, 8h, 8h  ≈ 24h of retries before dead-letter
export const RETRY_SCHEDULE = [5, 30, 120, 600, 1800, 3600, 7200, 14400, 28800, 28800].map((s) => s * 1000);
const ROTATION_GRACE_MS = 24 * 3600 * 1000;

export const newSecret = () => 'whsec_' + randomBytes(24).toString('base64');
export const sign = (secret, id, ts, body) =>
  'v1,' + createHmac('sha256', Buffer.from(secret.slice(6), 'base64')).update(`${id}.${ts}.${body}`).digest('base64');

function checkUrl(raw) {
  const u = new URL(raw);
  const local = ['localhost', '127.0.0.1'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) throw new Error('endpoint must be https');
  return u.toString();
}

export function createService({ file = ':memory:', now = Date.now, schedule = RETRY_SCHEDULE, timeoutMs = 15000 } = {}) {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE IF NOT EXISTS endpoints (id TEXT PRIMARY KEY, merchant_id TEXT, url TEXT, secret TEXT, old_secret TEXT, old_until INTEGER);
    CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, merchant_id TEXT, type TEXT, body TEXT, created_at INTEGER);
    CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY, msg_id TEXT, endpoint_id TEXT, status TEXT,
      attempts INTEGER DEFAULT 0, next_at INTEGER, last_error TEXT, delivered_at INTEGER);`);

  async function attempt(d) {
    const ts = String(Math.floor(now() / 1000));
    let sig = sign(d.secret, d.msg_id, ts, d.body);
    if (d.old_secret && d.old_until > now()) sig += ' ' + sign(d.old_secret, d.msg_id, ts, d.body);
    let error = null;
    try {
      const res = await fetch(d.url, {
        method: 'POST', redirect: 'manual', body: d.body, signal: AbortSignal.timeout(timeoutMs),
        headers: { 'content-type': 'application/json', 'webhook-id': d.msg_id, 'webhook-timestamp': ts, 'webhook-signature': sig },
      });
      await res.body?.cancel();
      if (!res.ok) error = `HTTP ${res.status}`;
    } catch (e) { error = e.cause?.code ?? e.name; }
    const attempts = d.attempts + 1;
    if (!error) db.prepare(`UPDATE deliveries SET status='delivered', attempts=?, delivered_at=?, last_error=NULL WHERE id=?`).run(attempts, now(), d.id);
    else if (attempts > schedule.length) db.prepare(`UPDATE deliveries SET status='dead', attempts=?, last_error=? WHERE id=?`).run(attempts, error, d.id);
    else db.prepare(`UPDATE deliveries SET attempts=?, last_error=?, next_at=? WHERE id=?`).run(attempts, error, now() + schedule[attempts - 1], d.id);
  }

  return {
    registerEndpoint(merchantId, url) {
      const ep = { id: 'ep_' + randomUUID(), url: checkUrl(url), secret: newSecret() };
      db.prepare('INSERT INTO endpoints (id, merchant_id, url, secret) VALUES (?,?,?,?)').run(ep.id, merchantId, ep.url, ep.secret);
      return ep;
    },
    endpoint: (id) => db.prepare('SELECT * FROM endpoints WHERE id=?').get(id),
    rotateSecret(endpointId) {
      const secret = newSecret();
      db.prepare('UPDATE endpoints SET old_secret=secret, old_until=?, secret=? WHERE id=?').run(now() + ROTATION_GRACE_MS, secret, endpointId);
      return { secret, old_secret_valid_until: new Date(now() + ROTATION_GRACE_MS).toISOString() };
    },
    emit(merchantId, type, data) {
      if (!EVENT_TYPES.includes(type)) throw new Error(`unknown event type: ${type}`);
      const id = 'msg_' + randomUUID();
      const body = JSON.stringify({ type, timestamp: new Date(now()).toISOString(), data });
      db.prepare('INSERT INTO messages VALUES (?,?,?,?,?)').run(id, merchantId, type, body, now());
      for (const ep of db.prepare('SELECT id FROM endpoints WHERE merchant_id=?').all(merchantId))
        db.prepare(`INSERT INTO deliveries (msg_id, endpoint_id, status, next_at) VALUES (?,?,'pending',?)`).run(id, ep.id, now());
      return id;
    },
    // ponytail: sequential worker, fan out per endpoint if throughput matters
    async runDue() {
      const due = db.prepare(`SELECT d.*, m.body, e.url, e.secret, e.old_secret, e.old_until FROM deliveries d
        JOIN messages m ON m.id=d.msg_id JOIN endpoints e ON e.id=d.endpoint_id
        WHERE d.status='pending' AND d.next_at<=? ORDER BY d.id`).all(now());
      for (const d of due) await attempt(d);
      return due.length;
    },
    nextDueAt: () => db.prepare(`SELECT MIN(next_at) t FROM deliveries WHERE status='pending'`).get().t,
    deliveries: (merchantId, status) => db.prepare(`SELECT d.id, d.msg_id, m.type, d.endpoint_id, d.status, d.attempts, d.last_error, d.delivered_at
      FROM deliveries d JOIN messages m ON m.id=d.msg_id WHERE m.merchant_id=? AND (? IS NULL OR d.status=?) ORDER BY d.id`).all(merchantId, status, status),
    replay(merchantId, deliveryId) {
      const r = db.prepare(`INSERT INTO deliveries (msg_id, endpoint_id, status, next_at)
        SELECT d.msg_id, d.endpoint_id, 'pending', ? FROM deliveries d JOIN messages m ON m.id=d.msg_id WHERE d.id=? AND m.merchant_id=?`).run(now(), deliveryId, merchantId);
      return r.changes ? Number(r.lastInsertRowid) : null;
    },
  };
}

// ponytail: x-merchant-id stands in for Aplazo's existing merchant auth
export function createApp(svc) {
  return createServer(async (req, res) => {
    const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    try {
      const merchant = req.headers['x-merchant-id'];
      if (!merchant) return send(401, { error: 'missing x-merchant-id' });
      let body = '';
      for await (const c of req) body += c;
      const input = body ? JSON.parse(body) : {};
      const { pathname, searchParams } = new URL(req.url, 'http://x');
      let m;
      if (req.method === 'POST' && pathname === '/v1/endpoints') return send(201, svc.registerEndpoint(merchant, input.url));
      if (req.method === 'POST' && (m = pathname.match(/^\/v1\/endpoints\/([^/]+)\/rotate$/))) {
        if (svc.endpoint(m[1])?.merchant_id !== merchant) return send(404, { error: 'endpoint not found' });
        return send(200, svc.rotateSecret(m[1]));
      }
      if (req.method === 'GET' && pathname === '/v1/deliveries') return send(200, svc.deliveries(merchant, searchParams.get('status')));
      if (req.method === 'POST' && (m = pathname.match(/^\/v1\/deliveries\/(\d+)\/replay$/))) {
        const id = svc.replay(merchant, Number(m[1]));
        return id ? send(202, { delivery_id: id }) : send(404, { error: 'delivery not found' });
      }
      // Internal: Aplazo's loan engine emits lifecycle events here.
      if (req.method === 'POST' && pathname === '/internal/events') return send(201, { id: svc.emit(merchant, input.type, input.data) });
      send(404, { error: 'not found' });
    } catch (e) { send(400, { error: e.message }); }
  });
}

if (import.meta.main) {
  const svc = createService({ file: 'webhooks.db' });
  setInterval(() => svc.runDue(), 1000);
  createApp(svc).listen(3000, () => console.log('Aplazo webhooks on :3000'));
}
