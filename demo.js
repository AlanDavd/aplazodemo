// Proof: receiver down 10 min → every event arrives after recovery; tampered/replayed payloads rejected;
// secret rotation without downtime; dead-letter + replay; Python verifier interop. Runs on a virtual clock.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createApp, createService, EVENT_TYPES } from './server.js';
import { verifyWebhook } from './verify.js';

const MIN = 60_000;
const clock = { t: Date.parse('2026-12-10T12:00:00Z') };
const t0 = clock.t;
const svc = createService({ now: () => clock.t });
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${srv.address().port}`)));
const drain = async () => { for (let t; (t = svc.nextDueAt()) != null; ) { clock.t = Math.max(clock.t, t); await svc.runDue(); } };

// Merchant's receiver: returns 500 while "down", verifies every delivery, dedupes on webhook-id.
let secret, downUntil = t0 + 10 * MIN;
const received = new Map(), captured = [];
const receiver = createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  if (clock.t < downUntil) return res.writeHead(500).end();
  try {
    const evt = verifyWebhook(secret, req.headers, body, { now: clock.t });
    if (!received.has(req.headers['webhook-id'])) received.set(req.headers['webhook-id'], { evt, at: clock.t });
    const { 'webhook-id': id, 'webhook-timestamp': ts, 'webhook-signature': sig } = req.headers;
    captured.push({ headers: { 'webhook-id': id, 'webhook-timestamp': ts, 'webhook-signature': sig }, body, at: clock.t });
    res.writeHead(204).end();
  } catch (e) { res.writeHead(401).end(e.message); }
});
const receiverUrl = await listen(receiver);
const apiUrl = await listen(createApp(svc));
const api = async (method, path, body, merchant = 'm_123') => {
  const r = await fetch(apiUrl + path, { method, headers: { 'x-merchant-id': merchant }, body: body && JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
};

// 1. Registered endpoint (no per-request webhookUrl); non-https URLs refused.
assert.equal((await api('POST', '/v1/endpoints', { url: 'http://evil.example.com/hook' })).status, 400);
const ep = (await api('POST', '/v1/endpoints', { url: receiverUrl + '/aplazo' })).json;
secret = ep.secret;
console.log('✓ endpoint registered, secret issued instantly; plain-http external URL rejected');

// 2. Receiver down 10 minutes while the full loan lifecycle fires.
for (const type of EVENT_TYPES) svc.emit('m_123', type, { loanId: 101, cartId: 'cart-9', status: type });
await drain();
assert.equal(received.size, EVENT_TYPES.length);
assert.deepEqual([...received.values()].map((r) => r.evt.type).sort(), [...EVENT_TYPES].sort());
assert.ok([...received.values()].every((r) => r.at >= downUntil));
const log = (await api('GET', '/v1/deliveries')).json;
assert.ok(log.every((d) => d.status === 'delivered' && d.attempts > 1));
console.log(`✓ receiver down 10 min → ${received.size}/${EVENT_TYPES.length} event types delivered after recovery (${log[0].attempts} attempts each), merchant never polled`);

// 3. Tampering and replay are rejected.
const good = captured[0];
const post = (headers, body) => fetch(receiverUrl, { method: 'POST', headers, body }).then((r) => r.status);
assert.equal(await post(good.headers, good.body.replace('"loanId":101', '"loanId":999')), 401);
clock.t += 10 * MIN;
assert.equal(await post(good.headers, good.body), 401);
console.log('✓ tampered body → 401; captured delivery replayed 10 min later → 401 (timestamp tolerance)');

// 4. Python verifier accepts the same Node-signed payload and rejects a tampered one.
const py = (body) => execFileSync('python3', ['verify.py'], { input: JSON.stringify({ secret, headers: good.headers, body, now: good.at / 1000 }) }).toString().trim();
assert.equal(py(good.body), 'ok');
assert.equal(py(good.body.replace('101', '999')), 'invalid signature');
console.log('✓ Python verifier: valid → ok, tampered → invalid signature');

// 5. Secret rotation: both signatures sent during grace period, so the merchant can switch at their own pace.
const oldSecret = secret;
const rotated = (await api('POST', `/v1/endpoints/${ep.id}/rotate`)).json;
svc.emit('m_123', 'refund.requested', { loanId: 101, amount: 500 });
await drain();
const dual = captured.at(-1);
assert.equal(dual.headers['webhook-signature'].split(' ').length, 2);
verifyWebhook(oldSecret, dual.headers, dual.body, { now: dual.at });
verifyWebhook(rotated.secret, dual.headers, dual.body, { now: dual.at });
secret = rotated.secret;
console.log('✓ rotation: deliveries carry old+new signatures for 24h; both secrets verify');

// 6. Permanent outage → dead-letter after ~24h; merchant replays it once fixed.
downUntil = Infinity;
const before = clock.t;
svc.emit('m_123', 'loan.cancelled', { loanId: 202 });
await drain();
const dead = (await api('GET', '/v1/deliveries?status=dead')).json;
assert.equal(dead.length, 1);
console.log(`✓ dead-lettered after ${dead[0].attempts} attempts over ${((clock.t - before) / 3600_000).toFixed(1)}h (${dead[0].last_error})`);
assert.equal((await api('POST', `/v1/deliveries/${dead[0].id}/replay`, null, 'm_other')).status, 404);
downUntil = 0;
assert.equal((await api('POST', `/v1/deliveries/${dead[0].id}/replay`)).status, 202);
await drain();
assert.ok([...received.values()].some((r) => r.evt.data.loanId === 202));
console.log('✓ replay endpoint redelivers the dead-lettered event (other merchants get 404)');

console.log('\nAll Aplazo proofs passed.');
process.exit(0);
