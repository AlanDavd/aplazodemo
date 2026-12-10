// Drop-in verifier for merchants (Node). Pass the RAW request body string.
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyWebhook(secret, headers, body, { toleranceSec = 300, now = Date.now() } = {}) {
  const id = headers['webhook-id'], ts = headers['webhook-timestamp'], sigs = headers['webhook-signature'];
  if (!id || !ts || !sigs) throw new Error('missing webhook headers');
  if (Math.abs(now / 1000 - Number(ts)) > toleranceSec) throw new Error('timestamp outside tolerance');
  const expected = Buffer.from('v1,' + createHmac('sha256', Buffer.from(secret.slice(6), 'base64')).update(`${id}.${ts}.${body}`).digest('base64'));
  const ok = sigs.split(' ').some((s) => { const b = Buffer.from(s); return b.length === expected.length && timingSafeEqual(b, expected); });
  if (!ok) throw new Error('invalid signature');
  return JSON.parse(body);
}
