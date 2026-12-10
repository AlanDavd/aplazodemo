# Aplazo: signed, complete webhook event stream

Today: one webhook (`Activo`), no signature, no documented retries, a per-request `webhookUrl`, and polling for everything else.

This demo adds:
- 6 lifecycle events: `loan.approved|declined|abandoned|cancelled`, `refund.requested|completed`
- Standard Webhooks signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`), plus secret rotation with dual signatures for 24h
- Registered https endpoints (no per-request URLs), about 24h of exponential retries, a dead-letter queue, a delivery log, and `POST /v1/deliveries/:id/replay`
- Drop-in verifiers: `verify.js` and `verify.py` (stdlib only)

```
node demo.js     # proof, about 1s, runs on a virtual clock
node server.js   # API on :3000 (sqlite file webhooks.db)
```
Requires Node 24 or later and python3. No dependencies.
