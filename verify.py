"""Drop-in verifier for merchants (Python 3.8+, stdlib only). Pass the RAW request body string."""
import base64, hashlib, hmac, json, sys, time


def verify_webhook(secret, headers, body, tolerance=300, now=None):
    msg_id, ts, sigs = headers.get("webhook-id"), headers.get("webhook-timestamp"), headers.get("webhook-signature")
    if not (msg_id and ts and sigs):
        raise ValueError("missing webhook headers")
    if abs((time.time() if now is None else now) - int(ts)) > tolerance:
        raise ValueError("timestamp outside tolerance")
    key = base64.b64decode(secret[len("whsec_"):])
    digest = hmac.new(key, f"{msg_id}.{ts}.{body}".encode(), hashlib.sha256).digest()
    expected = "v1," + base64.b64encode(digest).decode()
    if not any(hmac.compare_digest(s, expected) for s in sigs.split(" ")):
        raise ValueError("invalid signature")
    return json.loads(body)


if __name__ == "__main__":
    # Used by demo.js to prove Node-signed payloads verify in Python: stdin = {secret, headers, body, now}
    a = json.load(sys.stdin)
    try:
        verify_webhook(a["secret"], a["headers"], a["body"], now=a.get("now"))
        print("ok")
    except ValueError as e:
        print(e)
