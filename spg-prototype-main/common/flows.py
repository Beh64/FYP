"""The message text of every sequence diagram in the technical documentation, word for word.

Each payment's step list (the "trace" on the outcome page) is built from these strings, so what the prototype
reports at each step is the label printed on the matching arrow in the TD. Figure and step numbers are the
numbers drawn on the diagrams.

  Figure 10  low-risk card payment                      Figure 20  secure card payment (encryption, TLS, signatures)
  Figure 11  step-up verification                       Figure 21  PayNow QR payment with signed bank callback
  Figure 12  sign in with MFA
  Figure 13  analyst approves a held payment
  Figure 14  webhook delivery and UNKNOWN reconciliation

`{placeholders}` mark the values the TD shows as examples (for instance "score 22 (Allow)").
Some arrows are not in a payment's own trace because the prototype cannot see them (the merchant's redirect,
the analyst's clicks, TLS handshakes); the TD says they happen, the prototype just does not record them.
"""
from __future__ import annotations

TITLES = {
    10: "Low-risk card payment",
    11: "Step-up verification",
    12: "Sign in with MFA",
    13: "Analyst approves a held payment",
    14: "Webhook delivery and UNKNOWN reconciliation",
    20: "Secure card payment (encryption, mutual TLS, signatures)",
    21: "PayNow QR payment with signed bank callback",
}

FLOWS: dict[int, dict[int, str]] = {
    10: {
        1: "POST /v1/payment_sessions (HMAC, Idempotency-Key)",
        2: "verify key, signature, timestamp within 5 min",
        3: "201 session id + checkout URL",
        4: "redirect to checkout URL",
        5: "GET /checkout/{session}",
        6: "checkout page (amount bound in signed token)",
        7: "POST /tokens (card no., expiry, CVC) from iframe",
        8: "Luhn + test-BIN check, encrypt PAN (AES-256-GCM)",
        9: "card token",
        10: "POST /checkout/{session}/confirm (token)",
        11: "score(payment features)",
        12: "score {score} ({band}) + reasons",
        13: "authorise(token, amount)",
        14: "authorisation request",
        15: "approved, auth code",
        16: "approved",
        17: "state SUCCEEDED, Ed25519 receipt, audit event",
        18: "outcome page + receipt",
        19: "enqueue webhook + email",
        20: "POST payment.succeeded (signed)",
        21: "200 OK",
    },
    11: {
        1: "confirm payment (token)",
        2: "score(features)",
        3: "score {score} + reasons",
        4: "state REQUIRES_ACTION",
        5: "step-up page (detection logic not shown)",
        6: "TOTP code or passkey assertion",
        7: "verify TOTP (RFC 6238) / WebAuthn",
        8: "email 6-digit code to checkout email",
        9: "code from email",
        10: "verify code (hashed, 5 min expiry)",
        11: "increment attempt counter",
        12: "ok",
        13: "state PROCESSING, call acquirer",
        14: "continue to outcome",
        15: "failed",
        16: "state BLOCKED, add to review queue",
        17: "payment could not be verified",
    },
    12: {
        1: "email + password",
        2: "POST /auth/login",
        3: "check rate limit / lockout",
        4: "load user + Argon2id hash",
        5: "verify password",
        6: "failed count + 1 (lock after 5)",
        7: "generic error",
        8: "MFA required (pending session)",
        9: "TOTP code or passkey",
        10: "POST /auth/mfa",
        11: "verify TOTP / WebAuthn signature",
        12: "create session",
        13: "audit event login.success",
        14: "HttpOnly Secure cookie, role home page",
    },
    13: {
        1: "open review queue",
        2: "GET /backoffice/reviews?status=HELD",
        3: "held payments (masked card only)",
        4: "open case, read reasons + history",
        5: "Approve + reason",
        6: "POST /backoffice/reviews/{id}/decision",
        7: "check role ANALYST + MFA session",
        8: "append decision (actor, reason, prev_hash)",
        9: "authorise(token, amount)",
        10: "authorisation request",
        11: "approved",
        12: "approved",
        13: "HELD to PROCESSING to SUCCEEDED",
        14: "webhook + email",
        15: "case closed",
    },
    14: {
        1: "enqueue payment.succeeded",
        2: "take job",
        3: "sign timestamp + body (HMAC-SHA256)",
        4: "POST with SPG-Signature header",
        5: "200",
        6: "mark delivered",
        7: "retry with back-off (1m, 5m, 30m, 2h, 6h)",
        8: "status of payments UNKNOWN > 1 min",
        9: "final result",
        10: "UNKNOWN to SUCCEEDED / FAILED (never re-submit)",
    },
    20: {
        1: "POST /tokens {PAN, expiry, CVC}",
        2: "Luhn + test-BIN check",
        3: "newDataKey()",
        4: "random 256-bit DEK + DEK wrapped by KEK (AES-KW)",
        5: "ciphertext = AES-256-GCM(DEK, PAN, nonce), discard plain DEK",
        6: "fingerprint = HMAC-SHA256(k_fp, PAN)",
        7: "card token tok_... + last4 + brand (CVC kept in memory 60 s)",
        8: "confirm(session token, card token)",
        9: "verify session-token HMAC, amount from server, not browser",
        10: "fraud score Allow, payment PROCESSING",
        11: "authorise(token, amount, nonce)",
        12: "unwrap(wrapped DEK, KEK version)",
        13: "decrypt PAN in memory only",
        14: "auth request {PAN, CVC, amount, nonce}",
        15: "{approved, auth code, nonce} + ECDSA P-256 signature",
        16: "verify acquirer signature + nonce, wipe PAN and CVC",
        17: "approved, auth code",
        18: "state SUCCEEDED, integrity MAC = HMAC-SHA256(payment row)",
        19: "receipt signed with Ed25519 (key ID)",
        20: "append event, hash = SHA-256(prev_hash + event)",
        21: "outcome + signed receipt",
    },
    21: {
        1: "POST /v1/payment_sessions (HMAC) method=paynow",
        2: "session + checkout URL",
        3: "open checkout, choose PayNow",
        4: "fraud score Allow",
        5: "build SGQR payload (EMVCo): proxy UEN, amount, ref, expiry 10 min",
        6: "append CRC16 checksum, sign ref with HMAC",
        7: "QR code + countdown",
        8: "customer scans QR in banking app (simulator page)",
        9: "check CRC16, amount, expiry",
        10: "POST /callbacks/paynow (mutual TLS) {ref, amount, bank txn id} + signature",
        11: "verify bank signature, ref, amount and not already paid",
        12: "state SUCCEEDED, integrity MAC, Ed25519 receipt, audit event",
        13: "success page (browser polls status)",
        14: "enqueue webhook",
        15: "payment.succeeded (HMAC signed)",
    },
}

# Notes drawn on the diagrams (yellow boxes)
NOTES = {
    20: ["TLS 1.3 (Let's Encrypt certificate)", "mutual TLS, internal SPG CA certificates",
         "mutual TLS, acquirer certificate pinned"],
    14: ["Reconciling UNKNOWN payments"],
}


def text(fig: int, step: int, **values) -> str:
    """The label on arrow `step` of Figure `fig`, with the example values filled in."""
    return FLOWS[fig][step].format(**values) if values else FLOWS[fig][step]


def entry(fig: int, step: int, **values) -> dict:
    return {"fig": fig, "step": step, "text": text(fig, step, **values)}
