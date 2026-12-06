"""Ports, paths and keys shared by the services.

Keys are generated on first run into ./keys (which is in .gitignore).
In the real system each service would only receive its own keys as Docker
secrets; here they share one folder to keep the prototype simple, and
callers only use the keys their service is allowed to have.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = Path(__file__).resolve().parent.parent
KEYS = Path(os.getenv("SPG_KEYS", ROOT / "keys"))
DATA = Path(os.getenv("SPG_DATA", ROOT / "data"))
WEB = ROOT / "web"

HOST = os.getenv("SPG_HOST", "127.0.0.1")
API_PORT = int(os.getenv("SPG_API_PORT", "8000"))
VAULT_PORT = int(os.getenv("SPG_VAULT_PORT", "8001"))
ACQUIRER_PORT = int(os.getenv("SPG_ACQUIRER_PORT", "8002"))

# Demo mode switches on the pages that exist only to show the security features: the security panel, the
# "attacker" buttons that edit databases directly, the data reset, the virtual authenticator and the dev inbox.
# Set SPG_DEMO_MODE=0 to run spg-api without them (they then answer 404 and are hidden from /docs).
DEMO_MODE = os.getenv("SPG_DEMO_MODE", "1") != "0"
# Set SPG_COOKIE_SECURE=1 when serving over HTTPS so the session cookie is never sent over plain HTTP. (The tech
# doc says "HttpOnly Secure cookie"; browsers refuse Secure cookies on plain http, so the prototype's default is off.)
COOKIE_SECURE = os.getenv("SPG_COOKIE_SECURE", "0") == "1"

SWEEP_SECONDS = float(os.getenv("SPG_SWEEP_SECONDS", "30"))          # how often stuck payments are looked at
WORKER_POLL_SECONDS = float(os.getenv("SPG_WORKER_POLL", "0.5"))     # how often spg-worker looks for jobs
ACQUIRER_TIMEOUT = float(os.getenv("SPG_ACQUIRER_TIMEOUT", "10"))    # no reply in 10 s -> UNKNOWN (tech doc 6.7)
UNKNOWN_AFTER_SECONDS = float(os.getenv("SPG_UNKNOWN_AFTER", "60"))  # the worker reconciles UNKNOWN older than 1 min
# Webhook retries: 1 m, 5 m, 30 m, 2 h, 6 h (tech doc 7.11.7). Override for tests, e.g. SPG_WEBHOOK_BACKOFF=1,1,1
WEBHOOK_BACKOFF = tuple(float(x) for x in os.getenv("SPG_WEBHOOK_BACKOFF", "60,300,1800,7200,21600").split(","))
HELD_REVIEW_HOURS = float(os.getenv("SPG_HELD_HOURS", "24"))     # how long an analyst has to decide a held payment
STEPUP_MINUTES = 5                                                    # step-up code lifetime (tech doc 6.9.2)
SESSION_MINUTES = 30                                                  # unpaid checkout session expires (tech doc 6.7)

API_ORIGIN = f"http://{HOST}:{API_PORT}"
VAULT_ORIGIN = f"http://{HOST}:{VAULT_PORT}"
ACQUIRER_URL = f"http://{HOST}:{ACQUIRER_PORT}"
BANK_APP_URL = f"{ACQUIRER_URL}/app"                  # the Simulated Bank (PayNow) banking-app page

DEMO_MERCHANT_ID = "m_demo_store"
DEMO_MERCHANT_NAME = "Demo Coffee Store"
DEMO_API_KEY = "pk_test_demo_store"
DEMO_MERCHANT_UEN = "T26LL0001A"                      # demo PayNow proxy (UEN) for the QR code
DEMO_ANALYST_EMAIL = "analyst@spg.example"            # seeded back-office user (password and TOTP are generated)

# Test cards only. Anything else is refused by the vault (the "test-BIN allow-list"). What the Simulated Acquirer
# does with each one:
#   approve ............ approved with an auth code
#   limit_cents ........ approved up to this amount, else declined (insufficient_funds)
#   decline ............ declined with that reason
#   late ............... the acquirer decides at once but answers after the timeout, so SPG sees no reply (UNKNOWN)
TEST_CARDS = {
    "4242424242424242": {"mode": "approve"},
    "5555555555554444": {"mode": "approve", "limit_cents": 5_000},
    "4000000000000002": {"mode": "decline", "reason": "do_not_honour"},
    "4000000000009995": {"mode": "decline", "reason": "insufficient_funds"},
    "4000000000000119": {"mode": "approve", "late": True},
    "4000000000000259": {"mode": "decline", "reason": "do_not_honour", "late": True},
}
LATE_REPLY_SECONDS = ACQUIRER_TIMEOUT + 2

SECRET_FILES = {
    "kek_v1": 32,             # vault master key (wraps data keys)
    "fingerprint_key": 32,    # vault: card fingerprint for fraud rules
    "internal_token": 32,     # stand-in for mutual TLS between services
    "session_key": 32,        # api: signs checkout session tokens and PayNow references
    "integrity_key": 32,      # api: payment record checksum
    "merchant_secret": 32,    # demo merchant's API secret (signs requests to SPG)
    "webhook_secret": 32,     # demo merchant's webhook secret (SPG's worker signs events with it)
    "auth_key": 32,           # api: signs the pending-session token between the password step and the MFA step
    "mfa_key": 32,            # api: wraps each staff member's TOTP secret before it is stored
}


def _write(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_keys() -> None:
    """Create every key once. Safe to call repeatedly."""
    KEYS.mkdir(exist_ok=True)
    DATA.mkdir(exist_ok=True)
    for name, size in SECRET_FILES.items():
        p = KEYS / f"{name}.key"
        if not p.exists():
            _write(p, secrets.token_bytes(size))

    receipt = KEYS / "receipt_ed25519.pem"
    if not receipt.exists():
        k = ed25519.Ed25519PrivateKey.generate()
        _write(receipt, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        (KEYS / "receipt_ed25519.pub.pem").write_bytes(
            k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    acquirer = KEYS / "acquirer_ecdsa_p256.pem"
    if not acquirer.exists():
        k = ec.generate_private_key(ec.SECP256R1())
        _write(acquirer, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        (KEYS / "acquirer_ecdsa_p256.pub.pem").write_bytes(
            k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    meta = KEYS / "key_ids.json"
    if not meta.exists():
        meta.write_text(json.dumps({"kek": "kek-v1", "receipt": "rcpt-" + secrets.token_hex(4)}))

    # Demo sign-in for the fraud analyst: a random password and a random TOTP secret, made once per install.
    for name, make in (("analyst_password", lambda: secrets.token_urlsafe(9)),
                       ("analyst_totp", lambda: base64.b32encode(secrets.token_bytes(20)).decode())):
        p = KEYS / f"{name}.txt"
        if not p.exists():
            _write(p, make().encode())


def staff_secret(name: str) -> str:
    """The seeded analyst's generated password ('analyst_password') or TOTP secret ('analyst_totp')."""
    return (KEYS / f"{name}.txt").read_text().strip()


def secret(name: str) -> bytes:
    return (KEYS / f"{name}.key").read_bytes()


def private_key(name: str):
    return serialization.load_pem_private_key((KEYS / f"{name}.pem").read_bytes(), password=None)


def public_key(name: str):
    return serialization.load_pem_public_key((KEYS / f"{name}.pub.pem").read_bytes())


def key_ids() -> dict:
    return json.loads((KEYS / "key_ids.json").read_text())
