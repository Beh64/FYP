"""VaultController: tokenises cards and authorises with the acquirer; the only code that sees a card number
(tech doc 6.3, Figures 11 and 12).

* tokenise: Luhn + test-BIN check, newDataKey() from the Key Manager, ciphertext = AES-256-GCM(DEK, PAN, nonce),
  fingerprint = HMAC-SHA256(k_fp, PAN); returns tok_... + last4 + brand. The CVC is kept in memory for 60 seconds.
* authorise (internal): mark the token used, unwrap the DEK, decrypt the PAN in memory only, send the authorisation
  request to the Simulated Acquirer, verify the acquirer's ECDSA P-256 signature and nonce, wipe the PAN and CVC,
  and return approved / declined / no_reply.

The CVC is held for 60 seconds as the TD says. A payment that is authorised later (after a step-up code, or after an
analyst approves it) is therefore authorised without a CVC, as a stored-credential payment.

The vault is a separate process with its own database, so it cannot write spg-api's step list. It reports which
diagram arrows it performed (the `flow` of a token, the `events` of an authorisation) and spg-api records them.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from contextlib import closing

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import acquirer_reply, config, trace
from common.boundary.acquirer_gateway import AcquirerGateway
from common.crypto import b64, card_brand, hmac_sha256, luhn_ok
from common.errors import fail
from common.keymanager import KeyManager
from vault.entity.card_token import CardToken

CVC_TTL = 60


class VaultController:
    def __init__(self) -> None:
        kek = config.key_ids()["kek"]
        self.keys = KeyManager({kek: config.secret("kek_v1")}, kek)
        self.fingerprint_key = config.secret("fingerprint_key")
        self.acquirer_pub = config.public_key("acquirer_ecdsa_p256")
        self._cvc: dict[str, tuple[str, float]] = {}   # token -> (cvc, expires_at); memory only, never written to disk

    # ------------------------------------------------------------------ Figure 11: tokenise
    def tokenise(self, pan: str, exp: str, cvc: str, flow: trace.Arrows) -> dict:
        """tokenise(card): a token, the last 4 digits and the brand. `flow` already holds step 1 from CardFieldFrame."""
        flow.add(11, 2)
        pan = self.validate_card(pan, cvc, flow)
        token = "tok_" + secrets.token_urlsafe(12)
        ciphertext, nonce, wrapped, kek_version = self.encrypt_card(pan, token, flow)
        fingerprint = hmac_sha256(self.fingerprint_key, pan.encode())
        flow.add(11, 5)
        flow.add(11, 6)
        with closing(CardToken.connect()) as c:
            CardToken.create(c, token, pan[-4:], card_brand(pan), exp, fingerprint, ciphertext, nonce, wrapped,
                             kek_version, flow.as_flow())
            c.commit()
        self._cvc[token] = (cvc, time.time() + CVC_TTL)
        return {"token": token, "last4": pan[-4:], "brand": card_brand(pan)}

    def validate_card(self, pan: str, cvc: str, flow: trace.Arrows | None = None) -> str:
        """validate_card(): Luhn + test-BIN check (and the security code's shape). Returns the cleaned card number."""
        if flow is not None:
            flow.add(11, 3)
        pan = pan.replace(" ", "").replace("-", "")
        if not luhn_ok(pan):
            fail(400, "invalid_card", "Card number is not valid.")
        if pan not in config.TEST_CARDS:   # the test-BIN allow-list
            fail(400, "invalid_card", "Only published test cards are accepted in this sandbox.")
        if not (cvc.isdigit() and len(cvc) in (3, 4)):
            fail(400, "invalid_card", "Security code must be 3 or 4 digits.")
        return pan

    def encrypt_card(self, pan: str, token: str, flow: trace.Arrows | None = None) -> tuple[bytes, bytes, bytes, str]:
        """encrypt_card(): a new data key, AES-256-GCM over the number, the key wrapped by the master key.
        Returns (ciphertext, nonce, wrapped DEK, KEK version)."""
        if flow is not None:
            flow.add(11, 4)
        dek, wrapped, kek_version = self.keys.new_data_key()                  # Key Manager: newDataKey()
        nonce = os.urandom(12)                                                 # 96-bit nonce; every DEK is new, so never reused
        ciphertext = AESGCM(dek).encrypt(nonce, pan.encode(), token.encode())  # token as AAD binds it to this row
        del dek                                                                # discard the plain DEK
        return ciphertext, nonce, wrapped, kek_version

    # ------------------------------------------------------------------ Figure 12: card_info
    def card_info(self, token: str) -> dict:
        """card_info(card token): what spg-api may know about a token: never the card number."""
        flow = trace.Arrows().add(12, 3)
        with closing(CardToken.connect()) as c:
            row = CardToken.load(c, token)
        if not row:
            fail(404, "unknown_token", "unknown token")
        flow.add(12, 4)
        flow.add(12, 5)
        return {"last4": row["last4"], "brand": row["brand"], "fingerprint": row["fingerprint"],
                "flow": json.loads(row["flow"]) + flow.as_flow()}

    # ------------------------------------------------------------------ Figure 12: authorise
    def authorise(self, token: str, payment_ref: str, amount_cents: int, currency: str) -> dict:
        """authorise(card token, amount, nonce): {result: approved|declined|no_reply, auth_code, reason, events}."""
        events = ["authorise"]
        with closing(CardToken.connect()) as c, c:
            row = CardToken.mark_used(c, token, payment_ref)   # one token pays for one payment
        events.append("mark_used")
        cvc, exp_at = self._cvc.pop(token, (None, 0))
        if exp_at < time.time():
            cvc = None   # held for 60 s only: this is a stored-credential authorisation

        pan = self.decrypt_card(row, token)
        events.append("decrypt")
        acquirer_nonce = secrets.token_hex(16)
        body = {"pan": pan, "exp": row["exp"], "cvc": cvc, "amount_cents": amount_cents, "currency": currency,
                "payment_ref": payment_ref, "nonce": acquirer_nonce}
        events.append("request")
        try:
            raw = AcquirerGateway.authorise(body)
        finally:
            pan = cvc = body = None   # wipe the card number and CVC straight away

        reply = self.verify_reply(raw, acquirer_nonce, payment_ref, amount_cents)
        if reply is None:
            # no reply in time, or a reply that is not genuine: SPG must not guess, it reconciles (never re-submits)
            return {"result": "no_reply", "auth_code": None, "reason": "no_valid_reply" if raw else "timeout",
                    "events": events}
        events += ["reply", "verified"]
        return {"result": reply["result"], "auth_code": reply.get("auth_code"), "reason": reply.get("reason"),
                "events": events}

    def decrypt_card(self, row: dict, token: str) -> str:
        """decrypt_card(): unwrap the data key and decrypt the card number, in memory only."""
        dek = None
        try:
            dek = self.keys.unwrap(row["wrapped_dek"], row["kek_version"])                  # unwrap(wrapped DEK, KEK version)
            return AESGCM(dek).decrypt(row["nonce"], row["ciphertext"], token.encode()).decode()
        except (InvalidTag, ValueError):
            fail(500, "card_data_corrupt", "stored card data failed its integrity check")
        finally:
            dek = None

    def verify_reply(self, raw: dict | None, nonce: str, payment_ref: str, amount_cents: int) -> dict | None:
        """verify_reply(): the acquirer's ECDSA signature, our nonce, and that the reply is about this payment."""
        reply = acquirer_reply.verify(self.acquirer_pub, raw, nonce) if raw else None
        if reply is None or reply.get("payment_ref") != payment_ref or reply.get("amount_cents") != amount_cents:
            return None
        return reply

    # ------------------------------------------------------------------ refunds and the demo panel
    def refund(self, payment_ref: str, amount_cents: int) -> dict:
        """Sends a refund to the acquirer and returns its verified answer (PAY-04)."""
        nonce = secrets.token_hex(16)
        raw = AcquirerGateway.refund(payment_ref, amount_cents, nonce)
        if raw is None:
            return {"result": "no_reply", "reason": "timeout"}
        reply = acquirer_reply.verify(self.acquirer_pub, raw, nonce)
        if not reply:
            return {"result": "no_reply", "reason": "no_valid_reply"}
        return {"result": reply["result"], "reason": reply.get("reason"), "refund_ref": reply.get("refund_ref")}

    def stored_rows(self) -> list[dict]:
        """What is actually stored (no plaintext exists): for the security demo page."""
        with closing(CardToken.connect()) as c:
            out = CardToken.recent(c)
        return [{"token": r["token"], "last4": r["last4"], "brand": r["brand"], "kek_version": r["kek_version"],
                 "ciphertext": b64(r["ciphertext"]), "nonce": b64(r["nonce"]), "wrapped_dek": b64(r["wrapped_dek"])}
                for r in out]

    def reset(self) -> None:
        with closing(CardToken.connect()) as c:
            CardToken.delete_all(c)
            c.commit()
        self._cvc.clear()
