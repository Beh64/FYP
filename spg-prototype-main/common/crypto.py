"""Cryptographic helpers for the SPG prototype.

Everything here uses standard algorithms from the `cryptography` library and
Python's standard library. Nothing is home-made crypto.

  AES-256-GCM envelope encryption .... card numbers (vault)
  AES key wrap (RFC 3394) ............ wrapping data keys with the master key
  HMAC-SHA256 ........................ request signatures, session tokens,
                                       record checksums, card fingerprints
  Ed25519 ............................ receipt signatures
  ECDSA P-256 ........................ simulated bank reply signatures
  SHA-256 ............................ audit log hash chain
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap


# ---------------------------------------------------------------- encoding
def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def canonical(obj: Any) -> bytes:
    """Stable JSON bytes so the same data always gives the same signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


# ---------------------------------------------------------------- HMAC / hashing
def hmac_sha256(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def hmac_ok(key: bytes, message: bytes, signature_hex: str) -> bool:
    # compare_digest takes the same time whether the first or last byte differs,
    # so an attacker cannot guess the signature byte by byte (timing attack).
    return hmac.compare_digest(hmac_sha256(key, message), signature_hex or "")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- envelope encryption
def encrypt_envelope(kek: bytes, plaintext: bytes, aad: bytes) -> dict:
    """Encrypt with a fresh data key (DEK), then wrap the DEK with the master key (KEK).

    `aad` (additional authenticated data) ties the ciphertext to its token, so a
    ciphertext copied onto another token's row will fail to decrypt.
    """
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)  # 96-bit nonce, never reused because every DEK is new
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    wrapped_dek = aes_key_wrap(kek, dek)
    return {"ciphertext": ciphertext, "nonce": nonce, "wrapped_dek": wrapped_dek}


def decrypt_envelope(kek: bytes, ciphertext: bytes, nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if anything was changed."""
    dek = aes_key_unwrap(kek, wrapped_dek)
    return AESGCM(dek).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------- signatures
def ed25519_sign(private_key: ed25519.Ed25519PrivateKey, data: bytes) -> str:
    return b64(private_key.sign(data))


def ed25519_verify(public_key: ed25519.Ed25519PublicKey, data: bytes, signature_b64: str) -> bool:
    try:
        public_key.verify(unb64(signature_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def ecdsa_sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    return b64(private_key.sign(data, ec.ECDSA(hashes.SHA256())))


def ecdsa_verify(public_key: ec.EllipticCurvePublicKey, data: bytes, signature_b64: str) -> bool:
    try:
        public_key.verify(unb64(signature_b64), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- card helpers
def luhn_ok(pan: str) -> bool:
    digits = [int(d) for d in pan if d.isdigit()]
    if len(digits) < 12 or len(digits) != len(pan):
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(pan: str) -> str:
    if pan.startswith("4"):
        return "Visa"
    if pan[:2] in {"51", "52", "53", "54", "55"} or 2221 <= int(pan[:4]) <= 2720:
        return "Mastercard"
    return "Unknown"


__all__ = [
    "InvalidTag", "b64", "unb64", "canonical", "hmac_sha256", "hmac_ok", "sha256_hex",
    "encrypt_envelope", "decrypt_envelope", "ed25519_sign", "ed25519_verify",
    "ecdsa_sign", "ecdsa_verify", "luhn_ok", "card_brand",
]
