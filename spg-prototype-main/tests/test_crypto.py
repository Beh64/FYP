import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from common.crypto import (InvalidTag, canonical, decrypt_envelope, ecdsa_sign, ecdsa_verify, ed25519_sign,
                           ed25519_verify, encrypt_envelope, hmac_ok, hmac_sha256, luhn_ok)

KEK = bytes(range(32))


def test_envelope_round_trip():
    env = encrypt_envelope(KEK, b"4242424242424242", aad=b"tok_1")
    assert b"4242" not in env["ciphertext"]
    assert decrypt_envelope(KEK, env["ciphertext"], env["nonce"], env["wrapped_dek"], b"tok_1") == b"4242424242424242"


def test_envelope_detects_tampering():
    env = encrypt_envelope(KEK, b"4242424242424242", aad=b"tok_1")
    bad = bytes([env["ciphertext"][0] ^ 1]) + env["ciphertext"][1:]
    with pytest.raises(InvalidTag):
        decrypt_envelope(KEK, bad, env["nonce"], env["wrapped_dek"], b"tok_1")


def test_envelope_bound_to_token():
    """Ciphertext copied onto another token's row cannot be decrypted (AAD = token)."""
    env = encrypt_envelope(KEK, b"4242424242424242", aad=b"tok_1")
    with pytest.raises(InvalidTag):
        decrypt_envelope(KEK, env["ciphertext"], env["nonce"], env["wrapped_dek"], b"tok_2")


def test_wrong_master_key_fails():
    env = encrypt_envelope(KEK, b"x", aad=b"t")
    with pytest.raises(Exception):
        decrypt_envelope(bytes(32), env["ciphertext"], env["nonce"], env["wrapped_dek"], b"t")


def test_hmac():
    sig = hmac_sha256(b"k", b"msg")
    assert hmac_ok(b"k", b"msg", sig)
    assert not hmac_ok(b"k", b"msg2", sig)
    assert not hmac_ok(b"other", b"msg", sig)


def test_ed25519_receipt_signature():
    k = ed25519.Ed25519PrivateKey.generate()
    receipt = {"amount_cents": 1290, "currency": "SGD"}
    sig = ed25519_sign(k, canonical(receipt))
    assert ed25519_verify(k.public_key(), canonical(receipt), sig)
    receipt["amount_cents"] = 1
    assert not ed25519_verify(k.public_key(), canonical(receipt), sig)


def test_ecdsa_bank_signature():
    k = ec.generate_private_key(ec.SECP256R1())
    sig = ecdsa_sign(k, b"reply")
    assert ecdsa_verify(k.public_key(), b"reply", sig)
    assert not ecdsa_verify(k.public_key(), b"reply!", sig)


def test_canonical_is_order_independent():
    assert canonical({"b": 1, "a": 2}) == canonical({"a": 2, "b": 1})


@pytest.mark.parametrize("pan,ok", [("4242424242424242", True), ("4242424242424241", False), ("5555555555554444", True)])
def test_luhn(pan, ok):
    assert luhn_ok(pan) is ok
