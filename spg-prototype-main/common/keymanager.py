"""Key Manager: makes data keys and wraps/unwraps them with the master key (tech doc 6.11.2, Figures 11 and 12).

    newDataKey()            -> a random 256-bit DEK and that DEK wrapped by the KEK (AES key wrap, RFC 3394)
    unwrap(wrapped, version) -> the DEK again, using the KEK of that version

The master key (KEK) is a Docker secret read by spg-vault only; here it is a file in keys/. Every ciphertext
records the KEK version it was wrapped with, so a new version can be added without breaking old data.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap


class KeyManager:
    def __init__(self, keks: dict[str, bytes], current: str):
        self._keks = keks
        self.current = current

    def new_data_key(self) -> tuple[bytes, bytes, str]:
        """(plain DEK, DEK wrapped by the current KEK, KEK version). The caller discards the plain DEK after use."""
        dek = AESGCM.generate_key(bit_length=256)
        return dek, aes_key_wrap(self._keks[self.current], dek), self.current

    def unwrap(self, wrapped_dek: bytes, kek_version: str) -> bytes:
        return aes_key_unwrap(self._keks[kek_version], wrapped_dek)
