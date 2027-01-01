"""Small cryptographic helpers: encryption at rest, random tokens, hashing, CSRF derivation.

Everything uses the ``cryptography`` package or the standard library. No home-made crypto:
AES-256-GCM for encryption, HMAC-SHA256 for derived tokens, ``secrets`` for randomness.
"""

import base64
import binascii
import hashlib
import hmac
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

NONCE_BYTES = 12  # the standard size for AES-GCM


class DecryptionError(Exception):
    """Ciphertext was tampered with, belongs to another record, or uses another key."""


def new_token() -> str:
    """A random, URL-safe token with 256 bits of entropy (43 characters)."""
    return secrets.token_urlsafe(32)


def sha256_hex(value: str) -> str:
    """Hex SHA-256, used to store tokens so a database leak does not reveal them."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hmac_token(key: bytes, message: str) -> str:
    """URL-safe HMAC-SHA256 of ``message``."""
    digest = hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def equal(a: str, b: str) -> bool:
    """Constant-time string comparison (prevents timing attacks on token checks)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def decode_key(encoded: str, *, name: str) -> bytes:
    """Decode a URL-safe base64 key that must be exactly 32 bytes (256 bits)."""
    try:
        key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except binascii.Error, ValueError:
        raise ValueError(f"{name} is not valid URL-safe base64") from None
    if len(key) != 32:
        raise ValueError(f"{name} must decode to 32 bytes, got {len(key)}")
    return key


def webhook_key(secret: SecretStr) -> bytes | None:
    """The signing key inside a ``whsec_...`` value (Standard Webhooks), or None if unusable."""
    try:
        key = base64.b64decode(secret.get_secret_value().removeprefix("whsec_"), validate=True)
    except binascii.Error, ValueError:
        return None
    return key if len(key) >= 16 else None  # with an empty or tiny key, anyone could sign


def generate_key() -> str:
    """A new random 256-bit key, URL-safe base64 encoded (for .env files)."""
    return base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")


class TokenCipher:
    """AES-256-GCM encryption for secrets stored in the database.

    ``context`` is bound to the ciphertext as associated data, so a value encrypted for one
    user or column cannot be copied into another row and still decrypt. ``previous`` is the key
    before a rotation: it still decrypts old rows and is never used to encrypt.
    """

    def __init__(
        self, key: bytes, *, version: int = 1, previous: TokenCipher | None = None
    ) -> None:
        if len(key) != 32:
            raise ValueError("TokenCipher needs a 32-byte key")
        self._aead = AESGCM(key)
        self.version = version
        self._previous = previous

    def encrypt(self, plaintext: str, *, context: str) -> bytes:
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._aead.encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
        return nonce + sealed

    def decrypt(self, blob: bytes, *, context: str) -> str:
        if len(blob) <= NONCE_BYTES:
            raise DecryptionError("Ciphertext is too short")
        nonce, sealed = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        try:
            plain = self._aead.decrypt(nonce, sealed, context.encode("utf-8"))
        except InvalidTag:
            if self._previous is not None:
                return self._previous.decrypt(blob, context=context)
            raise DecryptionError("Ciphertext failed authentication") from None
        return plain.decode("utf-8")
