import pytest

from prism.core.crypto import (
    DecryptionError,
    TokenCipher,
    decode_key,
    equal,
    generate_key,
    hmac_token,
    new_token,
    sha256_hex,
)


def _cipher() -> TokenCipher:
    return TokenCipher(decode_key(generate_key(), name="test"))


def test_round_trip_and_ciphertext_hides_plaintext() -> None:
    cipher = _cipher()

    blob = cipher.encrypt("ghu_secretvalue", context="user:1")

    assert b"ghu_secretvalue" not in blob
    assert cipher.decrypt(blob, context="user:1") == "ghu_secretvalue"


def test_same_plaintext_encrypts_differently_each_time() -> None:
    cipher = _cipher()

    assert cipher.encrypt("x", context="c") != cipher.encrypt("x", context="c")


def test_ciphertext_cannot_be_moved_to_another_record() -> None:
    cipher = _cipher()
    blob = cipher.encrypt("token", context="github_user_token:access:user-a")

    with pytest.raises(DecryptionError):
        cipher.decrypt(blob, context="github_user_token:access:user-b")


def test_tampering_is_detected() -> None:
    cipher = _cipher()
    blob = bytearray(cipher.encrypt("token", context="c"))
    blob[-1] ^= 0x01

    with pytest.raises(DecryptionError):
        cipher.decrypt(bytes(blob), context="c")


def test_wrong_key_fails() -> None:
    blob = _cipher().encrypt("token", context="c")

    with pytest.raises(DecryptionError):
        _cipher().decrypt(blob, context="c")


def test_truncated_ciphertext_fails() -> None:
    with pytest.raises(DecryptionError):
        _cipher().decrypt(b"short", context="c")


@pytest.mark.parametrize("encoded", ["", "not base64 !!", "c2hvcnQ"])
def test_bad_keys_are_rejected_without_echoing_them(encoded: str) -> None:
    with pytest.raises(ValueError) as info:
        decode_key(encoded, name="PRISM_TOKEN_ENCRYPTION_KEY")

    assert "PRISM_TOKEN_ENCRYPTION_KEY" in str(info.value)
    if encoded:
        assert encoded not in str(info.value)


def test_helpers() -> None:
    token = new_token()

    assert len(token) == 43 and token != new_token()
    assert len(sha256_hex(token)) == 64
    assert hmac_token(b"k" * 32, "m") == hmac_token(b"k" * 32, "m")
    assert hmac_token(b"k" * 32, "m") != hmac_token(b"j" * 32, "m")
    assert equal("abc", "abc") and not equal("abc", "abd")
