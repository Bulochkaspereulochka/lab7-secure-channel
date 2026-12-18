import pytest

from crypto_common import RsaService

service = RsaService()
keys = service.generate_crypto_keys()


def test_generate_keys_returns_two_different_keys():
    assert keys.public_key and keys.private_key
    assert keys.public_key != keys.private_key


def test_encrypt_then_decrypt_returns_original_text():
    text = "Привіт, RSA! Hello 123"
    cipher = service.encrypt(keys.public_key, text)
    assert cipher != text
    assert service.decrypt(keys.private_key, cipher) == text


def test_decrypt_with_other_private_key_fails():
    other = service.generate_crypto_keys()
    cipher = service.encrypt(keys.public_key, "secret")
    with pytest.raises(ValueError):
        service.decrypt(other.private_key, cipher)


def test_encrypt_too_long_text_raises_clear_error():
    with pytest.raises(ValueError, match="Задовгі дані"):
        service.encrypt(keys.public_key, "a" * 191)
