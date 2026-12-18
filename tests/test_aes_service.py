import base64

from crypto_common import AesService

service = AesService()


def test_generate_secret_key_sizes():
    key = service.generate_secret_key()
    assert len(base64.b64decode(key.key)) == 32
    assert len(base64.b64decode(key.iv)) == 16


def test_generated_keys_are_different():
    assert service.generate_secret_key() != service.generate_secret_key()


def test_encrypt_then_decrypt_returns_original_text():
    key = service.generate_secret_key()
    text = "Привіт, AES! Довге повідомлення " * 5
    cipher = service.encrypt(key, text)
    assert cipher != text
    assert service.decrypt(key, cipher) == text


def test_decrypt_with_other_key_does_not_return_original():
    # AES-CBC не має перевірки цілісності: з чужим ключем розшифрування
    # або падає на доповненні/кодуванні, або дає "сміття", але ніколи не вихідний текст
    cipher = service.encrypt(service.generate_secret_key(), "secret")
    try:
        result = service.decrypt(service.generate_secret_key(), cipher)
    except (ValueError, UnicodeDecodeError):
        return
    assert result != "secret"
