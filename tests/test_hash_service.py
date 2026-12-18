from crypto_common import HashService

service = HashService()


def test_hash_is_sha256_hex():
    # Відомий хеш SHA-256 для рядка "abc"
    assert service.compute_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_same_text_gives_same_hash_and_verifies():
    text = "Привіт, хеш!"
    assert service.compute_hash(text) == service.compute_hash(text)
    assert service.verify(text, service.compute_hash(text))


def test_changed_text_does_not_verify():
    original_hash = service.compute_hash("Сума: 100 грн")
    assert not service.verify("Сума: 900 грн", original_hash)
