import hashlib
import hmac


class HashService:
    """Обчислення та перевірка хешу SHA-256 для контролю цілісності даних."""

    def compute_hash(self, text: str) -> str:
        """Повертає хеш SHA-256 тексту (UTF-8) у вигляді рядка з 64 шістнадцяткових символів."""
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def verify(self, text: str, expected_hash: str) -> bool:
        """Рахує хеш тексту тією самою функцією і порівнює з отриманим (порівняння за сталий час)."""
        return hmac.compare_digest(self.compute_hash(text), expected_hash.lower())
