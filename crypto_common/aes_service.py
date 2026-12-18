import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .models import AesKey


class AesService:
    """Симетричне шифрування AES-256 у режимі CBC з доповненням PKCS7."""

    def generate_secret_key(self) -> AesKey:
        key = os.urandom(32)  # 256 біт
        iv = os.urandom(16)   # 128 біт = розмір блоку AES
        return AesKey(
            key=base64.b64encode(key).decode("ascii"),
            iv=base64.b64encode(iv).decode("ascii"),
        )

    @staticmethod
    def _cipher(aes_key: AesKey) -> Cipher:
        return Cipher(
            algorithms.AES(base64.b64decode(aes_key.key)),
            modes.CBC(base64.b64decode(aes_key.iv)),
        )

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        """Шифрує текст, повертає base64-рядок."""
        padder = padding.PKCS7(128).padder()
        data = padder.update(plain_text.encode("utf-8")) + padder.finalize()
        encryptor = self._cipher(aes_key).encryptor()
        cipher = encryptor.update(data) + encryptor.finalize()
        return base64.b64encode(cipher).decode("ascii")

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        """Розшифровує base64-рядок, повертає звичайний текст."""
        decryptor = self._cipher(aes_key).decryptor()
        data = decryptor.update(base64.b64decode(cipher_text)) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(data) + unpadder.finalize()
        return plain.decode("utf-8")
