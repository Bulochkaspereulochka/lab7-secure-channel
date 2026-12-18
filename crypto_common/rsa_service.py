import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .models import RsaKeys

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RsaService:
    """Асиметричне шифрування RSA (2048 біт, OAEP + SHA-256)."""

    def __init__(self, key_size: int = 2048):
        self.key_size = key_size

    def generate_crypto_keys(self) -> RsaKeys:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=self.key_size)
        private_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_der = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return RsaKeys(
            public_key=base64.b64encode(public_der).decode("ascii"),
            private_key=base64.b64encode(private_der).decode("ascii"),
        )

    def encrypt(self, public_key: str, plain_text: str) -> str:
        """Шифрує текст публічним ключем, повертає base64-рядок."""
        key = serialization.load_der_public_key(base64.b64decode(public_key))
        data = plain_text.encode("utf-8")
        # Обмеження OAEP: максимум (розмір ключа в байтах - 2*32 - 2) байтів, для RSA-2048 це 190
        max_len = key.key_size // 8 - 2 * hashes.SHA256().digest_size - 2
        if len(data) > max_len:
            raise ValueError(f"Задовгі дані для RSA: {len(data)} байтів, максимум {max_len}")
        cipher = key.encrypt(data, _OAEP)
        return base64.b64encode(cipher).decode("ascii")

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        """Розшифровує base64-рядок приватним ключем, повертає звичайний текст."""
        key = serialization.load_der_private_key(base64.b64decode(private_key), password=None)
        plain = key.decrypt(base64.b64decode(cipher_text), _OAEP)
        return plain.decode("utf-8")
