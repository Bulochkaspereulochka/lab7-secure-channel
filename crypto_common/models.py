from dataclasses import dataclass


@dataclass
class RsaKeys:
    """Пара RSA-ключів. Обидва ключі зберігаються як base64-рядки (формат DER)."""
    public_key: str
    private_key: str


@dataclass
class AesKey:
    """Секретний ключ AES і вектор ініціалізації (IV), обидва у вигляді base64-рядків."""
    key: str
    iv: str
