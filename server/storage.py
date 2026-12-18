import random
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from crypto_common import AesKey, RsaKeys


def utc_now() -> datetime:
    """Поточний час сервера. Сервер завжди працює з UTC."""
    return datetime.now(timezone.utc)


@dataclass
class Session:
    """Клієнтська сесія: AES-ключ, час створення і час, після якого сесія стає не валідною (усе в UTC)."""
    session_id: str
    aes_key: AesKey
    created_at: datetime
    expired_at: datetime
    is_valid: bool = True


class InMemoryStorage:
    """Сховище в пам'яті: пари RSA-ключів (за числовим id) і клієнтські сесії (за id сесії)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.clear()

    def clear(self) -> None:
        """Очищає сховище (викликається під час кожного старту сервера)."""
        with self._lock:
            self._rsa_keys: dict[int, RsaKeys] = {}
            self._next_id = 1
            self._sessions: dict[str, Session] = {}

    def add_rsa_keys(self, keys: RsaKeys) -> int:
        with self._lock:
            key_id = self._next_id
            self._rsa_keys[key_id] = keys
            self._next_id += 1
            return key_id

    def get_rsa_keys(self, key_id: int) -> RsaKeys | None:
        return self._rsa_keys.get(key_id)

    def random_rsa_id(self) -> int:
        return random.choice(list(self._rsa_keys))

    def save_session(self, session: Session) -> bool:
        """Зберігає сесію. Повертає False, якщо сесія з таким id вже існує (її ключ не перезаписується)."""
        with self._lock:
            if session.session_id in self._sessions:
                return False
            self._sessions[session.session_id] = session
            return True

    def get_session(self, session_id: str) -> Session | None:
        return self._sessions.get(session_id)

    def all_sessions(self) -> list[Session]:
        with self._lock:
            return list(self._sessions.values())

    def refresh_state(self, session: Session) -> bool:
        """Якщо термін дії минув (expired_at < поточний час), позначає сесію як не валідну.
        Повертає поточний стан сесії: True — валідна, False — ні."""
        with self._lock:
            if session.is_valid and session.expired_at < utc_now():
                session.is_valid = False
            return session.is_valid
