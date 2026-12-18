"""Консольний клієнт: встановлює захищений канал із сервером і надсилає зашифровані повідомлення
з хешем для перевірки цілісності. Якщо сесія прострочена (440), створює нову і надсилає ще раз."""
import json
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime

import httpx

from crypto_common import AesKey, AesService, HashService, RsaService

SERVER_URL = os.environ.get("SERVER_URL", "http://localhost:8000")
HTTP_SESSION_EXPIRED = 440

rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


@dataclass
class ClientSession:
    rsa_id: str
    session_id: str
    aes_key: AesKey
    expired_at: str  # UTC від сервера


def to_local(utc_text: str) -> str:
    """Перетворює час UTC від сервера (ISO 8601) на локальний час комп'ютера клієнта."""
    utc_time = datetime.fromisoformat(utc_text.replace("Z", "+00:00"))
    return utc_time.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def create_session(http: httpx.Client) -> ClientSession:
    # a. Отримати публічний ключ сервера (номер пари приходить у заголовку x-rsa-id)
    r = http.get("/api/crypto-keys/rsa-public-key")
    r.raise_for_status()
    rsa_id = r.headers["x-rsa-id"]
    public_key = r.json()["publicKey"]

    # b. Створити секретний ключ і вектор ініціалізації для AES; c. створити номер сесії
    aes_key = aes_service.generate_secret_key()
    session_id = str(uuid.uuid4())

    # d. Зашифрувати дані сесії публічним RSA-ключем і надіслати на сервер
    payload = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
    r = http.post("/api/secure-channel/session",
                  json={"data": rsa_service.encrypt(public_key, payload)},
                  headers={"x-rsa-id": rsa_id})
    r.raise_for_status()  # e. сервер підтвердив, що зберіг ключ, і повідомив термін дії сесії
    session = ClientSession(rsa_id, session_id, aes_key, r.json()["expiredAt"])
    print(f"Створено нову сесію {session_id} (RSA-ключ №{rsa_id}), "
          f"дійсна до {to_local(session.expired_at)}")
    return session


def send_message(http: httpx.Client, session: ClientSession, message: str,
                 tamper: bool = False) -> httpx.Response:
    # f. Порахувати хеш повідомлення, зашифрувати повідомлення AES і надіслати разом із хешем
    message_hash = hash_service.compute_hash(message)
    if tamper:
        # Демонстрація: дані "змінено дорогою", а хеш залишився від оригінального повідомлення
        message = message + " (змінено)"
    return http.post("/api/secure-channel/message",
                     json={"data": aes_service.encrypt(session.aes_key, message),
                           "hash": message_hash},
                     headers={"x-session-id": session.session_id})


def read_answer(session: ClientSession, response: httpx.Response) -> str:
    # h. Розшифрувати відповідь (новий IV прийшов у відповіді) і перевірити її хеш
    body = response.json()
    answer = aes_service.decrypt(AesKey(key=session.aes_key.key, iv=body["iv"]), body["data"])
    if not hash_service.verify(answer, body["hash"]):
        raise ValueError("Порушено цілісність відповіді сервера: хеш не збігається")
    data = json.loads(answer)
    return f"{data['message']}. Received: {to_local(data['receivedAt'])}"


def print_sessions(http: httpx.Client) -> None:
    r = http.get("/api/sessions")
    r.raise_for_status()
    print("Сесії на сервері (час локальний):")
    for s in r.json():
        print(f"  {s['sessionId']}  {s['state']:<7}  створена {to_local(s['createdAt'])}, "
              f"дійсна до {to_local(s['expiredAt'])}")


def main() -> None:
    print(f"Сервер: {SERVER_URL}. Команди: sessions - список сесій; "
          f"tamper <текст> - надіслати змінені дані зі старим хешем; "
          f"порожній рядок або exit - вихід.")
    session: ClientSession | None = None
    with httpx.Client(base_url=SERVER_URL, timeout=10) as http:
        while True:
            try:
                message = input("\nВведіть повідомлення: ")
            except (EOFError, KeyboardInterrupt):
                break
            if message.strip() in ("", "exit"):
                break
            try:
                if message.strip() == "sessions":
                    print_sessions(http)
                    continue
                tamper = message.startswith("tamper ")
                if tamper:
                    message = message[len("tamper "):]
                if session is None:
                    session = create_session(http)
                r = send_message(http, session, message, tamper)
                if r.status_code == HTTP_SESSION_EXPIRED:
                    # Сесія прострочена: створюємо нову і надсилаємо те саме повідомлення ще раз
                    print(f"Сервер відповів 440: {r.json()['detail']}")
                    session = create_session(http)
                    r = send_message(http, session, message, tamper)
                if r.status_code == 400:
                    print(f"Сервер відповів 400: {r.json()['detail']}")
                    continue
                r.raise_for_status()
                answer = read_answer(session, r)
            except (httpx.HTTPError, ValueError) as exc:
                print(f"Помилка: {exc}", file=sys.stderr)
                continue
            print(f"RSA-ключ №: {session.rsa_id}")
            print(f"Сесія: {session.session_id}")
            print(f"Відповідь сервера: {answer}")
    print("Роботу завершено.")


if __name__ == "__main__":
    main()
