import base64
import binascii
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from crypto_common import AesKey, AesService, HashService, RsaService
from server.storage import InMemoryStorage, Session, utc_now

INITIAL_KEY_PAIRS = 10
AES_KEY_BYTES = 32  # AES-256
AES_IV_BYTES = 16   # розмір блоку AES
HTTP_SESSION_EXPIRED = 440  # нестандартний код "Login Time-out": сесія прострочена

# Термін дії сесії в хвилинах (ExpiredIn). Задається змінною оточення, за замовчуванням 1 хвилина.
SESSION_EXPIRES_IN_MINUTES = float(os.environ.get("SESSION_EXPIRES_IN_MINUTES", "1"))

storage = InMemoryStorage()
rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Під час старту сервер очищає сховище, генерує 10 пар RSA-ключів і вичитує термін дії сесії
    storage.clear()
    for _ in range(INITIAL_KEY_PAIRS):
        storage.add_rsa_keys(rsa_service.generate_crypto_keys())
    app.state.session_expires_in = timedelta(minutes=SESSION_EXPIRES_IN_MINUTES)
    print(f"Термін дії сесії: {SESSION_EXPIRES_IN_MINUTES:g} хв.")
    yield


app = FastAPI(
    title="Lab 7 Secure Channel API",
    description="Web API для обміну зашифрованими повідомленнями (RSA + AES) "
                "з терміном дії сесій і перевіркою цілісності даних (SHA-256).",
    version="2.0.0",
    lifespan=lifespan,
)


class KeyIdResponse(BaseModel):
    id: int


class PublicKeyResponse(BaseModel):
    id: int
    publicKey: str


class EncryptedData(BaseModel):
    data: str


class EncryptedMessage(BaseModel):
    data: str  # повідомлення, зашифроване AES (base64)
    hash: str  # SHA-256 від повідомлення до шифрування (hex)


class EncryptedAnswer(BaseModel):
    data: str  # відповідь сервера, зашифрована AES (base64)
    iv: str    # новий IV, з яким зашифровано відповідь
    hash: str  # SHA-256 від відповіді до шифрування (hex), щоб клієнт теж перевірив цілісність


class SessionAck(BaseModel):
    sessionId: str
    status: str
    expiredAt: datetime  # UTC


class SessionInfo(BaseModel):
    sessionId: str
    state: str           # "valid" або "invalid"
    createdAt: datetime  # UTC
    expiredAt: datetime  # UTC


def _check_b64_length(value: str, expected: int, name: str) -> None:
    """Перевіряє, що значення є коректним base64 потрібної довжини (у байтах)."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ValueError(f"{name} не є коректним base64")
    if len(raw) != expected:
        raise ValueError(f"{name} має бути {expected} байтів, отримано {len(raw)}")


def require_valid_session(x_session_id: str = Header(...)) -> Session:
    """Аналог action filter: спільна перевірка сесії для всіх обробників, яким вона потрібна.
    Невідома сесія -> 404; термін дії минув -> сесія позначається не валідною, відповідь 440."""
    session = storage.get_session(x_session_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"Сесію {x_session_id} не знайдено")
    if not storage.refresh_state(session):
        raise HTTPException(status_code=HTTP_SESSION_EXPIRED,
                            detail=f"Термін дії сесії {x_session_id} закінчився, створіть нову сесію")
    return session


@app.post("/api/crypto-keys/generate/rsa-keys", response_model=KeyIdResponse, tags=["crypto-keys"],
          responses={400: {"description": "Помилка генерації ключів"}})
def generate_rsa_keys():
    """Генерує пару RSA-ключів, зберігає її в пам'яті та повертає ідентифікатор."""
    try:
        keys = rsa_service.generate_crypto_keys()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Не вдалося згенерувати ключі: {exc}")
    return KeyIdResponse(id=storage.add_rsa_keys(keys))


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_model=str, tags=["crypto-keys"],
         responses={404: {"description": "Пари ключів з таким id немає"}})
def get_rsa_public_key(key_id: int, response: Response):
    """Повертає публічний ключ (base64) за ідентифікатором пари."""
    keys = storage.get_rsa_keys(key_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пари ключів з id={key_id} не знайдено")
    response.headers["x-rsa-id"] = str(key_id)
    return keys.public_key


@app.get("/api/crypto-keys/rsa-public-key", response_model=PublicKeyResponse, tags=["secure-channel"])
def get_random_rsa_public_key(response: Response):
    """Повертає публічний ключ випадково обраної пари; її номер передається в заголовку x-rsa-id."""
    key_id = storage.random_rsa_id()
    response.headers["x-rsa-id"] = str(key_id)
    return PublicKeyResponse(id=key_id, publicKey=storage.get_rsa_keys(key_id).public_key)


@app.post("/api/secure-channel/session", response_model=SessionAck, tags=["secure-channel"],
          responses={400: {"description": "Дані не вдалося розшифрувати або вони некоректні"},
                     404: {"description": "Невідомий x-rsa-id"},
                     409: {"description": "Сесія з таким id уже існує"}})
def create_session(body: EncryptedData, x_rsa_id: int = Header(...)):
    """Приймає зашифровані публічним RSA-ключем дані сесії (id сесії, AES-ключ, IV) і зберігає їх
    разом із терміном дії: ExpiredAt = поточний час (UTC) + ExpiredIn."""
    keys = storage.get_rsa_keys(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пари ключів з id={x_rsa_id} не знайдено")
    try:
        payload = json.loads(rsa_service.decrypt(keys.private_key, body.data))
    except Exception:
        raise HTTPException(status_code=400, detail="Не вдалося розшифрувати дані сесії")
    try:
        session_id = str(uuid.UUID(str(payload["sessionId"])))
        _check_b64_length(payload["key"], AES_KEY_BYTES, "key")
        _check_b64_length(payload["iv"], AES_IV_BYTES, "iv")
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=f"У даних сесії немає поля {exc}")
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=f"Некоректні дані сесії: {exc}")
    created_at = utc_now().replace(microsecond=0)
    session = Session(session_id=session_id,
                      aes_key=AesKey(key=payload["key"], iv=payload["iv"]),
                      created_at=created_at,
                      expired_at=created_at + app.state.session_expires_in)
    if not storage.save_session(session):
        raise HTTPException(status_code=409, detail=f"Сесія {session_id} уже існує")
    return SessionAck(sessionId=session_id, status="stored", expiredAt=session.expired_at)


@app.post("/api/secure-channel/message", response_model=EncryptedAnswer, tags=["secure-channel"],
          responses={400: {"description": "Не вдалося розшифрувати повідомлення або хеш не збігається"},
                     404: {"description": "Невідома сесія"},
                     440: {"description": "Термін дії сесії закінчився"}})
def send_message(body: EncryptedMessage, session: Session = Depends(require_valid_session)):
    """Розшифровує повідомлення AES-ключем сесії, перевіряє його хеш, додає час отримання (UTC)
    і повертає відповідь, зашифровану тим самим ключем з новим IV, разом з її хешем."""
    try:
        text = aes_service.decrypt(session.aes_key, body.data)
    except Exception:
        raise HTTPException(status_code=400, detail="Не вдалося розшифрувати повідомлення")
    # Сервер рахує хеш розшифрованих даних тією самою функцією і порівнює з хешем із запиту
    if not hash_service.verify(text, body.hash):
        raise HTTPException(status_code=400,
                            detail="Порушено цілісність даних: хеш повідомлення не збігається")
    answer = json.dumps({"message": text, "receivedAt": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")},
                        ensure_ascii=False)
    # Новий IV для відповіді, щоб не шифрувати два повідомлення однаковими ключем і IV
    answer_key = AesKey(key=session.aes_key.key, iv=aes_service.generate_secret_key().iv)
    return EncryptedAnswer(data=aes_service.encrypt(answer_key, answer), iv=answer_key.iv,
                           hash=hash_service.compute_hash(answer))


@app.get("/api/sessions", response_model=list[SessionInfo], tags=["sessions"])
def get_sessions():
    """Повертає інформацію про всі сесії, що були або є: id, стан (valid/invalid) і термін дії (UTC)."""
    result = []
    for s in sorted(storage.all_sessions(), key=lambda s: s.created_at):
        state = "valid" if storage.refresh_state(s) else "invalid"
        result.append(SessionInfo(sessionId=s.session_id, state=state,
                                  createdAt=s.created_at, expiredAt=s.expired_at))
    return result
