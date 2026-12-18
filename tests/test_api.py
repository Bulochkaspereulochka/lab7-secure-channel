import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import server.main as server_main
from crypto_common import AesKey, AesService, HashService, RsaService
from server.main import app

rsa, aes, hasher = RsaService(), AesService(), HashService()


def _open_session(client, session_id=None, aes_key=None, payload=None):
    r = client.get("/api/crypto-keys/rsa-public-key")
    rsa_id, public_key = r.headers["x-rsa-id"], r.json()["publicKey"]
    aes_key = aes_key or aes.generate_secret_key()
    session_id = session_id or str(uuid.uuid4())
    if payload is None:
        payload = {"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv}
    r = client.post("/api/secure-channel/session",
                    json={"data": rsa.encrypt(public_key, json.dumps(payload))}, headers={"x-rsa-id": rsa_id})
    return r, session_id, aes_key


def test_server_starts_with_10_key_pairs_on_every_start():
    with TestClient(app):
        pass
    with TestClient(app) as client:
        assert client.get("/api/crypto-keys/rsa-public-key/10").status_code == 200
        assert client.get("/api/crypto-keys/rsa-public-key/11").status_code == 404


def test_generate_and_get_public_key():
    with TestClient(app) as client:
        r = client.post("/api/crypto-keys/generate/rsa-keys")
        assert r.status_code == 200
        key_id = r.json()["id"]
        r = client.get(f"/api/crypto-keys/rsa-public-key/{key_id}")
        assert r.status_code == 200
        assert isinstance(r.json(), str) and len(r.json()) > 100


def test_generate_rsa_keys_error_returns_400(monkeypatch):
    def broken():
        raise RuntimeError("test failure")
    with TestClient(app) as client:
        monkeypatch.setattr(server_main.rsa_service, "generate_crypto_keys", broken)
        r = client.post("/api/crypto-keys/generate/rsa-keys")
        assert r.status_code == 400
        assert "test failure" in r.json()["detail"]


def test_unknown_public_key_returns_404():
    with TestClient(app) as client:
        assert client.get("/api/crypto-keys/rsa-public-key/99999").status_code == 404


def _send(client, session_id, aes_key, text, hash_value=None):
    return client.post("/api/secure-channel/message",
                       json={"data": aes.encrypt(aes_key, text),
                             "hash": hash_value or hasher.compute_hash(text)},
                       headers={"x-session-id": session_id})


def test_full_secure_exchange():
    with TestClient(app) as client:
        r, session_id, aes_key = _open_session(client)
        assert r.status_code == 200 and r.json()["status"] == "stored"
        r = _send(client, session_id, aes_key, "Hello")
        assert r.status_code == 200
        body = r.json()
        assert body["iv"] != aes_key.iv  # відповідь шифрується з новим IV
        answer = aes.decrypt(AesKey(key=aes_key.key, iv=body["iv"]), body["data"])
        assert hasher.verify(answer, body["hash"])  # клієнт перевіряє цілісність відповіді
        data = json.loads(answer)
        assert data["message"] == "Hello"
        assert data["receivedAt"].endswith("Z")  # час сервера в UTC


def test_invalid_session_params_return_400():
    good = aes.generate_secret_key()
    with TestClient(app) as client:
        bad_payloads = [
            {"sessionId": "not-a-uuid", "key": good.key, "iv": good.iv},
            {"sessionId": str(uuid.uuid4()), "key": "AAAA", "iv": good.iv},
            {"sessionId": str(uuid.uuid4()), "key": good.key, "iv": "%%%"},
            {"sessionId": str(uuid.uuid4()), "key": good.key},
        ]
        for payload in bad_payloads:
            r, _, _ = _open_session(client, payload=payload)
            assert r.status_code == 400, payload


def test_repeated_session_id_returns_409():
    with TestClient(app) as client:
        r, session_id, _ = _open_session(client)
        assert r.status_code == 200
        r, _, _ = _open_session(client, session_id=session_id)
        assert r.status_code == 409


def test_unknown_session_returns_404():
    with TestClient(app) as client:
        r = client.post("/api/secure-channel/message",
                        json={"data": "AAAA", "hash": "00"}, headers={"x-session-id": str(uuid.uuid4())})
        assert r.status_code == 404


def test_session_has_expiration_date_in_utc():
    with TestClient(app) as client:
        before = datetime.now(timezone.utc).replace(microsecond=0)
        r, _, _ = _open_session(client)
        expired_at = datetime.fromisoformat(r.json()["expiredAt"].replace("Z", "+00:00"))
        assert expired_at.utcoffset() == timedelta(0)
        # ExpiredAt = поточний час + ExpiredIn (за замовчуванням 1 хвилина)
        assert timedelta(seconds=59) <= expired_at - before <= timedelta(seconds=61)


def test_expired_session_returns_440_and_becomes_invalid():
    with TestClient(app) as client:
        r, session_id, aes_key = _open_session(client)
        assert _send(client, session_id, aes_key, "ще дійсна").status_code == 200
        # Імітуємо, що хвилина минула
        server_main.storage.get_session(session_id).expired_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        r = _send(client, session_id, aes_key, "вже прострочена")
        assert r.status_code == 440
        assert server_main.storage.get_session(session_id).is_valid is False
        # Не валідна сесія залишається не валідною
        assert _send(client, session_id, aes_key, "ще раз").status_code == 440


def test_wrong_hash_returns_400():
    with TestClient(app) as client:
        _, session_id, aes_key = _open_session(client)
        r = _send(client, session_id, aes_key, "Сума: 100 грн", hash_value=hasher.compute_hash("Сума: 900 грн"))
        assert r.status_code == 400
        assert "цілісність" in r.json()["detail"]


def test_message_without_hash_is_rejected():
    with TestClient(app) as client:
        _, session_id, aes_key = _open_session(client)
        r = client.post("/api/secure-channel/message",
                        json={"data": aes.encrypt(aes_key, "Hello")}, headers={"x-session-id": session_id})
        assert r.status_code == 422


def test_sessions_endpoint_lists_valid_and_invalid_sessions():
    with TestClient(app) as client:
        assert client.get("/api/sessions").json() == []  # після старту сесій немає
        _, valid_id, _ = _open_session(client)
        _, expired_id, _ = _open_session(client)
        server_main.storage.get_session(expired_id).expired_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        r = client.get("/api/sessions")
        assert r.status_code == 200
        states = {s["sessionId"]: s for s in r.json()}
        assert states[valid_id]["state"] == "valid"
        assert states[expired_id]["state"] == "invalid"
        assert set(states[valid_id]) == {"sessionId", "state", "createdAt", "expiredAt"}
        assert states[valid_id]["expiredAt"].endswith("Z")
