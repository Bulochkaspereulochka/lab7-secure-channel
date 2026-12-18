# Лабораторна робота №7: термін дії сесій і перевірка цілісності даних

Розширення ЛР6: клієнт (консольний додаток) і сервер (Web API) обмінюються повідомленнями,
зашифрованими за схемою RSA (передача ключа сесії) + AES (шифрування повідомлень). Нове в ЛР7:

1. **Термін дії сесії.** Сервер зберігає для сесії `ExpiredAt = поточний час (UTC) + ExpiredIn`.
   `ExpiredIn` вичитується при старті зі змінної оточення `SESSION_EXPIRES_IN_MINUTES`
   (за замовчуванням 1 хвилина). Перевірка сесії винесена в спільну залежність FastAPI
   `require_valid_session` (аналог action filter): прострочена сесія позначається не валідною,
   сервер повертає **440**, а клієнт створює нову сесію і надсилає те саме повідомлення ще раз.
2. **Цілісність даних.** Клієнт рахує SHA-256 від повідомлення (`HashService` у спільній бібліотеці)
   і надсилає `{"data": <шифротекст>, "hash": <sha256>}`. Сервер розшифровує, рахує хеш тією самою
   функцією і порівнює; якщо не збігається, повертає 400. Відповідь сервера теж має хеш, і клієнт його перевіряє.
3. **`GET /api/sessions`** повертає всі сесії: ідентифікатор, стан (`valid`/`invalid`), час створення і термін дії.

Сервер працює лише з UTC; клієнт перетворює час на локальний перед показом.

## Структура

| Папка | Що містить |
|---|---|
| `crypto_common/` | спільна бібліотека: `RsaService`, `AesService`, `HashService`, моделі `RsaKeys`, `AesKey` |
| `server/` | Web API на FastAPI, сховище в пам'яті (сесії з терміном дії) |
| `client/` | консольний клієнт |
| `tests/` | юніт-тести (pytest) |
| `Dockerfile` | контейнер для сервера |
| `.github/workflows/ci.yml` | CI: встановлення залежностей, тести, збірка Docker-образу |

## Ендпоінти

| Метод | Адреса | Опис |
|---|---|---|
| POST | `/api/crypto-keys/generate/rsa-keys` | генерує пару RSA-ключів, повертає її `id` (400 при помилці) |
| GET | `/api/crypto-keys/rsa-public-key/{id}` | публічний ключ (base64) за `id` (404, якщо немає) |
| GET | `/api/crypto-keys/rsa-public-key` | публічний ключ випадкової пари, номер у заголовку `x-rsa-id` |
| POST | `/api/secure-channel/session` | дані сесії, зашифровані RSA (заголовок `x-rsa-id`); відповідь містить `expiredAt` (UTC) |
| POST | `/api/secure-channel/message` | `{data, hash}`, заголовок `x-session-id`; 440 — сесія прострочена, 400 — хеш не збігається |
| GET | `/api/sessions` | список усіх сесій: `sessionId`, `state`, `createdAt`, `expiredAt` (UTC) |

Документація OpenAPI (Swagger): `http://localhost:8000/docs`.

## Запуск (усі команди з кореня проєкту)

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt

pytest -v                                    # тести
uvicorn server.main:app --port 8000          # сервер
python -m client.client                      # клієнт (в іншому вікні терміналу)
```

Команди клієнта: звичайний текст — надіслати повідомлення; `sessions` — список сесій;
`tamper <текст>` — демонстрація порушення цілісності (дані змінено, хеш старий); `exit` — вихід.

## Docker

```bash
docker build -t lab7-server .
docker run --rm -p 8000:8000 lab7-server
```
