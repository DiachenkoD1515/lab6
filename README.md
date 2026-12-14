# ЛР №6. Розробка безпечного клієнт-серверного застосунку з використанням SSL/TLS

Клієнт-серверний застосунок на Python (`asyncio` + `ssl`) із шифруванням транспортного рівня **TLS 1.2/1.3**, перевіркою сертифіката сервера за локальним CA, автентифікацією користувачів (хешування паролів із сіллю, блокування після 5 невдалих спроб, сесійні токени з TTL), контролем цілісності повідомлень на рівні застосунку (**HMAC-SHA256**) та JSON-логуванням подій.

## Структура проєкту
- `server.py` — асинхронний TLS-сервер, автентифікація, лічильник невдалих спроб (lockout), перевірка HMAC, JSON-логи (`logs/server.jsonl`).
- `client.py` — TLS-клієнт із верифікацією CA, підтримкою mTLS та прапорцями для негативних тестів (`--tamper-hmac`, `--bad-token`).
- `analyze_logs.py` — аналізатор журналу `logs/server.jsonl` для виявлення аномалій.
- `scripts/gencerts.sh` — генерація локального CA, серверного сертифіката (SAN: `localhost`, `127.0.0.1`) та клієнтського сертифіката для mTLS.
- `users.json` — база облікових записів (хеші паролів із сіллю, без відкритих паролів).

## Швидкий старт
```bash
# 1. Згенерувати сертифікати (CA, сервер, клієнт)
bash scripts/gencerts.sh

# 2. Запустити TLS-сервер
python server.py --host 127.0.0.1 --port 8443 --cert certs/server.crt --key certs/server.key --ca certs/ca.crt

# 3. Успішне підключення клієнта (TLS + AUTH + DATA/HMAC)
python client.py --host 127.0.0.1 --port 8443 --ca certs/ca.crt --user alice --password secret --msg "hello TLS"

# 4. Негативні тести (підміна HMAC / невалідний токен)
python client.py --host 127.0.0.1 --port 8443 --ca certs/ca.crt --user alice --password secret --tamper-hmac
python client.py --host 127.0.0.1 --port 8443 --ca certs/ca.crt --user alice --password secret --bad-token

# 5. Аналіз журналів
python analyze_logs.py logs/server.jsonl
```
