# ARLING FACEIT — Telegram Bot + Mini App

## Это именно Telegram Mini App
- Бот на aiogram 3 отвечает на `/start` и показывает кнопку Web App.
- Кнопка открывает сайт внутри Telegram.
- Mini App передаёт `Telegram.WebApp.initData` серверу.
- Сервер проверяет подпись initData через BOT_TOKEN и только после этого создаёт/авторизует пользователя.
- Отдельного подтверждения аккаунта Standoff 2 или кода через стороннего бота нет.
- Режимы: 1v1 и 5v5. Карты: Breeze, Province, Rust, Sakura, Sandstone, Zone 9.

## 1. Создай Telegram-бота
Через `@BotFather` создай бота и скопируй токен. В BotFather настрой домен Mini App через `/setdomain` (если доступно для твоего бота) и укажи HTTPS-домен сервера.

## 2. Размести файлы
Распакуй архив на сервер. Укажи переменные окружения:
```bash
export BOT_TOKEN="ТОКЕН_ОТ_BOTFATHER"
export WEBAPP_URL="https://твой-домен/"
export APP_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```
Важно: Mini App должен открываться по HTTPS. Не публикуй BOT_TOKEN и APP_SECRET.

## 3. Установи и запусти
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```
Поставь Nginx/Caddy перед приложением и настрой HTTPS, проксируя на `127.0.0.1:8000`.
Бот работает через long polling в том же процессе. Не запускай несколько копий приложения с одним токеном.

## 4. Frontend
`static/index.html` уже подключает Telegram WebApp SDK, получает initData, отправляет его в `/api/telegram/auth`, сохраняет выданный сервером токен и вызывает API профиля, топа и матчей.

## Текущие ограничения
Это рабочий стартовый каркас Telegram Mini App, но не готовый матчмейкинг: пока нет реального набора 10 игроков, серверного 60-секундного таймера с исключением неподтвердившихся, realtime/WebSocket, капитанского порядка veto, админки, рейтингового расчёта и production-защиты от злоупотреблений. Эти части нужно дописать до публичного запуска.
