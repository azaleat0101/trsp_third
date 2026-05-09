# Контрольная работа №3 — FastAPI Auth

Проект реализует задания 6.1–6.5:

- Basic Auth для `/task61/login`
- регистрацию и Basic Auth для `/register` и `/login`
- управление документацией по `MODE`
- JWT-аутентификацию для `/jwt/login` и `/protected_resource`
- rate limiting для `/register` и `/jwt/login`

## Установка

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Для Windows:

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
copy .env.example .env
```

## Запуск

```bash
uvicorn app:app --reload
```

## Переменные окружения

Смотри `.env.example`:

- `MODE=DEV|PROD`
- `DOCS_USER`
- `DOCS_PASSWORD`
- `JWT_SECRET`
- `JWT_ALGORITHM`
- `JWT_EXPIRE_MINUTES`

## Проверка задания 6.1

Неверные данные:

```bash
curl -i -u bad:creds http://localhost:8000/task61/login
```

Верные данные:

```bash
curl -i -u admin:admin http://localhost:8000/task61/login
```

## Проверка задания 6.2

Регистрация:

```bash
curl -i -X POST http://localhost:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"user2","password":"correctpass"}'
```

Успешный логин:

```bash
curl -i -u user2:correctpass http://localhost:8000/login
```

Неверный пароль:

```bash
curl -i -u user2:wrongpass http://localhost:8000/login
```

## Проверка задания 6.3

### DEV

```bash
curl -i -u admin:admin http://localhost:8000/docs
curl -i -u admin:admin http://localhost:8000/openapi.json
curl -i http://localhost:8000/redoc
```

### PROD

```bash
MODE=PROD uvicorn app:app --reload
curl -i http://localhost:8000/docs
curl -i http://localhost:8000/openapi.json
curl -i http://localhost:8000/redoc
```

## Проверка задания 6.4 и 6.5

Логин JWT для предзагруженного пользователя `user1 / correctpass`:

```bash
curl -i -X POST http://localhost:8000/jwt/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}'
```

Доступ к защищённому ресурсу:

```bash
curl -i http://localhost:8000/protected_resource \
  -H "Authorization: Bearer <TOKEN>"
```

Проверка ошибки логина:

```bash
curl -i -X POST http://localhost:8000/jwt/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"wrongpass"}'
```

## Структура проекта

- `app.py` — всё приложение
- `requirements.txt` — зависимости
- `.env.example` — пример окружения
- `.gitignore` — игнорирование секретов и служебных файлов
- `README.md` — инструкция по запуску и тестам