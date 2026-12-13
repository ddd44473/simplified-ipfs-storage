# Simplified IPFS Storage

Учебное распределённое файловое хранилище, реализованное на Python по принципам IPFS.

Файлы разбиваются на чанки, адресуются по содержимому и хранятся в PostgreSQL. Ноды обмениваются данными по HTTP и автоматически обнаруживают новые реплики.

**Python · FastAPI · PostgreSQL · Docker Compose**

## Архитектура

```mermaid
flowchart LR
    U[Uploader] --> N1[Node 1]
    N1 <-->|HTTP| N2[Node 2]
    N1 <-->|HTTP| N3[Node 3]
    N2 <--> N3
    N1 --- P1[(PostgreSQL 1)]
    N2 --- P2[(PostgreSQL 2)]
    N3 --- P3[(PostgreSQL 3)]
```

По умолчанию запускаются две ноды и uploader. Третья нода подключается отдельно.

## Запуск

Понадобятся Docker, Docker Compose, Git и OpenSSL. В Windows используйте WSL 2.

```bash
git clone https://github.com/ddd44473/simplified-ipfs-storage.git
cd simplified-ipfs-storage
```

При первой установке создайте файлы паролей. При повторном запуске используйте прежние секреты.

```bash
export IPFS_SECRETS_DIR="$HOME/.config/ipfs-storage/secrets"

(
  set -e
  install -d -m 0700 "$IPFS_SECRETS_DIR"
  for name in postgres{1,2,3}_{admin,app}_password; do
    file="$IPFS_SECRETS_DIR/$name"
    if [ ! -e "$file" ]; then
      (umask 077; set -C; openssl rand -base64 48 > "$file")
      chmod 0444 "$file"
    fi
  done
)
```

После успешной подготовки запустите проект:

```bash
docker compose up -d --build --wait
```

## API

| Сервис | Swagger UI |
| --- | --- |
| Uploader | [localhost:8003/docs](http://localhost:8003/docs) |
| Node 1 | [localhost:8001/docs](http://localhost:8001/docs) |
| Node 2 | [localhost:8002/docs](http://localhost:8002/docs) |
| Node 3 (дополнительно) | [localhost:8004/docs](http://localhost:8004/docs) |

1. В uploader выполните `POST /uploads` с телом `{"seed": 42}`.
2. Скопируйте `cid` из ответа.
3. В любой из двух нод выполните `GET /files/{cid}`, чтобы скачать файл.

Манифест доступен через `GET /manifests/{cid}`, отдельный чанк — через `GET /blocks/{cid}`. Собственный файл можно загрузить через `PUT /files`.

## Подключение новой ноды

```bash
docker compose -f compose.yaml -f compose.replica.yaml up -d --no-build --wait node3
```

Первая нода покажет три адреса в `GET /internal/peers` после регистрации новой реплики. Ранее загруженный файл можно получить на третьей ноде по CID: отсутствующие данные будут загружены у других нод.

Успешная загрузка гарантирует как минимум две полные копии файла. Система рассчитана на локальное использование в доверенной сети; внутренний API не предназначен для открытого доступа из интернета.

## Остановка

```bash
docker compose -f compose.yaml -f compose.replica.yaml down
```

Данные сохраняются в томах PostgreSQL. Не добавляйте `-v`, если хотите их сохранить.

## Тесты

Для локального запуска тестов нужны Python 3.11+ и uv 0.13.9.

```bash
uv run --locked --extra test python -m pytest tests/unit
```
