# KeyForge Authenticator

Приложение для Linux, которое хранит аккаунты в локальной базе PostgreSQL и генерирует одноразовые коды TOTP и HOTP. Для работы с кодами интернет не нужен.

## Запуск в Docker на Linux

В одном контейнере запускаются графическое приложение с учебными аккаунтами и PostgreSQL 16. Нужны Docker Engine, Buildx и Docker Compose v2. На Ubuntu 24.04 их можно установить командой `sudo apt install docker.io docker-buildx docker-compose-v2`.

Выполняйте команды из корня проекта в терминале графического сеанса от пользователя с доступом к Docker. Если `id -u` отличается от `1000`, перед запуском выполните `export KEYFORGE_UID=$(id -u)`.

**Wayland**

```bash
docker compose up --build
```

**X11 или XWayland** (Compose 2.24.4 и новее)

```bash
HOSTNAME="$(hostname)" docker compose -f docker-compose.yml -f docker-compose.x11.yml up --build
```

При первом запуске задайте мастер-пароль от 8 символов, затем отдельный пароль резервной копии и нажмите **Создать аккаунты и копию**. Появятся четыре аккаунта TOTP и два HOTP.

Для остановки закройте окно или нажмите `Ctrl+C` в терминале. Для повторного запуска используйте ту же команду без `--build`. База и начальная резервная копия сохраняются в томе `keyforge-data`. Команда `docker compose down -v` удаляет том вместе с данными.

<details>
<summary>Запуск на Wayland без Compose</summary>

Соберите образ один раз. Для последующих запусков достаточно команды `docker run`. В этом варианте используется отдельный том `keyforge-local-data`.

```bash
docker build --build-arg KEYFORGE_UID="$(id -u)" -t keyforge:local .
docker run --rm --init --network none --stop-timeout 45 \
  -v keyforge-local-data:/data \
  --mount "type=bind,src=$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY,dst=/run/keyforge/wayland-0,readonly" \
  -e QT_QPA_PLATFORM=wayland -e WAYLAND_DISPLAY=wayland-0 keyforge:local
```

</details>

## Сборка без Docker на Ubuntu 24.04

Выполните команды из корня проекта.

```bash
sudo apt update
sudo apt install build-essential cmake qt6-base-dev libqt6sql6-psql libqt6svg6 \
  qt6-translations-l10n libssl-dev libzxing-dev libqrencode-dev postgresql-16
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
```

### Запуск с учебными аккаунтами

```bash
./build/keyforge_commission
```

Запускайте от обычного пользователя. Первоначальная настройка такая же, как в Docker. Программа создаёт отдельную базу PostgreSQL в каталоге данных пользователя.

## Как пользоваться

1. Нажмите **Добавить аккаунт** (`Ctrl+N`). Для учебной записи выберите **Автогенерация**, укажите сервис, логин и тип кода. Для подключения к реальному сервису используйте выданный им ключ на вкладке **Ручной ввод** или загрузите **QR-код**.
2. Нажмите **Добавить**. Код **TOTP** обновляется автоматически каждые 30 или 60 секунд. Для **HOTP** нажмите **Получить код**. Кнопка **Следующий код** увеличивает счётчик.
3. Нажмите на код, чтобы скопировать его. Для поиска по сервису или логину используйте `Ctrl+F`, для блокировки хранилища — `Ctrl+L`.

## Запуск с собственной базой

Если база `keyforge` уже настроена, запустите `./build/keyforge`. Для новой установки с локальным PostgreSQL 16 на порту 5432 выполните один раз следующие команды.

```bash
sudo -u postgres psql -X -d postgres -v db=keyforge < database/setup.sql
bash database/initial_schema.sh keyforge | sudo -u postgres psql -X -d keyforge
```

В `/etc/postgresql/16/main/pg_ident.conf` добавьте строку, заменив `LOGIN` на имя пользователя Linux из команды `whoami`.

```text
keyforge_owner LOGIN keyforge_app
```

В `/etc/postgresql/16/main/pg_hba.conf` добавьте правило перед общими правилами `local`.

```text
local keyforge keyforge_app peer map=keyforge_owner
```

Примените настройки и запустите приложение.

```bash
sudo pg_ctlcluster 16 main reload
./build/keyforge
```
