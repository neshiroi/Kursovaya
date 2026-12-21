# KeyForge Authenticator

Приложение для Linux, которое хранит аккаунты в локальной базе PostgreSQL и генерирует одноразовые коды TOTP и HOTP. Для работы с кодами интернет не нужен.

## Сборка на Ubuntu 24.04

Выполните команды из корня проекта.

```bash
sudo apt update
sudo apt install build-essential cmake qt6-base-dev libqt6sql6-psql libqt6svg6 \
  qt6-translations-l10n libssl-dev libzxing-dev libqrencode-dev postgresql-16
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
```

## Быстрый запуск с учебными аккаунтами

```bash
./build/keyforge_commission
```

Запускайте от обычного пользователя. Программа сама подготовит отдельную базу PostgreSQL. При первом запуске задайте мастер-пароль длиной от 8 символов, затем пароль для резервной копии и нажмите **Создать аккаунты и копию**. Появятся четыре аккаунта TOTP и два HOTP. При следующем запуске данные сохранятся.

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
