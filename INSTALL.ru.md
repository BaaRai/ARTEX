# Установка ARTEX

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [Deutsch](INSTALL.de.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · [简体中文](INSTALL.zh-CN.md)

> Это перевод файла [INSTALL.md](INSTALL.md) на русский язык. В случае расхождений официальным источником является английская версия.

ARTEX предназначен для самостоятельного хостинга (self-hosted). Поддерживаемый способ установки — Docker Compose, который запускает ARTEX и PostgreSQL вместе. Для исследования целей требуется API-ключ LLM, но консоль запускается и без него, а ключ можно добавить позже в UI.

| Способ | Требуется | Когда использовать |
| --- | --- | --- |
| Скрипт в один клик | Docker с Compose v2 или Go 1.26 и Node 22 | Вы хотите, чтобы скрипт сам выбрал Docker или локальную сборку |
| Docker Compose | Docker Engine 28+ или Docker Desktop, Compose v2, buildx | Вы хотите видеть и контролировать каждый шаг |
| Готовый бинарник или сборка из исходников | Go 1.26, Node 22, существующий PostgreSQL, Linux с запуском от root | Вы не можете запускать Docker или нужен единый бинарник |

## Требования

- Docker Engine с плагинами Compose v2 и buildx. В Docker Desktop оба уже включены. Сборка из чекаута останавливается с ошибкой `failed to parse platform`, если buildx отсутствует.
- Rootless Podman работает как контейнерный движок, когда его API-сокет доступен как Unix-сокет. Раннер внутри контейнера всегда подключается к `/var/run/docker.sock`, а Compose монтирует сторону хоста из `ARTEX_DOCKER_SOCK`; `install.sh` и `update.sh` определяют сокет rootless Podman (`podman info`), проверяют его и записывают в `.env`. Для любого другого пути к движку задайте `ARTEX_DOCKER_SOCK` самостоятельно. Сеть задач, лимиты cgroup, публикация портов и владение рабочим пространством под rootless Podman пока не проверены (#799; продолжение #742), поэтому скрипты выводят предупреждение вместо заявления о полной поддержке.
- PostgreSQL 16 запускается через Compose-файлы. Локальному бинарнику или отдельному контейнеру требуется существующая база данных.
- API-ключ, совместимый с Anthropic или OpenAI, для исследования целей. Его можно задать в `.env` или позже в **System, LLM**.
- Свободные порты 8787 (консоль) и 8788 (записывающий прокси) на хосте.

## Вариант 1: скрипт в один клик (рекомендуется)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Выберите **1) all-Docker**. Скрипт создаст `.env`, запустит стек и выведет URL. На поддерживаемых дистрибутивах Linux он также может установить Docker.

Откройте <http://localhost:8787>. При первом посещении `/setup` запросит одноразовый токен настройки, выведенный при старте:

```bash
docker compose logs artex | grep "Setup token"
```

## Вариант 2: ручная установка через Docker Compose

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # обязательно задайте POSTGRES_PASSWORD и при необходимости ключ LLM
# также задайте ARTEX_RUNNER_TOKEN: Compose откажется запускаться, пока переменная пуста
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

Перед первой командой `docker compose` обязательно замените пример значения `POSTGRES_PASSWORD` в `.env` на свой надежный пароль: Compose принимает непустой пароль из примера без ошибок.

`ARTEX_RUNNER_TOKEN` намеренно оставлен пустым в `.env.example`: это общий секрет между панелью и раннером, поэтому каждой установке нужно свое значение. Вставьте вывод `openssl rand -hex 32` после `ARTEX_RUNNER_TOKEN=` перед первой командой `docker compose`. В PowerShell, где `cp` и `openssl` могут отсутствовать, те же два шага выглядят так:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # сохраняет существующий .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # вставьте вывод после ARTEX_RUNNER_TOKEN=
```

Обе команды сборки обязательны: `artex-worker` и `artex-egress-proxy` — это сервисы только для сборки (build-only), которые раннер создает для каждой задачи, и обычный `docker compose up -d --build` их пропускает (в результате первая задача падает с ошибкой `No such image: artex-egress-proxy:local`, #900).

Откройте <http://localhost:8787>, вставьте токен настройки и задайте пароль консоли.

Проверьте стек:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` отвечает `{"ok":true}` без сессии. `docker compose port` должен показать `127.0.0.1:8787`.

### Docker Desktop на Windows и macOS

Docker Desktop обслуживает bind-монты хоста таким образом, что это нарушает самопроверку изоляции агентов, поэтому контейнер `artex` может перезапускаться в цикле с ошибкой `self-test failed`. Подключите оверлей с именованными томами:

```bash
# Из этого чекаута — образы песочницы build-only требуют явной сборки (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Используйте ту же пару `-f` для последующих команд (`logs`, `up -d artex`, `down`). На Windows `./install.sh` (Git Bash) сам подключает оверлей, записывая `COMPOSE_FILE` в `.env`, который затем подхватывают команды `docker compose` и `./update.sh`. Если в `./keys` уже лежат ключи развертывания с bind-монтом, `COMPOSE_FILE` остается незаданным: инициализируйте тома согласно разделу README ниже, а затем задайте переменную. Docker Engine внутри WSL2 с репозиторием под `/mnt/c` имеет ту же проблему: используйте оверлей или перенесите чекаут в нативную файловую систему WSL2. Перенос существующих каталогов `keys` и `data` описан в разделе README [Docker Desktop on Windows and macOS](README.md#docker-desktop-on-windows-and-macos).

### Доступ с другой машины

По умолчанию консоль слушает `127.0.0.1`. Чтобы открыть ее с Windows, когда ARTEX запущен в WSL, с удаленного сервера или с другого хоста, либо сохраните привязку к loopback и используйте туннель:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

затем откройте <http://localhost:8787> на своей машине, либо откройте доступ намеренно:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Открывайте доступ только за фаерволом или реверс-прокси. Токен настройки защищает только первичную регистрацию, а не саму консоль после нее.

## Другие способы установки

- Готовые бинарники и архивы релизов: см. [Installation](README.md#installation), варианты 3 и 5.
- Сборка бинарника из исходников: см. вариант 4 в том же разделе.
- Готовые образы GHCR: версии `0.7.1` и новее опубликованы и скачиваются анонимно; см. [Compose stack from the prebuilt image](README.md#compose-stack-from-the-prebuilt-image).
- Kubernetes: Helm-чарт в [`deploy/helm/artex`](deploy/helm/artex/README.md) запускает панель, PostgreSQL и sandbox-раннер с бэкендом Kubernetes: каждая задача выполняется в своих Pod, и сокет контейнерного рантайма не монтируется. Требуется Kubernetes 1.31 или новее, CNI с поддержкой NetworkPolicy и образы версии 0.7.2 или новее.

## Устранение неполадок

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose останавливается еще до сборки или запуска, потому что `.env` отсутствует или строка `ARTEX_RUNNER_TOKEN=` в нем пуста. В `.env.example` токена нет, и генерируют его только `install.sh` и `update.sh`. Запускайте Compose из каталога чекаута, создайте `.env`, если его нет, и задайте токен так, как показано в [Варианте 2](#вариант-2-ручная-установка-через-docker-compose), где также есть команды PowerShell для Windows. Вставляйте само выведенное значение: Compose не выполняет команды из `.env`, поэтому строка вида `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` будет отклонена при старте.

Если токен в `.env` уже есть, а сообщение не исчезает, значит в самой оболочке задана пустая переменная `ARTEX_RUNNER_TOKEN`, и Compose читает оболочку раньше `.env`. Удалите ее командой `unset ARTEX_RUNNER_TOKEN` или `Remove-Item Env:ARTEX_RUNNER_TOKEN` в PowerShell.

### `http://localhost:8787` не отвечает

1. `docker compose ps` должен показывать `postgres` и `artex` в состоянии running, а не restarting.
2. `docker compose port artex 8787` должен выводить маппинг порта. Если вывод пуст, вы запустили не тот Compose-файл или override удалил порты.
3. Выполните `curl -sS http://127.0.0.1:8787/api/health` на Docker-хосте. Если возвращается `{"ok":true}`, ARTEX работает, а проблема в сети или браузере.
4. Прочитайте лог запуска: `docker compose logs --tail=120 artex`. Не публикуйте токен настройки.
5. Если браузер запущен не на Docker-хосте, см. [Доступ с другой машины](#доступ-с-другой-машины).

### Контейнер `artex` перезапускается в цикле

Ищите `self-test failed` или `crash` в логах. На Docker Desktop или с Docker Engine внутри WSL2 на `/mnt/c` используйте [Desktop-оверлей](#docker-desktop-на-windows-и-macos). На нативном Linux убедитесь, что `./data`, `./keys` и `./skills` находятся на файловой системе с поддержкой POSIX-владельцев, а не на Windows- или 9p-монте.

### SELinux запрещает доступ к `./data`, `./keys`, `./skills` или `/var/run/docker.sock`

На Fedora, RHEL, Rocky или Alma с включенным SELinux (enforcing) bind-монтам нужны метки, а `artex-runner` требуется `label=disable` для доступа к сокету контейнеров. SELinux-оверлей строго опционален (opt-in) и не подключается автоматически в `./install.sh` или `./update.sh`.

При обновлении существующей установки с `./data` сначала остановите `artex` (`docker compose stop artex`), перенесите все элементы из `./data`, кроме `private`, `tasks`, `egress-audit` и `jepa`, в `./data/private/`, и только затем запускайте контейнеры с оверлеем. Подробности (включая `COMPOSE_FILE` и `docker-compose.jepa-selinux.yml`) приведены в [`INSTALL.md`](INSTALL.md).

Подключите дополнительный оверлей явно (он применяет приватные метки `:Z` к `./keys` и `./data/private`, общую метку `:z` только к `./data/tasks`, `./data/egress-audit` и `./skills`, а также `label=disable` при сохранении `no-new-privileges:true` и `CHOWN` только для `artex-runner`):

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Не добавляйте `:z` к `./data/private` или `./keys`: общая метка позволяет другим контейнерам на хосте читать ключи шифрования, индексы трафика и транскрипты. По той же причине не храните секреты в `./skills`, `./data/tasks`, `./data/egress-audit` и `./data/jepa`. Общая метка также позволяет процессам в других контейнерах писать в эти общие подкаталоги, если это разрешают права доступа.

Файл в `./skills` все равно может получить метку, недоступную для чтения sandbox-воркерам. Скилл, созданный в панели (новый скилл или новый файл в нем), может получить приватную метку контейнера панели, а файл, перенесенный в `./skills` на хосте, сохраняет прежнюю метку (`mv` и `cp -a` сохраняют ее, как и копирование поверх существующего файла; общую метку получает только новый созданный или скопированный туда файл). Перезапуск контейнера не всегда исправляет это: Podman пропускает повторную разметку уже размеченного тома. Переразметьте дерево на хосте (`-H` следует по симлинку `./skills`, если он есть), затем проверьте, что файлы имеют метку `container_file_t:s0`:

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### Не работает `docker buildx version`

Установите плагин buildx:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS с Colima: `brew install docker-buildx`

### Локальная сборка останавливается с `agent isolation self-test failed`

Бинарник, запущенный вне Docker (`./install.sh` вариант 2, `./start.sh`, `./artex`), запускает процессы агентов от непривилегированного исполнителя (uid 10001), и запуск работает по принципу fail-closed, если эту изоляцию нельзя проверить:

- `the server is not root` или `the privilege drop is off`: запускайте ARTEX от root, например `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: каталогом ключей является каталог самого бинарника `artex`, которому сервер выставляет права 0700, поэтому исполнитель не может запустить бинарник. Сборки из текущего чекаута по умолчанию используют `keys/` рядом с бинарником. Для более старой сборки запускайте с `ARTEX_JWT_KEY_DIR="$PWD/keys"` после переноса существующих `jwt.key` и `secret.key` в `keys/` (без `secret.key` сохраненные секреты нельзя расшифровать) и выполните `chmod 755` для каталога бинарника один раз.

### `fork/exec /usr/bin/bash: no such file or directory`

Инструмент Bash агента запускает `bash` перед выполнением вашей команды, поэтому команда не запускалась. Это проблема хоста или образа, а не ошибка команды. Внутри контейнера или на хосте:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Установите bash, если он отсутствует (`apt-get install -y bash` в Debian/Ubuntu, `apk add bash` в Alpine). Если существует только `/bin/bash`, создайте ожидаемый путь командой `ln -s /bin/bash /usr/bin/bash` от root или используйте официальный Docker-образ, в котором bash уже есть. После исправления перезапустите ARTEX.

### В правом верхнем углу написано `dev`

`dev` означает, что сборка не несет метку версии, а не другую ветку. Чекаут, собранный через `install.sh` или `update.sh` на текущем `main`, записывает `ARTEX_VERSION` из `git describe` и `ARTEX_REVISION` из `git rev-parse HEAD`. Чтобы определить более старую локальную сборку, выполните `git describe --tags --always --dirty` или `git rev-parse HEAD` в чекауте, из которого она собиралась. Если чекаут удален, единственными идентификаторами остаются ID образа и дата сборки.

### Порт 8787 или 8788 уже занят

Остановите процесс, занимающий порт (`ss -ltnp | grep 8787`), или измените сторону хоста в маппинге `docker-compose.yml`. Сторона контейнера должна оставаться 8787.

### Потерян токен настройки

Токен выводится при старте. Прочитайте его снова из текущего лога контейнера:

```bash
docker compose logs artex | grep -i "setup token"
```

Если первичная настройка уже завершена, используйте пароль консоли. Перезапуск стека не сбрасывает существующий пароль.

### Не удается скачать образ GHCR

`ghcr.io/baarai/artex:0.7.3` скачивается без учетных данных GHCR. Ошибка `denied` означает опечатку в теге или тег, предшествующий первой публикации: задайте `ARTEX_IMAGE_TAG` опубликованным тегом (`0.7.3` или `latest`) или используйте сборку из чекаута из [Варианта 2](#вариант-2-ручная-установка-через-docker-compose).

## Обновление и резервное копирование

Обновляйте сборку из чекаута с помощью `./update.sh`, либо после `git pull` пересоберите образы двумя командами `docker compose … build` из [Варианта 2](#вариант-2-ручная-установка-через-docker-compose) (команда с `--profile build-only` также пересобирает sandbox-образы задач) и выполните `docker compose up -d`. Делайте резервные копии PostgreSQL, `./data` и `./keys`: см. [Backups](README.md#backups). Дамп базы данных без `keys/secret.key` не позволит восстановить зашифрованные секреты.

## Получение помощи

Откройте issue по установке, указав вашу ОС, конфигурацию Docker, способ установки, `docker compose ps`, точную ошибку и последние 120 строк логов. Предварительно удалите токен настройки, пароли, API-ключи и данные целей. Форма issue запрашивает эти поля.
