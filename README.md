# Qwen + Caido в Docker

Основная платформа — Linux (`x86_64` / `arm64`) с Docker Engine, Bash, Python 3.8+ и включёнными непривилегированными user namespaces для песочницы Chromium. Скрипты переносимы между дистрибутивами Linux (Debian, Kali, Ubuntu, Fedora/RHEL/Arch и др.): автоматически учитывают AppArmor (для профиля `qwen-browser.apparmor` требуется AppArmor 4.0+), SELinux (`:ro,z`), права чтения `SCOPE.md` и `caido.crt` для UID `10001` и отсутствие дисплея на headless/SSH-серверах. Для Docker Desktop нужны Linux containers, Bash и включённый Host networking (4.34+). Базовые образы в `Dockerfile`, зависимости Python (`requirements.txt`) и Node (`package-lock.json`) зафиксированы по версиям/дайджестам; для переноса на другую машину без сети можно перенести готовые образы через `docker save`/`docker load`.

## Установка на новом компьютере Linux

```bash
git clone https://github.com/Alex-Caepio/Qwen-Docker.git
cd Qwen-Docker
./qwen-ui --install
```

Команда создаст `~/.local/bin/qwen-ui` и проверит `PATH` (если `~/.local/bin` отсутствует в `PATH`, добавьте `export PATH="$HOME/.local/bin:$PATH"`). При первом запуске `SCOPE.md` создаётся автоматически из `SCOPE.md.example` (личный `SCOPE.md` и `caido.crt` исключены в `.gitignore`).

## Быстрый запуск Web UI (`qwen-ui` / `./qwen-ui`)

После установки можно запускать из любой директории:

```bash
qwen-ui
qwen-ui --caido
```

Скрипт проверяет доступ к Docker, при отсутствии или изменении исходников автоматически собирает раздельные образы `qwen-caido-shell:1` (изолированный bash-контейнер без браузера/Node/Caido-MCP) и `qwen-caido-client:1` (клиент с Chromium/Node/Caido-MCP без сканеров), поднимает локальный сервер на `127.0.0.1:8765` (или свободном порту) с токеном и открывает браузер. При передаче `--no-build` или `QWEN_IMAGE` поддерживается единый fallback-образ `qwen-caido:1`. В интерфейсе доступны управление сессией и флагами изоляции (`auto`/`apparmor`/`unconfined`/`seccomp`), переключатель `Bypass Permissions` (по умолчанию включён в `qwen-ui` и `client.py`, может переключаться на лету в интерфейсе), интерактивное подтверждение вызовов инструментов (`y`/`n`) при отключённом Bypass, редактор `SCOPE.md`, проверка состояния Ollama/Caido/Docker, авторизация Caido и поток логов.

Основные флаги `qwen-ui`:
- `--caido` — подключить MCP-сервер Caido и прокси браузера;
- `--network` — включить сеть Docker `bridge` для контейнера Bash;
- `--proxy` — проксировать браузер через Caido без MCP Caido;
- `--login` — использовать постоянный профиль браузера (`logged-in`);
- `--no-bypass` — отключить `Bypass Permissions` (запрашивать подтверждение перед вызовом инструментов; по умолчанию включено в `qwen-ui` и `client.py`, также можно отключить переключателем в Web UI);
- `--bypass-permissions` — явно включить `Bypass Permissions` (последний переданный флаг побеждает `--no-bypass`; включено по умолчанию);
- `--security <auto|apparmor|unconfined|seccomp>` — выбрать режим изоляции контейнера клиента (по умолчанию `auto`);
- `--provider <ollama|aimlapi|openai>`, `--model <id>`, `--base-url <url>` — выбрать провайдера LLM, модель и URL API;
- `--rebuild` — принудительно пересобрать образы `qwen-caido-shell:1` и `qwen-caido-client:1` с `--no-cache`;
- `--no-build` — пропустить проверку свежести и пересборку существующих образов (удобно после `docker load`, поддерживает `qwen-caido:1`);
- `--install` — установить глобальный симлинк `~/.local/bin/qwen-ui` и выйти;
- `--no-open`, `--no-start`, `--port <N>`, `--help` — не открывать браузер, не запускать контейнеры сразу, задать порт или показать справку.

## Защитный аудит

Откройте **Аудит** в верхней панели Web UI. Добавьте согласованные активы и границы проверки, затем выберите актив. Вставьте материал или откройте файл и нажмите **Проверить**.

| Материал | Что проверяется |
| --- | --- |
| Сохранённый HTTP-ответ со строкой статуса | Заголовки защиты HTML, `nosniff` и флаги `Set-Cookie` |
| JSON из `docker inspect` для контейнеров | Привилегии, пространства имён, профили изоляции, сокет Docker, доступность записи и пользователь контейнера |
| `package.json` | Открытые версии зависимостей, сценарии установки и фиксация менеджера пакетов. Сверка с CVE не выполняется |
| Исходный файл Python | Построчные признаки отладочного режима, отключения проверки TLS и прослушивания всех IPv4-интерфейсов. Совпадения требуют ручного подтверждения |

Находки можно добавить вручную или импортировать для выбранного актива из SARIF 2.1.0 с текстовыми сообщениями. У каждой находки есть приоритет, доказательство и статус повторной проверки. Локальные проверки выполняются в браузере, а в отчёт попадают их результаты. Перед импортом SARIF и добавлением ручных доказательств проверьте, нет ли в них секретов, поскольку текст этих находок сохраняется в отчёте.

Черновик доступен в текущей вкладке. **Скачать отчёт JSON** сохраняет все активы, находки, историю локальных проверок и статусы. Для продолжения выберите **Открыть отчёт JSON** и загрузите скачанный файл.

## Облачные провайдеры и AI/ML API (`aimlapi` / `openai`)

По умолчанию используется локальная Ollama (`127.0.0.1:11434`). Для работы через облачный **AI/ML API** (`https://api.aimlapi.com/v1`, модель по умолчанию `aimlapi/qwen4-35b-a3b-uncensored`) задайте ключ в окружении и передайте `--provider aimlapi` (или настройте провайдера, модель и ключ в панели «Провайдер и модель (LLM)» в Web UI):

```bash
export AIMLAPI_API_KEY="ваш_ключ"
./qwen-ui --caido --provider aimlapi
```

Либо через CLI-лаунчер без Web UI:

```bash
export AIMLAPI_API_KEY="ваш_ключ"
bash run --caido --provider aimlapi
```

Для любого другого OpenAI-compatible API передайте `--provider openai --base-url <url> --model <id>` (при необходимости задайте `OPENAI_API_KEY`).

**Приватность и хранение ключа:** введённый в Web UI ключ хранится только в памяти сервера (`ui_server.py`) и передаётся через переменные окружения только активному облачному провайдеру контейнера клиента (`AIMLAPI_API_KEY` только для `aimlapi`, `OPENAI_API_KEY` только для `openai`; при выборе `ollama` ключи не передаются). Приложение не записывает ключ в файлы репозитория, образ Docker, логи, состояние UI или изолированный контейнер `serve-shell` (учитывайте, что переданные через `docker run -e` переменные видны на хосте через `docker inspect`). В отличие от локальной Ollama, при использовании облачного провайдера ваши запросы, содержимое `SCOPE.md` и выводы инструментов отправляются на внешний API.

## Первый запуск

Из распакованной папки, с доступом к интернету:

```bash
docker build --target shell -t qwen-caido-shell:1 .
docker build --target client -t qwen-caido-client:1 .
# либо единый fallback-образ:
# docker build -t qwen-caido:1 .
bash run --check
ollama pull hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M
bash run --test
```

Пропустите pull, если модель уже есть. Ollama должна работать на хосте на порту 11434. `--check` проверяет наличие утилит и запуск браузера без модели. `--test` дополнительно вызывает `pwd` через Qwen. При ошибке sandbox проверьте разрешение user namespaces и политику AppArmor. Не включайте `privileged`.

## Caido

Запустите Caido на хосте на 127.0.0.1:8080 и выберите тестовый проект. При необходимости задайте `CAIDO_URL` и `OLLAMA_URL` в окружении. Для HTTPS положите рядом с `run` публичный сертификат вашего Caido в PEM под именем `caido.crt`. Не копируйте закрытый ключ. Сертификат импортируется только в контейнер клиента (NSS DB для Chromium, а также `SSL_CERT_FILE` для `caido-mcp-server`/`caido-check.py` и `NODE_EXTRA_CA_CERTS` для Node). Файлы `SCOPE.md` и `caido.crt` должны быть читаемы UID 10001 (`chmod a+r`). В образ клиента также включена утилита `/app/caido-check.py` для диагностики подключения к Caido.

```bash
bash run --caido-login
bash run --caido --check
bash run --caido
```

Откройте выведенную ссылку на хосте и подтвердите код, если доверяете стороннему `caido-mcp-server` v1.1.0. `--proxy` включает только прокси браузера без MCP Caido. `--check` не проверяет Replay и перехват HTTPS.

## Браузер и изоляция

По умолчанию Chromium работает без окна в эфемерном `--isolated` профиле (без сохранения cookies/localStorage между запусками). `--login` выбирает постоянный профиль (`/state/profiles/logged-in`), защищённый файловой блокировкой `flock` от одновременного запуска нескольких контейнеров. Для видимого окна на Linux с X11 задайте `DISPLAY` и `QWEN_XAUTH` с абсолютным путём к отдельному читаемому файлу авторизации X11 для UID 10001 (содержащему cookie для контейнера `FamilyWild`); лаунчеры проверяют оба файла и монтируют только конкретный сокет `/tmp/.X11-unix/X<N>` с учётом SELinux (`:ro,z`). Доступ к X11 даёт доступ к рабочему столу — используйте изолированный тестовый дисплей. Без X11 можно работать в браузере Caido на хосте и смотреть историю через MCP, но его сессия не переносится в Playwright.

Используются два раздельных образа и контейнера с ограничениями ресурсов (`--memory`, `--cpus`, ограниченный `tmpfs /tmp`, `--pids-limit 512`): клиент (`qwen-caido-client:1`, без pentest-сканеров) видит сеть хоста, включая локальные сервисы; Bash (`qwen-caido-shell:1`, без Chromium/Node/Caido-MCP) изолирован отдельным контейнером без сети и без доступа к тому клиента. `--network` включает обычную сеть Docker `bridge` для Bash без фильтра доменов и без автоматического проксирования. Сырые сокеты недоступны. Лаунчер `run` пробрасывает настройки `OLLAMA_URL`, `CAIDO_URL`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_BASE_URL`, `AIMLAPI_BASE_URL`, `OPENAI_BASE_URL`, `LLM_HISTORY_LIMIT`, `LLM_MAX_STEPS`, `LLM_MAX_TOKENS`, `LLM_NUM_CTX`, `LLM_NUM_PREDICT` и ключ только активного провайдера. Для работы задайте разрешённые цели и лимиты в `SCOPE.md` (это инструкция модели, не сетевой фильтр). По умолчанию в `client.py` и `qwen-ui` включён `Bypass Permissions` (авто-подтверждение вызовов инструментов); передайте `--no-bypass` (или отключите переключатель в Web UI), чтобы проверять каждый вызов перед нажатием `y`. `/new` обновляет контекст, `/quit` завершает сеанс.

### Режимы изоляции контейнера клиента (`--security`)

- `auto` (по умолчанию) — если профиль AppArmor `qwen-browser` загружен в ядро, использует `apparmor` + `browser-seccomp.json`; иначе автоматически включает `browser-seccomp.json` (без `sudo`).
- `unconfined` — запускает контейнер с `browser-seccomp.json` (и `--security-opt apparmor=unconfined`, если AppArmor активен на хосте) **без `sudo`**. Сохраняются ограничения Docker (`--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--pids-limit 512`, `browser-seccomp.json` без `io_uring_*` и безусловного `ptrace`) и встроенный `--sandbox` Chromium.
- `apparmor` — принудительно требует загруженный в ядро профиль `qwen-browser` (AppArmor 4.0+ с запретом `deny ptrace,`) + `browser-seccomp.json`.
- `seccomp` — строгий профиль `seccomp.json` без разрешений user namespaces, `io_uring_*` и безусловного `ptrace` (блокирует песочницу Chromium; подходит для сценариев без браузера).

### Особенности разных дистрибутивов Linux

- **Debian / Kali / Ubuntu ≤ 22.04**: режим `auto` (`browser-seccomp.json`) работает без `sudo` из коробки (в `qwen-ui` и `bash run --check`).
- **Ubuntu 24.04+ / ядра с `kernel.apparmor_restrict_unprivileged_userns=1`**: ядро запрещает user namespaces для `unconfined`-процессов. `qwen-ui` определит это автоматически (при наличии `/etc/apparmor.d/abi/4.0`) — выполните один раз (или установите в `/etc/apparmor.d/` для автозагрузки после перезагрузки):
  ```bash
  sudo apparmor_parser -r -W qwen-browser.apparmor
  ```
- **Fedora / RHEL / Rocky / Arch (без AppArmor / с SELinux)**: работает без `sudo`; для примонтированных `SCOPE.md`, `caido.crt`, `QWEN_XAUTH` и X11-сокета автоматически добавляется метка `,z` при активном SELinux.
- **Rootless Docker**: при `--network host` адрес `127.0.0.1` внутри контейнера относится к rootless netns — при необходимости задайте `OLLAMA_URL` / `CAIDO_URL` явно.
- **CLI-лаунчеры `run` и `run-aa`**: `bash run` поддерживает переменную окружения `QWEN_SECURITY=auto|apparmor|unconfined|seccomp` (по умолчанию `auto`), а `bash run-aa` принудительно запускает режим `apparmor` (требуется AppArmor 4.0+).

## Перенос без пересборки

```bash
docker save -o qwen-caido.tar qwen-caido-shell:1 qwen-caido-client:1
# либо для единого fallback-образа:
# docker save -o qwen-caido.tar qwen-caido:1
```

Перенесите tar и исходники (или `git clone`) на компьютер той же архитектуры, затем:

```bash
docker load -i /путь/к/qwen-caido.tar
./qwen-ui --no-build --caido
# или: bash run --check
```

На новом компьютере отдельно настройте Ollama с моделью и Caido, повторите вход. Проекты Caido и настройки GPU остаются на хосте. Именованные тома qwen-state (профили и токены) и qwen-data (файлы Bash) сохраняются между запусками, но не входят в образ. Не запускайте два клиента с одним профилем одновременно. Не распространяйте токены, данные проектов и заполненный SCOPE.md.

Профиль seccomp взят из [Playwright](https://github.com/microsoft/playwright/blob/main/utils/docker/seccomp_profile.json). [Документация Caido MCP](https://docs.caido.io/app/tutorials/mcp).

В сборку включена поправка caido.patch для схемы requests(filter: HTTPQLInput). При --caido --check клиент читает историю с фильтром по mcp-check.invalid без отправки трафика на этот адрес.
