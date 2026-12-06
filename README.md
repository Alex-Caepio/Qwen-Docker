# Qwen + Caido в Docker

Основная платформа — Linux (`x86_64` / `arm64`) с Docker Engine, Bash, Python `3.10+` (в CI тестируется `3.12`), Node.js `>=20` (для `npm run check`/`npm test` и `caido-mcp-server`) и включёнными непривилегированными user namespaces для песочницы Chromium. Скрипты переносимы между дистрибутивами Linux (Debian, Kali, Ubuntu, Fedora/RHEL/Arch и др.) и Docker Desktop (Linux containers + Bash + Host networking `4.34+`; разрешение путей работает и на macOS `< 12.3` без `readlink -f`): автоматически учитывают AppArmor (профиль `qwen-browser.apparmor` для AppArmor `4.0+` и резервный `qwen-browser-aa3.apparmor` для систем 3.x без `abi/4.0` при `apparmor_restrict_unprivileged_userns=0`), SELinux (`:ro,z`), права чтения `SCOPE.md` и `caido.crt` для UID `10001` и отсутствие дисплея на headless/SSH-серверах. Базовые образы в `Dockerfile`, зависимости Python (`requirements-shell.txt` для shell и `requirements.txt` для client) и Node (`package-lock.json`) зафиксированы по версиям/дайджестам; для переноса на другую машину без сети можно перенести готовые образы через `docker save`/`docker load`.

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

Скрипт проверяет доступ к Docker, при отсутствии или изменении исходников автоматически собирает раздельные образы `qwen-caido-shell:1` (изолированный bash-контейнер без браузера/Node/Caido-MCP) и `qwen-caido-client:1` (клиент с Chromium/Node/Caido-MCP без сканеров), поднимает локальный сервер на `127.0.0.1:8765` (или свободном порту) с токеном и открывает браузер. При передаче `--no-build` или `QWEN_IMAGE` поддерживается единый fallback-образ `qwen-caido:1` (лаунчеры выводят предупреждение, так как client и сканеры объединены в одном контейнере). В интерфейсе доступны управление сессией и флагами изоляции (`auto`/`apparmor`/`unconfined`/`seccomp`), переключатель `Bypass Permissions` (по умолчанию выключен в `qwen-ui` и `client.py`, может включаться флагом `--bypass-permissions` или переключаться на лету в интерфейсе), интерактивное подтверждение вызовов инструментов (`y`/`n`), редактор `SCOPE.md`, проверка состояния Ollama/Caido/Docker, авторизация Caido и поток логов.

Основные флаги `qwen-ui`:
- `--caido` — подключить MCP-сервер Caido и прокси браузера;
- `--network` — включить сеть Docker `bridge` для контейнера Bash;
- `--host-network` — запустить контейнер клиента в `--network host` (по умолчанию используется `bridge`; эквивалентно `QWEN_CLIENT_NETWORK=host` и нужно для доступа к loopback-целям/`Ollama`/`Caido` на `127.0.0.1`);
- `--proxy` — проксировать браузер через Caido без MCP Caido;
- `--login` — использовать постоянный профиль браузера (`logged-in`);
- `--bypass-permissions` — включить `Bypass Permissions` (авто-подтверждение вызовов инструментов; последний переданный флаг побеждает `--no-bypass`, также можно включить в Web UI);
- `--no-bypass` — явно отключить `Bypass Permissions` (поведение по умолчанию в `qwen-ui` и `client.py`: каждый вызов инструмента требует подтверждения);
- `--security <auto|apparmor|unconfined|seccomp>` — выбрать режим изоляции контейнера клиента (по умолчанию `auto`);
- `--require-apparmor` — fail-closed режим (требовать загруженный профиль AppArmor `qwen-browser`, эквивалентно `QWEN_REQUIRE_APPARMOR=1`);
- `--provider <ollama|aimlapi|openai>`, `--model <id>`, `--base-url <url>` — выбрать провайдера LLM, модель и URL API;
- `--rebuild` — принудительно пересобрать образы `qwen-caido-shell:1` и `qwen-caido-client:1` перед запуском Web UI с `--no-cache` (выставляет `QWEN_FORCE_REBUILD=1`; в интерфейсе также доступна кнопка пересборки с опцией без кэша);
- `--no-build` — пропустить проверку свежести и пересборку существующих образов перед запуском Web UI (выставляет `QWEN_NO_BUILD=1`; удобно после `docker load`, поддерживает `qwen-caido:1`; `ui_server.py` принимает `--rebuild`/`--no-build` только для совместимости CLI);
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

Дополнительно можно скачать SARIF 2.1.0 для загрузки в другие инструменты и самостоятельный HTML-отчёт. HTML экранирует текст находок и не загружает внешние ресурсы. Для продолжения работы сохраняйте JSON: экспорт SARIF/HTML предназначен для передачи результатов.

### Целевые HTTP-сценарии

В разделе **Аудит → Целевая HTTP-проверка** укажите точный URL страницы и выберите один или несколько сценариев: заголовки защиты, CORS, отражение HTML-маркера, открытый редирект, раскрытие ошибки SQL после одиночной кавычки, инъекцию заголовка через CRLF, вычисление арифметического шаблона и отражение заголовка методом TRACE. Для проверок отражения, редиректа, SQL, заголовка и шаблона задайте имя параметра запроса. Для каждой проверки выполняется не более восьми запросов: один исходный GET при необходимости и по одному запросу на сценарий. Сканирование сайта, перебор путей и переходы по редиректам не выполняются. Сценарии используют пробные значения без выполнения JavaScript и без извлечения данных из БД. Срабатывания по отражению и SQL требуют ручного подтверждения.

Для точечной проверки POST выберите `form-urlencoded` или JSON, вставьте тело и укажите имя существующего строкового поля (для вложенного JSON — путь через точку, например `filter.q`). Движок изменяет только это поле; для POST доступны пять проверок параметров. Можно вставить скопированный HTTP/1.x запрос из Caido Replay: путь и Host должны совпадать с указанным URL. Сохраняются Content-Type, Authorization, Cookie, Accept, Accept-Language, X-Requested-With и X-CSRF-Token; остальные заголовки не воспроизводятся. Тело ограничено 16 КиБ, `Transfer-Encoding` не поддерживается. POST может менять состояние приложения — выбирайте безопасную тестовую операцию.

Для IDOR/BOLA укажите точный URL объекта, принадлежащего первой учётной записи, и независимые Authorization/Cookie для владельца и второй записи. Проверка делает два GET, сравнивает статусы и SHA-256 тел. Одинаковый ответ с HTTP 2xx создаёт находку для ручной проверки; общедоступный объект сам по себе не является уязвимостью. Учётные данные не сохраняются в отчёте.

Серия принимает до десяти разных точных URL и запускает выбранные сценарии последовательно. Кнопки **Пауза** / **Продолжить** приостанавливают серию перед следующим URL (завершая уже отправленный запрос), а **Остановить** (`AbortController`) отменяет текущую или поставленную на паузу серию и сразу разблокирует форму. Интервал между запросами на сервере и между URL серии задаётся в миллисекундах (0–2000; проверяется на форме перед запуском); сервер по-прежнему ограничивает каждый запуск восемью запросами и сверяет каждый URL с текущим `SCOPE.md`. Не-JSON HTTP-ошибки отображаются как понятные сообщения со статусом без сбоев парсера. Кнопка «Повторить на текущем URL» автоматически переключает `POST` на `GET` для GET-сценариев и обновляет статус находки по результату.

Перед запуском добавьте точный HTTP(S) адрес или его базовый путь отдельным пунктом в разделе `## Разрешённые цели` файла `SCOPE.md` (например, `- http://127.0.0.1:3000`). Проверка ограничивается этим хостом, портом и путём. Выбранный актив в отчёте определяет, куда сохраняются находки. Проверка не переносит cookies или токены браузера. Для авторизованной страницы можно вручную ввести заголовки `Authorization` и `Cookie`: они действуют только на текущий запуск, не сохраняются в отчёте и отправляются по HTTPS (или на loopback). Для CORS и TRACE эти заголовки не отправляются. Системный HTTP-прокси не используется; сертификат HTTPS проверяется. Содержимое ответов не сохраняется в отчёте. История содержит URL без параметров запроса, сценарии, исход каждого сценария и число запросов.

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

**Приватность и хранение ключа:** введённый в Web UI ключ хранится только в памяти сервера (`ui_server.py`) и в Web UI-сессиях передаётся активному облачному провайдеру контейнера клиента по RPC `stdin` (без `docker run -e`, поэтому не светится в `docker inspect`). В автономном CLI-лаунчере `run` ключи окружения пробрасываются только для активного провайдера (`AIMLAPI_API_KEY` только для `aimlapi`, `OPENAI_API_KEY` только для `openai`; при выборе `ollama` ключи не передаются). Приложение не записывает ключ в файлы репозитория, образ Docker, логи, состояние UI или изолированный контейнер `serve-shell`. В отличие от локальной Ollama, при использовании облачного провайдера ваши запросы, содержимое `SCOPE.md` и выводы инструментов отправляются на внешний API.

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

Запустите Caido на хосте на 127.0.0.1:8080 и выберите тестовый проект. При необходимости задайте `CAIDO_URL` и `OLLAMA_URL` в окружении. Для HTTPS положите рядом с `run` публичный сертификат вашего Caido в PEM под именем `caido.crt`. Не копируйте закрытый ключ. Сертификат импортируется только в контейнер клиента (NSS DB для Chromium, а также `SSL_CERT_FILE` для `caido-mcp-server`/`caido-check.py` и `NODE_EXTRA_CA_CERTS` для Node). Файлы `SCOPE.md` и `caido.crt` должны быть читаемы UID 10001 (`chmod a+r` или POSIX ACL `setfacl -m u:10001:r`). В образ клиента также включена утилита `/app/caido-check.py` для диагностики подключения к Caido.

```bash
bash run --caido-login
bash run --caido --check
bash run --caido
```

Откройте выведенную ссылку на хосте и подтвердите код, если доверяете стороннему `caido-mcp-server` v1.1.0. `--proxy` включает только прокси браузера без MCP Caido. `--check` не проверяет Replay и перехват HTTPS.

## Браузер и изоляция

По умолчанию Chromium работает без окна в эфемерном `--isolated` профиле (без сохранения cookies/localStorage между запусками), а `/state` монтируется во временный `tmpfs`. При `--login` без `--caido` постоянный профиль (`/state/profiles/logged-in`) хранится в отдельном томе `qwen-profiles` (без доступа к токенам Caido в `qwen-state`) и защищён файловой блокировкой `flock` от одновременного запуска нескольких контейнеров; том `qwen-state:/state` подключается только при `--caido` или `--caido-login`. Для видимого окна на Linux с X11 задайте `DISPLAY` и `QWEN_XAUTH` с абсолютным путём к отдельному читаемому файлу авторизации X11 для UID 10001 (рекомендуется `chmod 600` + `setfacl -m u:10001:r`, а при `o+r` лаунчер выведет предупреждение); лаунчеры проверяют оба файла и монтируют только конкретный сокет `/tmp/.X11-unix/X<N>` в режиме только для чтения (`:ro`, без переразметки SELinux). Доступ к X11 даёт доступ к рабочему столу — используйте изолированный тестовый дисплей. Без X11 можно работать в браузере Caido на хосте и смотреть историю через MCP, но его сессия не переносится в Playwright.

Используются два раздельных образа и контейнера с ограничениями ресурсов (`--memory`, `--cpus`, ограниченный `tmpfs /tmp`, `--pids-limit 512`): клиент (`qwen-caido-client:1`, без pentest-сканеров) по умолчанию запускается в сети Docker `bridge` (`QWEN_CLIENT_NETWORK=bridge` с пробросом `host.docker.internal:host-gateway`, перенаправлением loopback-адресов `OLLAMA_URL`/`CAIDO_URL` на хост-шлюз и запретом отправки HTTP API-ключа на не-loopback `host.docker.internal` без HTTPS); для доступа к сервисам, слушающим только `127.0.0.1` (`Ollama`, `Caido`, локальные loopback-цели или `caido.crt` без SAN `host.docker.internal`), явно передайте `--host-network` (`QWEN_CLIENT_NETWORK=host`). Bash (`qwen-caido-shell:1`, без Chromium/Node/Caido-MCP) изолирован отдельным контейнером без сети (с тем же строгим `seccomp.json`) и без доступа к тому клиента; `--network` включает сеть Docker `bridge` только для Bash без фильтра доменов и без автоматического проксирования. Сырые сокеты недоступны. Лаунчер `run` пробрасывает настройки `OLLAMA_URL`, `CAIDO_URL`, `QWEN_CLIENT_NETWORK`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_BASE_URL`, `AIMLAPI_BASE_URL`, `OPENAI_BASE_URL`, `LLM_HISTORY_LIMIT`, `LLM_MAX_STEPS`, `LLM_MAX_TOKENS`, `LLM_NUM_CTX`, `LLM_NUM_PREDICT` и ключ только активного провайдера. Для работы задайте разрешённые цели и лимиты в `SCOPE.md` (это инструкция модели, не сетевой фильтр). По умолчанию в `client.py` и `qwen-ui` `Bypass Permissions` выключен (каждый вызов инструмента требует подтверждения перед нажатием `y`); при необходимости передайте `--bypass-permissions` (или включите переключатель в Web UI). `/new` сбрасывает контекст диалога, `/quit` завершает сеанс.

### Режимы изоляции контейнера клиента (`--security`)

- `auto` (по умолчанию) — если профиль AppArmor `qwen-browser` загружен в ядро, использует `apparmor` + `browser-seccomp.json`; иначе автоматически включает `browser-seccomp.json` с предупреждением (для запрета отката передайте `--require-apparmor` или `QWEN_REQUIRE_APPARMOR=1`).
- `unconfined` — запускает контейнер с `browser-seccomp.json` (и `--security-opt apparmor=unconfined`, если AppArmor активен на хосте) **без `sudo`**. Сохраняются ограничения Docker (`--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--pids-limit 512`, `browser-seccomp.json` без `io_uring_*`, `AF_PACKET`/`AF_ALG`/`AF_VSOCK` и безусловного `ptrace`) и встроенный `--sandbox` Chromium.
- `apparmor` — принудительно требует загруженный в ядро профиль `qwen-browser` (`qwen-browser.apparmor` для AppArmor 4.0+ с запретом `deny ptrace,`, либо резервный `qwen-browser-aa3.apparmor` для AppArmor 3.x) + `browser-seccomp.json`.
- `seccomp` — строгий профиль `seccomp.json` без разрешений user namespaces, `io_uring_*`, `AF_PACKET`/`AF_ALG`/`AF_VSOCK` и безусловного `ptrace` (блокирует песочницу Chromium; подходит для сценариев без браузера).

### Особенности разных дистрибутивов Linux

- **Debian / Kali / Ubuntu ≤ 22.04**: режим `auto` (`browser-seccomp.json`) работает без `sudo` из коробки (в `qwen-ui` и `bash run --check`). Если на системе с AppArmor 3.x без `/etc/apparmor.d/abi/4.0` (и `apparmor_restrict_unprivileged_userns=0`) требуется режим `apparmor`, используйте резервный профиль `qwen-browser-aa3.apparmor`.
- **Ubuntu 24.04+ / ядра с `kernel.apparmor_restrict_unprivileged_userns=1`**: ядро запрещает user namespaces для `unconfined`-процессов. `qwen-ui` определит это автоматически (при наличии `/etc/apparmor.d/abi/4.0`) — выполните один раз (или установите в `/etc/apparmor.d/` для автозагрузки после перезагрузки):
  ```bash
  sudo apparmor_parser -r -W qwen-browser.apparmor
  ```
- **Fedora / RHEL / Rocky / Arch (без AppArmor / с SELinux)**: работает без `sudo`; для примонтированных `SCOPE.md`, `caido.crt`, `QWEN_XAUTH` и X11-сокета автоматически добавляется метка `,z` при активном SELinux (за исключением X11-сокета `:ro`).
- **Rootless Docker**: при `--host-network` (`--network host`) адрес `127.0.0.1` внутри контейнера относится к rootless netns — при необходимости задайте `OLLAMA_URL` / `CAIDO_URL` явно.
- **CLI-лаунчеры `run` и `run-aa`**: `bash run` поддерживает переменную окружения `QWEN_SECURITY=auto|apparmor|unconfined|seccomp` (по умолчанию `auto`) и `QWEN_CLIENT_NETWORK=bridge|host` (`--host-network`), а `bash run-aa` принудительно включает `--require-apparmor` (профиль `qwen-browser.apparmor` для AppArmor 4.0+ либо подсказка по `qwen-browser-aa3.apparmor` для AppArmor 3.x).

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

На новом компьютере отдельно настройте Ollama с моделью и Caido, повторите вход. Проекты Caido и настройки GPU остаются на хосте. Именованные тома `qwen-state` (токены/состояние для `--caido`), `qwen-profiles` (постоянный профиль `--login`) и `qwen-data` (файлы Bash) сохраняются между запусками, но не входят в образ. Не запускайте два клиента с одним профилем одновременно. Не распространяйте токены, данные проектов и заполненный SCOPE.md.

Профиль seccomp взят из [Playwright](https://github.com/microsoft/playwright/blob/main/utils/docker/seccomp_profile.json). [Документация Caido MCP](https://docs.caido.io/app/tutorials/mcp).

В сборку включена поправка caido.patch для схемы requests(filter: HTTPQLInput). При --caido --check клиент читает историю с фильтром по mcp-check.invalid без отправки трафика на этот адрес.

## Разработка и тестирование

Локальный набор инструментов разработки описан в `requirements-dev.txt`, `pyproject.toml`, `package.json` (`Node.js >= 20`) и `.github/workflows/ci.yml`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m py_compile *.py qwen_client/*.py qwen_ui_server/*.py tests/*.py
ruff check .
mypy --follow-imports=silent qwen_common.py caido-check.py
bash -n qwen-ui run run-aa start shell_helpers.sh && shellcheck -S warning qwen-ui run run-aa start shell_helpers.sh
jq empty seccomp.json browser-seccomp.json
npm run check && npm test
pytest -p no:cacheprovider -W error::pytest.PytestUnhandledThreadExceptionWarning -v
```

Примечания:
- Набор тестов разделён по подсистемам в `tests/*.py` (`tests/test_core_agent.py`, `tests/test_shell.py`, `tests/test_qwen_common.py`, `tests/test_ui_server.py`, `tests/test_active_assessment.py`, `tests/test_assessment_preserved.py`, `tests/test_frontend_contract.py`, `tests/test_infra_security.py`, `tests/test_caido_check.py`) и `tests/test_web_unit.mjs`. При наличии `node >= 20` в `PATH` `tests/test_frontend_contract.py` автоматически выполняет `node --check` и `node --test tests/test_web_unit.mjs` (без `node` вне CI эти проверки пропускаются через `pytest.skip`).
- `requirements-shell.txt` содержит общие зафиксированные Python-зависимости (включая `mcp==1.30.0` и `httpx==0.29.0`), а `requirements.txt` расширяет его пакетами `nodejs-wheel` / `nodejs-wheel-binaries` для образа `client`.

