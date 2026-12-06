# Qwen + Caido в Docker

Основная платформа — Linux (`x86_64` / `arm64`) с Docker Engine, Bash, Python 3.8+ и включёнными непривилегированными user namespaces для песочницы Chromium. Скрипты переносимы между дистрибутивами Linux (Debian, Kali, Ubuntu, Fedora/RHEL/Arch и др.): автоматически учитывают AppArmor, SELinux (`:ro,z`), права чтения `SCOPE.md` для UID `10001` и отсутствие дисплея на headless/SSH-серверах. Для Docker Desktop нужны Linux containers, Bash и включённый Host networking (4.34+). Для другой архитектуры образ пересобирается автоматически или через `docker build`. База `kalilinux/kali-rolling` и часть зависимостей обновляются при сборке — для идентичной копии переносите готовый образ через `docker save`/`docker load`.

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

Скрипт проверяет доступ к Docker, при отсутствии или изменении исходников автоматически собирает образ `qwen-caido:1`, поднимает локальный сервер на `127.0.0.1:8765` (или свободном порту) с одноразовым токеном и открывает браузер. В интерфейсе доступны управление сессией и флагами изоляции (`auto`/`apparmor`/`unconfined`/`seccomp`), переключатель `Bypass Permissions` (по умолчанию включён в `qwen-ui` и `client.py`, может переключаться на лету в интерфейсе), интерактивное подтверждение вызовов инструментов (`y`/`n`) при отключённом Bypass, редактор `SCOPE.md`, проверка состояния Ollama/Caido/Docker, авторизация Caido и поток логов.

Основные флаги `qwen-ui`:
- `--caido` — подключить MCP-сервер Caido и прокси браузера;
- `--network` — включить сеть Docker `bridge` для контейнера Bash;
- `--proxy` — проксировать браузер через Caido без MCP Caido;
- `--login` — использовать постоянный профиль браузера (`logged-in`);
- `--no-bypass` — отключить `Bypass Permissions` (запрашивать подтверждение перед вызовом инструментов; по умолчанию включено в `qwen-ui` и `client.py`, также можно отключить переключателем в Web UI);
- `--bypass-permissions` — явно включить `Bypass Permissions` (флаг совместимости; включено по умолчанию);
- `--security <auto|apparmor|unconfined|seccomp>` — выбрать режим изоляции контейнера клиента (по умолчанию `auto`);
- `--provider <ollama|aimlapi|openai>`, `--model <id>`, `--base-url <url>` — выбрать провайдера LLM, модель и URL API;
- `--rebuild` — принудительно пересобрать образ `qwen-caido:1`;
- `--no-build` — пропустить проверку свежести и пересборку существующего образа (удобно после `docker load`);
- `--install` — установить глобальный симлинк `~/.local/bin/qwen-ui` и выйти;
- `--no-open`, `--no-start`, `--port <N>`, `--help` — не открывать браузер, не запускать контейнеры сразу, задать порт или показать справку.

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

**Приватность и хранение ключа:** введённый в Web UI ключ хранится только в памяти сервера (`ui_server.py`) и передаётся через переменные окружения только контейнеру клиента (`client.py`); он не записывается на диск, не попадает в образ Docker, логи, состояние UI или изолированный контейнер `serve-shell`. В отличие от локальной Ollama, при использовании облачного провайдера ваши запросы, содержимое `SCOPE.md` и выводы инструментов отправляются на внешний API.

## Первый запуск

Из распакованной папки, с доступом к интернету:

```bash
docker build -t qwen-caido:1 .
bash run --check
ollama pull hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M
bash run --test
```

Пропустите pull, если модель уже есть. Ollama должна работать на хосте на порту 11434. --check проверяет наличие утилит и запуск браузера без модели. --test дополнительно вызывает pwd через Qwen. При ошибке sandbox проверьте разрешение user namespaces и политику AppArmor. Не включайте privileged.

## Caido

Запустите Caido на хосте на 127.0.0.1:8080 и выберите тестовый проект. При необходимости задайте CAIDO_URL и OLLAMA_URL в окружении. Для HTTPS положите рядом с run публичный сертификат вашего Caido в PEM под именем caido.crt. Не копируйте закрытый ключ. Сертификат импортируется только в контейнер клиента. Файлы SCOPE.md и caido.crt должны быть читаемы UID 10001.

```bash
bash run --caido-login
bash run --caido --check
bash run --caido
```

Откройте выведенную ссылку на хосте и подтвердите код, если доверяете стороннему caido-mcp-server v1.1.0. --proxy включает только прокси браузера без MCP Caido. --check не проверяет Replay и перехват HTTPS.

## Браузер и изоляция

По умолчанию Chromium работает без окна. --login выбирает отдельный постоянный профиль. Для видимого окна на Linux с X11 задайте DISPLAY и QWEN_XAUTH с абсолютным путём к отдельному файлу авторизации X11, доступному UID 10001 и содержащему cookie для контейнера (FamilyWild). Доступ к X11 даёт доступ к рабочему столу. Используйте изолированный тестовый дисплей. Без X11 можно работать в браузере Caido на хосте и смотреть историю через MCP, но его сессия не переносится в Playwright.

Один образ запускается дважды. Клиент видит сеть хоста, включая локальные сервисы. Bash изолирован отдельным контейнером без сети и без доступа к тому клиента. --network включает обычную сеть Docker bridge для Bash без фильтра доменов и без автоматического проксирования. Сырые сокеты недоступны. Для работы задайте разрешённые цели и лимиты в SCOPE.md. Это инструкция модели, не сетевой фильтр. По умолчанию в `client.py` и `qwen-ui` включён `Bypass Permissions` (авто-подтверждение вызовов инструментов); передайте `--no-bypass` (или отключите переключатель в Web UI), чтобы проверять каждый вызов перед нажатием `y`. /new обновляет контекст, /quit завершает сеанс.

### Режимы изоляции контейнера клиента (`--security`)

- `auto` (по умолчанию) — если профиль AppArmor `qwen-browser` загружен в ядро, использует `apparmor` + `browser-seccomp.json`; иначе автоматически включает `browser-seccomp.json` (без `sudo`).
- `unconfined` — запускает контейнер с `browser-seccomp.json` (и `--security-opt apparmor=unconfined`, если AppArmor активен на хосте) **без `sudo`**. При этом сохраняются все остальные ограничения Docker (`--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--pids-limit 512`, `browser-seccomp.json`) и встроенный `--sandbox` Chromium.
- `apparmor` — принудительно требует загруженный в ядро профиль `qwen-browser` (`browser-seccomp.json` + `--security-opt apparmor=qwen-browser`).
- `seccomp` — строгий профиль `seccomp.json` без разрешений user namespaces (блокирует песочницу Chromium; подходит для сценариев без браузера).

### Особенности разных дистрибутивов Linux

- **Debian / Kali / Ubuntu ≤ 22.04**: режим `auto` (`browser-seccomp.json`) работает без `sudo` из коробки (в `qwen-ui` и `bash run --check`).
- **Ubuntu 24.04+ / ядра с `kernel.apparmor_restrict_unprivileged_userns=1`**: ядро запрещает user namespaces для `unconfined`-процессов. `qwen-ui` определит это автоматически — выполните один раз (или установите в `/etc/apparmor.d/` для автозагрузки после перезагрузки):
  ```bash
  sudo apparmor_parser -r -W qwen-browser.apparmor
  ```
- **Fedora / RHEL / Rocky / Arch (без AppArmor / с SELinux)**: работает без `sudo`; для примонтированных `SCOPE.md` и `caido.crt` автоматически добавляется метка `,z` при активном SELinux.
- **Rootless Docker**: при `--network host` адрес `127.0.0.1` внутри контейнера относится к rootless netns — при необходимости задайте `OLLAMA_URL` / `CAIDO_URL` явно.
- **CLI-лаунчеры `run` и `run-aa`**: `bash run` поддерживает переменную окружения `QWEN_SECURITY=auto|apparmor|unconfined|seccomp` (по умолчанию `auto`), а `bash run-aa` принудительно запускает режим `apparmor`.

## Перенос без пересборки

```bash
docker save -o qwen-caido.tar qwen-caido:1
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
