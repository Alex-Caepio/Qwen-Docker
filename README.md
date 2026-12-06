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

Скрипт проверяет доступ к Docker, при отсутствии или изменении исходников автоматически собирает раздельные образы `qwen-caido-shell:1` (изолированный bash-контейнер без браузера/Node/Caido-MCP) и `qwen-caido-client:1` (клиент с Chromium/Node/Caido-MCP без сканеров), поднимает локальный сервер на `127.0.0.1:8765` (или свободном порту) с токеном и открывает браузер. При передаче `--no-build` или `QWEN_IMAGE` поддерживается единый fallback-образ `qwen-caido:1` (лаунчеры выводят предупреждение, так как client и сканеры объединены в одном контейнере). В интерфейсе доступны управление сессией и флагами изоляции (`auto`/`apparmor`/`unconfined`/`seccomp`), переключатель `Bypass Permissions` (по умолчанию выключен в `qwen-ui` и `client.py`, может включаться флагом `--bypass-permissions` или переключаться на лету в интерфейсе), интерактивное подтверждение вызовов инструментов (`y`/`n`), редактор `SCOPE.md`, настройка провайдера и API-ключа LLM (`aimlapi` / `openai`), проверка состояния LLM/Caido/Docker, авторизация Caido и поток логов.

Основные флаги `qwen-ui`:
- `--caido` — подключить MCP-сервер Caido и прокси браузера;
- `--network` — включить сеть Docker `bridge` для контейнера Bash;
- `--host-network` — запустить контейнер клиента в `--network host` (по умолчанию используется `bridge`; эквивалентно `QWEN_CLIENT_NETWORK=host` и нужно для прямого доступа клиента к loopback-целям/`Caido` на `127.0.0.1`; для проверок из диалога Qwen через pipe-канал `QWEN_ASSESSMENT_RPC=1` флаг `--host-network` не требуется);
- `--proxy` — проксировать браузер через Caido без MCP Caido;
- `--login` — использовать постоянный профиль браузера (`logged-in`);
- `--bypass-permissions` — включить `Bypass Permissions` (авто-подтверждение вызовов инструментов; последний переданный флаг побеждает `--no-bypass`, также можно включить в Web UI);
- `--no-bypass` — явно отключить `Bypass Permissions` (поведение по умолчанию в `qwen-ui` и `client.py`: каждый вызов инструмента требует подтверждения);
- `--security <auto|apparmor|unconfined|seccomp>` — выбрать режим изоляции контейнера клиента (по умолчанию `auto`);
- `--require-apparmor` — fail-closed режим (требовать загруженный профиль AppArmor `qwen-browser`, эквивалентно `QWEN_REQUIRE_APPARMOR=1`);
- `--provider <aimlapi|openai>`, `--model <id>`, `--base-url <url>` — выбрать провайдера LLM (по умолчанию `aimlapi`), модель и URL OpenAI-compatible API;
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

Находки можно добавить вручную или импортировать для выбранного актива из SARIF 2.1.0 с текстовыми сообщениями. У каждой находки есть приоритет, доказательство, статус повторной проверки и (для активных/API-проверок и SARIF) теги **OWASP API Top 10 (2023)** и **CWE** с фильтрацией по критичности, категории OWASP API, источнику и статусу. В панели **SCOPE.md** отображаются актуальные разделы `## Разрешённые цели`, `## Разрешённые изменения` и `## Разрешённые локальные адреса`, а блок **Профили учётных данных** (`Admin` / `User A` / `User B`) хранит временные `Authorization`/`Cookie` только в памяти вкладки (с ручной очисткой и опциональной автоочисткой после успешного запуска). Локальные проверки выполняются в браузере, а в отчёт попадают их результаты. Перед импортом SARIF и добавлением ручных доказательств проверьте, нет ли в них секретов, поскольку текст этих находок сохраняется в отчёте.

Черновик доступен в текущей вкладке. **Скачать отчёт JSON** сохраняет все активы, находки, историю локальных проверок и статусы. Для продолжения выберите **Открыть отчёт JSON** и загрузите скачанный файл.

Дополнительно можно скачать SARIF 2.1.0 для загрузки в другие инструменты и самостоятельный HTML-отчёт. HTML экранирует текст находок и не загружает внешние ресурсы. Для продолжения работы сохраняйте JSON: экспорт SARIF/HTML предназначен для передачи результатов.

### Целевые HTTP-сценарии

В разделе **Аудит → Целевая HTTP-проверка** укажите точный URL страницы и выберите один или несколько сценариев: заголовки защиты, CORS, отражение HTML-маркера, открытый редирект, раскрытие ошибки SQL после одиночной кавычки, инъекцию заголовка через CRLF, вычисление арифметического шаблона и отражение заголовка методом TRACE. Для проверок отражения, редиректа, SQL, заголовка и шаблона задайте имя параметра запроса (или путь к полю JSON). Для каждой HTTP-проверки выполняется не более восьми запросов (включая исходный запрос, выбранные сценарии и опциональный предзапрос `setup_request`). Сканирование сайта, перебор путей и переходы по редиректам не выполняются. Сценарии используют пробные значения без выполнения JavaScript и без извлечения данных из БД. Срабатывания по отражению и SQL требуют ручного подтверждения.

Для точечной проверки `POST`/`PUT`/`PATCH`/`DELETE` выберите `form-urlencoded` или `JSON`, вставьте тело и укажите имя существующего строкового поля (для вложенного JSON — путь через точку, например `filter.q`). Движок изменяет только это поле; для методов изменения доступны пять проверок параметров (пробы `PUT`/`PATCH`/`DELETE` и `POST` требуют точного URL в разделе `## Разрешённые изменения` файла `SCOPE.md`). Можно вставить скопированный HTTP/1.x запрос из Caido Replay: путь и Host должны совпадать с указанным URL; из копии воспроизводятся безопасные заголовки (включая `Content-Type`, `Authorization`, `Cookie`, `Accept`, `Accept-Language`, `X-Requested-With`, `X-CSRF-Token`, `X-API-Key`, `X-Tenant-ID`, `If-Match` и др.), а hop-by-hop/smuggling-заголовки отклоняются. Тело ограничено 16 КиБ, `Transfer-Encoding` не поддерживается. Для сценариев, зависящих от свежего идентификатора или токена, поддерживается предзапрос `setup_request` (`url` на том же origin в `## Разрешённые цели`; для изменяющего метода также в `## Разрешённые изменения`) с извлечением скалярных полей JSON через `extract` в шаблоны `{{var}}` (подставляются в `url`, `readback_url`, `other_url`, `openapi_url`, `body`, `json_body`, `authorization`, `cookie`). Изменяющие запросы могут менять состояние приложения — выбирайте безопасную тестовую операцию.

Для IDOR/BOLA укажите точный URL объекта, принадлежащего первой учётной записи, и независимые `Authorization`/`Cookie` (или заголовки профиля) для владельца и второй записи. Для BFLA выберите «Доступ к функции» и укажите URL функции, разрешённой первой роли и закрытой для второй. Поддерживаются методы `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, дополнительный URL второй записи (`other_url` для cross-ID BOLA), сравнение с неавторизованным запросом (`include_unauth`) и проверка смены HTTP-метода (`verb_tampering`, до 7 запросов за запуск). Одинаковый ответ с HTTP 2xx создаёт находку для ручной проверки; общедоступный объект или функция сами по себе не являются уязвимостью. Учётные данные не сохраняются в отчёте.

Серия принимает до десяти разных точных URL и запускает выбранные сценарии последовательно. Кнопки **Пауза** / **Продолжить** приостанавливают серию перед следующим URL (завершая уже отправленный запрос), а **Остановить** (`AbortController` + `POST /api/assessment/cancel`) отменяет текущую или поставленную на паузу серию, прерывает активную проверку на сервере и сразу освобождает блокировку. Интервал между запросами на сервере и между URL серии задаётся в миллисекундах (0–2000; проверяется на форме перед запуском); сервер сверяет каждый URL с текущим `SCOPE.md`. Не-JSON HTTP-ошибки отображаются как понятные сообщения со статусом без сбоев парсера. Кнопка «Повторить на текущем URL» автоматически переключает `POST` на `GET` для GET-сценариев и обновляет статус находки по результату.

Перед запуском добавьте точный HTTP(S) адрес или его базовый путь отдельным пунктом в разделе `## Разрешённые цели` (`## Allowed targets`) файла `SCOPE.md` (например, `- http://127.0.0.1:3000`). Проверка ограничивается этим хостом, портом и путём. Loopback и приватные IP-литералы допускаются только при явном указании в `## Разрешённые цели`; если доменное имя разрешается в loopback или приватный IP (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), добавьте хост, IP или CIDR в раздел `## Разрешённые локальные адреса` (`## allow private ips`). Адреса link-local/metadata (`169.254.0.0/16`, `fe80::/10`), `0.0.0.0/8`, IPv6 `fec0::/10`, multicast и reserved блокируются политикой SSRF безусловно. Выбранный актив в отчёте определяет, куда сохраняются находки. Проверка не переносит cookies или токены браузера. Для авторизованной страницы можно вручную ввести `Authorization`, `Cookie` или дополнительные заголовки (`custom_headers`): чувствительные заголовки (`Authorization`, `Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token` и др.) принимаются только для HTTPS или loopback (обычные нечувствительные заголовки вроде `Accept-Language` или `X-Tenant-ID` допустимы и без HTTPS), действуют только на текущий запуск и не сохраняются в отчёте. Для CORS и TRACE заголовки авторизации и чувствительные заголовки не отправляются. Системный HTTP-прокси не используется; сертификат HTTPS проверяется. Содержимое ответов и секреты не сохраняются в отчёте. История содержит URL без параметров запроса, сценарии, исход каждого сценария, санитизированную диагностику и число запросов.

### Точечные проверки API по книге «Хакинг API»

В разделе **Аудит → Точечные проверки API** доступны восемь сценариев по темам книги Кори Джей Болла и OWASP API Security Top 10: избыток данных и утечки ошибок в JSON, GraphQL, атаки на JWT, массовое назначение параметров (BOPLA), NoSQL-инъекции, отсутствие ограничения частоты (rate limiting / pagination), поверхность SSRF и инвентаризация/дрейф схемы OpenAPI. Проверка доступа двух учётных записей в соседнем разделе соответствует теме BOLA/BFLA. Актуальный каталог сценариев и лимитов отдаётся через `GET /api/assessment/catalog`. В панели **Импорт OpenAPI / Swagger** можно разобрать спецификацию JSON или YAML (текстом/файлом или по URL из `SCOPE.md` через `#assessment-openapi-url`) с помощью `POST /api/assessment/openapi-parse` и автоматически подставить найденные endpoints, методы, параметры и примеры тел в формы HTTP-, Access- или API-проверок. Реализация использует собственные ограниченные пробы, а не воспроизводит учебные примеры или их текст.

| Сценарий (`API_CHECKS`) | Запросы | Что проверяет и что означает срабатывание |
| --- | ---: | --- |
| `json_exposure` | 1 (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`) | Имена чувствительных полей (`password_hash`, `api_key`, camelCase/snake_case и др.) и признаки отладочной информации/stack trace на ответах `4xx`/`5xx`. Поддерживает JSON/form-тело; значения не сохраняются. |
| `graphql_schema` | до 5 `POST`/`GET` | Доступность `__schema` (с резервным `__type(name: "Query")`), подсказки имён полей (`Did you mean`) и alias/array batching. |
| `jwt_none` | до 4 | Сравнивает ответы с подписанным Bearer JWT, без токена, с `alg=none` и `alg=None`. Выбирайте приватный endpoint без Cookie. |
| `nosql_operator` | до 3 `POST`/`PUT`/`PATCH` | Сравнивает исходное строковое значение с `{"$eq": ...}` и `{"$ne": ...}`. Совпадение `$eq` при отличии `$ne` требует ручной проверки. |
| `mass_assignment` | до 3 `POST`/`PUT`/`PATCH`/GET | Проверяет сохранение поля `qwen_audit_marker` (и опциональных `extra_fields`) в ответе записи, по `201 Location` или `readback_url`, с опциональной очисткой `cleanup`. |
| `rate_limit` | до 5 (`GET`/выбранный метод) | Серия из 4 запросов (проверка заголовков `X-RateLimit-*`/`RateLimit-*`/`Retry-After` и HTTP `429`), а при наличии параметра пагинации (`limit`, `per_page` и др.) — проверка завышенного лимита `=10000`. |
| `ssrf_probe` | 2 (query/json/form) | Сравнивает безопасный in-scope canary HTTP(S) URL и запрещённую схему `ftp://...` в URL-подобном параметре без обращений к внутренним/внешним узлам. |
| `openapi_inventory` | до 4 | Разбирает переданную спецификацию (`openapi_spec`/`openapi_url`) или проверяет стандартные пути (`/openapi.json`, `/swagger.json`, `/v3/api-docs`) в `SCOPE.md`, фиксируя открытую схему, дрейф маршрутов/версий и недокументированные поля ответа. |

Сценарии `nosql_operator` и `mass_assignment`, `ssrf_probe` в `json`/`form`, а также любые пробы с методами `POST`/`PUT`/`PATCH`/`DELETE` (включая изменяющий `setup_request`) требуют, чтобы **точный** URL изменения был добавлен в раздел `## Разрешённые изменения` (`## Allowed mutations`) файла `SCOPE.md`; одного раздела `## Разрешённые цели` недостаточно. Все URL (включая `setup_request.url`, `readback_url`, `other_url`, `openapi_url`) должны входить в `## Разрешённые цели`. При `cleanup=true` в `mass_assignment` для `PUT`/`PATCH` восстанавливается исходное тело на целевом `url`, а для `POST` (при `201 Location` на дочерний ресурс под путём `url` в `SCOPE.md`) отправляется `DELETE` созданному ресурсу (требует `url` в `## Разрешённые изменения`); `readback_url` используется только для чтения и не удаляется. За один запуск API-проверки выполняется не более **16** запросов, редиректы не открываются, ответ ограничен 128 КиБ (спецификация OpenAPI — до 512 КиБ), а токены, тела запросов и значения ответов не сохраняются. Запускайте изменяющие пробы только на подготовленной тестовой записи и удаляйте `qwen_audit_marker` после проверки.

### Проверки из диалога Qwen

В Web UI можно попросить Qwen показать доступные проверки и запустить их для конкретного URL: например, «Покажи сценарии активной проверки» или «Проверь заголовки и CORS на `https://example.test/api`». Qwen вызывает `assessment_catalog` и `assessment_run`. При запуске через Web UI контейнер клиента работает в pipe-режиме (`QWEN_ASSESSMENT_RPC=1`), передавая запросы и результаты через стандартный канал RPC (`stdin`/`stdout`) хост-сервера `ui_server.py`, поэтому **проверки из чата работают «из коробки» в сетевом режиме Docker `bridge` по умолчанию** — флаг `--host-network` не требуется, а токены/порты сервера не передаются в окружение контейнера. Для HTTP- и Access-проверок действуют лимиты до 8 и 7 запросов соответственно, а для всех восьми API-проверок — до 16 запросов; поддерживаются методы `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, `custom_headers`, `raw_request`, `setup_request` и `openapi_spec`/`openapi_url`. Чтение каталога `assessment_catalog` разрешено без лишнего диалога подтверждения, тогда как изменяющие проверки (`nosql_operator`, `mass_assignment`, `ssrf_probe` в `json`/`form`, `POST`/`PUT`/`PATCH`/`DELETE`, изменяющие `raw_request`/`setup_request`) **всегда** требуют явного подтверждения пользователя, даже если включён режим `Bypass Permissions`. Действуют ограничения частоты запусков из чата (не более 6 вызовов `assessment_run` за один ход и по умолчанию `12` запусков в минуту на сервере — настраивается переменной `QWEN_CHAT_ASSESSMENT_RPM`; значение `0` отключает запуски проверок из чата с HTTP `429`), а отмена шага (`POST /api/chat/cancel`) или `POST /api/assessment/cancel` немедленно прерывает активную проверку и освобождает блокировку.

Каждый вызов идёт через тот же серверный движок, что и форма «Аудит»: действуют текущий `SCOPE.md`, дополнительное разрешение на изменяющие пробы, лимиты запросов, ограничение частоты и запрет перехода по редиректам. Результат появляется в диалоге, а открытая вкладка «Аудит» синхронизирует завершённые проверки и находки по SSE-событию `assessment_finished` (без сохранения секретов и значений ответов). Если указываете `Authorization`, `Cookie`, `custom_headers`, тело или скопированный запрос, приложение скрывает секреты в событиях вызова инструмента и истории диалога, но текст самого сообщения пользователя передаётся выбранному API-провайдеру LLM. Для закрытых учётных данных вводите их непосредственно в форме «Аудит» (в чат они не передаются).

## Провайдеры LLM и API-ключи (`aimlapi` / `openai`)

Приложение работает исключительно по API-ключу (`aimlapi` или `openai`). По умолчанию используется **AI/ML API** (`https://api.aimlapi.com/v1`, модель по умолчанию `aimlapi/qwen4-35b-a3b-uncensored`).

Задать ключ можно двумя способами:
- В переменной окружения: `AIMLAPI_API_KEY` для `aimlapi` или `OPENAI_API_KEY` для `openai`;
- В панели «Провайдер и модель (LLM)» в Web UI (`./qwen-ui` можно открыть без ключа в окружении, но запросы к LLM не выполняются, пока ключ не задан).

Запуск Web UI:

```bash
export AIMLAPI_API_KEY="ваш_ключ"
./qwen-ui --caido
```

Запуск через автономный CLI-лаунчер без Web UI (ключ активного провайдера в окружении обязателен для интерактивного режима и `--test`; при отсутствии ключа `run` завершается с кодом `2`):

```bash
export AIMLAPI_API_KEY="ваш_ключ"
bash run --caido
```

Для OpenAI или любого другого OpenAI-compatible API передайте `--provider openai` (при необходимости `--base-url <url> --model <id>`) и задайте `OPENAI_API_KEY` в окружении (либо введите ключ в Web UI).

**Приватность и хранение ключа:** введённый в Web UI ключ хранится только в памяти сервера (`ui_server.py`) и в Web UI-сессиях передаётся активному провайдеру контейнера клиента по RPC `stdin` (без `docker run -e`, поэтому не светится в `docker inspect`). В автономном CLI-лаунчере `run` ключи окружения пробрасываются только для активного провайдера (`AIMLAPI_API_KEY` только для `aimlapi`, `OPENAI_API_KEY` только для `openai`). Приложение не записывает ключ в файлы репозитория, образ Docker, логи, состояние UI или изолированный контейнер `serve-shell`. Ваши запросы в чате, содержимое `SCOPE.md` и выводы инструментов отправляются на внешний API.

## Первый запуск

Из распакованной папки, с доступом к интернету:

```bash
docker build --target shell -t qwen-caido-shell:1 .
docker build --target client -t qwen-caido-client:1 .
# либо единый fallback-образ:
# docker build -t qwen-caido:1 .
bash run --check
export AIMLAPI_API_KEY="ваш_ключ"
bash run --test
```

`--check` проверяет наличие утилит и запуск браузера без вызова LLM и без API-ключа. `--test` дополнительно вызывает `pwd` через выбранного API-провайдера (требуется `AIMLAPI_API_KEY` или `OPENAI_API_KEY`). При ошибке sandbox проверьте разрешение user namespaces и политику AppArmor. Не включайте `privileged`.

## Caido

Запустите Caido на хосте на 127.0.0.1:8080 и выберите тестовый проект. При необходимости задайте `CAIDO_URL` (и `CAIDO_AUTH_HOME` для каталога токенов авторизации Caido; по умолчанию `/state/auth` или `.auth` в директории приложения) в окружении. Для HTTPS положите рядом с `run` публичный сертификат вашего Caido в PEM под именем `caido.crt`. Не копируйте закрытый ключ. Сертификат импортируется только в контейнер клиента (NSS DB для Chromium, а также `SSL_CERT_FILE` для `caido-mcp-server`/`caido-check.py` и `NODE_EXTRA_CA_CERTS` для Node). Файлы `SCOPE.md` и `caido.crt` должны быть читаемы UID 10001 (`chmod a+r` или POSIX ACL `setfacl -m u:10001:r`). В образ клиента также включена утилита `/app/caido-check.py` для диагностики подключения к Caido.

```bash
bash run --caido-login
bash run --caido --check
export AIMLAPI_API_KEY="ваш_ключ"
bash run --caido
```

Откройте выведенную ссылку на хосте и подтвердите код, если доверяете стороннему `caido-mcp-server` v1.1.0. `--proxy` включает только прокси браузера без MCP Caido. `--check` не проверяет Replay и перехват HTTPS.

## Браузер и изоляция

По умолчанию Chromium работает без окна в эфемерном `--isolated` профиле (без сохранения cookies/localStorage между запусками), а `/state` монтируется во временный `tmpfs`. При `--login` без `--caido` постоянный профиль (`/state/profiles/logged-in`) хранится в отдельном томе `qwen-profiles` (без доступа к токенам Caido в `qwen-state`) и защищён файловой блокировкой `flock` от одновременного запуска нескольких контейнеров; том `qwen-state:/state` подключается только при `--caido` или `--caido-login`. Для видимого окна на Linux с X11 задайте `DISPLAY` и `QWEN_XAUTH` с абсолютным путём к отдельному читаемому файлу авторизации X11 для UID 10001 (рекомендуется `chmod 600` + `setfacl -m u:10001:r`, а при `o+r` лаунчер выведет предупреждение); лаунчеры проверяют оба файла и монтируют только конкретный сокет `/tmp/.X11-unix/X<N>` в режиме только для чтения (`:ro`, без переразметки SELinux). Доступ к X11 даёт доступ к рабочему столу — используйте изолированный тестовый дисплей. Без X11 можно работать в браузере Caido на хосте и смотреть историю через MCP, но его сессия не переносится в Playwright.

Используются два раздельных образа и контейнера с ограничениями ресурсов (`--memory`, `--cpus`, ограниченный `tmpfs /tmp`, `--pids-limit 512`): клиент (`qwen-caido-client:1`, без pentest-сканеров) по умолчанию запускается в сети Docker `bridge` (`QWEN_CLIENT_NETWORK=bridge` с пробросом `host.docker.internal:host-gateway`, перенаправлением loopback-адресов `CAIDO_URL` и `LLM_BASE_URL`/`AIMLAPI_BASE_URL`/`OPENAI_BASE_URL` на хост-шлюз и запретом отправки HTTP API-ключа на не-loopback `host.docker.internal` без HTTPS); встроенные проверки из чата работают в этом режиме по pipe-RPC (`QWEN_ASSESSMENT_RPC=1`) без открытия портов хоста и без `--host-network`. Для прямого доступа клиента к сервисам, слушающим только `127.0.0.1` (`Caido`, локальные loopback-цели в браузере или `caido.crt` без SAN `host.docker.internal`), явно передайте `--host-network` (`QWEN_CLIENT_NETWORK=host`). Bash (`qwen-caido-shell:1`, без Chromium/Node/Caido-MCP) изолирован отдельным контейнером без сети (с тем же строгим `seccomp.json`) и без доступа к тому клиента; `--network` включает сеть Docker `bridge` только для Bash без фильтра доменов и без автоматического проксирования. Сырые сокеты недоступны. Лаунчер `run` пробрасывает настройки `CAIDO_URL`, `QWEN_CLIENT_NETWORK`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_BASE_URL`, `AIMLAPI_BASE_URL`, `OPENAI_BASE_URL`, `LLM_HISTORY_LIMIT`, `LLM_MAX_STEPS`, `LLM_MAX_TOKENS` и ключ только активного провайдера (`AIMLAPI_API_KEY` или `OPENAI_API_KEY`). Для работы задайте разрешённые цели и лимиты в `SCOPE.md` (это инструкция модели, не сетевой фильтр). По умолчанию в `client.py` и `qwen-ui` `Bypass Permissions` выключен (каждый вызов инструмента требует подтверждения перед нажатием `y`); при необходимости передайте `--bypass-permissions` (или включите переключатель в Web UI). `/new` сбрасывает контекст диалога, `/quit` завершает сеанс.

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
- **Rootless Docker**: при `--host-network` (`--network host`) адрес `127.0.0.1` внутри контейнера относится к rootless netns — при необходимости задайте `CAIDO_URL` явно.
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

На новом компьютере задайте API-ключ провайдера (`AIMLAPI_API_KEY` / `OPENAI_API_KEY` или в Web UI) и при использовании Caido отдельно настройте Caido и повторите вход. Проекты Caido остаются на хосте. Именованные тома `qwen-state` (токены/состояние для `--caido`), `qwen-profiles` (постоянный профиль `--login`) и `qwen-data` (файлы Bash) сохраняются между запусками, но не входят в образ. Не запускайте два клиента с одним профилем одновременно. Не распространяйте токены, данные проектов и заполненный SCOPE.md.

Профиль seccomp взят из [Playwright](https://github.com/microsoft/playwright/blob/main/utils/docker/seccomp_profile.json). [Документация Caido MCP](https://docs.caido.io/app/tutorials/mcp).

В сборку включена поправка caido.patch для схемы requests(filter: HTTPQLInput). При --caido --check клиент читает историю с фильтром по mcp-check.invalid без отправки трафика на этот адрес.

## Разработка и тестирование

Локальный набор инструментов разработки описан в `requirements-dev.txt`, `pyproject.toml`, `package.json` (`Node.js >= 20`) и `.github/workflows/ci.yml`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
mapfile -t py_files < <(find . -maxdepth 4 -name '*.py' -not -path './.git/*' -not -path './.venv/*' -not -path './venv/*' | sort)
python3 -m py_compile "${py_files[@]}"
ruff check .
mypy --follow-imports=silent qwen_common.py caido-check.py
bash -n qwen-ui run run-aa start shell_helpers.sh && shellcheck -S warning qwen-ui run run-aa start shell_helpers.sh
jq empty seccomp.json browser-seccomp.json
npm run check && npm test
pytest -W error::pytest.PytestUnhandledThreadExceptionWarning -v
```

Примечания:
- Локально при необходимости можно добавлять `-p no:cacheprovider` к `pytest`, чтобы не создавать `.pytest_cache`.
- Набор тестов разделён по подсистемам в `tests/*.py` (`tests/test_core_agent.py`, `tests/test_shell.py`, `tests/test_qwen_common.py`, `tests/test_ui_server.py`, `tests/test_active_assessment.py`, `tests/test_api_book_assessment.py`, `tests/test_assessment_chat.py`, `tests/test_assessment_preserved.py`, `tests/test_frontend_contract.py`, `tests/test_infra_security.py`, `tests/test_caido_check.py`) и `tests/test_web_unit.mjs`. При наличии `node >= 20` в `PATH` `tests/test_frontend_contract.py` автоматически выполняет `node --check` и `node --test tests/test_web_unit.mjs` (без `node` вне CI эти проверки пропускаются через `pytest.skip`).
- `requirements-shell.txt` содержит общие зафиксированные Python-зависимости (включая `mcp==1.30.0` и `httpx==0.29.0`), а `requirements.txt` расширяет его пакетами `nodejs-wheel` / `nodejs-wheel-binaries` для образа `client`.

