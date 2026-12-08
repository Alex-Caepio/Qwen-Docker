# Встроенный интерактивный браузер в Qwen-Docker (Variant 2: Xvnc + UDS/WS Proxy + Canvas RFB)

**Дата:** 2026-12-08  
**Статус:** Утверждённая спецификация  
**Сфера:** Контейнерная графика и UDS (`Dockerfile`, `start`, `run`, `qwen_ui_server/docker_ops.py`), клиентский агент и SSRF/Scope-прокси (`qwen_client/`), серверный WebSocket-прокси (`qwen_ui_server/`), фронтенд-просмотрщик RFB `<canvas>` (`web/`)

---

## 1. Цели, ограничения и архитектура

### 1.1 Продуктовые и безопасностные цели
1. **Живой наблюдаемый и перехватываемый браузер в Web UI:** Оператор видит реальный браузер Chromium (вкладки, адресную строку, рендер, диалоги входа, DevTools при открытии) прямо в боковой панели `#browser-pane` рабочей области `/`, может перехватывать управление у LLM (`Takeover`), входить на сайты (`--login` или временный профиль) и возвращать управление агенту.
2. **Строгая изоляция без хостового X11:** Встраиваемый виртуальный дисплей полностью заменяет небезопасный проброс `QWEN_XAUTH` / `/tmp/.X11-unix/X0` при запуске через Web UI (в режимах `auto`, `apparmor`, `unconfined`), исключая кейлоггинг и перехват экрана хоста со стороны контейнера.
3. **Сохранение контрактов `PRODUCT.md`:**
   - Никаких внешних CDN, сборщиков или новых npm/Python-зависимостей; фронтенд — чистые ES-модули под строгим CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`), без inline `<script>`, `style=` или `on*=`.
   - Контейнеры сохраняют `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `UID 10001`, `--pids-limit 512`, `browser-seccomp.json` и `qwen-browser.apparmor`, без открытия `-p` TCP-портов на хосте.
   - Никакие кадры/пиксели экрана и секреты не попадают в `EventBus`, чат-сообщения, `ui_state.json`, `/proc/<pid>/environ` или экспорт.
   - Русскоязычный интерфейс (`lang="ru"`) с сохранением всех незакоммиченных изменений в `qwen_client/config.py`, `qwen_client/providers.py`, `qwen_client/rpc.py`, `tests/test_core_agent.py` и `PRODUCT.md`.

### 1.2 Сквозная архитектура (Variant 2)

```text
+---------------------------------- client container (UID 10001, --read-only) ----------------------------------+
|                                                                                                                |
|  Xvnc :99 (-rfbunixpath /vnc/vnc.sock -rfbunixmode 0666 -nolisten tcp -SecurityTypes None -AlwaysShared)       |
|    ^                                                                                                           |
|    |-- matchbox-window-manager -use_titlebar yes (auto-maximizes main Chromium, keeps popups switchable)       |
|    |-- /usr/bin/chromium --sandbox --user-data-dir=(/state/profiles/logged-in | /tmp/pw-profile)               |
|            |  --proxy-server=http://127.0.0.1:<proxy_port>  (+ Playwright --proxy-bypass-list=<-loopback>)      |
|            v                                                                                                   |
|  qwen_client/browser_proxy.py (asyncio 127.0.0.1:<proxy_port>):                                                |
|    - HTTP & HTTPS CONNECT + WS Upgrade                                                                         |
|    - Blocks metadata, SSRF_BLOCKED_CATEGORIES, obfuscated IPs, DNS rebinding (IP pinning), internal loopback   |
|  ^                                                                                                             |
|  | stdio MCP + raw_http_guard (SCOPE.md) + approval.py/rpc_protocol.py (Takeover lock & waiting_takeover)      |
|  qwen_client/app.py                                                                                            |
+-------|-------------------------------------------------------------------------------------^------------------+
        | stdin/stdout JSON-Lines RPC                                                         | /vnc/vnc.sock (UDS)
        v                                                                                     |
+------------------------------- Host: qwen_ui_server (127.0.0.1:<port>) ---------------------+------------------+
|  SessionSupervisor + docker_ops.VncSocketDir (outer 0700, inner vnc/ ACL u:10001:rwx or 0777)                  |
|  RpcEventReducer (active_tool, browser_enabled, browser_takeover) -> SSE session_status                        |
|  QwenUIHandler:                                                                                                |
|    POST /api/browser/ws-ticket  -> 30s single-use ticket (Cookie+CSRF или X-Qwen-Token)                        |
|    POST /api/browser/takeover   -> {"cmd":"set_browser_takeover","enabled":bool}                               |
|    GET  /api/browser/ws?ticket= -> strict Origin/Sec-Fetch-Site -> RFC 6455 Binary <-> /vnc/vnc.sock           |
+-------|-------------------------------------------------------------------------------------^------------------+
        | SSE / POST JSON                                                                     | ws://127.0.0.1:<port>/api/browser/ws
        v                                                                                     |
+------------------------------- Browser UI (web/index.html) ----------------------------------------------------+
|  #browser-pane + #browser-splitter + web/modules/browser_pane.js + web/modules/vnc_client.js (RFB 3.8 <canvas>)|
+----------------------------------------------------------------------------------------------------------------+
```

---

## 2. Контейнер, дисплей Xvnc, оконный менеджер и UDS-канал

### 2.1 `Dockerfile` (`client` stage, без изменений `shell` stage)
- В стадии `FROM base AS client` (`Dockerfile:35-40`) устанавливаются пакеты:
  - `tigervnc-standalone-server` (`Xvnc`)
  - `matchbox-window-manager` (с `-use_titlebar yes` для переключения дочерних окон/popup при сохранении авто-максимизации основного окна Chromium)
- Создаётся каталог-точка монтирования `/vnc` с владельцем `10001:10001` (для совместимости с `--read-only`).
- Запекается статическая политика Chromium `/etc/chromium/policies/managed/qwen.json` (`0644`):
  ```json
  {
    "URLBlocklist": ["file://*"]
  }
  ```
  Политика блокирует прямой доступ к `file://` даже из адресной строки во время ручного перехвата (не затрагивая `http://`, `https://`, `about:blank`, `devtools://`).
- Стадия `shell` остаётся без графических пакетов; стадия `full` наследует `FROM client AS full`.
- Права SUID/SGID по-прежнему сбрасываются; образ завершается `USER 10001:10001`.

### 2.2 Точка входа `start`
- Ветка `serve-shell` (`start:5-11`) не изменяется и не запускает Xvnc.
- В ветке `client` (после подготовки `$HOME`, `/tmp/snapshots`, `/state/profiles` и `flock` для `--login`, до `exec /venv/bin/python /app/client.py "$@"`):
  - Если задана `QWEN_VNC_SOCKET` (должна начинаться с `/vnc/`, не содержать `..` и управляющих символов; каталог `/vnc` должен существовать и быть доступен для записи):
    1. Удалить возможные остатки `/tmp/.X99-lock`, `/tmp/.X11-unix/X99` и `"$QWEN_VNC_SOCKET"`.
    2. Проверить `QWEN_VNC_GEOMETRY` (по умолчанию `1280x720`, строгий формат `^[1-9][0-9]{2,3}x[1-9][0-9]{2,3}$`).
    3. Запустить `Xvnc` с удалёнными из окружения секретами (`env -u AIMLAPI_API_KEY -u OPENAI_API_KEY -u LLM_API_KEY`):
       ```bash
       env -u AIMLAPI_API_KEY -u OPENAI_API_KEY -u LLM_API_KEY \
         Xvnc :99 -rfbunixpath "$QWEN_VNC_SOCKET" -rfbunixmode 0666 \
         -nolisten tcp -SecurityTypes None -AlwaysShared \
         -geometry "${vnc_geom}" -depth 24 >/tmp/xvnc.log 2>&1 &
       ```
       - **Критично:** `stdout` и `stderr` процессов `Xvnc` и `matchbox-window-manager` обязательно перенаправляются в `/tmp/xvnc.log` и `/tmp/matchbox.log`, чтобы ни одна строка X11/VNC не попала в JSON-Lines поток `stdout` при `--rpc`.
    4. Дождаться готовности (до 4 с, шаг `0.05` с): процесс жив И существуют сокеты `-S /tmp/.X11-unix/X99` и `-S "$QWEN_VNC_SOCKET"`. При ошибке вывести хвост `/tmp/xvnc.log` в `stderr` и завершиться с кодом `1`.
    5. Экспортировать `DISPLAY=:99` и запустить `matchbox-window-manager`:
       ```bash
       env -u AIMLAPI_API_KEY -u OPENAI_API_KEY -u LLM_API_KEY \
         DISPLAY=:99 matchbox-window-manager -use_titlebar yes >/tmp/matchbox.log 2>&1 &
       ```
  - В завершении `start` всегда выполняется `exec /venv/bin/python /app/client.py "$@"` (PID под `--init` tini чисто завершает дочерние Xvnc/matchbox при остановке контейнера).

### 2.3 Хостовый UDS-каталог и команды Docker (`qwen_ui_server/docker_ops.py`)
- Вводится `VncSocketDir` (аналогично `LoopbackUdsRelay`):
  - Атрибуты: `parent_dir: str`, `vnc_dir: str`, `socket_path: str` (`<vnc_dir>/vnc.sock`), метод `close() -> None` (идемпотентно удаляет `parent_dir` через `shutil.rmtree(..., ignore_errors=True)`).
- Вводится `create_vnc_socket_dir(*, rootless: bool = False) -> VncSocketDir`:
  - Создаёт внешний каталог `parent_dir = tempfile.mkdtemp(prefix="qwen-vnc-")` с правами `0o700` (изоляция от других локальных пользователей хоста).
  - Создаёт внутренний каталог `vnc_dir = os.path.join(parent_dir, "vnc")`.
  - Если `not rootless` и доступен `setfacl`: выставляет `0o700` на `vnc_dir` и `setfacl -m u:10001:rwx <vnc_dir>`; при отказе `setfacl`, либо при `rootless=True` / отсутствии `setfacl`, выставляет `os.chmod(vnc_dir, 0o777)` (внешний `parent_dir` `0o700` защищает доступ с хоста, а Docker монтирует inode `vnc_dir` напрямую как `/vnc`).
- `SessionResources`:
  - Добавляется поле `self.vnc_socket_dir: VncSocketDir | None = None`.
  - `cleanup_once(...)` и `cleanup_session_resources(..., vnc_socket_dir=None)` закрывают `vnc_socket_dir` после остановки контейнера клиента.
- `build_client_container_cmd(..., vnc_socket_dir: str | Path | None = None, blocked_ui_port: int | None = None, ...)`:
  - Вычисляется `eff_sec = resolve_security_mode(base_dir, req_sec, apparmor_loaded)`.
  - Встроенный браузер активен только когда `vnc_socket_dir is not None and eff_sec != "seccomp"`:
    - Добавляется `-v f"{vnc_socket_dir}:/vnc:{rw_opt}"` (`rw,z` при `selinux_enforcing`, иначе `rw`), `-e DISPLAY=:99`, `-e QWEN_VNC_SOCKET=/vnc/vnc.sock`.
    - Пропускаются вызов `validate_xauth_env`, монтирование `QWEN_XAUTH`/`/tmp/.X11-unix/X*` и предупреждение `--login` про headless.
  - Когда `vnc_socket_dir is None` или `eff_sec == "seccomp"`:
    - Сохраняется существующий fallback (`validate_xauth_env` и headless-предупреждение для `--login`), чтобы CLI/legacy тесты без VNC и режим `seccomp` работали предсказуемо и безопасно.
  - Если передан `blocked_ui_port` (когда `eff_net == "host"`), добавляется `-e QWEN_UI_PORT={int(blocked_ui_port)}`.
- `build_child_env(...)`:
  - Удаляет из копии окружения хоста `QWEN_VNC_SOCKET`, `QWEN_VNC_GEOMETRY`, `QWEN_UI_PORT` во избежание утечки случайных переменных хоста.

### 2.4 Взаимодействие с `run` (CLI), `--login` и `--security`
- Режим `--login` по-прежнему монтирует том `qwen-profiles:/state/profiles` и использует блокировку `flock` (`start:27-35`) на `/state/profiles/logged-in.lock`.
- В режиме `--security seccomp` (где `seccomp.json` запрещает `CLONE_NEWUSER`/`chroot`, и Chromium `--sandbox` не стартует): `SessionSupervisor` не создаёт VNC UDS, устанавливает `session["browser_enabled"] = False`, и Web UI явно сообщает в панели браузера, что живой просмотр недоступен в режиме `seccomp` (с подсказкой переключиться на `auto` или `unconfined`).
- Скрипт `run` сохраняет явную обработку `QWEN_XAUTH` при передаче пользователем в CLI (полная совместимость с `tests/test_infra_security.py`), а при запуске `run --login` без `QWEN_XAUTH` и при `usage()` подсказывает использовать Web UI (`./qwen-ui --login`) для встроенного браузера без X11-проброса.

---

## 3. Агент, Chromium, SSRF/Scope-прокси и Takeover

### 3.1 Аргументы `@playwright/mcp` и eager-старт (`qwen_client/mcp_tools.py`, `qwen_client/app.py`)
- `build_playwright_args(cur, *, proxy_port: int | None = None, config_path: str | Path | None = None, virtual_display: bool | None = None) -> list[str]`:
  - `is_virtual_display`: если `virtual_display is None`, вычисляется как `bool((os.getenv("QWEN_VNC_SOCKET") or "").strip())`.
  - Базовые флаги: `[str(PLAYWRIGHT_CLI_PATH.resolve()), "--executable-path", "/usr/bin/chromium", "--sandbox"]`.
  - Выбор профиля:
    - Если `cur.login`: `["--user-data-dir", str((PROFILES_DIR / "logged-in").resolve())]` (указывает на `/state/profiles/logged-in`).
    - Иначе если `is_virtual_display`: `["--user-data-dir", "/tmp/pw-profile"]` (никогда `--isolated`, чтобы окна/вкладки/сессия жили в одном `BrowserContext` при открытии Chromium и при переподключении MCP!).
    - Иначе (`not cur.login and not is_virtual_display`): `["--isolated"]` (обратная совместимость для unit-тестов без VNC).
  - Headless:
    - Если `is_virtual_display`: флаг `--headless` **не добавляется** (даже без `--login`).
    - Иначе: `if not getattr(cur, "login", False) or not (os.getenv("DISPLAY") or "").strip(): pw_args += ["--headless"]`.
  - Прокси: если `proxy_port is not None`, добавляется `["--proxy-server", f"http://127.0.0.1:{int(proxy_port)}"]` (`playwright-core` автоматически добавляет `--proxy-bypass-list=<-loopback>` при отсутствии `proxy.bypass`, направляя также и `localhost`/`127.0.0.1` через локальный прокси).
  - Конфигурация Chromium: вспомогательная функция `write_playwright_config(path: Path) -> Path` записывает JSON с правами `0o600`:
    ```json
    {
      "browser": {
        "launchOptions": {
          "args": ["--start-maximized", "--window-position=0,0"]
        }
      }
    }
    ```
    Когда `config_path is not None`, передаётся `["--config", str(config_path)]`.
- В `qwen_client/app.py`:
  - В `local()` передаваемый набор безопасных переменных `pass_env` дополняется `"HOME"`.
  - В фабрике транспорта для `"Playwright"` (`prepare_ephemeral_profile()` вызывается строго внутри `transport_factory` для `"Playwright"` уже **после** `_stop_server_handle("Playwright")`, никогда в общем `reconnect_for_tool()` до остановки и никогда при переподключении `"Shell"`): при `not cur.login` и `is_virtual_display` создаёт `/tmp/pw-profile` (`0o700`) и удаляет устаревшие `SingletonLock`, `SingletonSocket`, `SingletonCookie`.
  - **Eager-запуск Chromium при старте сессии:** когда `is_virtual_display` (т.е. `QWEN_VNC_SOCKET` задан) и не выставлены `--check`/`--test`, после `register_server("Playwright", ...)` выполняется прогрев браузера (вызов `browser_tabs({"action": "list"})`, либо `browser_navigate({"url": "about:blank"})` если `browser_tabs` отсутствует в `registry`, с коротким таймаутом и безопасной обработкой ошибки без падения существующих unit-моков, где `QWEN_VNC_SOCKET` не задан). Это открывает окно Chromium в Xvnc сразу после старта сессии до первого промпта пользователя.

### 3.2 Внутриконтейнерный SSRF & Scope прокси (`qwen_client/browser_proxy.py` и `qwen_client/raw_http_guard.py`)
- **`BrowserFilterProxy`** (класс в новом модуле `qwen_client/browser_proxy.py`, запускается в asyncio loop `qwen_client/app.py` на `127.0.0.1:0`, закрывается в `AsyncExitStack`):
  - Поддерживает HTTP proxy requests (`GET/POST/... http://host[:port]/...`, включая `Upgrade: websocket`) и `CONNECT host:port`.
  - Использует примитивы из `qwen_common` и `qwen_client/ssrf_guard.py`: `BLOCKED_METADATA_HOSTS`, `SSRF_BLOCKED_CATEGORIES`, `parse_ip_literal`, `unwrap_ip_address`, `try_classify_ip_address`, `strip_host_brackets_and_zone`.
  - **Жёсткие блокировки на ВЕСЬ трафик браузера (HTTP + CONNECT, и от LLM, и при ручном просмотре, и на редиректах/подресурсах):**
    1. Метаданные (`BLOCKED_METADATA_HOSTS`, `*.metadata.google.internal`, `*.metadata.goog`).
    2. Отказ для неканонических/обфусцированных IP-литералов (`parse_ip_literal` с `is_canonical=False`, например `0177.0.0.1`, `2852039166`).
    3. Отказ для категорий из `SSRF_BLOCKED_CATEGORIES` (`link_local` `169.254.0.0/16` / `100.64.0.0/10` / `fe80::/10`, `multicast`, `unspecified`, `reserved`).
    4. Разрешены `"public"`, `"private"` (включая `host.docker.internal` для локальных стендов) и `"loopback"` **кроме заблокированных внутренних портов контейнера/сервера**:
       - на loopback IP (`127.0.0.0/8`, `::1`, `localhost`) и при целевом порте самого прокси (`self.port`), `QWEN_LLM_UDS_PORT`, либо `QWEN_UI_PORT` соединение немедленно отклоняется с `403 Forbidden`.
    5. **Защита от DNS rebinding (IP pinning):** для доменного имени резолвинг выполняется один раз через `loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)`, проверяются **все** возвращённые IP-адреса (при наличии хотя бы одного запрещённого — весь запрос блокируется с `403`), и исходящее TCP-соединение (`asyncio.open_connection`) открывается **напрямую к проверенному IP-адресу**, а не повторно по имени хоста.
  - Для plain HTTP: прокси переписывает request-target из `absolute-form` в `origin-form`, удаляет hop-by-hop `Proxy-Connection`/`Proxy-Authorization`, сохраняя `Upgrade`/`Connection: Upgrade` для WebSocket (`ws://`) и устанавливая `Connection: close` для обычных HTTP-запросов, после чего выполняет двунаправленный поток байтов.
  - Для `CONNECT`: отвечает `HTTP/1.1 200 Connection Established\r\n\r\n` и запускает двунаправленный туннель.
- **`SCOPE.md` `## Разрешённые цели` на `browser_navigate` / `browser_tabs` (`qwen_client/raw_http_guard.py`):**
  - `validate_tool_target_url` включает `"browser_tabs"` (при наличии непустого `args.get("url")`) наряду с `"browser_navigate"` и `"assessment_run"`.
  - Для `"browser_navigate"` и `"browser_tabs"` (с `url`): после проверки формата/SSRF (`check_single_url_value`), если `parsed` не `about:blank` и `scope_has_active_targets(scope_text)` возвращает `True`, выполняется проверка `assessment_url_in_scope_targets(parsed, scope_text)`. При несоответствии возвращается `"Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."`.
  - Прокси `BrowserFilterProxy` при этом **не** применяет `SCOPE.md` к подресурсам, OAuth-редиректам и ручной навигации пользователя.

### 3.3 Протокол Takeover, синхронизация вкладок и телеметрия
- **Stdin-команда `set_browser_takeover` (`qwen_client/rpc_protocol.py`):**
  - `_AsyncStdinDispatcher` хранит `takeover_state = {"enabled": False, "needs_tab_sync": False}` и `takeover_event = asyncio.Event()`.
  - Функция `_apply_set_browser_takeover(msg, takeover_state)` строго проверяет `isinstance(enabled, bool)` (иначе `{"event": "error", ...}`), обновляет `enabled`, при переходе `True -> False` выставляет `needs_tab_sync = True`, и эмитит `{"event": "browser_takeover_changed", "enabled": enabled}`.
  - В `_reader_loop` команда `{"cmd": "set_browser_takeover", "enabled": bool}` обрабатывается немедленно out-of-band (аналогично `set_bypass`).
  - Метод `async def wait_for_takeover_release(self) -> bool` блокирующе ждёт снятия Takeover, пробуждаясь по `takeover_event` / `quit_event` (и отменяясь через `CancelledError` при `cancel` активного хода).
- **Блокировка выполнения инструментов (`qwen_client/approval.py`):**
  - Helper `_wait_if_browser_takeover(name, reader, *, is_rpc)`: применяется только для `name.startswith("browser_")` (не блокирует `bash` и `assessment_*`).
  - Вызывается в `_authorize_tool_call` **до** проверки `bypass_state` и **до** `_wait_for_approval`, а также повторно в `handle_tool_call` **непосредственно перед** `_execute_approved_tool` (чтобы перехват, включённый во время диалога подтверждения, тоже ставил браузер на паузу).
  - Пока `takeover_state["enabled"] == True`, эмитится `{"event": "status", "state": "waiting_takeover"}` и задача ждёт `wait_for_takeover_release()`. После снятия блокировки `handle_tool_call` перед выполнением эмитит `{"event": "status", "state": "running_tool"}`.
- **Синхронизация активных вкладок после Takeover (`qwen_client/mcp_tools.py`, `qwen_client/app.py`):**
  - Поскольку `Context._currentTab` в `@playwright/mcp` не переключается при кликах пользователя по вкладкам Chromium, на первом вызове `browser_*` после снятия Takeover (`takeover_state["needs_tab_sync"] == True`):
    - Сбрасывается `needs_tab_sync = False`.
    - Если вызывается сам `browser_tabs` с `action == "list"`, лишний предварительный вызов `sync_tabs_after_takeover()` пропускается. Иначе, если `"browser_tabs"` зарегистрирован в `registry`, вызывается helper `sync_tabs_after_takeover(...)` (через `call_mcp_tool(registry, "browser_tabs", {"action": "list"})`), а полученный актуальный список вкладок добавляется к результату инструмента (если открыто >1 вкладки или вызван не `browser_tabs`), чтобы LLM точно знал текущие вкладки и не работал по устаревшему snapshot.
- **Лёгкая RPC-телеметрия (`qwen_ui_server/rpc_reducer.py`):**
  - Обработчик `_on_browser_takeover_changed` синхронизирует `ctrl._session["browser_takeover"]`.
  - `_on_tool_start` заполняет `ctrl._session["active_tool"] = {"name": tool_name, "target": safe_target}` (для URL применяется `redact_url_credentials` + `_redact_text_unlocked`; для `browser_type` значение `text` **никогда** не попадает в `target`, показывается только `element`/`ref`).
  - `_on_tool_result`, `_on_cancelled`, `_on_error`, `_on_ready` и `_on_status` (`idle`) сбрасывают `active_tool = None`.
  - `_on_error` сбрасывает фазу `"waiting_takeover"` в `"idle"`, как и прочие активные фазы.

---

## 4. Хостовый сервер, WS-тикеты и RFC 6455 прокси (`qwen_ui_server/`)

### 4.1 Новые константы и `WATCH_FILES` (`qwen_ui_server/constants.py`)
- В `CLIENT_WATCH_FILES` добавляется `"qwen_client/browser_proxy.py"` (требование `tests/test_ui_server.py:2169`).
- Добавляются константы:
  - `MAX_BROWSER_WS_CLIENTS = 4`
  - `MAX_WS_FRAME_BYTES = 16 * 1024 * 1024`
  - `WS_TICKET_TTL_SECONDS = 30.0`

### 4.2 Управление состоянием, тикетами и сокетами (`qwen_ui_server/controller.py`, `qwen_ui_server/session_supervisor.py`)
- `AppController._session` инициализируется дополнительными полями:
  - `"browser_enabled": False`
  - `"browser_takeover": False`
  - `"active_tool": None`
  (Эти поля не записываются в `ui_state.json`, только передаются в `snapshot` и `session_status`.)
- На `AppController`:
  - `_vnc_socket_dir: VncSocketDir | None = None`
  - `_ws_tickets: dict[str, tuple[float, int]] = {}` (одноразовые 30-секундные тикеты, привязанные к `_session_gen`, лимит до 64 активных)
  - `_active_ws_sockets: set[socket.socket] = set()`
  - Методы:
    - `issue_ws_ticket(*, ttl_seconds: float = WS_TICKET_TTL_SECONDS) -> tuple[int, dict]` — разрешено только при `_session["status"] in ("starting", "running")`, `browser_enabled=True` и наличии `_vnc_socket_dir`; иначе `409 Conflict`.
    - `consume_ws_ticket(ticket: str) -> tuple[bool, int | None]` — сравнение через `secrets.compare_digest`, однократное извлечение под `self._lock`.
    - `get_vnc_target(expected_gen: int) -> str | None` — проверяет поколение сессии, отсутствие `_shutdown_event`, `status in ("starting", "running")` и возвращает `socket_path`.
    - `register_ws_connection(expected_gen: int, sock: socket.socket, *, max_clients: int = MAX_BROWSER_WS_CLIENTS) -> bool` и `unregister_ws_connection(sock: socket.socket) -> None`.
    - `close_all_ws_connections_unlocked() -> None` — вызывается под `self._lock` из `stop_session_under_lifecycle_lock` (включая `shutdown()`), где также под `self._lock` сбрасывается `ctrl._vnc_socket_dir = None`: немедленно закрывает все открытые WS-сокеты (`shutdown(SHUT_RDWR)` + `close()`), сбрасывает `browser_enabled=False`, `browser_takeover=False`, `active_tool=None`, `_ws_tickets.clear()`, гарантируя мгновенный выход потоков `http_server` без зависания `thread.join()`.
    - `set_browser_takeover(enabled: bool) -> tuple[int, dict]` — проверяет `bool`, статус `"running"` и `bool(self._session.get("browser_enabled"))` (возвращает `409 Conflict`, если встроенный браузер недоступен, например в `--security seccomp`), отправляет `{"cmd": "set_browser_takeover", "enabled": enabled}` через `_send_rpc_cmd`, обновляет `_session["browser_takeover"]` и эмитит `session_status`.
    - `cancel_turn()` допускает отмену в том числе при `phase == "waiting_takeover"`.
- `SessionSupervisor.run_session_thread`:
  - Вычисляет `eff_sec` до сборки команды клиента.
  - Если `eff_sec != "seccomp"`: создаёт `vnc_dir = create_vnc_socket_dir(rootless=bool(docker_probe.get("rootless", False)))`, регистрирует `res.vnc_socket_dir = vnc_dir`, передаёт `vnc_socket_dir=vnc_dir.vnc_dir` (и `blocked_ui_port=ctrl.port if client_network == "host" else None`) в оба вызова `build_client_container_cmd`, выставляет `ctrl._vnc_socket_dir = vnc_dir`, `ctrl._session["browser_enabled"] = True`, `ctrl._session["browser_takeover"] = False`.
  - Если `eff_sec == "seccomp"`: `ctrl._vnc_socket_dir = None`, `ctrl._session["browser_enabled"] = False`, `ctrl._session["browser_takeover"] = False`.
  - В `finally:` очищает `ctrl._vnc_socket_dir` и через `res.cleanup_once` гарантирует удаление временного каталога VNC.

### 4.3 HTTP/WS-обработчики (`qwen_ui_server/http_server.py`)
- `POST /api/browser/ws-ticket`:
  - Защищён `_authorize_post()` (работает и через cookie + `X-Qwen-CSRF` + `Origin`, и через `X-Qwen-Token` + `Origin` в `cookielessMode`).
  - Возвращает `{"ok": true, "ticket": "...", "ttl_seconds": 30}`.
- `POST /api/browser/takeover`:
  - Защищён `_authorize_post()`; вызывает `self.controller.set_browser_takeover(body.get("enabled"))`.
- `GET /api/browser/ws?ticket=...`:
  - **Маршрутизация до `_is_api_get_authorized()`:** в `_handle_get()` проверка `if path == "/api/browser/ws":` должна выполняться **до** общего блока `if path.startswith("/api/"):` (`http_server.py:483-487`), по аналогии с `/api/assessment/tool-run` перед `_authorize_post()`. В `cookielessMode` браузерный `new WebSocket()` не может передать `Cookie` или заголовок `X-Qwen-Token`, поэтому аутентификация держится строго на одноразовом `ticket` + `Origin` + `Sec-Fetch-Site`.
  - Порядок строгой валидации (до `101 Switching Protocols`):
    1. `_is_valid_host()` (проверяется в `do_GET`).
    2. Строгий `Origin`: `_is_same_origin_post(require_origin=True)` (защита от CSWSH).
    3. `Sec-Fetch-Site`: одиночный заголовок; если передан, допустимы только `"same-origin"` и `"none"`.
    4. Заголовки RFC 6455: `Upgrade: websocket`, `Connection` содержит `upgrade`, `Sec-WebSocket-Version: 13`, валидный base64 `Sec-WebSocket-Key` (декодируется ровно в 16 байт).
    5. Проверка и однократное погашение `ticket` через `consume_ws_ticket(ticket)` -> при провале `403`.
    6. Ожидание появления `socket_path` до `2.0` с если сессия в `starting` (прерывается при остановке/`_shutdown_event`), подключение `socket.AF_UNIX` к `socket_path`; при недоступности `409` / `503` JSON.
    7. Регистрация соединения в `register_ws_connection(expected_gen, self.connection, max_clients=...)`; при переполнении `503`.
  - Отправка `101 Switching Protocols` с `Sec-WebSocket-Accept`, `Cache-Control: no-store` и `SECURITY_HEADERS` (`self.close_connection = True`).
  - **Неблокирующий дренаж `rfile`:** перед входом в `select` выставляется `self.connection.settimeout(0.0)` и выполняется цикл `while True: chunk = self.rfile.read1(65536); if not chunk: break; client_buf.extend(chunk)` (с перехватом `BlockingIOError`), после чего сокет переводится в рабочий режим для `select` (`settimeout(None)`). Это гарантирует полный дренаж даже `>64 KiB` pipelined-буфера и мгновенный выход на `b""`, когда буфер пуст.
  - **Чистый stdlib RFC 6455 codec + `select` помпа:**
    - Цикл `select.select([conn, uds_sock], [], [conn, uds_sock], 0.25)` проверяет `_shutdown_event.is_set()` и `is_ws_session_active(expected_gen)`.
    - От клиента принимаются только masked фреймы (`MASK=1`, RSV=0), размер сообщения ограничен `MAX_WS_FRAME_BYTES` (16 MiB). Бинарные фреймы (`0x02` + `0x00` continuation) проксируются в `uds_sock`; `Ping (0x09)` получает `Pong (0x0A)`; `Close (0x08)` отвечает Close и завершает цикл; неверные/немаскированные/текстовые фреймы закрываются с `1002`/`1003`/`1009`.
    - От `uds_sock` прочитанные куски (до 65536 байт) упаковываются в unmasked WebSocket binary frames (`0x82`).
    - Раз в 20 с простоя отправляется WS Ping (`0x89\x00`).
    - Блок `finally:` закрывает `uds_sock` и вызывает `unregister_ws_connection(self.connection)`.

---

## 5. Фронтенд: RFB 3.8 `<canvas>` клиент и интеграция в Web UI (`web/`)

### 5.1 Протокольный модуль `web/modules/vnc_client.js`
- Полностью независимый от DOM ES-модуль (импортируется `browser_pane.js`, проверяется `test_frontend_contract.py` и тестируется в Node `tests/test_web_unit.mjs`).
- Класс `VncClient({ canvas, createWebSocket, onStateChange, onResize, onClipboard, onError })`:
  - **RFB 3.8 handshake:** обмен `"RFB 003.008\n"`, проверка SecurityTypes содержит `1` (`None`), отправка `1`, проверка `SecurityResult == 0`, отправка `ClientInit(shared=1)`, разбор `ServerInit(width, height, pixelFormat, name)`.
  - **`SetPixelFormat` (32-bpp little-endian RGBX):** `bitsPerPixel=32, depth=24, bigEndian=0, trueColour=1, redMax=255, greenMax=255, blueMax=255, redShift=0, greenShift=8, blueShift=16` — байты `[R,G,B,X]` напрямую ложатся в `ImageData` с установкой alpha `255`.
  - **`SetEncodings`:** `CopyRect (1)`, `Zlib (6)` (при наличии `DecompressionStream`), `Raw (0)`, `DesktopSize (-223)`, `ExtendedDesktopSize (-308)`.
  - **Декодирование `Zlib (6)`:** один постоянный поток `new DecompressionStream("deflate")` на подключение с накопителем остаточных байтов, корректно обрабатывающий `Z_SYNC_FLUSH` между прямоугольниками без сторонних библиотек. При `disconnect()` / сбросе потока вызываются только `writer.abort().catch(() => {})` и `reader.cancel().catch(() => {})` (вызов `writer.close()` запрещён, так как он бросает `TypeError: Z_BUF_ERROR: unexpected end of file` из-за отсутствия `Z_FINISH` в потоках RFB Zlib).
  - **Управление и буфер обмена:**
    - `sendPointer(x, y, buttonMask)` — нормализованные координаты framebuffer.
    - `sendKey(keysym, down)` — X11 keysyms из таблицы спецклавиш (`Escape=0xff1b`, `Tab=0xff09`, `Enter=0xff0d`, `Backspace=0xff08`, стрелки, модификаторы, F1–F12), ASCII/Latin-1, Unicode `0x01000000 | cp` (включая кириллицу), плюс fallback по `ev.code` `KeyA..KeyZ` при `Ctrl/Alt/Meta` на русской раскладке.
    - `sendClientCutText(text)` — кодирование ISO-8859-1 для RFB `ClientCutText (6)` (с информированием в UI, если текст содержит символы вне ISO-8859-1, предлагая посимвольный ввод через `KeyEvent` или ASCII).
    - `requestDesktopSize(width, height)` — отправка `SetDesktopSize (251)` (только если сервер прислал `ExtendedDesktopSize`), с чётными размерами в пределах `640x480 .. 1920x1200`.
    - `setPaused(paused)` — режим приватности: при `true` прекращает слать `FramebufferUpdateRequest(incremental=1)`, при `false` запрашивает полный кадр `incremental=0`.

### 5.2 Панель браузера, горячие клавиши, доступность и CSS
- **Разметка (`web/index.html`) и стили (`web/styles/workbench.css`):**
  - В `#topbar` (`topbar-right`, рядом с `#open-logs-btn`) добавляется кнопка `#toggle-browser-btn` (`aria-pressed="false"`, `aria-controls="browser-pane"`, текст `"Браузер"`, индикатор Takeover при активном перехвате).
  - В `.workspace-grid` добавляются `#browser-splitter` (`role="separator"`, `aria-orientation="vertical"`, `tabindex="0"`, `hidden`) и `<section id="browser-pane" class="browser-pane" hidden>`.
  - На десктопе `.workspace-grid.has-browser-pane` перестраивается в `356px minmax(340px, 1fr) 6px var(--browser-pane-width, clamp(380px, 44vw, 760px))` (для `<= 1240px` — `280px minmax(300px, 1fr) 6px ...`). Ширина задаётся через `gridEl.style.setProperty("--browser-pane-width", ...)` (без HTML `style=` атрибута).
  - На узких экранах (`<= 960px`) при открытом `#browser-pane` используется переключатель `#mobile-view-switcher` (`Чат` / `Браузер`), не допускающий сжатия чата и канваса.
  - Тулбар `#browser-pane`:
    - `#browser-conn-badge` (Отключён / Подключение / Подключён / Недоступен)
    - `#browser-llm-badge` (текущее действие LLM из `session.active_tool`, например `LLM: browser_navigate`)
    - `#browser-takeover-btn` (переключатель `Перехватить` / `Вернуть агенту`, `aria-pressed`)
    - `#browser-privacy-btn` (`Скрыть экран`, локальная маска `#browser-privacy-overlay` + пауза RFB)
    - `#browser-scale-btn` (`По размеру` / `1:1`)
    - `#browser-paste-btn` + встроенный `#browser-paste-popover` (явная вставка текста в браузер без фонового чтения буфера хоста)
    - `#browser-release-focus-btn` (подсказка и кнопка возврата фокуса `Ctrl+Shift+Esc`)
    - `#browser-fullscreen-btn` и `#browser-close-btn`
  - Область `#browser-canvas` (`tabindex="0"`), поверх которой отображаются `#browser-privacy-overlay` и `#browser-offline-overlay` (при остановленной сессии или режиме `seccomp`).
  - В `#phase-banner` добавляется отображение фазы `waiting_takeover` (`"Пауза: браузер у пользователя"` с классом `.phase-waiting` в `renderHeader()` и `renderPhaseBanner()`), кнопка `#phase-return-browser-btn` (`"Вернуть агенту"`, скрываемая при `!active`), и сохраняется видимой кнопка `#cancel-turn-btn` (`"Остановить"`).
- **Горячие клавиши и модальная инертность:**
  - `web/modules/utils.js`: добавляется `isBrowserViewportTarget(el)` (истинно для `#browser-canvas` и его дочерних элементов, если вдруг появятся).
  - `web/modules/actions.js`: `handleGlobalKeydown` **игнорирует** `Escape` (для отклонения tool approval) и `y`/`n`/`н`/`т`, если `isBrowserViewportTarget(ev.target)`. На самом `#browser-canvas` комбинация `Ctrl+Shift+Escape` перехватывается локально для снятия фокуса с канваса в `#composer-input`; пока открыто модальное окно (`hasOpenModal()`), захват клавиш на канвасе отключается.
  - `web/modules/browser_pane.js` отслеживает зажатые клавиши-модификаторы (`Shift`/`Control`/`Alt`/`Meta`) и отпускает их (`sendKey(keysym, false)`) при `blur` канваса, `Ctrl+Shift+Escape` и `disconnect`, чтобы модификаторы не залипали в `Xvnc`.
  - `web/modules/modals.js`: `syncBackgroundInertness()` устанавливает `browserPane.inert = !modalOpen && sidebarOpen` наравне с `topbar.inert` и `mainPane.inert`.
  - `web/modules/transport.js` и `web/modules/browser_pane.js`: отключение WebSocket выполняется при `pagehide` (без `beforeunload`, сохраняя bfcache) и при ошибке авторизации (`authInvalidated`), а также при остановке сессии.
- **Контракты `tests/test_frontend_contract.py`:**
  - `"vnc_client.js"` и `"browser_pane.js"` добавляются в `EXPECTED_MODULES` и достижимы из `web/app.js`.
  - Модули `state.js`, `flags.js`, `security_hints.js` по-прежнему не импортируют `dom.js`.

---

## 6. Карта владения файлами (3 непересекающихся потока)

| Поток | Исполнитель | Владение файлами | Сохраняемые незакоммиченные файлы |
|---|---|---|---|
| **Stream A** | `docker-investigator` | `Dockerfile`, `start`, `run`, `qwen_ui_server/docker_ops.py`, новый `tests/test_browser_container.py` | Не трогает `PRODUCT.md`, `qwen_client/*`, `tests/test_core_agent.py` |
| **Stream B** | `agent-investigator` | Новый `qwen_client/browser_proxy.py`, `qwen_client/mcp_tools.py`, `qwen_client/app.py`, `qwen_client/rpc_protocol.py`, `qwen_client/approval.py`, `qwen_client/raw_http_guard.py`, новый `tests/test_browser_proxy_and_takeover.py` | Не трогает `qwen_client/config.py`, `qwen_client/providers.py`, `qwen_client/rpc.py`, `tests/test_core_agent.py` |
| **Stream C** | `ui-investigator` | `qwen_ui_server/constants.py`, `qwen_ui_server/controller.py`, `qwen_ui_server/rpc_reducer.py`, `qwen_ui_server/session_supervisor.py`, `qwen_ui_server/http_server.py`, `web/index.html`, `web/styles/workbench.css`, `web/app.js`, `web/modules/{vnc_client.js,browser_pane.js,dom.js,constants.js,state.js,transport.js,views.js,actions.js,utils.js,modals.js}`, `tests/test_ui_server.py`, `tests/test_frontend_contract.py`, `tests/test_web_unit.mjs` | Не трогает `docker_ops.py`, `Dockerfile`, `start`, `run`, `qwen_client/*` |
