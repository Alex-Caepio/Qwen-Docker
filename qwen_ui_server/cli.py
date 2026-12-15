"""CLI argument parsing, signal handling, and server entrypoint."""

from __future__ import annotations

import argparse
import atexit
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser

from .constants import (
    BASE_DIR,
    DEFAULT_PORT,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    validate_base_url,
    validate_model_name,
)
from .chat_history import HistoryError
from .controller import AppController
from .docker_ops import resolve_client_network
from .host_probe import validate_xauth_env
from .http_server import create_http_server
from .key_store import system_key_store
from .session_supervisor import (
    FLOAT_TUNING_BOUNDS,
    INT_TUNING_BOUNDS,
    validate_nullable_float_flag,
    validate_nullable_int_flag,
)


def _open_browser_async(url: str) -> None:
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return

    def _worker() -> None:
        time.sleep(0.25)
        try:
            if shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", url],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            else:
                webbrowser.open(url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def resolve_ui_state_file() -> Path | None:
    """Resolve UI state persistence path from QWEN_UI_STATE_FILE (empty disables)."""
    raw = os.environ.get("QWEN_UI_STATE_FILE")
    if raw is None:
        return Path.home() / ".local" / "state" / "qwen-docker" / "ui_state.sqlite3"
    cleaned = raw.strip()
    if not cleaned:
        return None
    return Path(cleaned).expanduser()


def build_arg_parser(*, suppress_defaults: bool = False) -> argparse.ArgumentParser:
    def _d(val):
        return argparse.SUPPRESS if suppress_defaults else val

    parser = argparse.ArgumentParser(
        description="Локальный Web UI сервер для Qwen Docker"
    )
    parser.add_argument(
        "--temporary", action="store_true", default=_d(False), help="Не загружать и не сохранять историю чата"
    )
    parser.add_argument(
        "--network", action="store_true", default=_d(False), help="Включить сеть Bash"
    )
    parser.add_argument(
        "--login",
        action="store_true",
        default=_d(False),
        help="Постоянный профиль браузера",
    )
    parser.add_argument(
        "--bypass-permissions",
        dest="bypass_permissions",
        action="store_true",
        default=_d(False),
        help="Авто-подтверждение вызовов инструментов (отключено по умолчанию)",
    )
    parser.add_argument(
        "--no-bypass",
        dest="bypass_permissions",
        action="store_false",
        default=_d(False),
        help="Отключить Bypass Permissions и запрашивать подтверждение инструментов",
    )
    parser.add_argument(
        "--security",
        choices=VALID_SECURITY_MODES,
        default=_d("auto"),
        help="Режим изоляции (auto, apparmor, unconfined, seccomp)",
    )
    parser.add_argument(
        "--require-apparmor",
        action="store_true",
        default=_d(False),
        help="Требовать загруженный профиль AppArmor qwen-browser (fail-closed)",
    )
    parser.add_argument(
        "--host-network",
        action="store_true",
        default=_d(False),
        help="Запускать клиентский контейнер с --network host вместо bridge",
    )
    parser.add_argument(
        "--local-llm-uds",
        action="store_true",
        default=_d(False),
        help="Пробросить локальный loopback-порт LLM через Unix-сокет в bridge-режиме",
    )
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default=_d(None),
        help="Провайдер LLM (aimlapi, openai)",
    )
    parser.add_argument(
        "--model",
        default=_d(None),
        help="ID модели LLM (по умолчанию зависит от провайдера)",
    )
    parser.add_argument(
        "--base-url",
        default=_d(None),
        help="Base URL OpenAI-compatible API",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=_d(None),
        help="Максимум шагов на один запрос (1..2000)",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=_d(None),
        help="Тайм-аут чтения ответа LLM в секундах (10..7200)",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=_d(None),
        help="Максимум токенов генерации за шаг (128..262144)",
    )
    parser.add_argument(
        "--history-limit",
        type=int,
        default=_d(None),
        help="Лимит байт истории контекста (4096..10485760)",
    )
    parser.add_argument(
        "--token-limit",
        type=int,
        default=_d(None),
        help="Лимит токенов контекста (512..2097152)",
    )
    parser.add_argument(
        "--temperature",
        type=float,
        default=_d(None),
        help="Температура генерации LLM (0.0..2.0)",
    )
    parser.add_argument(
        "--no-open", action="store_true", default=_d(False), help="Не открывать браузер"
    )
    parser.add_argument(
        "--no-start",
        action="store_true",
        default=_d(False),
        help="Не запускать контейнеры автоматически",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        default=_d(False),
        help="Флаг совместимости с лаунчером qwen-ui",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        default=_d(False),
        help="Флаг совместимости с лаунчером qwen-ui",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_d(None),
        help="Порт локального сервера (по умолч. 8765)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    explicit_ns = vars(build_arg_parser(suppress_defaults=True).parse_args(argv))
    if args.port is not None and not (0 <= args.port <= 65535):
        print(f"Ошибка: некорректный порт: {args.port}", file=sys.stderr)
        return 2
    if args.model is not None and not validate_model_name(args.model):
        print("Ошибка: некорректное имя модели", file=sys.stderr)
        return 2
    if args.base_url is not None:
        cleaned_url = args.base_url.strip()
        if not cleaned_url or not validate_base_url(cleaned_url):
            print(
                "Ошибка: некорректный Base URL (ожидается http:// или https:// без учётных данных)",
                file=sys.stderr,
            )
            return 2
    for ikey, (ilo, ihi) in INT_TUNING_BOUNDS.items():
        val = getattr(args, ikey, None)
        if val is not None:
            _, i_err = validate_nullable_int_flag(ikey, val, ilo, ihi)
            if i_err is not None:
                print(f"Ошибка: {i_err}", file=sys.stderr)
                return 2
    for fkey, (flo, fhi) in FLOAT_TUNING_BOUNDS.items():
        val = getattr(args, fkey, None)
        if val is not None:
            _, f_err = validate_nullable_float_flag(fkey, val, flo, fhi)
            if f_err is not None:
                print(f"Ошибка: {f_err}", file=sys.stderr)
                return 2
    try:
        resolve_client_network("host" if args.host_network else None)
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2

    if args.login:
        xauth_path, _, x11_warns = validate_xauth_env(
            os.environ.get("QWEN_XAUTH", ""),
            os.environ.get("DISPLAY", ""),
        )
        for w in x11_warns:
            print(f"Предупреждение: {w}", file=sys.stderr)
        if args.security == "seccomp" and not xauth_path:
            print(
                "Предупреждение: --login в режиме seccomp без QWEN_XAUTH/DISPLAY запускает браузер в headless-режиме (встроенный VNC отключён).",
                file=sys.stderr,
            )
        elif not xauth_path:
            print(
                "Информация: --login использует встроенный VNC-браузер в веб-интерфейсе (QWEN_XAUTH/DISPLAY не требуются).",
                file=sys.stderr,
            )

    flag_keys = (
        "network",
        "login",
        "security",
        "bypass_permissions",
        "require_apparmor",
        "host_network",
        "local_llm_uds",
        "provider",
        "model",
        "base_url",
        "max_steps",
        "read_timeout",
        "max_tokens",
        "history_limit",
        "token_limit",
        "temperature",
    )
    initial_flags: dict = {
        k: explicit_ns[k] for k in flag_keys if k in explicit_ns and explicit_ns[k] is not None
    }

    state_file = None if args.temporary else resolve_ui_state_file()
    try:
        controller = AppController(
            base_dir=BASE_DIR,
            initial_flags=initial_flags,
            state_file=state_file,
            key_store=system_key_store() if state_file is not None else None,
        )
    except HistoryError as exc:
        print(f"Ошибка открытия истории: {exc}", file=sys.stderr)
        return 1

    try:
        httpd = create_http_server(controller, args.port)
    except OSError as exc:
        bind_port = DEFAULT_PORT if args.port is None else args.port
        print(
            f"Ошибка: не удалось запустить сервер на 127.0.0.1:{bind_port}: {exc}",
            file=sys.stderr,
        )
        return 1

    atexit.register(controller.shutdown)
    shutdown_requested = threading.Event()

    def _on_signal(signum, _frame) -> None:
        if not shutdown_requested.is_set():
            shutdown_requested.set()
            drain_begin = getattr(httpd, "begin_drain", None)
            if callable(drain_begin):
                drain_begin()
            threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    url = f"http://127.0.0.1:{controller.port}/?token={controller.token}"
    print(f"Qwen Web UI: {url}", flush=True)

    def _startup_refresh() -> None:
        shut_fn = getattr(controller, "is_shutting_down", None)
        if shut_fn() if callable(shut_fn) else controller._shutdown_event.is_set():
            return
        controller.refresh_health()

    threading.Thread(target=_startup_refresh, daemon=True).start()
    if not args.no_start:
        ok, err = controller.start_session(
            controller.get_state()["session"]["flags"],
            preserve_messages=True,
        )
        if not ok and err:
            print(f"Предупреждение: автозапуск сессии не выполнен: {err}", file=sys.stderr)
    if not args.no_open:
        bootstrap_code = controller.issue_bootstrap_code()
        browser_url = f"http://127.0.0.1:{controller.port}/?code={bootstrap_code}"
        _open_browser_async(browser_url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        drain_begin = getattr(httpd, "begin_drain", None)
        if callable(drain_begin):
            drain_begin()
        controller.shutdown()
        drain_wait = getattr(httpd, "drain_connections", None)
        if callable(drain_wait):
            drain_wait(timeout=2.0)
        httpd.server_close()
    return 0
