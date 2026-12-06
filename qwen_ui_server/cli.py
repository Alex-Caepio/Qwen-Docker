"""CLI argument parsing, signal handling, and server entrypoint."""

from __future__ import annotations

import argparse
import atexit
import os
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
from .controller import AppController
from .docker_ops import resolve_client_network
from .host_probe import validate_xauth_env
from .http_server import create_http_server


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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Локальный Web UI сервер для Qwen + Caido Docker"
    )
    parser.add_argument("--caido", action="store_true", help="Включить MCP Caido")
    parser.add_argument("--network", action="store_true", help="Включить сеть Bash")
    parser.add_argument("--proxy", action="store_true", help="Включить прокси браузера")
    parser.add_argument("--login", action="store_true", help="Постоянный профиль браузера")
    parser.add_argument(
        "--bypass-permissions",
        dest="bypass_permissions",
        action="store_true",
        default=False,
        help="Авто-подтверждение вызовов инструментов (отключено по умолчанию)",
    )
    parser.add_argument(
        "--no-bypass",
        dest="bypass_permissions",
        action="store_false",
        help="Отключить Bypass Permissions и запрашивать подтверждение инструментов",
    )
    parser.add_argument(
        "--security",
        choices=VALID_SECURITY_MODES,
        default="auto",
        help="Режим изоляции (auto, apparmor, unconfined, seccomp)",
    )
    parser.add_argument(
        "--require-apparmor",
        action="store_true",
        default=False,
        help="Требовать загруженный профиль AppArmor qwen-browser (fail-closed)",
    )
    parser.add_argument(
        "--host-network",
        action="store_true",
        default=False,
        help="Запускать клиентский контейнер с --network host вместо bridge",
    )
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default=None,
        help="Провайдер LLM (ollama, aimlapi, openai)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="ID модели LLM (по умолчанию зависит от провайдера)",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Base URL OpenAI-compatible/Ollama API",
    )
    parser.add_argument("--no-open", action="store_true", help="Не открывать браузер")
    parser.add_argument(
        "--no-start", action="store_true", help="Не запускать контейнеры автоматически"
    )
    parser.add_argument(
        "--rebuild", action="store_true", help="Флаг совместимости с лаунчером qwen-ui"
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Флаг совместимости с лаунчером qwen-ui",
    )
    parser.add_argument(
        "--port", type=int, default=None, help="Порт локального сервера (по умолч. 8765)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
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
        if not xauth_path:
            print(
                "Предупреждение: --login без QWEN_XAUTH/DISPLAY запустит браузер в headless-режиме.",
                file=sys.stderr,
            )

    initial_flags: dict = {
        "caido": args.caido,
        "network": args.network,
        "proxy": args.proxy,
        "login": args.login,
        "security": args.security,
        "bypass_permissions": bool(args.bypass_permissions),
    }
    if args.require_apparmor:
        initial_flags["require_apparmor"] = True
    if args.host_network:
        initial_flags["host_network"] = True
    if args.provider is not None:
        initial_flags["provider"] = args.provider
    if args.model is not None:
        initial_flags["model"] = args.model
    if args.base_url is not None:
        initial_flags["base_url"] = args.base_url

    controller = AppController(
        base_dir=BASE_DIR,
        initial_flags=initial_flags,
    )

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
            threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    url = f"http://127.0.0.1:{controller.port}/?token={controller.token}"
    print(f"Qwen Web UI: {url}", flush=True)

    threading.Thread(target=controller.refresh_health, daemon=True).start()
    if not args.no_start:
        ok, err = controller.start_session(controller.get_state()["session"]["flags"])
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
        controller.shutdown()
        httpd.server_close()
    return 0
