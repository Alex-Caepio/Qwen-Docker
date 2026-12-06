"""Main async runtime and CLI entrypoint for Qwen MCP client."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import ctypes
import inspect
import os
import sys
import threading
import httpx
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client

from qwen_common import redact_secret, validate_base_url
from qwen_client.config import (
    CAIDO_MCP_SERVER_PATH,
    MCP_STARTUP_TIMEOUT,
    RuntimeConfig,
    TOOL_CALL_TIMEOUT,
    _emit,
    build_parser,
    default_auth_home,
    default_caido_url,
    get_client_override,
    set_client_parsed_args,
    show,
    validate_caido_token_file,
)
from qwen_client.mcp_tools import (
    add_mcp_server,
    build_playwright_args,
    call_mcp_tool,
)
from qwen_client.assessment_tools import (
    TOOL_DEFINITIONS as ASSESSMENT_TOOL_DEFINITIONS,
    call_assessment_tool,
    load_assessment_runtime,
)
from qwen_client.rpc_protocol import get_assessment_dispatcher
from qwen_client import providers as _providers
from qwen_client.providers import (
    _post_chat,
    aclose_http_clients,
    close_http_clients,
)
from qwen_client.rpc import _run_cli, _run_rpc


_INITIAL_CAIDO_URL = default_caido_url()
_INITIAL_AUTH_HOME = default_auth_home()
_SENSITIVE_LLM_ENV_VARS = ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY")
_CAIDO_LOGIN_SAFE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TMPDIR",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "DISPLAY",
    "XAUTHORITY",
)
_ORIG_POST_CHAT = _post_chat
_ORIG_POST_CHAT_OLLAMA = _providers._post_chat_ollama
_ORIG_POST_CHAT_OPENAI = _providers._post_chat_openai
_ORIG_RUN_RPC = _run_rpc
_ORIG_RUN_CLI = _run_cli
_ORIG_STDIO_CLIENT = stdio_client


def _harden_process_secrets() -> None:
    """Scrub LLM API keys from os.environ and disable dumpable/ptrace on Linux."""
    for env_name in _SENSITIVE_LLM_ENV_VARS:
        os.environ.pop(env_name, None)
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            prctl = getattr(libc, "prctl", None)
            if prctl is not None:
                prctl.argtypes = [
                    ctypes.c_int,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                ]
                prctl.restype = ctypes.c_int
                prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4
        except Exception:
            pass


_get_client_override = get_client_override


def _build_chat_kwargs(
    fn,
    *,
    llm_cfg: dict,
    cancel_event: threading.Event | None = None,
    on_retry=None,
) -> tuple[bool, dict]:
    """Return (signature_ok, supported_kwargs) for calling fn with optional keyword args."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False, {}
    params = sig.parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict = {}
    if "config" in params or has_varkw:
        kwargs["config"] = llm_cfg
    if cancel_event is not None and ("cancel_event" in params or has_varkw):
        kwargs["cancel_event"] = cancel_event
    if on_retry is not None and ("on_retry" in params or has_varkw):
        kwargs["on_retry"] = on_retry
    return True, kwargs


def _resolve_sync_chat_override():
    client_fn = get_client_override("_post_chat", None, _ORIG_POST_CHAT)
    if client_fn is not None:
        return client_fn
    if _providers._post_chat is not _ORIG_POST_CHAT:
        return _providers._post_chat
    return _post_chat


def _has_provider_sync_override(provider: str) -> bool:
    if provider == "ollama":
        return (
            get_client_override("_post_chat_ollama", None, _ORIG_POST_CHAT_OLLAMA) is not None
            or _providers._post_chat_ollama is not _ORIG_POST_CHAT_OLLAMA
        )
    return (
        get_client_override("_post_chat_openai", None, _ORIG_POST_CHAT_OPENAI) is not None
        or _providers._post_chat_openai is not _ORIG_POST_CHAT_OPENAI
    )


def _invoke_post_chat(
    h,
    tool_defs,
    on_delta=None,
    *,
    llm_cfg: dict,
    cancel_event: threading.Event | None = None,
    on_retry=None,
):
    fn = _resolve_sync_chat_override()
    if fn is _ORIG_POST_CHAT:
        prov = str(llm_cfg.get("provider") or "ollama")
        if prov == "ollama":
            ov = get_client_override("_post_chat_ollama", None, _ORIG_POST_CHAT_OLLAMA)
            if ov is not None:
                return ov(
                    h,
                    tool_defs,
                    on_delta=on_delta,
                    model_name=llm_cfg.get("model"),
                    base_url=llm_cfg.get("base_url"),
                    num_ctx=llm_cfg.get("num_ctx"),
                    num_predict=llm_cfg.get("num_predict"),
                    cancel_event=cancel_event,
                    on_retry=on_retry,
                )
        else:
            ov = get_client_override("_post_chat_openai", None, _ORIG_POST_CHAT_OPENAI)
            if ov is not None:
                return ov(
                    h,
                    tool_defs,
                    on_delta=on_delta,
                    provider=prov,
                    model_name=llm_cfg.get("model"),
                    base_url=llm_cfg.get("base_url"),
                    api_key=llm_cfg.get("api_key", ""),
                    max_tokens=llm_cfg.get("max_tokens"),
                    cancel_event=cancel_event,
                    on_retry=on_retry,
                )
    sig_ok, kwargs = _build_chat_kwargs(
        fn, llm_cfg=llm_cfg, cancel_event=cancel_event, on_retry=on_retry
    )
    if not sig_ok:
        return fn(h, tool_defs, on_delta=on_delta)
    return fn(h, tool_defs, on_delta=on_delta, **kwargs)


async def _invoke_apost_chat(
    h,
    tool_defs,
    on_delta=None,
    *,
    llm_cfg: dict,
    cancel_event: threading.Event | None = None,
    on_retry=None,
):
    fn = _resolve_sync_chat_override()
    prov = str(llm_cfg.get("provider") or "ollama")
    if (
        fn is _ORIG_POST_CHAT
        and not _has_provider_sync_override(prov)
        and httpx.Client is _providers._ORIG_HTTPX_CLIENT
        and httpx.stream is _providers._ORIG_HTTPX_STREAM
    ):
        return await _providers._apost_chat(
            h,
            tool_defs,
            on_delta=on_delta,
            config=llm_cfg,
            cancel_event=cancel_event,
            on_retry=on_retry,
        )
    if inspect.iscoroutinefunction(fn):
        sig_ok, kwargs = _build_chat_kwargs(
            fn, llm_cfg=llm_cfg, cancel_event=cancel_event, on_retry=on_retry
        )
        if not sig_ok:
            return await fn(h, tool_defs, on_delta=on_delta)
        return await fn(h, tool_defs, on_delta=on_delta, **kwargs)
    res = await asyncio.to_thread(
        _invoke_post_chat,
        h,
        tool_defs,
        on_delta=on_delta,
        llm_cfg=llm_cfg,
        cancel_event=cancel_event,
        on_retry=on_retry,
    )
    if inspect.isawaitable(res):
        return await res
    return res


async def main(args=None) -> int:
    """Run MCP client in --check, --test, --rpc, or interactive CLI mode."""
    cur = RuntimeConfig.resolve_args(args)
    is_rpc = bool(getattr(cur, "rpc", False))
    try:
        runtime_cfg = RuntimeConfig.from_args(
            cur,
            initial_caido_url=_INITIAL_CAIDO_URL,
            initial_auth_home=_INITIAL_AUTH_HOME,
        )
    except ValueError as exc:
        if is_rpc:
            _emit({"event": "error", "message": str(exc)})
        else:
            show(f"Ошибка конфигурации: {exc}")
        return 2

    _harden_process_secrets()
    assessment_runtime = load_assessment_runtime()

    llm_cfg = runtime_cfg.llm
    caido_url = runtime_cfg.caido_url
    auth_home = runtime_cfg.auth_home

    def display(x) -> None:
        if not is_rpc:
            show(x)

    async with AsyncExitStack() as stack:
        registry: dict = {}
        if assessment_runtime is not None:
            for name, definition in ASSESSMENT_TOOL_DEFINITIONS.items():
                registry[name] = (None, definition)
        server_specs: dict[str, tuple] = {}
        server_handles: dict[str, tuple[asyncio.Event, asyncio.Task]] = {}
        all_owner_tasks: set[asyncio.Task] = set()
        tool_to_label: dict[str, str] = {}
        reconnect_lock = asyncio.Lock()

        def _invalidate_server_tools(label: str) -> None:
            for tname, lbl in list(tool_to_label.items()):
                if lbl == label and tname in registry:
                    entry = registry[tname]
                    if isinstance(entry, tuple) and len(entry) >= 2:
                        registry[tname] = (None, entry[1])

        async def _stop_server_handle(label: str) -> None:
            _invalidate_server_tools(label)
            handle = server_handles.get(label)
            if handle is None:
                return
            stop_ev, owner_task = handle
            stop_ev.set()
            try:
                await asyncio.shield(owner_task)
            except Exception:
                pass
            finally:
                if server_handles.get(label) is handle:
                    server_handles.pop(label, None)

        async def _close_all_server_handles() -> None:
            for lbl in reversed(list(server_handles)):
                handle = server_handles.pop(lbl, None)
                if handle is not None:
                    stop_ev, owner_task = handle
                    stop_ev.set()
                    try:
                        await owner_task
                    except Exception:
                        pass
            for orphan in list(all_owner_tasks):
                if not orphan.done():
                    try:
                        await orphan
                    except Exception:
                        pass

        stack.push_async_callback(_close_all_server_handles)
        stack.push_async_callback(aclose_http_clients)

        def local(cmd: str, cmd_args: list[str]):
            pass_env = {
                k: os.environ[k]
                for k in (
                    "DISPLAY",
                    "XAUTHORITY",
                    "PATH",
                    "SSL_CERT_FILE",
                    "NODE_EXTRA_CA_CERTS",
                )
                if k in os.environ
            }
            stdio_fn = _get_client_override(
                "stdio_client", stdio_client, _ORIG_STDIO_CLIENT
            )
            return stdio_fn(
                StdioServerParameters(command=cmd, args=cmd_args, env=pass_env)
            )

        async def _start_server_stack(
            label: str, transport_factory, allowed: str
        ) -> list[str]:
            await _stop_server_handle(label)
            loop = asyncio.get_running_loop()
            ready_fut: asyncio.Future[list[str]] = loop.create_future()
            ready_fut.add_done_callback(
                lambda f: None if f.cancelled() else f.exception()
            )
            stop_ev = asyncio.Event()

            async def _owner() -> None:
                srv_stack = AsyncExitStack()
                try:
                    names = await add_mcp_server(
                        srv_stack,
                        registry,
                        label,
                        transport_factory,
                        allowed,
                        is_rpc=is_rpc,
                        timeout=MCP_STARTUP_TIMEOUT,
                    )
                except BaseException as exc:
                    try:
                        await srv_stack.aclose()
                    except Exception:
                        pass
                    if not ready_fut.done():
                        ready_fut.set_exception(exc)
                    return

                for tname in names:
                    tool_to_label[tname] = label
                if not ready_fut.done():
                    ready_fut.set_result(names)
                try:
                    await stop_ev.wait()
                finally:
                    await srv_stack.aclose()

            owner_task = asyncio.create_task(_owner())
            all_owner_tasks.add(owner_task)
            owner_task.add_done_callback(all_owner_tasks.discard)
            server_handles[label] = (stop_ev, owner_task)
            try:
                return await asyncio.shield(ready_fut)
            except BaseException:
                stop_ev.set()
                if server_handles.get(label) == (stop_ev, owner_task):
                    server_handles.pop(label, None)
                try:
                    await asyncio.shield(owner_task)
                except BaseException:
                    pass
                raise

        async def register_server(label: str, transport_factory, allowed: str) -> None:
            server_specs[label] = (transport_factory, allowed)
            await _start_server_stack(label, transport_factory, allowed)

        async def reconnect_for_tool(tool_name: str) -> None:
            label = tool_to_label.get(tool_name)
            if not label or label not in server_specs:
                return
            transport_factory, allowed = server_specs[label]
            async with reconnect_lock:
                await _start_server_stack(label, transport_factory, allowed)

        try:
            await register_server(
                "Shell",
                lambda: local(
                    "socat", ["STDIO", "UNIX-CONNECT:/ipc/mcp,retry=20,interval=0.25"]
                ),
                "bash",
            )
            pw_args = build_playwright_args(cur, caido_url=caido_url)
            if getattr(cur, "caido", False):
                caido_env = {"CAIDO_URL": caido_url, "HOME": auth_home}
                for env_k in ("PATH", "SSL_CERT_FILE"):
                    if env_k in os.environ:
                        caido_env[env_k] = os.environ[env_k]
                stdio_fn = get_client_override(
                    "stdio_client", stdio_client, _ORIG_STDIO_CLIENT
                )
                await register_server(
                    "Caido",
                    lambda: stdio_fn(
                        StdioServerParameters(
                            command=str(CAIDO_MCP_SERVER_PATH.resolve()),
                            args=["serve"],
                            env=caido_env,
                        )
                    ),
                    "caido_list_requests caido_get_request caido_list_replay_sessions caido_get_replay_entry caido_send_request",
                )
            await register_server(
                "Playwright",
                lambda: local("node", pw_args),
                "browser_navigate browser_snapshot browser_click browser_type browser_evaluate browser_tabs",
            )
        except Exception as exc:
            err_msg = redact_secret(
                f"Ошибка запуска MCP: {exc or type(exc).__name__}",
                llm_cfg.get("api_key", ""),
            )
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                return 1
            raise

        async def call_detailed(n: str, d: dict) -> tuple[str, bool]:
            if n in ASSESSMENT_TOOL_DEFINITIONS and assessment_runtime is not None:
                return await call_assessment_tool(
                    n,
                    d,
                    assessment_runtime,
                    dispatcher=get_assessment_dispatcher(),
                )
            return await call_mcp_tool(
                registry,
                n,
                d,
                check_or_test=bool(getattr(cur, "check", False) or getattr(cur, "test", False)),
                timeout=TOOL_CALL_TIMEOUT,
                reconnect_cb=reconnect_for_tool,
            )

        async def call(n: str, d: dict) -> str:
            text, _ = await call_detailed(n, d)
            return text

        def chat(h, names, on_delta=None, **kwargs):
            tool_defs = [registry[n][1] for n in names]
            return _invoke_post_chat(
                h,
                tool_defs,
                on_delta=on_delta,
                llm_cfg=llm_cfg,
                cancel_event=kwargs.get("cancel_event"),
                on_retry=kwargs.get("on_retry"),
            )

        async def achat(h, names, on_delta=None, **kwargs):
            tool_defs = [registry[n][1] for n in names]
            return await _invoke_apost_chat(
                h,
                tool_defs,
                on_delta=on_delta,
                llm_cfg=llm_cfg,
                cancel_event=kwargs.get("cancel_event"),
                on_retry=kwargs.get("on_retry"),
            )

        if getattr(cur, "check", False):
            if getattr(cur, "caido", False):
                await call(
                    "caido_list_requests",
                    {"limit": 1, "httpql": 'req.host.eq:"mcp-check.invalid"'},
                )
                display("Caido: запрос истории с фильтром выполнен.")
            result = await call(
                "bash",
                {
                    "command": "pwd; which curl jq nmap ffuf nuclei sqlmap httpx subfinder waybackurls"
                },
            )
            display(result)
            if not result.startswith("exit=0"):
                raise RuntimeError("Shell check failed")
            display(await call("browser_navigate", {"url": "about:blank"}))
            return 0

        if getattr(cur, "test", False):
            display(
                await call(
                    "bash",
                    {
                        "command": "id -u; which curl jq nmap ffuf nuclei sqlmap httpx subfinder waybackurls"
                    },
                )
            )
            display(await call("browser_navigate", {"url": "about:blank"}))
            h = [
                dict(
                    role="user",
                    content="Use bash with exactly the command pwd. Report the returned directory.",
                )
            ]
            m = await achat(h, registry)
            display(m)
            tcs = m.get("tool_calls") or []
            if not isinstance(tcs, list) or not tcs or not isinstance(tcs[0], dict):
                raise ValueError("Unexpected test call: missing tool_calls")
            tc = tcs[0]
            call_id = tc.get("id") or "call_0_0"
            tc["id"] = call_id
            tc.setdefault("type", "function")
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            if fn.get("name") != "bash" or fn.get("arguments") != {"command": "pwd"}:
                raise ValueError("Unexpected test call")
            out = await call("bash", {"command": "pwd"})
            h.extend(
                [
                    m,
                    dict(
                        role="tool",
                        tool_name="bash",
                        tool_call_id=call_id,
                        content=out,
                    ),
                ]
            )
            follow = await achat(h, registry)
            display(follow.get("content") or "")
            return 0

        bypass_state = runtime_cfg.bypass_state
        run_rpc_fn = _get_client_override("_run_rpc", _run_rpc, _ORIG_RUN_RPC)
        run_cli_fn = _get_client_override("_run_cli", _run_cli, _ORIG_RUN_CLI)
        if is_rpc:
            rpc_chat = achat if run_rpc_fn is _ORIG_RUN_RPC else chat
            await run_rpc_fn(
                cur,
                registry,
                rpc_chat,
                call_detailed,
                bypass_state=bypass_state,
                history_limit=llm_cfg["history_limit"],
                llm_config=llm_cfg,
                max_steps=llm_cfg["max_steps"],
            )
        else:
            cli_chat = achat if run_cli_fn is _ORIG_RUN_CLI else chat
            cli_kwargs: dict = {
                "bypass_state": bypass_state,
                "history_limit": llm_cfg["history_limit"],
                "max_steps": llm_cfg["max_steps"],
            }
            if run_cli_fn is _ORIG_RUN_CLI:
                cli_kwargs["llm_config"] = llm_cfg
            await run_cli_fn(
                cur,
                registry,
                cli_chat,
                call_detailed,
                **cli_kwargs,
            )
        return 0


def cli_main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, handle --caido-login / token checks, and run async main."""
    parser = build_parser()
    parsed = parser.parse_args(argv)
    set_client_parsed_args(parsed)

    caido_url = RuntimeConfig.resolve_caido_url(_INITIAL_CAIDO_URL)
    auth_home = RuntimeConfig.resolve_auth_home(_INITIAL_AUTH_HOME)
    is_rpc = bool(getattr(parsed, "rpc", False))

    if getattr(parsed, "caido_login", False):
        from pathlib import Path

        if not validate_base_url(caido_url):
            err_msg = "Некорректный CAIDO_URL (ожидается http:// или https:// без userinfo)."
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                print(err_msg, file=sys.stderr)
                return 2
            parser.error(err_msg)

        caido_path = CAIDO_MCP_SERVER_PATH.resolve()
        if not caido_path.is_file() or not os.access(caido_path, os.X_OK):
            err_msg = f"Исполняемый файл caido-mcp-server не найден: {caido_path}"
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                print(err_msg, file=sys.stderr)
                return 2
            parser.error(err_msg)

        Path(auth_home).mkdir(mode=0o700, parents=True, exist_ok=True)
        login_env = {
            k: os.environ[k]
            for k in _CAIDO_LOGIN_SAFE_ENV_KEYS
            if k in os.environ
        }
        login_env["HOME"] = str(auth_home)
        login_env["CAIDO_URL"] = caido_url
        os.execle(
            str(caido_path),
            "caido-mcp-server",
            "login",
            "-u",
            caido_url,
            login_env,
        )

    if getattr(parsed, "caido", False):
        ok, err_msg = validate_caido_token_file(auth_home)
        if not ok:
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                print(err_msg, file=sys.stderr)
                return 2
            parser.error(err_msg)

    try:
        return int(asyncio.run(main(parsed)) or 0)
    finally:
        close_http_clients()


__all__ = ["cli_main", "main"]
