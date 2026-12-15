"""Main async runtime and CLI entrypoint for Qwen MCP client."""

from __future__ import annotations

import asyncio
import contextlib
from contextlib import AsyncExitStack
import ctypes
import inspect
import os
from pathlib import Path
import sys
import tempfile
import threading
import httpx
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client

from qwen_common import provider_env_key_name, redact_secret
from qwen_client import config as _config
from qwen_client.config import (
    MCP_STARTUP_TIMEOUT,
    PROFILES_DIR,
    RuntimeConfig,
    TOOL_CALL_TIMEOUT,
    _emit,
    build_parser,
    get_client_override,
    set_client_parsed_args,
    show,
)
from qwen_client.browser_proxy import BrowserFilterProxy
from qwen_client.mcp_tools import (
    add_mcp_server,
    build_playwright_args,
    call_mcp_tool,
    cleanup_profile_locks,
    prepare_ephemeral_profile,
    smart_truncate_tool_output,
    sync_tabs_after_takeover,
    write_playwright_config,
)
from qwen_client.scope_policy import get_policy_scope_fn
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


_SENSITIVE_LLM_ENV_VARS = ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY")
_ORIG_POST_CHAT = _post_chat
_ORIG_POST_CHAT_OPENAI = _providers._post_chat_openai
_ORIG_APOST_CHAT = _providers._apost_chat
_ORIG_APOST_CHAT_OPENAI = _providers._apost_chat_openai
_ORIG_RUN_RPC = _run_rpc
_ORIG_RUN_CLI = _run_cli
_ORIG_STDIO_CLIENT = stdio_client
_INITIAL_TOOL_CALL_TIMEOUT = TOOL_CALL_TIMEOUT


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


def _accepts_kwarg(fn, kw_name: str) -> bool:
    """Return True if fn explicitly accepts kw_name or **kwargs."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    if kw_name in params:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _build_chat_kwargs(
    fn,
    *,
    llm_cfg: dict,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    on_reasoning_delta=None,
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
    if on_reasoning_delta is not None and (
        "on_reasoning_delta" in params or has_varkw
    ):
        kwargs["on_reasoning_delta"] = on_reasoning_delta
    return True, kwargs


def _resolve_sync_chat_override():
    client_fn = get_client_override("_post_chat", None, _ORIG_POST_CHAT)
    if client_fn is not None:
        return client_fn
    if _providers._post_chat is not _ORIG_POST_CHAT:
        return _providers._post_chat
    return _post_chat


def _has_provider_sync_override(provider: str = "aimlapi") -> bool:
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
    on_reasoning_delta=None,
):
    fn = _resolve_sync_chat_override()
    if fn is _ORIG_POST_CHAT:
        prov = str(llm_cfg.get("provider") or "aimlapi")
        ov = get_client_override("_post_chat_openai", None, _ORIG_POST_CHAT_OPENAI)
        if ov is not None:
            ov_kwargs: dict = {
                "provider": prov,
                "model_name": llm_cfg.get("model"),
                "base_url": llm_cfg.get("base_url"),
                "api_key": llm_cfg.get("api_key", ""),
                "max_tokens": llm_cfg.get("max_tokens"),
                "cancel_event": cancel_event,
                "on_retry": on_retry,
            }
            if on_reasoning_delta is not None and _accepts_kwarg(
                ov, "on_reasoning_delta"
            ):
                ov_kwargs["on_reasoning_delta"] = on_reasoning_delta
            return ov(h, tool_defs, on_delta=on_delta, **ov_kwargs)
    sig_ok, kwargs = _build_chat_kwargs(
        fn,
        llm_cfg=llm_cfg,
        cancel_event=cancel_event,
        on_retry=on_retry,
        on_reasoning_delta=on_reasoning_delta,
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
    on_reasoning_delta=None,
):
    fn = _resolve_sync_chat_override()
    prov = str(llm_cfg.get("provider") or "aimlapi")
    if (
        fn is _ORIG_POST_CHAT
        and not _has_provider_sync_override(prov)
        and httpx.Client is _providers._ORIG_HTTPX_CLIENT
        and httpx.stream is _providers._ORIG_HTTPX_STREAM
    ):
        apost_kwargs: dict = {
            "on_delta": on_delta,
            "config": llm_cfg,
            "cancel_event": cancel_event,
            "on_retry": on_retry,
        }
        if on_reasoning_delta is not None and _accepts_kwarg(
            _providers._apost_chat, "on_reasoning_delta"
        ):
            apost_kwargs["on_reasoning_delta"] = on_reasoning_delta
        return await _providers._apost_chat(h, tool_defs, **apost_kwargs)
    if inspect.iscoroutinefunction(fn):
        sig_ok, kwargs = _build_chat_kwargs(
            fn,
            llm_cfg=llm_cfg,
            cancel_event=cancel_event,
            on_retry=on_retry,
            on_reasoning_delta=on_reasoning_delta,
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
        on_reasoning_delta=on_reasoning_delta,
    )
    if inspect.isawaitable(res):
        return await res
    return res


async def main(args=None) -> int:
    """Run MCP client in --check, --test, --rpc, or interactive CLI mode."""
    cur = RuntimeConfig.resolve_args(args)
    is_rpc = bool(getattr(cur, "rpc", False))
    is_check = bool(getattr(cur, "check", False))
    try:
        runtime_cfg = RuntimeConfig.from_args(cur)
    except ValueError as exc:
        if is_rpc:
            _emit({"event": "error", "message": str(exc)})
        else:
            show(f"Ошибка конфигурации: {exc}")
        return 2

    llm_cfg = runtime_cfg.llm
    if (
        not is_rpc
        and not is_check
        and not str(llm_cfg.get("api_key") or "").strip()
    ):
        env_key = provider_env_key_name(llm_cfg.get("provider") or "aimlapi")
        show(
            f"Ошибка: не задан API-ключ {env_key} для провайдера "
            f"{llm_cfg.get('provider')}. Задайте {env_key} или используйте --rpc (Web UI)."
        )
        return 2

    _harden_process_secrets()
    assessment_runtime = load_assessment_runtime()
    if (
        (is_check or bool(getattr(cur, "test", False)))
        and assessment_runtime == ("rpc", 0)
        and get_assessment_dispatcher() is None
    ):
        assessment_runtime = None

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
        server_epochs: dict[str, int] = {}
        all_owner_tasks: set[asyncio.Task] = set()
        tool_to_label: dict[str, str] = {}
        reconnect_lock = asyncio.Lock()

        def _clear_takeover_tab_sync() -> None:
            disp = get_assessment_dispatcher()
            raw_t_state = (
                getattr(disp, "takeover_state", None)
                if disp is not None
                else None
            )
            if isinstance(raw_t_state, dict):
                raw_t_state["needs_tab_sync"] = False

        def _invalidate_server_tools(label: str) -> None:
            for tname, lbl in list(tool_to_label.items()):
                if lbl == label and tname in registry:
                    entry = registry[tname]
                    if isinstance(entry, tuple) and len(entry) >= 2:
                        registry[tname] = (None, entry[1])

        _MCP_SHUTDOWN_TIMEOUT = 10.0

        async def _await_owner_shutdown(
            stop_ev: asyncio.Event, owner_task: asyncio.Task
        ) -> None:
            stop_ev.set()
            try:
                await asyncio.wait_for(
                    asyncio.shield(owner_task), timeout=_MCP_SHUTDOWN_TIMEOUT
                )
            except asyncio.TimeoutError:
                owner_task.cancel()
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(asyncio.shield(owner_task), timeout=1.0)
            except Exception:
                pass

        async def _stop_server_handle(label: str) -> None:
            _invalidate_server_tools(label)
            handle = server_handles.get(label)
            if handle is None:
                return
            stop_ev, owner_task = handle
            try:
                await _await_owner_shutdown(stop_ev, owner_task)
            finally:
                if server_handles.get(label) is handle:
                    server_handles.pop(label, None)

        async def _close_all_server_handles() -> None:
            for lbl in reversed(list(server_handles)):
                handle = server_handles.pop(lbl, None)
                if handle is not None:
                    stop_ev, owner_task = handle
                    await _await_owner_shutdown(stop_ev, owner_task)
            for orphan in list(all_owner_tasks):
                if not orphan.done():
                    try:
                        await asyncio.wait_for(
                            asyncio.shield(orphan), timeout=_MCP_SHUTDOWN_TIMEOUT
                        )
                    except asyncio.TimeoutError:
                        orphan.cancel()
                        with contextlib.suppress(BaseException):
                            await asyncio.wait_for(asyncio.shield(orphan), timeout=1.0)
                    except Exception:
                        pass

        is_virtual_display = bool((os.getenv("QWEN_VNC_SOCKET") or "").strip())
        blocked_ports: list[int] = []
        for port_env in ("QWEN_LLM_UDS_PORT", "QWEN_UI_PORT"):
            raw_port = (os.getenv(port_env) or "").strip()
            if not raw_port:
                continue
            try:
                p_num = int(raw_port)
            except ValueError:
                continue
            if 1 <= p_num <= 65535:
                blocked_ports.append(p_num)
        browser_proxy = BrowserFilterProxy(
            blocked_loopback_ports=blocked_ports,
            scope_reader=lambda: get_policy_scope_fn()(),
        )
        await browser_proxy.start()
        # Push proxy/HTTP/config cleanups before server handle teardown so LIFO
        # closes MCP subprocesses (Chromium/Playwright) before shutting down the proxy.
        stack.push_async_callback(browser_proxy.aclose)

        pw_config_path: Path | None = None
        if is_virtual_display:
            pw_config_path = Path(tempfile.gettempdir()) / f"pw-mcp-config-{os.getpid()}.json"
            write_playwright_config(pw_config_path)

            def _remove_pw_config(cfg_path: Path = pw_config_path) -> None:
                try:
                    cfg_path.unlink(missing_ok=True)
                except OSError:
                    pass

            stack.callback(_remove_pw_config)

        stack.push_async_callback(aclose_http_clients)
        stack.push_async_callback(_close_all_server_handles)

        def local(cmd: str, cmd_args: list[str]):
            pass_env = {
                k: os.environ[k]
                for k in (
                    "DISPLAY",
                    "XAUTHORITY",
                    "HOME",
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
                started_names = await asyncio.shield(ready_fut)
                server_epochs[label] = server_epochs.get(label, 0) + 1
                return started_names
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
            observed_epoch = server_epochs.get(label, 0)
            transport_factory, allowed = server_specs[label]
            async with reconnect_lock:
                cur_entry = registry.get(tool_name)
                cur_session = (
                    cur_entry[0]
                    if isinstance(cur_entry, tuple) and len(cur_entry) >= 1
                    else None
                )
                if (
                    server_epochs.get(label, 0) != observed_epoch
                    and cur_session is not None
                ):
                    return
                await _start_server_stack(label, transport_factory, allowed)
                if label == "Playwright":
                    _clear_takeover_tab_sync()

        try:
            await register_server(
                "Shell",
                lambda: local(
                    "socat", ["STDIO", "UNIX-CONNECT:/ipc/mcp,retry=20,interval=0.25"]
                ),
                "bash",
            )
            pw_args = build_playwright_args(
                cur,
                proxy_port=browser_proxy.port,
                config_path=pw_config_path,
                virtual_display=is_virtual_display,
            )

            def _playwright_transport():
                if getattr(cur, "login", False):
                    cleanup_profile_locks(PROFILES_DIR / "logged-in", create=False)
                elif is_virtual_display:
                    prepare_ephemeral_profile()
                return local("node", pw_args)

            await register_server(
                "Playwright",
                _playwright_transport,
                "browser_navigate browser_snapshot browser_click browser_type browser_evaluate browser_tabs",
            )
            if (
                is_virtual_display
                and not is_check
                and not getattr(cur, "test", False)
            ):
                warmup_tool = (
                    "browser_tabs"
                    if "browser_tabs" in registry
                    else ("browser_navigate" if "browser_navigate" in registry else "")
                )
                if warmup_tool:
                    warmup_args = (
                        {"action": "list"}
                        if warmup_tool == "browser_tabs"
                        else {"url": "about:blank"}
                    )
                    try:
                        await call_mcp_tool(
                            registry,
                            warmup_tool,
                            warmup_args,
                            check_or_test=False,
                            timeout=min(
                                10.0,
                                _config.resolve_tool_call_timeout(
                                    local_value=TOOL_CALL_TIMEOUT,
                                    local_initial=_INITIAL_TOOL_CALL_TIMEOUT,
                                ),
                            ),
                            reconnect_cb=reconnect_for_tool,
                        )
                    except Exception:
                        pass
        except Exception as exc:
            err_msg = redact_secret(
                f"Ошибка запуска MCP: {exc or type(exc).__name__}",
                llm_cfg.get("api_key", ""),
            )
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                return 1
            raise

        def _append_bounded_note(out_text: str, note_text: str, *, tool_name: str) -> str:
            max_chars = _config.resolve_tool_output_max_chars()
            if len(out_text) + len(note_text) <= max_chars:
                return out_text + note_text
            keep = max(0, max_chars - len(note_text))
            prefix, _ = smart_truncate_tool_output(
                out_text, max_chars=keep, tool_name=tool_name
            )
            return prefix + note_text

        async def call_detailed(n: str, d: dict) -> tuple[str, bool]:
            if n in ASSESSMENT_TOOL_DEFINITIONS and assessment_runtime is not None:
                return await call_assessment_tool(
                    n,
                    d,
                    assessment_runtime,
                    dispatcher=get_assessment_dispatcher(),
                )
            resolved_timeout = _config.resolve_tool_call_timeout(
                local_value=TOOL_CALL_TIMEOUT,
                local_initial=_INITIAL_TOOL_CALL_TIMEOUT,
            )
            tabs_info: str | None = None
            synced_tabs_directly = False
            t_state: dict | None = None
            pw_epoch_before = (
                server_epochs.get("Playwright", 0) if n.startswith("browser_") else 0
            )
            if n.startswith("browser_"):
                disp = get_assessment_dispatcher()
                raw_t_state = (
                    getattr(disp, "takeover_state", None)
                    if disp is not None
                    else None
                )
                if isinstance(raw_t_state, dict):
                    t_state = raw_t_state
                if t_state is not None and t_state.get("needs_tab_sync"):
                    action = d.get("action") if isinstance(d, dict) else None
                    if n == "browser_tabs" and action == "list":
                        synced_tabs_directly = True
                    elif "browser_tabs" not in registry:
                        t_state["needs_tab_sync"] = False
                    else:
                        tabs_info = await sync_tabs_after_takeover(
                            registry,
                            timeout=min(10.0, resolved_timeout),
                            reconnect_cb=reconnect_for_tool,
                        )
                        if tabs_info is not None:
                            t_state["needs_tab_sync"] = False
            out, is_err = await call_mcp_tool(
                registry,
                n,
                d,
                check_or_test=bool(getattr(cur, "check", False) or getattr(cur, "test", False)),
                timeout=resolved_timeout,
                reconnect_cb=reconnect_for_tool,
            )
            if synced_tabs_directly and t_state is not None and not is_err:
                t_state["needs_tab_sync"] = False
            if (
                n.startswith("browser_")
                and server_epochs.get("Playwright", 0) > pw_epoch_before
                and "Playwright перезапущен" not in out
                and "сессия Playwright была перезапущена" not in out
            ):
                reset_note = (
                    "\n\n[Внимание: сессия Playwright была перезапущена; "
                    "предыдущие вкладки, cookies и состояние DOM сброшены.]"
                )
                out = _append_bounded_note(out, reset_note, tool_name=n)
            if tabs_info and n != "browser_tabs":
                sync_note = (
                    "\n\n[После ручного управления — актуальные вкладки браузера:\n"
                    f"{tabs_info}\n"
                    'При необходимости выберите вкладку через browser_tabs(action="select", index=...) '
                    "и обновите browser_snapshot.]"
                )
                out = _append_bounded_note(out, sync_note, tool_name=n)
            return out, is_err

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
                on_reasoning_delta=kwargs.get("on_reasoning_delta"),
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
                on_reasoning_delta=kwargs.get("on_reasoning_delta"),
            )

        if getattr(cur, "check", False):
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
        allow_model_probe = (
            _providers._apost_chat is _ORIG_APOST_CHAT
            and _providers._apost_chat_openai is _ORIG_APOST_CHAT_OPENAI
            and _get_client_override("_apost_chat", None, _ORIG_APOST_CHAT) is None
            and _get_client_override("_apost_chat_openai", None, _ORIG_APOST_CHAT_OPENAI)
            is None
            and _resolve_sync_chat_override() is _ORIG_POST_CHAT
            and not _has_provider_sync_override()
        )
        if is_rpc:
            rpc_chat = achat if run_rpc_fn is _ORIG_RUN_RPC else chat
            rpc_kwargs: dict = {
                "bypass_state": bypass_state,
                "history_limit": llm_cfg["history_limit"],
                "llm_config": llm_cfg,
                "max_steps": llm_cfg["max_steps"],
            }
            if run_rpc_fn is _ORIG_RUN_RPC:
                rpc_kwargs["probe_models"] = allow_model_probe
            await run_rpc_fn(
                cur,
                registry,
                rpc_chat,
                call_detailed,
                **rpc_kwargs,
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
                cli_kwargs["probe_models"] = allow_model_probe
            await run_cli_fn(
                cur,
                registry,
                cli_chat,
                call_detailed,
                **cli_kwargs,
            )
        return 0


def cli_main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run async main."""
    parser = build_parser()
    parsed = parser.parse_args(argv)
    set_client_parsed_args(parsed)

    try:
        return int(asyncio.run(main(parsed)) or 0)
    finally:
        close_http_clients()


__all__ = ["cli_main", "main"]
