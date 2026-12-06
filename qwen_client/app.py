"""Main async runtime and CLI entrypoint for Qwen MCP client."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import inspect
import os
import sys
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client

from qwen_common import normalize_caido_url
from qwen_client.config import (
    CAIDO_MCP_SERVER_PATH,
    MCP_STARTUP_TIMEOUT,
    TOOL_CALL_TIMEOUT,
    _emit,
    _resolve_bypass_state,
    _resolve_llm_config,
    build_parser,
    default_auth_home,
    default_caido_url,
    show,
    validate_caido_token_file,
)
from qwen_client.mcp_tools import (
    add_mcp_server,
    build_playwright_args,
    call_mcp_tool,
)
from qwen_client.providers import _post_chat, close_http_clients
from qwen_client.rpc import _run_cli, _run_rpc


_INITIAL_CAIDO_URL = default_caido_url()
_INITIAL_AUTH_HOME = default_auth_home()
_ORIG_POST_CHAT = _post_chat
_ORIG_RUN_RPC = _run_rpc
_ORIG_RUN_CLI = _run_cli
_ORIG_STDIO_CLIENT = stdio_client


def _get_client_override(name: str, default, orig=None):
    client_mod = sys.modules.get("client")
    if client_mod is not None and hasattr(client_mod, name):
        val = getattr(client_mod, name)
        if orig is None or val is not orig:
            return val
    return default


def _resolve_runtime_caido_url() -> str:
    raw = _get_client_override("url", _INITIAL_CAIDO_URL)
    if raw != _INITIAL_CAIDO_URL:
        return normalize_caido_url(raw)
    return normalize_caido_url()


def _resolve_runtime_auth_home() -> str:
    raw = _get_client_override("home", _INITIAL_AUTH_HOME)
    if raw != _INITIAL_AUTH_HOME:
        return str(raw)
    return default_auth_home()


def _invoke_post_chat(h, tool_defs, on_delta=None, *, llm_cfg: dict):
    fn = _get_client_override("_post_chat", _post_chat, _ORIG_POST_CHAT)
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(h, tool_defs, on_delta=on_delta)
    params = sig.parameters
    if "config" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return fn(h, tool_defs, on_delta=on_delta, config=llm_cfg)
    return fn(h, tool_defs, on_delta=on_delta)


async def main(args=None) -> int:
    """Run MCP client in --check, --test, --rpc, or interactive CLI mode."""
    cur = args
    if cur is None:
        client_mod = sys.modules.get("client")
        cur = getattr(client_mod, "a", None) if client_mod is not None else None
        if cur is None:
            cur = build_parser().parse_args()

    is_rpc = bool(getattr(cur, "rpc", False))
    try:
        llm_cfg = _resolve_llm_config(cur)
    except ValueError as exc:
        if is_rpc:
            _emit({"event": "error", "message": str(exc)})
        else:
            show(f"Ошибка конфигурации: {exc}")
        return 2

    caido_url = _resolve_runtime_caido_url()
    auth_home = _resolve_runtime_auth_home()

    def display(x) -> None:
        if not is_rpc:
            show(x)

    async with AsyncExitStack() as stack:
        registry: dict = {}
        server_specs: dict[str, tuple] = {}
        tool_to_label: dict[str, str] = {}
        reconnect_lock = asyncio.Lock()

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

        async def register_server(label: str, transport_factory, allowed: str) -> None:
            server_specs[label] = (transport_factory, allowed)
            names = await add_mcp_server(
                stack,
                registry,
                label,
                transport_factory,
                allowed,
                is_rpc=is_rpc,
                timeout=MCP_STARTUP_TIMEOUT,
            )
            for tname in names:
                tool_to_label[tname] = label

        async def reconnect_for_tool(tool_name: str) -> None:
            label = tool_to_label.get(tool_name)
            if not label or label not in server_specs:
                return
            transport_factory, allowed = server_specs[label]
            async with reconnect_lock:
                await add_mcp_server(
                    stack,
                    registry,
                    label,
                    transport_factory,
                    allowed,
                    is_rpc=is_rpc,
                    timeout=MCP_STARTUP_TIMEOUT,
                )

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
                stdio_fn = _get_client_override(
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
            err_msg = f"Ошибка запуска MCP: {exc or type(exc).__name__}"
            if is_rpc:
                _emit({"event": "error", "message": err_msg})
                return 1
            raise

        async def call_detailed(n: str, d: dict) -> tuple[str, bool]:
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

        def chat(h, names, on_delta=None, **_kwargs):
            tool_defs = [registry[n][1] for n in names]
            return _invoke_post_chat(h, tool_defs, on_delta=on_delta, llm_cfg=llm_cfg)

        if getattr(cur, "check", False):
            if getattr(cur, "caido", False):
                name = "caido_list_requests"
                result = await asyncio.wait_for(
                    registry[name][0].call_tool(
                        name, {"limit": 1, "httpql": 'req.host.eq:"mcp-check.invalid"'}
                    ),
                    timeout=TOOL_CALL_TIMEOUT,
                )
                if result.isError:
                    raise RuntimeError(str(result.content)[:1000])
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
            m = await asyncio.to_thread(chat, h, registry)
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
            follow = await asyncio.to_thread(chat, h, registry)
            display(follow.get("content") or "")
            return 0

        bypass_state = _resolve_bypass_state(cur)
        run_rpc_fn = _get_client_override("_run_rpc", _run_rpc, _ORIG_RUN_RPC)
        run_cli_fn = _get_client_override("_run_cli", _run_cli, _ORIG_RUN_CLI)
        if is_rpc:
            await run_rpc_fn(
                cur,
                registry,
                chat,
                call_detailed,
                bypass_state=bypass_state,
                history_limit=llm_cfg["history_limit"],
                llm_config=llm_cfg,
                max_steps=llm_cfg["max_steps"],
            )
        else:
            await run_cli_fn(
                cur,
                registry,
                chat,
                call_detailed,
                bypass_state=bypass_state,
                history_limit=llm_cfg["history_limit"],
                max_steps=llm_cfg["max_steps"],
            )
        return 0


def cli_main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, handle --caido-login / token checks, and run async main."""
    parser = build_parser()
    parsed = parser.parse_args(argv)
    client_mod = sys.modules.get("client")
    if client_mod is not None:
        client_mod.a = parsed

    caido_url = _resolve_runtime_caido_url()
    auth_home = _resolve_runtime_auth_home()

    if getattr(parsed, "caido_login", False):
        from pathlib import Path

        Path(auth_home).mkdir(mode=0o700, parents=True, exist_ok=True)
        os.environ["HOME"] = auth_home
        caido_bin = str(CAIDO_MCP_SERVER_PATH.resolve())
        os.execl(caido_bin, "caido-mcp-server", "login", "-u", caido_url)

    is_rpc = bool(getattr(parsed, "rpc", False))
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
