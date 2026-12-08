"""MCP server startup, Playwright argument construction, and tool invocation helpers."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from mcp import ClientSession

from qwen_client import config as _config
from qwen_client.config import (
    MCP_STARTUP_TIMEOUT,
    PLAYWRIGHT_CLI_PATH,
    PROFILES_DIR,
    TOOL_CALL_TIMEOUT,
    TOOL_OUTPUT_MAX_CHARS,
    _emit,
    get_client_override,
    show,
)

_INITIAL_TOOL_CALL_TIMEOUT = TOOL_CALL_TIMEOUT
_INITIAL_TOOL_OUTPUT_MAX_CHARS = TOOL_OUTPUT_MAX_CHARS


def normalize_schema(schema) -> dict:
    """Return a shallow-copied object schema with a dict 'properties' field."""
    params = dict(schema) if isinstance(schema, dict) else {}
    if not params.get("type"):
        params["type"] = "object"
    if not isinstance(params.get("properties"), dict):
        params["properties"] = {}
    return params


_EPHEMERAL_PROFILE_DIR = Path("/tmp/pw-profile")


def write_playwright_config(path: Path) -> Path:
    """Write @playwright/mcp JSON config maximizing Chromium window on Xvfb."""
    payload = {
        "browser": {
            "launchOptions": {
                "args": ["--start-maximized", "--window-position=0,0"],
            }
        }
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
    except BaseException:
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def prepare_ephemeral_profile(profile_dir: Path = _EPHEMERAL_PROFILE_DIR) -> Path:
    """Ensure ephemeral Chromium profile dir exists with 0700 and clear stale lock files."""
    profile_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(profile_dir, 0o700)
    except OSError:
        pass
    for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        try:
            (profile_dir / lock_name).unlink(missing_ok=True)
        except OSError:
            pass
    return profile_dir


def build_playwright_args(
    cur,
    *,
    proxy_port: int | None = None,
    config_path: str | Path | None = None,
    virtual_display: bool | None = None,
) -> list[str]:
    """Build @playwright/mcp CLI args for virtual display, --login, or --isolated mode."""
    is_virtual_display = (
        bool(virtual_display)
        if virtual_display is not None
        else bool((os.getenv("QWEN_VNC_SOCKET") or "").strip())
    )
    pw_args = [
        str(PLAYWRIGHT_CLI_PATH.resolve()),
        "--executable-path",
        "/usr/bin/chromium",
        "--sandbox",
    ]
    use_login = bool(getattr(cur, "login", False))
    if use_login:
        pw_args += [
            "--user-data-dir",
            str((PROFILES_DIR / "logged-in").resolve()),
        ]
    elif is_virtual_display:
        pw_args += [
            "--user-data-dir",
            str(_EPHEMERAL_PROFILE_DIR),
        ]
    else:
        pw_args += ["--isolated"]

    if not is_virtual_display and (not use_login or not (os.getenv("DISPLAY") or "").strip()):
        pw_args += ["--headless"]

    if proxy_port is not None:
        pw_args += ["--proxy-server", f"http://127.0.0.1:{int(proxy_port)}"]
    if config_path is not None:
        pw_args += ["--config", str(config_path)]

    return pw_args


def format_mcp_result(
    result, *, max_chars: int | None = None
) -> tuple[str, bool]:
    """Extract text/non-text MCP tool result content with isError and truncation marker."""
    resolved_max_chars = _config.resolve_tool_output_max_chars(
        max_chars,
        local_value=TOOL_OUTPUT_MAX_CHARS,
        local_initial=_INITIAL_TOOL_OUTPUT_MAX_CHARS,
    )
    is_error = bool(getattr(result, "isError", False))
    items = getattr(result, "content", None) or []
    parts: list[str] = []
    for item in items:
        text_attr = getattr(item, "text", None)
        if isinstance(text_attr, str):
            parts.append(text_attr)
        elif isinstance(item, dict):
            if isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                parts.append(json.dumps(item, ensure_ascii=False))
        elif hasattr(item, "mimeType") or hasattr(item, "data"):
            mime = getattr(item, "mimeType", None) or "application/octet-stream"
            kind = getattr(item, "type", "media")
            parts.append(f"[{kind}: {mime}]")
        elif hasattr(item, "resource"):
            res = getattr(item, "resource", None)
            res_text = getattr(res, "text", None)
            if isinstance(res_text, str):
                parts.append(res_text)
            else:
                uri = getattr(res, "uri", "")
                parts.append(f"[resource: {uri}]")
        else:
            parts.append(str(item))

    output = "\n".join(p for p in parts if p != "")
    if is_error:
        if not output:
            output = "[MCP error] Инструмент вернул ошибку без текста."
        elif not output.startswith(("[MCP error]", "Ошибка")):
            output = f"[MCP error] {output}"

    if len(output) > resolved_max_chars:
        marker = f"\n[truncated: total {len(output)} chars, limit {resolved_max_chars}]"
        keep = max(0, resolved_max_chars - len(marker))
        output = output[:keep] + marker

    return output, is_error


_ORIG_CLIENT_SESSION = ClientSession


async def add_mcp_server(
    stack,
    registry: dict,
    label: str,
    transport_or_factory,
    allowed: str,
    *,
    is_rpc: bool = False,
    timeout: float = MCP_STARTUP_TIMEOUT,
) -> list[str]:
    """Start and initialize an MCP server under startup timeout, registering allowed tools."""
    transport = (
        transport_or_factory
        if hasattr(transport_or_factory, "__aenter__")
        else transport_or_factory()
    )
    streams = await asyncio.wait_for(
        stack.enter_async_context(transport), timeout=timeout
    )
    session_cls = get_client_override("ClientSession", ClientSession, _ORIG_CLIENT_SESSION)
    session = await asyncio.wait_for(
        stack.enter_async_context(session_cls(*streams)), timeout=timeout
    )
    await asyncio.wait_for(session.initialize(), timeout=timeout)
    listed = await asyncio.wait_for(session.list_tools(), timeout=timeout)

    allowed_set = set(allowed.split())
    names: list[str] = []
    for tool in listed.tools:
        if tool.name in allowed_set:
            names.append(tool.name)
            registry[tool.name] = (
                session,
                dict(
                    type="function",
                    function=dict(
                        name=tool.name,
                        description=tool.description or "",
                        parameters=normalize_schema(tool.inputSchema),
                    ),
                ),
            )

    if not names:
        raise RuntimeError(f"{label}: не найдено разрешённых инструментов")
    if is_rpc:
        _emit({"event": "mcp_ready", "label": label, "tools": names})
    else:
        show(label + " " + ", ".join(names))
    return names


async def call_mcp_tool(
    registry: dict,
    name: str,
    args: dict,
    *,
    check_or_test: bool = False,
    timeout: float | None = None,
    reconnect_cb=None,
) -> tuple[str, bool]:
    """Invoke an MCP tool with timeout, isError surfacing, and optional session recovery."""
    resolved_timeout = _config.resolve_tool_call_timeout(
        timeout,
        local_value=TOOL_CALL_TIMEOUT,
        local_initial=_INITIAL_TOOL_CALL_TIMEOUT,
    )
    if name not in registry:
        return f"Ошибка: неизвестный инструмент {name!r}", True

    session = registry[name][0]
    if session is None:
        if check_or_test:
            raise RuntimeError(f"Инструмент {name!r} отключён")
        if reconnect_cb is None:
            return f"Ошибка: инструмент {name!r} временно недоступен (сессия закрыта)", True
        try:
            await reconnect_cb(name)
        except Exception as rec_exc:
            return (
                f"Ошибка: инструмент {name!r} недоступен (переподключение не удалось: {rec_exc})",
                True,
            )
        session = registry[name][0]
        if session is None:
            return f"Ошибка: инструмент {name!r} недоступен после переподключения", True

    try:
        result = await asyncio.wait_for(
            session.call_tool(name, args), timeout=resolved_timeout
        )
    except asyncio.TimeoutError:
        if check_or_test:
            raise
        reconnect_note = ""
        if reconnect_cb is not None:
            try:
                await reconnect_cb(name)
            except Exception as rec_exc:
                reconnect_note = f" (переподключение не удалось: {rec_exc})"
        return (
            f"Ошибка: превышен таймаут выполнения инструмента {name} ({int(resolved_timeout)}s){reconnect_note}",
            True,
        )
    except Exception as exc:
        if check_or_test:
            raise
        reconnect_note = ""
        if reconnect_cb is not None:
            try:
                await reconnect_cb(name)
            except Exception as rec_exc:
                reconnect_note = f" (переподключение не удалось: {rec_exc})"
        return f"Ошибка выполнения инструмента {name}: {exc}{reconnect_note}", True

    output, is_error = format_mcp_result(result)
    if is_error and check_or_test:
        raise RuntimeError(output[:2000])
    return output, is_error


async def sync_tabs_after_takeover(
    registry: dict,
    *,
    timeout: float | None = None,
    reconnect_cb=None,
) -> str | None:
    """List open browser tabs via Playwright MCP after manual user takeover ends."""
    entry = registry.get("browser_tabs")
    if not isinstance(entry, tuple) or not entry or entry[0] is None:
        return None
    out, is_error = await call_mcp_tool(
        registry,
        "browser_tabs",
        {"action": "list"},
        timeout=timeout,
        reconnect_cb=reconnect_cb,
    )
    if is_error:
        return None
    cleaned = (out or "").strip()
    return cleaned or None


__all__ = [
    "add_mcp_server",
    "build_playwright_args",
    "call_mcp_tool",
    "format_mcp_result",
    "normalize_schema",
    "prepare_ephemeral_profile",
    "sync_tabs_after_takeover",
    "write_playwright_config",
]
