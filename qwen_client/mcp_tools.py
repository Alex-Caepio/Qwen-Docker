"""MCP server startup, Playwright argument construction, and tool invocation helpers."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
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
_SNAPSHOT_KEEP_SIGNAL_RE = re.compile(
    r"(?:\[ref=|\b(?:heading|button|link|textbox|input|combobox|checkbox|radio|menuitem|tab|dialog|alert|status|form|select)\b|/^|/url:|page url:|page title:|###|error|exception)",
    re.IGNORECASE,
)
_SNAPSHOT_STATIC_NODE_RE = re.compile(
    r"^(\s*)-\s+(generic|text|listitem|row|cell|group|paragraph|img|none)(?=[\s:\[])",
    re.IGNORECASE,
)


def _compact_snapshot_lines(text: str, *, max_chars: int) -> str:
    """Collapse repetitive static/boilerplate Playwright ARIA snapshot rows while keeping controls and refs."""
    lines = text.splitlines()
    out: list[str] = []
    run_key: tuple[int, str] | None = None
    run_kept = 0
    omitted = 0

    def _flush_omitted() -> None:
        nonlocal omitted
        if omitted > 0:
            out.append(f"  ... [omitted {omitted} similar snapshot lines]")
            omitted = 0

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        is_signal = bool(_SNAPSHOT_KEEP_SIGNAL_RE.search(stripped))
        m_node = _SNAPSHOT_STATIC_NODE_RE.match(line)
        # Treat plain repetitive static rows / repeated sibling nodes beyond 4 as collapsible.
        if m_node and (not is_signal or m_node.group(2).lower() in ("listitem", "row", "cell", "generic")):
            key = (len(m_node.group(1)), m_node.group(2).lower())
            max_repeat = 6 if is_signal else 3
            if key == run_key:
                run_kept += 1
                if run_kept > max_repeat:
                    omitted += 1
                    continue
            else:
                _flush_omitted()
                run_key = key
                run_kept = 1
        else:
            _flush_omitted()
            run_key = None
            run_kept = 0
        out.append(line)
    _flush_omitted()
    compacted = "\n".join(out)
    return compacted if len(compacted) < len(text) else text


def _head_tail_truncate_chars(text: str, *, max_chars: int) -> str:
    """Truncate text preserving 60% head and 40% tail on clean line boundaries within max_chars."""
    total = len(text)
    if total <= max_chars:
        return text
    if max_chars <= 0:
        return ""
    sample_marker = f"\n[truncated: shown {max_chars}/{total} chars, limit {max_chars}]\n"
    if max_chars <= len(sample_marker) + 16:
        short_marker = "...[truncated]"
        if max_chars <= len(short_marker):
            return text[:max_chars]
        return text[: max_chars - len(short_marker)] + short_marker

    avail = max_chars - len(sample_marker)
    head_budget = int(avail * 0.6)
    tail_budget = avail - head_budget
    head = text[:head_budget]
    tail = text[-tail_budget:] if tail_budget > 0 else ""

    if head_budget >= 40:
        last_nl = head.rfind("\n")
        if last_nl >= head_budget // 2:
            head = head[:last_nl]
    if tail_budget >= 40:
        first_nl = tail.find("\n")
        if 0 <= first_nl <= tail_budget // 2:
            tail = tail[first_nl + 1 :]

    marker = f"\n[truncated: shown {len(head) + len(tail)}/{total} chars, limit {max_chars}]\n"
    combined = f"{head}{marker}{tail}"
    if len(combined) <= max_chars:
        return combined
    overflow = len(combined) - max_chars
    if len(tail) > overflow:
        tail = tail[overflow:]
    else:
        head = head[: max(0, len(head) - (overflow - len(tail)))]
        tail = ""
    marker = f"\n[truncated: shown {len(head) + len(tail)}/{total} chars, limit {max_chars}]\n"
    return f"{head}{marker}{tail}"[:max_chars]


def smart_truncate_tool_output(
    output: str,
    *,
    max_chars: int,
    tool_name: str = "",
) -> tuple[str, bool]:
    """Bound tool output using structure-aware Playwright snapshot compaction and 60/40 head+tail truncation."""
    if not output or max_chars <= 0 or len(output) <= max_chars:
        return output, False
    candidate = output
    looks_like_snapshot = (
        tool_name == "browser_snapshot"
        or (
            "- Page URL:" in candidate[:1200]
            and ("[ref=" in candidate[:2500] or "- generic" in candidate[:2500])
        )
    )
    if looks_like_snapshot:
        candidate = _compact_snapshot_lines(candidate, max_chars=max_chars)
        if len(candidate) <= max_chars:
            note = f"\n[compacted: {len(output)} -> {len(candidate)} chars]"
            if len(candidate) + len(note) <= max_chars:
                return candidate + note, True
            return _head_tail_truncate_chars(candidate, max_chars=max_chars), True
    return _head_tail_truncate_chars(candidate, max_chars=max_chars), True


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


def cleanup_profile_locks(profile_dir: Path, *, create: bool = False) -> Path:
    """Optionally create profile_dir (0700) and remove stale Chromium Singleton* lock files."""
    if create:
        profile_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(profile_dir, 0o700)
        except OSError:
            pass
    elif not profile_dir.is_dir():
        return profile_dir
    for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        try:
            (profile_dir / lock_name).unlink(missing_ok=True)
        except OSError:
            pass
    return profile_dir


def prepare_ephemeral_profile(profile_dir: Path = _EPHEMERAL_PROFILE_DIR) -> Path:
    """Ensure ephemeral Chromium profile dir exists with 0700 and clear stale lock files."""
    return cleanup_profile_locks(profile_dir, create=True)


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
    sec_mode = (os.getenv("QWEN_SECURITY") or "").strip().lower()
    sandbox_flag = "--no-sandbox" if sec_mode == "seccomp" else "--sandbox"
    pw_args = [
        str(PLAYWRIGHT_CLI_PATH.resolve()),
        "--executable-path",
        "/usr/bin/chromium",
        sandbox_flag,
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
        pw_args += [
            "--proxy-server",
            f"http://127.0.0.1:{int(proxy_port)}",
            "--proxy-bypass",
            "<-loopback>",
        ]
    if config_path is not None:
        pw_args += ["--config", str(config_path)]

    return pw_args


def format_mcp_result(
    result, *, max_chars: int | None = None, tool_name: str = ""
) -> tuple[str, bool]:
    """Extract text/non-text MCP tool result content with isError and structure-aware truncation."""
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

    output, _ = smart_truncate_tool_output(
        output, max_chars=resolved_max_chars, tool_name=tool_name
    )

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


_BROWSER_RECONNECT_NOTE = (
    " (Playwright перезапущен; предыдущие вкладки, cookies и состояние DOM сброшены)"
)
_BROWSER_RESET_NOTICE = (
    "\n\n[Внимание: сессия Playwright была перезапущена; "
    "предыдущие вкладки, cookies и состояние DOM сброшены.]"
)


def _append_bounded_suffix(text: str, suffix: str, *, tool_name: str = "") -> str:
    """Append suffix while staying within the live resolved tool output character limit."""
    max_chars = _config.resolve_tool_output_max_chars()
    if len(text) + len(suffix) <= max_chars:
        return text + suffix
    keep = max(0, max_chars - len(suffix))
    prefix, _ = smart_truncate_tool_output(text, max_chars=keep, tool_name=tool_name)
    return prefix + suffix


async def _recover_failed_tool_session(
    registry: dict, name: str, reconnect_cb
) -> str:
    """Invalidate dead session entry for name and attempt reconnect, returning status note."""
    cur_entry = registry.get(name)
    if isinstance(cur_entry, tuple) and len(cur_entry) >= 2:
        registry[name] = (None, cur_entry[1])
    if reconnect_cb is None:
        return ""
    try:
        await reconnect_cb(name)
    except Exception as rec_exc:
        return f" (переподключение не удалось: {rec_exc})"
    rebound = registry.get(name)
    if name.startswith("browser_") and isinstance(rebound, tuple) and rebound[0] is not None:
        return _BROWSER_RECONNECT_NOTE
    return ""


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
    started_disconnected = session is None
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
        reconnect_note = await _recover_failed_tool_session(
            registry, name, reconnect_cb
        )
        return (
            f"Ошибка: превышен таймаут выполнения инструмента {name} ({int(resolved_timeout)}s){reconnect_note}",
            True,
        )
    except Exception as exc:
        if check_or_test:
            raise
        reconnect_note = await _recover_failed_tool_session(
            registry, name, reconnect_cb
        )
        return f"Ошибка выполнения инструмента {name}: {exc}{reconnect_note}", True

    output, is_error = format_mcp_result(result, tool_name=name)
    if is_error and check_or_test:
        raise RuntimeError(output[:2000])
    if started_disconnected and name.startswith("browser_") and not check_or_test:
        output = _append_bounded_suffix(
            output, _BROWSER_RESET_NOTICE, tool_name=name
        )
    return output, is_error


def _parse_tab_entries(raw: str) -> list[tuple[int, bool]]:
    """Parse tab index and '(current)' marker from Playwright browser_tabs output."""
    entries: list[tuple[int, bool]] = []
    for line in (raw or "").splitlines():
        m = re.match(r"^\s*(?:-\s*)?(\d+)\s*:\s*(.*)$", line)
        if not m:
            continue
        idx = int(m.group(1))
        rest = m.group(2) or ""
        entries.append((idx, "(current)" in rest.lower()))
    return entries


async def sync_tabs_after_takeover(
    registry: dict,
    *,
    timeout: float | None = None,
    reconnect_cb=None,
) -> str | None:
    """List open browser tabs after manual user takeover and re-select if active tab drifted."""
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
    if not cleaned:
        return None
    entries = _parse_tab_entries(cleaned)
    if entries and not any(is_cur for _, is_cur in entries):
        fallback_idx = entries[-1][0]
        sel_out, sel_err = await call_mcp_tool(
            registry,
            "browser_tabs",
            {"action": "select", "index": fallback_idx},
            timeout=timeout,
            reconnect_cb=reconnect_cb,
        )
        if not sel_err:
            sel_cleaned = (sel_out or "").strip()
            if sel_cleaned and _parse_tab_entries(sel_cleaned):
                return sel_cleaned
            rel_out, rel_err = await call_mcp_tool(
                registry,
                "browser_tabs",
                {"action": "list"},
                timeout=timeout,
                reconnect_cb=reconnect_cb,
            )
            if not rel_err and (rel_out or "").strip():
                return rel_out.strip()
    return cleaned


__all__ = [
    "add_mcp_server",
    "build_playwright_args",
    "call_mcp_tool",
    "cleanup_profile_locks",
    "format_mcp_result",
    "normalize_schema",
    "prepare_ephemeral_profile",
    "smart_truncate_tool_output",
    "sync_tabs_after_takeover",
    "write_playwright_config",
]
