"""Async RPC stdin dispatcher, approval gating, conversation turns, and CLI/RPC loops."""

from __future__ import annotations

import asyncio
import inspect
import json
import queue
import sys
import threading
import uuid
import httpx

from qwen_common import DEFAULT_CLOUD_MAX_TOOL_STEPS, MAX_TOOL_STEPS, resolve_llm_config
from qwen_client.config import (
    HISTORY_LIMIT,
    _emit,
    _read_scope,
    _resolve_bypass_state,
    _resolve_llm_config,
    _sanitize_text,
    _write_stream_delta,
    _write_stream_end,
    format_system_prompt,
    show,
)
from qwen_client.history import (
    _compact_history_if_needed,
    _history_bytes,
    ensure_valid_history_tail,
)


_ORIG_READ_SCOPE = _read_scope


def _get_read_scope_fn():
    client_mod = sys.modules.get("client")
    if client_mod is not None:
        fn = getattr(client_mod, "_read_scope", None)
        if callable(fn) and fn is not _ORIG_READ_SCOPE:
            return fn
    return _read_scope


class _AsyncLineReader:
    """Read lines from a text stream on demand without blocking the event loop."""

    def __init__(self, stream) -> None:
        self._stream = stream
        self._loop = asyncio.get_running_loop()
        self._req: queue.Queue = queue.Queue()
        # Daemon thread avoids hanging asyncio.run shutdown if cancelled mid-read.
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def _worker(self) -> None:
        while True:
            fut = self._req.get()
            if fut is None:
                return
            try:
                line = self._stream.readline()
            except Exception as exc:
                self._dispatch(fut, exc, True)
            else:
                self._dispatch(fut, line, False)

    def _dispatch(self, fut, value, is_exc: bool) -> None:
        try:
            self._loop.call_soon_threadsafe(self._resolve, fut, value, is_exc)
        except RuntimeError:
            return

    @staticmethod
    def _resolve(fut, value, is_exc: bool) -> None:
        if not fut.done():
            if is_exc:
                fut.set_exception(value)
            else:
                fut.set_result(value)

    async def readline(self) -> str:
        """Await the next line ('' on EOF) from the underlying stream."""
        fut = self._loop.create_future()
        self._req.put(fut)
        return await fut

    def close(self) -> None:
        """Signal the reader worker to exit once idle."""
        self._req.put(None)


async def _read_rpc_command(reader):
    """Read the next non-blank JSON object command from stdin, or None on EOF."""
    while True:
        line = await reader.readline()
        if line == "":
            return None
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return {"_parse_error": str(exc)}
        if not isinstance(msg, dict):
            return {"_parse_error": "Expected JSON object"}
        return msg


def _apply_set_bypass(msg: dict, bypass_state: dict | None) -> bool:
    """Apply set_bypass RPC message to mutable state and emit bypass_changed."""
    enabled = bool(msg.get("enabled"))
    if bypass_state is not None:
        bypass_state["enabled"] = enabled
    _emit({"event": "bypass_changed", "enabled": enabled})
    return enabled


class _AsyncStdinDispatcher:
    """Background stdin reader dispatching RPC commands via asyncio.Queue."""

    def __init__(
        self,
        reader,
        bypass_state: dict,
        *,
        get_history_stats=None,
    ) -> None:
        self._reader = reader
        self._bypass_state = bypass_state
        self._get_history_stats = get_history_stats
        self.cmd_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.approval_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.bypass_event = asyncio.Event()
        self.quit_event = asyncio.Event()
        self.eof_event = asyncio.Event()
        self._active_turn_task: asyncio.Task | None = None
        self._active_cancel_event: threading.Event | None = None
        self._task: asyncio.Task | None = None

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._reader_loop())

    def set_active_turn(
        self,
        turn_task: asyncio.Task | None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self._active_turn_task = turn_task
        self._active_cancel_event = cancel_event

    async def _reader_loop(self) -> None:
        try:
            while True:
                msg = await _read_rpc_command(self._reader)
                if msg is None:
                    self.eof_event.set()
                    await self.cmd_queue.put(None)
                    await self.approval_queue.put(None)
                    return

                if "_parse_error" in msg:
                    hb, hl = (
                        self._get_history_stats()
                        if callable(self._get_history_stats)
                        else (0, HISTORY_LIMIT)
                    )
                    _emit(
                        {
                            "event": "error",
                            "message": msg["_parse_error"],
                            "history_bytes": hb,
                            "history_limit": hl,
                        }
                    )
                    continue

                cmd = msg.get("cmd")
                if cmd == "set_bypass":
                    _apply_set_bypass(msg, self._bypass_state)
                    self.bypass_event.set()
                    continue

                if cmd == "quit":
                    self.quit_event.set()
                    if self._active_cancel_event is not None:
                        self._active_cancel_event.set()
                    if (
                        self._active_turn_task is not None
                        and not self._active_turn_task.done()
                    ):
                        self._active_turn_task.cancel()
                    await self.approval_queue.put(None)
                    await self.cmd_queue.put(None)
                    return

                if cmd == "approval":
                    await self.approval_queue.put(msg)
                    continue

                await self.cmd_queue.put(msg)
        except asyncio.CancelledError:
            return

    async def next_command(self) -> dict | None:
        """Return next main command from queue, or None on quit/EOF."""
        if self.quit_event.is_set():
            return None
        return await self.cmd_queue.get()

    async def wait_for_approval_reply(self, call_id: str) -> bool | None:
        """Wait for matching approval command or immediate bypass/quit notification."""
        while True:
            if self.quit_event.is_set() or self.eof_event.is_set():
                return None
            if self._bypass_state.get("enabled"):
                return True
            self.bypass_event.clear()
            if self._bypass_state.get("enabled"):
                return True

            app_task = asyncio.create_task(self.approval_queue.get())
            bypass_task = asyncio.create_task(self.bypass_event.wait())
            quit_task = asyncio.create_task(self.quit_event.wait())
            try:
                done, pending = await asyncio.wait(
                    {app_task, bypass_task, quit_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for task in (app_task, bypass_task, quit_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(
                    app_task, bypass_task, quit_task, return_exceptions=True
                )

            if quit_task in done or self.quit_event.is_set():
                return None
            if bypass_task in done and self._bypass_state.get("enabled"):
                return True
            if app_task in done:
                msg = app_task.result()
                if msg is None:
                    return None
                if msg.get("cmd") == "approval" and msg.get("id") == call_id:
                    return bool(msg.get("allow"))

    async def close(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


async def _wait_for_approval(
    reader,
    history_bytes: int,
    call_id: str,
    name: str,
    args: dict,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
) -> bool | None:
    """Emit approval_request and wait for matching approval/set_bypass command."""
    _emit({"event": "status", "state": "waiting_approval"})
    _emit({"event": "approval_request", "id": call_id, "name": name, "arguments": args})

    if isinstance(reader, _AsyncStdinDispatcher) or hasattr(
        reader, "wait_for_approval_reply"
    ):
        return await reader.wait_for_approval_reply(call_id)

    while True:
        msg = await _read_rpc_command(reader)
        if msg is None:
            return None
        if "_parse_error" in msg:
            _emit(
                {
                    "event": "error",
                    "message": msg["_parse_error"],
                    "history_bytes": history_bytes,
                    "history_limit": history_limit,
                }
            )
            continue
        cmd = msg.get("cmd")
        if cmd == "quit":
            return None
        if cmd == "set_bypass":
            if _apply_set_bypass(msg, bypass_state):
                return True
            continue
        if cmd == "approval" and msg.get("id") == call_id:
            return bool(msg.get("allow"))


def _validate_tool_args(tool_name: str, raw_args) -> tuple[dict | None, str | None]:
    """Validate and normalize tool arguments, rejecting _raw/malformed JSON."""
    if raw_args is None:
        return {}, None
    if isinstance(raw_args, dict):
        if "_raw" in raw_args:
            snippet = _sanitize_text(str(raw_args.get("_raw") or ""))[:200]
            return None, (
                f"Ошибка: некорректные JSON-аргументы для инструмента {tool_name}: {snippet}"
            )
        return raw_args, None
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}, None
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return None, (
                f"Ошибка: некорректные JSON-аргументы для инструмента {tool_name}: "
                f"{_sanitize_text(raw_args)[:200]}"
            )
        if not isinstance(parsed, dict):
            return None, (
                f"Ошибка: аргументы инструмента {tool_name} должны быть JSON-объектом."
            )
        return parsed, None
    return None, f"Ошибка: некорректный тип аргументов для инструмента {tool_name}."


async def _invoke_call_fn(call_fn, name: str, args: dict) -> tuple[str, bool]:
    """Invoke call_fn supporting both str and (str, is_error) return values."""
    res = await call_fn(name, args)
    if isinstance(res, tuple) and len(res) == 2:
        return str(res[0]), bool(res[1])
    return str(res), False


async def _handle_tool_call(
    c,
    step: int,
    idx: int,
    registry: dict,
    call_fn,
    *,
    is_rpc: bool,
    reader,
    history_bytes: int,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
):
    """Approve and execute a single tool call, returning (tool_message, should_quit)."""
    if bypass_state is None:
        bypass_state = {"enabled": True}
    if not isinstance(c, dict):
        c = {}
    fn = c.get("function") if isinstance(c.get("function"), dict) else {}
    n = str(fn.get("name") or "")
    raw_args = fn.get("arguments")
    call_id = c.get("id") or f"call_{step}_{idx}"
    c["id"] = call_id
    c.setdefault("type", "function")
    if not is_rpc:
        show(json.dumps(fn, ensure_ascii=False))

    approved = False
    auto_approved = False
    is_error = False

    if n not in registry:
        out = f"Ошибка: неизвестный инструмент {n!r}"
        is_error = True
    else:
        args, args_error = _validate_tool_args(n, raw_args)
        if args_error is not None:
            out = args_error
            is_error = True
        else:
            # Re-check bypass_state immediately before executing every tool call.
            if bypass_state.get("enabled"):
                allow = True
                auto_approved = True
                if is_rpc:
                    _emit(
                        {
                            "event": "tool_start",
                            "id": call_id,
                            "name": n,
                            "arguments": args,
                            "auto_approved": True,
                        }
                    )
                else:
                    show("[Bypass] Авто-разрешение: " + n)
            elif is_rpc:
                allow = await _wait_for_approval(
                    reader,
                    history_bytes,
                    call_id,
                    n,
                    args,
                    bypass_state=bypass_state,
                    history_limit=history_limit,
                )
                if allow is None:
                    return None, True
            else:
                try:
                    allow = input("Разрешить? [y/N] ").strip().lower() == "y"
                except (EOFError, KeyboardInterrupt):
                    return None, True

            if allow:
                approved = True
                if is_rpc:
                    _emit({"event": "status", "state": "running_tool"})
                try:
                    out, is_error = await _invoke_call_fn(call_fn, n, args)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    out = str(exc) or type(exc).__name__
                    is_error = True
            else:
                out = "Отказано"

    if is_rpc:
        _emit(
            {
                "event": "tool_result",
                "id": call_id,
                "name": n,
                "approved": approved,
                "auto_approved": auto_approved,
                "is_error": bool(is_error),
                "output": out,
            }
        )
    else:
        show(out)
    return dict(role="tool", tool_name=n, tool_call_id=call_id, content=out), False


def _call_chat_fn(chat_fn, h, registry, on_delta, *, cancel_event=None):
    """Invoke chat_fn forwarding on_delta / cancel_event only if accepted."""
    try:
        sig = inspect.signature(chat_fn)
    except (TypeError, ValueError):
        return chat_fn(h, registry, on_delta=on_delta)
    params = sig.parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

    kwargs = {}
    if "on_delta" in params or has_varkw:
        kwargs["on_delta"] = on_delta
    if cancel_event is not None and ("cancel_event" in params or has_varkw):
        kwargs["cancel_event"] = cancel_event

    if kwargs and ("on_delta" in kwargs):
        return chat_fn(h, registry, **kwargs)

    positional = [
        p
        for p in params.values()
        if p.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(positional) >= 3 or any(
        p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
    ):
        return chat_fn(h, registry, on_delta, **({k: v for k, v in kwargs.items() if k != "on_delta"}))
    return chat_fn(h, registry)


async def _run_turn(
    h,
    text: str,
    registry: dict,
    chat_fn,
    call_fn,
    *,
    is_rpc: bool = False,
    reader=None,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
    max_steps: int | None = None,
    cancel_event: threading.Event | None = None,
):
    """Run one conversation turn (up to max_steps iterations) for CLI or RPC."""
    if bypass_state is None:
        bypass_state = {"enabled": True}
    active_max_steps = MAX_TOOL_STEPS if max_steps is None else max_steps
    prev_len = len(h)

    scope_fn = _get_read_scope_fn()
    system_prompt = format_system_prompt(scope_fn())
    if not h:
        h = [dict(role="system", content=system_prompt)]
    elif isinstance(h[0], dict) and h[0].get("role") == "system":
        h[0]["content"] = system_prompt

    h.append(dict(role="user", content=text))

    last_step_had_tools = False
    completed_all_steps = True
    for step in range(active_max_steps):
        last_step_had_tools = False
        _compact_history_if_needed(h, history_limit, tools=registry)
        history_bytes = _history_bytes(h)
        if history_bytes > history_limit:
            if is_rpc:
                _emit(
                    {
                        "event": "history_limit",
                        "message": "Лимит истории. Начни заново через /new.",
                        "history_bytes": history_bytes,
                        "history_limit": history_limit,
                    }
                )
            else:
                show("Лимит истории. Начни заново через /new.")
            completed_all_steps = False
            break

        stream_id = f"step_{step}_{uuid.uuid4().hex[:8]}"
        streamed = [False]
        if is_rpc:
            _emit({"event": "status", "state": "thinking"})
            _emit({"event": "assistant_start", "id": stream_id})

            def on_delta(delta, sid=stream_id):
                if delta:
                    _emit({"event": "assistant_delta", "id": sid, "delta": delta})
        else:

            def on_delta(delta, state=streamed):
                if delta:
                    state[0] = True
                    _write_stream_delta(delta)

        try:
            m = await asyncio.to_thread(
                _call_chat_fn,
                chat_fn,
                h,
                registry,
                on_delta,
                cancel_event=cancel_event,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not is_rpc and not isinstance(exc, (httpx.HTTPError, ValueError)):
                if streamed[0]:
                    _write_stream_end()
                raise
            err_msg = str(exc) or type(exc).__name__
            if step == 0:
                h = h[:prev_len]
            else:
                ensure_valid_history_tail(
                    h, f"[Запрос прерван из-за ошибки: {err_msg}]"
                )
            if is_rpc:
                _emit(
                    {
                        "event": "error",
                        "id": stream_id,
                        "message": err_msg,
                        "history_bytes": _history_bytes(h),
                        "history_limit": history_limit,
                    }
                )
            else:
                if streamed[0]:
                    _write_stream_end()
                show(err_msg)
            completed_all_steps = False
            break

        h.append(m)
        content = m.get("content") or ""
        tool_calls = m.get("tool_calls") or []
        if is_rpc:
            _emit(
                {
                    "event": "assistant",
                    "id": stream_id,
                    "content": content,
                    "tool_calls": tool_calls,
                    "history_bytes": _history_bytes(h),
                    "history_limit": history_limit,
                }
            )
        else:
            if streamed[0]:
                _write_stream_end()
            elif content:
                show(content)

        if not tool_calls:
            completed_all_steps = False
            break

        for idx, c in enumerate(tool_calls):
            tool_msg, should_quit = await _handle_tool_call(
                c,
                step,
                idx,
                registry,
                call_fn,
                is_rpc=is_rpc,
                reader=reader,
                history_bytes=_history_bytes(h),
                bypass_state=bypass_state,
                history_limit=history_limit,
            )
            if should_quit:
                return h, True
            h.append(tool_msg)
        last_step_had_tools = True

    if completed_all_steps and active_max_steps > 0 and last_step_had_tools:
        notice = (
            f"Достигнут лимит шагов за один запрос ({active_max_steps}). "
            "Напишите «продолжай», чтобы продолжить работу."
        )
        ensure_valid_history_tail(h, notice)
        if is_rpc:
            notice_id = f"step_limit_{uuid.uuid4().hex[:8]}"
            _emit({"event": "assistant_start", "id": notice_id})
            _emit(
                {
                    "event": "assistant",
                    "id": notice_id,
                    "content": notice,
                    "tool_calls": [],
                    "history_bytes": _history_bytes(h),
                    "history_limit": history_limit,
                }
            )
        else:
            show(notice)

    if is_rpc:
        _emit({"event": "status", "state": "idle"})
    return h, False


async def _run_cli(
    cur,
    registry: dict,
    chat_fn,
    call_fn,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
    max_steps: int | None = None,
) -> None:
    """Run the interactive CLI chat loop."""
    bypass_state = _resolve_bypass_state(cur, bypass_state)
    active_max_steps = max_steps
    if active_max_steps is None:
        try:
            active_max_steps = _resolve_llm_config(cur)["max_steps"]
        except Exception:
            active_max_steps = MAX_TOOL_STEPS
    show(
        "/new очищает историю, /quit завершает чат. Сеть Bash "
        + ("включена" if getattr(cur, "network", False) else "выключена")
    )
    h: list = []
    while True:
        try:
            q = input("> ")
        except (EOFError, KeyboardInterrupt):
            return
        if q == "/quit":
            return
        if q == "/new":
            h = []
            continue
        h, _ = await _run_turn(
            h,
            q,
            registry,
            chat_fn,
            call_fn,
            is_rpc=False,
            bypass_state=bypass_state,
            history_limit=history_limit,
            max_steps=active_max_steps,
        )


async def _run_rpc(
    cur,
    registry: dict,
    chat_fn,
    call_fn,
    bypass_state: dict | None = None,
    history_limit: int | None = None,
    llm_config: dict | None = None,
    max_steps: int | None = None,
) -> None:
    """Run the JSON Lines RPC command loop with async stdin dispatching."""
    bypass_state = _resolve_bypass_state(cur, bypass_state)
    try:
        cfg = dict(llm_config) if llm_config is not None else _resolve_llm_config(cur)
    except ValueError as exc:
        _emit({"event": "error", "message": str(exc)})
        return

    active_history_limit = (
        cfg["history_limit"] if history_limit is None else history_limit
    )
    if max_steps is not None:
        active_max_steps = max_steps
    elif cfg.get("max_steps") is not None:
        active_max_steps = cfg["max_steps"]
    else:
        active_max_steps = (
            MAX_TOOL_STEPS
            if cfg.get("provider", "ollama") == "ollama"
            else DEFAULT_CLOUD_MAX_TOOL_STEPS
        )

    scope_fn = _get_read_scope_fn()
    _emit(
        {
            "event": "ready",
            "network": bool(getattr(cur, "network", False)),
            "caido": bool(getattr(cur, "caido", False)),
            "proxy": bool(getattr(cur, "proxy", False)),
            "login": bool(getattr(cur, "login", False)),
            "bypass_permissions": bool(bypass_state["enabled"]),
            "provider": cfg["provider"],
            "model": cfg["model"],
            "base_url": cfg["base_url"],
            "api_key_set": bool(cfg["api_key"]),
            "history_limit": active_history_limit,
            "max_steps": active_max_steps,
            "tools": list(registry.keys()),
            "scope": scope_fn(),
        }
    )

    h: list = []
    reader = _AsyncLineReader(sys.stdin)
    dispatcher = _AsyncStdinDispatcher(
        reader,
        bypass_state,
        get_history_stats=lambda: (_history_bytes(h), active_history_limit),
    )
    dispatcher.start()
    try:
        while True:
            msg = await dispatcher.next_command()
            if msg is None:
                return
            cmd = msg.get("cmd")
            if cmd == "quit":
                return
            if cmd == "set_bypass":
                _apply_set_bypass(msg, bypass_state)
                continue
            if cmd == "new":
                h = []
                _emit(
                    {
                        "event": "history_cleared",
                        "history_bytes": 0,
                        "history_limit": active_history_limit,
                    }
                )
                continue
            if cmd == "prompt":
                text = msg.get("text")
                text = (
                    ""
                    if text is None
                    else (text if isinstance(text, str) else str(text))
                )
                cancel_ev = threading.Event()
                turn_task = asyncio.create_task(
                    _run_turn(
                        h,
                        text,
                        registry,
                        chat_fn,
                        call_fn,
                        is_rpc=True,
                        reader=dispatcher,
                        bypass_state=bypass_state,
                        history_limit=active_history_limit,
                        max_steps=active_max_steps,
                        cancel_event=cancel_ev,
                    )
                )
                dispatcher.set_active_turn(turn_task, cancel_ev)
                try:
                    h, should_quit = await turn_task
                except asyncio.CancelledError:
                    if dispatcher.quit_event.is_set():
                        return
                    raise
                finally:
                    dispatcher.set_active_turn(None, None)
                if should_quit:
                    return
                continue
            _emit(
                {
                    "event": "error",
                    "message": f"Unknown cmd: {cmd!r}",
                    "history_bytes": _history_bytes(h),
                    "history_limit": active_history_limit,
                }
            )
    finally:
        await dispatcher.close()
        reader.close()


__all__ = [
    "_AsyncLineReader",
    "_AsyncStdinDispatcher",
    "_apply_set_bypass",
    "_call_chat_fn",
    "_handle_tool_call",
    "_read_rpc_command",
    "_run_cli",
    "_run_rpc",
    "_run_turn",
    "_validate_tool_args",
    "_wait_for_approval",
]
