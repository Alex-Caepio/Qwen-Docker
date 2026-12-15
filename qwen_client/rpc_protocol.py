"""Async JSON Lines RPC framing, stdin dispatcher, and approval waiting."""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import queue
import sys
import threading

from qwen_client import config as _config
from qwen_client.config import HISTORY_LIMIT, _emit as _default_emit


def _rpc_emit(payload: dict) -> None:
    """Emit JSON event honoring monkeypatches on qwen_client.rpc._emit or config._emit."""
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        emit_fn = getattr(rpc_mod, "_emit", None)
        if callable(emit_fn) and emit_fn is not _default_emit:
            emit_fn(payload)
            return
    _config._emit(payload)


_ACTIVE_ASSESSMENT_DISPATCHER: contextvars.ContextVar[_AsyncStdinDispatcher | None] = (
    contextvars.ContextVar("_active_assessment_dispatcher", default=None)
)
_ACTIVE_ASSESSMENT_SECRETS: contextvars.ContextVar[tuple[str, ...]] = (
    contextvars.ContextVar("_active_assessment_secrets", default=())
)


def get_assessment_dispatcher() -> _AsyncStdinDispatcher | None:
    """Return the active _AsyncStdinDispatcher for the current async context, if any."""
    return _ACTIVE_ASSESSMENT_DISPATCHER.get()


def set_assessment_dispatcher(
    dispatcher: _AsyncStdinDispatcher | None,
) -> contextvars.Token:
    """Bind the active _AsyncStdinDispatcher in contextvars and return a reset token."""
    return _ACTIVE_ASSESSMENT_DISPATCHER.set(dispatcher)


def reset_assessment_dispatcher(token: contextvars.Token) -> None:
    """Restore the active _AsyncStdinDispatcher binding using a ContextVar token."""
    _ACTIVE_ASSESSMENT_DISPATCHER.reset(token)


def get_assessment_secrets() -> tuple[str, ...]:
    """Return extra redaction secrets bound for the current async tool call, if any."""
    return _ACTIVE_ASSESSMENT_SECRETS.get()


def set_assessment_secrets(secrets: tuple[str, ...]) -> contextvars.Token:
    """Bind extra redaction secrets in contextvars and return a reset token."""
    return _ACTIVE_ASSESSMENT_SECRETS.set(tuple(secrets or ()))


def reset_assessment_secrets(token: contextvars.Token) -> None:
    """Restore active assessment redaction secrets binding using a ContextVar token."""
    _ACTIVE_ASSESSMENT_SECRETS.reset(token)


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
    raw_enabled = msg.get("enabled")
    if not isinstance(raw_enabled, bool):
        _rpc_emit(
            {
                "event": "error",
                "message": "Invalid set_bypass 'enabled': expected boolean",
            }
        )
        return bool(bypass_state.get("enabled")) if bypass_state is not None else False
    enabled = raw_enabled
    if bypass_state is not None:
        bypass_state["enabled"] = enabled
    _rpc_emit({"event": "bypass_changed", "enabled": enabled})
    return enabled


def _apply_set_browser_takeover(msg: dict, takeover_state: dict | None) -> bool:
    """Apply set_browser_takeover RPC message and emit browser_takeover_changed."""
    raw_enabled = msg.get("enabled")
    if not isinstance(raw_enabled, bool):
        _rpc_emit(
            {
                "event": "error",
                "message": "Invalid set_browser_takeover 'enabled': expected boolean",
            }
        )
        return bool(takeover_state.get("enabled")) if takeover_state is not None else False
    enabled = raw_enabled
    if takeover_state is not None:
        was_enabled = bool(takeover_state.get("enabled"))
        takeover_state["enabled"] = enabled
        if was_enabled and not enabled:
            takeover_state["needs_tab_sync"] = True
    _rpc_emit({"event": "browser_takeover_changed", "enabled": enabled})
    return enabled


class _AsyncStdinDispatcher:
    """Background stdin reader dispatching RPC commands via asyncio.Queue."""

    def __init__(
        self,
        reader,
        bypass_state: dict,
        *,
        get_history_stats=None,
        takeover_state: dict | None = None,
    ) -> None:
        self._reader = reader
        self._bypass_state = bypass_state
        self._takeover_state = (
            takeover_state
            if takeover_state is not None
            else {"enabled": False, "needs_tab_sync": False}
        )
        self._get_history_stats = get_history_stats
        self.cmd_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.approval_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        self.bypass_event = asyncio.Event()
        self.takeover_event = asyncio.Event()
        self.cancel_event = asyncio.Event()
        self.quit_event = asyncio.Event()
        self.eof_event = asyncio.Event()
        self._active_turn_task: asyncio.Task | None = None
        self._active_cancel_event: threading.Event | None = None
        self._task: asyncio.Task | None = None
        self._cmd_seq: int = 0
        self._last_cancel_seq: int = 0
        self._latest_prompt_seq: int = 0
        self._prompt_seqs: dict[int, int] = {}
        self._pending_assessments: dict[str, asyncio.Future[tuple[int, dict]]] = {}
        self._pending_kinds: dict[str, str] = {}
        self._cancelled_assessments: set[str] = set()

    @property
    def takeover_state(self) -> dict:
        """Return mutable browser takeover state dictionary."""
        return self._takeover_state

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._reader_loop())

    def _register_pending(
        self,
        request_id: str,
        kind: str,
    ) -> asyncio.Future[tuple[int, dict]]:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[int, dict]] = loop.create_future()
        if self.quit_event.is_set() or self.eof_event.is_set():
            fut.cancel()
            return fut
        self._pending_assessments[request_id] = fut
        self._pending_kinds[request_id] = kind
        return fut

    def _discard_pending(
        self,
        request_id: str,
        fut: asyncio.Future | None = None,
        *,
        kind: str | None = None,
    ) -> None:
        cur_fut = self._pending_assessments.get(request_id)
        cur_kind = self._pending_kinds.get(request_id)
        if (fut is None or cur_fut is fut) and (kind is None or cur_kind == kind):
            self._pending_assessments.pop(request_id, None)
            self._pending_kinds.pop(request_id, None)

    def register_assessment(
        self, request_id: str
    ) -> asyncio.Future[tuple[int, dict]]:
        """Register and return a Future awaiting an assessment_result reply."""
        return self._register_pending(request_id, "assessment")

    def discard_assessment(
        self, request_id: str, fut: asyncio.Future | None = None
    ) -> None:
        """Remove a pending assessment future if still registered."""
        self._discard_pending(request_id, fut, kind="assessment")
        self._cancelled_assessments.discard(request_id)

    def register_catalog(
        self, request_id: str
    ) -> asyncio.Future[tuple[int, dict]]:
        """Register and return a Future awaiting an assessment_catalog_result reply."""
        return self._register_pending(request_id, "catalog")

    def discard_catalog(
        self, request_id: str, fut: asyncio.Future | None = None
    ) -> None:
        """Remove a pending catalog future if still registered."""
        self._discard_pending(request_id, fut, kind="catalog")

    def emit_assessment_cancel(self, request_id: str) -> bool:
        """Emit assessment_cancel at most once per request_id."""
        if not isinstance(request_id, str) or not request_id:
            return False
        if request_id in self._cancelled_assessments:
            return False
        if len(self._cancelled_assessments) >= 256:
            self._cancelled_assessments.clear()
        self._cancelled_assessments.add(request_id)
        _rpc_emit({"event": "assessment_cancel", "request_id": request_id})
        return True

    def _cancel_pending_assessments(self) -> None:
        """Cancel and clear all pending assessment and catalog futures, notifying host on active runs."""
        for req_id, fut in list(self._pending_assessments.items()):
            if self._pending_kinds.get(req_id) == "assessment":
                self.emit_assessment_cancel(req_id)
            if not fut.done():
                fut.cancel()
        self._pending_assessments.clear()
        self._pending_kinds.clear()

    def set_active_turn(
        self,
        turn_task: asyncio.Task | None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self._active_turn_task = turn_task
        self._active_cancel_event = cancel_event

    def consume_prompt_cancelled(self, msg: dict) -> bool:
        """Return True if a queued prompt was superseded by a subsequent cancel command."""
        seq = self._prompt_seqs.pop(id(msg), None)
        return seq is not None and seq <= self._last_cancel_seq

    async def _reader_loop(self) -> None:
        reader_failed = False
        try:
            while True:
                msg = await _read_rpc_command(self._reader)
                if msg is None:
                    self.eof_event.set()
                    return

                if "_parse_error" in msg:
                    hb, hl = (
                        self._get_history_stats()
                        if callable(self._get_history_stats)
                        else (0, HISTORY_LIMIT)
                    )
                    _rpc_emit(
                        {
                            "event": "error",
                            "message": msg["_parse_error"],
                            "history_bytes": hb,
                            "history_limit": hl,
                        }
                    )
                    continue

                cmd = msg.get("cmd")
                if cmd in ("assessment_result", "assessment_catalog_result"):
                    req_id = msg.get("request_id")
                    expected_kind = (
                        "assessment" if cmd == "assessment_result" else "catalog"
                    )
                    if (
                        isinstance(req_id, str)
                        and req_id
                        and self._pending_kinds.get(req_id) == expected_kind
                    ):
                        self._pending_kinds.pop(req_id, None)
                        fut = self._pending_assessments.pop(req_id, None)
                    else:
                        fut = None
                    if fut is not None and not fut.done():
                        raw_status = msg.get("status", 500)
                        status = (
                            raw_status
                            if isinstance(raw_status, int)
                            and not isinstance(raw_status, bool)
                            else 500
                        )
                        payload = msg.get("payload")
                        if not isinstance(payload, dict):
                            status = 500
                            payload = {
                                "error": "Сервер проверок вернул некорректный ответ"
                            }
                        fut.set_result((status, payload))
                    continue

                if cmd == "set_bypass":
                    _apply_set_bypass(msg, self._bypass_state)
                    self.bypass_event.set()
                    continue

                if cmd == "set_browser_takeover":
                    _apply_set_browser_takeover(msg, self._takeover_state)
                    self.takeover_event.set()
                    continue

                if cmd == "cancel":
                    self._cmd_seq += 1
                    self.cancel_event.set()
                    if self._active_cancel_event is not None:
                        self._active_cancel_event.set()
                    self._cancel_pending_assessments()
                    if (
                        self._active_turn_task is not None
                        and not self._active_turn_task.done()
                    ):
                        self._last_cancel_seq = self._cmd_seq
                        self._active_turn_task.cancel()
                    else:
                        had_pending_prompt = any(
                            seq > self._last_cancel_seq
                            for seq in self._prompt_seqs.values()
                        )
                        self._last_cancel_seq = self._cmd_seq
                        if not had_pending_prompt:
                            await self.cmd_queue.put(msg)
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
                    return

                if cmd == "approval":
                    await self.approval_queue.put(msg)
                    continue

                if cmd == "prompt":
                    self._cmd_seq += 1
                    self._latest_prompt_seq = self._cmd_seq
                    self._prompt_seqs[id(msg)] = self._cmd_seq
                await self.cmd_queue.put(msg)
        except asyncio.CancelledError:
            return
        except Exception:
            reader_failed = True
            return
        finally:
            self.eof_event.set()
            if reader_failed and not self.quit_event.is_set():
                if self._active_cancel_event is not None:
                    self._active_cancel_event.set()
                if (
                    self._active_turn_task is not None
                    and not self._active_turn_task.done()
                ):
                    self._active_turn_task.cancel()
            self._cancel_pending_assessments()
            self._prompt_seqs.clear()
            self.takeover_event.set()
            self.approval_queue.put_nowait(None)
            self.cmd_queue.put_nowait(None)

    async def wait_for_takeover_release(self) -> bool:
        """Wait until browser takeover is released, or return False on quit/EOF."""
        while True:
            if self.quit_event.is_set() or self.eof_event.is_set():
                return False
            if not self._takeover_state.get("enabled"):
                return True
            self.takeover_event.clear()
            if not self._takeover_state.get("enabled"):
                return True
            take_task = asyncio.create_task(self.takeover_event.wait())
            quit_task = asyncio.create_task(self.quit_event.wait())
            eof_task = asyncio.create_task(self.eof_event.wait())
            wait_tasks = {take_task, quit_task, eof_task}
            try:
                await asyncio.wait(wait_tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in wait_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*wait_tasks, return_exceptions=True)

    async def next_command(self) -> dict | None:
        """Return next main command from queue, or None on quit/EOF."""
        if self.quit_event.is_set():
            return None
        return await self.cmd_queue.get()

    async def wait_for_approval_reply(
        self,
        call_id: str,
        *,
        allow_bypass: bool = True,
        return_via_bypass: bool = False,
    ) -> bool | None | tuple[bool | None, bool]:
        """Wait for matching approval command or immediate bypass/quit notification."""

        def _ret(
            allow_val: bool | None, via_bypass: bool
        ) -> bool | None | tuple[bool | None, bool]:
            return (allow_val, via_bypass) if return_via_bypass else allow_val

        while True:
            if self.quit_event.is_set() or (
                self.eof_event.is_set() and self.approval_queue.empty()
            ):
                return _ret(None, False)
            if allow_bypass and self._bypass_state.get("enabled"):
                return _ret(True, True)
            if allow_bypass:
                self.bypass_event.clear()
                if self._bypass_state.get("enabled"):
                    return _ret(True, True)

            app_task = asyncio.create_task(self.approval_queue.get())
            quit_task = asyncio.create_task(self.quit_event.wait())
            wait_tasks = {app_task, quit_task}
            bypass_task = None
            if allow_bypass:
                bypass_task = asyncio.create_task(self.bypass_event.wait())
                wait_tasks.add(bypass_task)
            try:
                done, _pending = await asyncio.wait(
                    wait_tasks,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for task in wait_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*wait_tasks, return_exceptions=True)

            if quit_task in done or self.quit_event.is_set():
                return _ret(None, False)
            if app_task in done:
                msg = app_task.result()
                if msg is None:
                    return _ret(None, False)
                if msg.get("cmd") == "approval" and msg.get("id") == call_id:
                    allow = msg.get("allow")
                    if isinstance(allow, bool):
                        return _ret(allow, False)
                    _rpc_emit(
                        {
                            "event": "error",
                            "message": "Invalid approval 'allow': expected boolean",
                        }
                    )
            if (
                allow_bypass
                and bypass_task is not None
                and bypass_task in done
                and self._bypass_state.get("enabled")
            ):
                return _ret(True, True)

    async def close(self) -> None:
        self._cancel_pending_assessments()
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
    *,
    allow_bypass: bool = True,
    return_via_bypass: bool = False,
) -> bool | None | tuple[bool | None, bool]:
    """Emit approval_request and wait for matching approval/set_bypass command."""
    _rpc_emit({"event": "status", "state": "waiting_approval"})
    _rpc_emit(
        {
            "event": "approval_request",
            "id": call_id,
            "name": name,
            "arguments": args,
            "allow_bypass": allow_bypass,
        }
    )

    if isinstance(reader, _AsyncStdinDispatcher) or hasattr(
        reader, "wait_for_approval_reply"
    ):
        call_kwargs: dict = {}
        try:
            sig = inspect.signature(reader.wait_for_approval_reply)
            params = sig.parameters
            has_varkw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if "allow_bypass" in params or has_varkw:
                call_kwargs["allow_bypass"] = allow_bypass
            if return_via_bypass and ("return_via_bypass" in params or has_varkw):
                call_kwargs["return_via_bypass"] = True
        except (TypeError, ValueError):
            pass
        res = await reader.wait_for_approval_reply(call_id, **call_kwargs)
        if isinstance(res, tuple) and len(res) == 2:
            allow_val, via_bypass = res
            norm_via = bool(allow_val and allow_bypass and via_bypass)
            return (allow_val, norm_via) if return_via_bypass else allow_val
        return (res, False) if return_via_bypass else res
    if reader is None:
        return (None, False) if return_via_bypass else None

    if allow_bypass and isinstance(bypass_state, dict) and bypass_state.get("enabled"):
        return (True, True) if return_via_bypass else True

    while True:
        msg = await _read_rpc_command(reader)
        if msg is None:
            return (None, False) if return_via_bypass else None
        if "_parse_error" in msg:
            _rpc_emit(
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
            return (None, False) if return_via_bypass else None
        if cmd == "cancel":
            raise asyncio.CancelledError()
        if cmd == "set_bypass":
            if _apply_set_bypass(msg, bypass_state) and allow_bypass:
                return (True, True) if return_via_bypass else True
            continue
        if cmd == "approval" and msg.get("id") == call_id:
            allow = msg.get("allow")
            if not isinstance(allow, bool):
                _rpc_emit(
                    {
                        "event": "error",
                        "message": "Invalid approval 'allow': expected boolean",
                        "history_bytes": history_bytes,
                        "history_limit": history_limit,
                    }
                )
                continue
            return (allow, False) if return_via_bypass else allow


__all__ = [
    "_AsyncLineReader",
    "_AsyncStdinDispatcher",
    "_apply_set_browser_takeover",
    "_apply_set_bypass",
    "_read_rpc_command",
    "_rpc_emit",
    "_wait_for_approval",
    "get_assessment_dispatcher",
    "get_assessment_secrets",
    "reset_assessment_dispatcher",
    "reset_assessment_secrets",
    "set_assessment_dispatcher",
    "set_assessment_secrets",
]
