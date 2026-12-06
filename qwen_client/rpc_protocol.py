"""Async JSON Lines RPC framing, stdin dispatcher, and approval waiting."""

from __future__ import annotations

import asyncio
import json
import queue
import sys
import threading

from qwen_client.config import HISTORY_LIMIT, _emit as _default_emit


def _rpc_emit(payload: dict) -> None:
    """Emit JSON event honoring monkeypatches on qwen_client.rpc._emit."""
    rpc_mod = sys.modules.get("qwen_client.rpc")
    emit_fn = getattr(rpc_mod, "_emit", _default_emit) if rpc_mod is not None else _default_emit
    emit_fn(payload)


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

    def consume_prompt_cancelled(self, msg: dict) -> bool:
        """Return True if a queued prompt was superseded by a subsequent cancel command."""
        seq = self._prompt_seqs.pop(id(msg), None)
        return seq is not None and seq <= self._last_cancel_seq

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
                if cmd == "set_bypass":
                    _apply_set_bypass(msg, self._bypass_state)
                    self.bypass_event.set()
                    continue

                if cmd == "cancel":
                    self._cmd_seq += 1
                    self.cancel_event.set()
                    if self._active_cancel_event is not None:
                        self._active_cancel_event.set()
                    if (
                        self._active_turn_task is not None
                        and not self._active_turn_task.done()
                    ):
                        self._last_cancel_seq = self._cmd_seq
                        self._active_turn_task.cancel()
                    else:
                        had_pending_prompt = self._latest_prompt_seq > self._last_cancel_seq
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
                    await self.approval_queue.put(None)
                    await self.cmd_queue.put(None)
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
                done, _pending = await asyncio.wait(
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
                    allow = msg.get("allow")
                    if not isinstance(allow, bool):
                        _rpc_emit(
                            {
                                "event": "error",
                                "message": "Invalid approval 'allow': expected boolean",
                            }
                        )
                        continue
                    return allow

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
    _rpc_emit({"event": "status", "state": "waiting_approval"})
    _rpc_emit(
        {"event": "approval_request", "id": call_id, "name": name, "arguments": args}
    )

    if isinstance(reader, _AsyncStdinDispatcher) or hasattr(
        reader, "wait_for_approval_reply"
    ):
        return await reader.wait_for_approval_reply(call_id)

    while True:
        msg = await _read_rpc_command(reader)
        if msg is None:
            return None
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
            return None
        if cmd == "cancel":
            raise asyncio.CancelledError()
        if cmd == "set_bypass":
            if _apply_set_bypass(msg, bypass_state):
                return True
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
            return allow


__all__ = [
    "_AsyncLineReader",
    "_AsyncStdinDispatcher",
    "_apply_set_bypass",
    "_read_rpc_command",
    "_rpc_emit",
    "_wait_for_approval",
]
