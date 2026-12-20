"""RPC event reducer and bounded chat history helpers for AppController."""

from __future__ import annotations

import copy
import json
import subprocess
from typing import TYPE_CHECKING, Callable
import uuid

from .chat_usage import model_key, summarize
from .constants import (
    MAX_MESSAGES,
    MAX_TOOL_OUTPUT_CHARS,
    now_iso,
    now_utc_iso,
    redact_secret,
    redact_url_credentials,
)
from .session_store import (
    build_session_summary,
    compute_history_bytes,
    redact_recursive,
    sanitize_llm_history,
    sanitize_session_state,
)

if TYPE_CHECKING:
    from .controller import AppController


def new_assistant_message(
    msg_id: str,
    *,
    content: str = "",
    tool_calls: list | None = None,
    streaming: bool = False,
    usage: dict | None = None,
    finish_reason: str | None = None,
    reasoning: str | None = None,
    truncated: bool = False,
    incomplete_stream: bool = False,
    step_limit: bool = False,
    interrupted: bool = False,
) -> dict:
    """Build a JSON-serializable assistant chat message dict."""
    msg: dict = {
        "id": msg_id,
        "role": "assistant",
        "content": content,
        "tool_calls": list(tool_calls or []),
        "streaming": streaming,
        "ts": now_iso(),
    }
    if usage is not None:
        msg["usage"] = dict(usage)
    if finish_reason is not None:
        msg["finish_reason"] = finish_reason
    if reasoning is not None:
        msg["reasoning"] = reasoning
    if truncated:
        msg["truncated"] = True
    if incomplete_stream:
        msg["incomplete_stream"] = True
    if step_limit:
        msg["step_limit"] = True
    if interrupted:
        msg["interrupted"] = True
    return msg


def truncate_tool_output(output: str) -> str:
    """Bound stored tool output length at MAX_TOOL_OUTPUT_CHARS."""
    if len(output) <= MAX_TOOL_OUTPUT_CHARS:
        return output
    suffix = "\n...[вывод инструмента обрезан]"
    keep = max(0, MAX_TOOL_OUTPUT_CHARS - len(suffix))
    return output[:keep] + suffix


def sync_history_limit_unlocked(session: dict, ev: dict) -> None:
    """Sync session history_limit from an RPC event when positive integer."""
    raw_limit = ev.get("history_limit")
    if raw_limit is None or isinstance(raw_limit, bool):
        return
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError):
        return
    if limit > 0:
        session["history_limit"] = limit


def sync_history_bytes_unlocked(
    session: dict, ev: dict, *, default_zero: bool = False
) -> None:
    """Sync session history_bytes from an RPC event when non-negative integer."""
    raw_bytes = ev.get("history_bytes")
    if raw_bytes is None:
        if default_zero:
            session["history_bytes"] = 0
        return
    if isinstance(raw_bytes, bool):
        return
    try:
        val = int(raw_bytes)
    except (TypeError, ValueError):
        return
    if val >= 0:
        session["history_bytes"] = val


class RpcEventReducer:
    """Applies container RPC stdout events to AppController state under ctrl._lock."""

    def __init__(self, ctrl: AppController) -> None:
        self._ctrl = ctrl
        self._handlers: dict[str, Callable[[int, dict], tuple | None]] = {
            "mcp_ready": self._on_mcp_ready,
            "ready": self._on_ready,
            "bypass_changed": self._on_bypass_changed,
            "browser_takeover_changed": self._on_browser_takeover_changed,
            "step_progress": self._on_step_progress,
            "step_limit": self._on_step_limit,
            "tool_start": self._on_tool_start,
            "status": self._on_status,
            "assistant_start": self._on_assistant_start,
            "reasoning_delta": self._on_reasoning_delta,
            "assistant_delta": self._on_assistant_delta,
            "assistant": self._on_assistant,
            "approval_request": self._on_approval_request,
            "tool_result": self._on_tool_result,
            "history_limit": self._on_history_limit,
            "history_cleared": self._on_history_cleared,
            "history_state": self._on_history_state,
            "history_synced": self._on_history_synced,
            "cancelled": self._on_cancelled,
            "retry": self._on_retry,
            "error": self._on_error,
            "api_key_status": self._on_api_key_status,
            "warning": self._on_warning,
        }

    def find_message_unlocked(
        self, msg_id: str, *, streaming_only_if_empty: bool = False
    ) -> dict | None:
        """Return the message matching msg_id under ctrl._lock, or None."""
        for msg in self._ctrl._messages:
            if msg.get("id") != msg_id:
                continue
            if (
                msg_id == ""
                and streaming_only_if_empty
                and msg.get("streaming") is not True
            ):
                continue
            return msg
        return None

    def finalize_streaming_messages_unlocked(
        self,
        *,
        mark_interrupted_if_nonempty: bool = False,
        force_interrupted: bool = False,
    ) -> None:
        """Clear streaming flag on any partial messages when session stops or fails."""
        self._ctrl._streaming_msg_by_id.clear()
        for msg in self._ctrl._messages:
            if msg.get("streaming"):
                msg["streaming"] = False
                if mark_interrupted_if_nonempty and (
                    force_interrupted
                    or bool(str(msg.get("content") or ""))
                    or bool(str(msg.get("reasoning") or ""))
                ):
                    msg["interrupted"] = True

    def append_message_unlocked(self, msg: dict) -> bool:
        """Append message under ctrl._lock and enforce MAX_MESSAGES retention."""
        ctrl = self._ctrl
        ctrl._messages.append(msg)
        ctrl._active_session_updated_at = now_utc_iso()
        ctrl._sync_active_session_meta_unlocked()
        ctrl._dirty = True
        return self.trim_messages_unlocked()

    def trim_messages_unlocked(self) -> bool:
        """Bound the transcript without forgetting usage for messages leaving it."""
        ctrl = self._ctrl
        if len(ctrl._messages) <= MAX_MESSAGES:
            return False
        excess = len(ctrl._messages) - MAX_MESSAGES
        dropped = ctrl._messages[:excess]
        ctrl._evicted_usage = summarize(dropped, ctrl._session["flags"], prior=ctrl._evicted_usage)
        del ctrl._messages[:excess]
        for old in dropped:
            old_id = old.get("id")
            if isinstance(old_id, str) and ctrl._streaming_msg_by_id.get(old_id) is old:
                ctrl._streaming_msg_by_id.pop(old_id, None)
        return True

    def handle_event(self, gen: int, ev: dict) -> None:
        """Validate generation and reduce one parsed RPC event onto controller state."""
        etype = ev.get("event")
        etype_str = str(etype) if etype is not None else ""
        handler = self._handlers.get(etype_str) if etype is not None else None
        if handler is None:
            return
        handoff_result = None
        with self._ctrl._lock:
            if gen != self._ctrl._session_gen:
                return
            handoff_result = handler(gen, ev)
        if handoff_result is not None and etype_str == "ready":
            self._complete_ready_handoff(gen, ev, *handoff_result)
        if etype_str in (
            "assistant_delta",
            "reasoning_delta",
            "tool_start",
            "step_limit",
            "retry",
            "warning",
            "mcp_ready",
        ):
            self._ctrl.schedule_persist_state()
        elif etype_str not in (
            "step_progress",
            "status",
            "browser_takeover_changed",
        ):
            self._ctrl.persist_state()

    def _on_mcp_ready(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        label = str(ev.get("label") or "MCP")
        tools = list(ev.get("tools") or [])
        ctrl._session["mcp_servers"][label] = tools
        merged: list[str] = []
        for tlist in ctrl._session["mcp_servers"].values():
            for tname in tlist:
                if tname not in merged:
                    merged.append(tname)
        ctrl._session["tools"] = merged
        ctrl._state_seq += 1
        ctrl._append_log_unlocked("mcp", f"{label}: {', '.join(tools)}")
        ctrl._emit_domain_unlocked("session_status")

    def _on_ready(self, _gen: int, ev: dict) -> tuple | None:
        ctrl = self._ctrl
        ctrl._session["phase"] = "idle"
        ctrl._session["last_error"] = None
        ctrl._session["step"] = 0
        ctrl._session["step_limit_reached"] = False
        ctrl._session["active_tool"] = None
        raw_max_steps = ev.get("max_steps")
        if (
            isinstance(raw_max_steps, int)
            and not isinstance(raw_max_steps, bool)
            and raw_max_steps > 0
        ):
            ctrl._session["max_steps"] = raw_max_steps
        if isinstance(ev.get("tools"), list):
            ctrl._session["tools"] = list(ev["tools"])
        post_lock_bypass: bool | None = None
        pending_bypass = ctrl._pending_bypass_override
        ctrl._pending_bypass_override = None
        if pending_bypass is not None:
            ctrl._session["flags"]["bypass_permissions"] = pending_bypass
            ctrl._dirty = True
            if (
                "bypass_permissions" not in ev
                or bool(ev["bypass_permissions"]) != pending_bypass
            ):
                post_lock_bypass = pending_bypass
        elif "bypass_permissions" in ev:
            ctrl._session["flags"]["bypass_permissions"] = bool(ev["bypass_permissions"])
            ctrl._dirty = True
        sync_history_limit_unlocked(ctrl._session, ev)
        scope_changed = bool(ctrl._scope.get("dirty_since_session"))
        ctrl._scope["dirty_since_session"] = False
        active_prov = str(
            ctrl._session["flags"].get("provider") or "aimlapi"
        ).strip().lower()
        eff_key, _ = ctrl._effective_api_key_unlocked(active_prov)
        post_lock_proc = ctrl._client_proc
        post_lock_api_key: tuple[str, str] | None = (
            (active_prov, eff_key)
            if (
                post_lock_proc is not None
                and active_prov in ("aimlapi", "openai")
                and eff_key
            )
            else None
        )
        eff_history = ctrl._history_for_ready_sync_unlocked()
        needs_history_sync = post_lock_proc is not None and bool(eff_history)
        if (
            post_lock_api_key is None
            and post_lock_bypass is None
            and not needs_history_sync
        ):
            ctrl._session["status"] = "running"
            ctrl._append_log_unlocked("session", "Сессия готова к работе.")
            ctrl._state_seq += 1
            if scope_changed:
                ctrl._emit_domain_unlocked("scope")
            ctrl._emit_domain_unlocked("session_status")
            return None

        ctrl._state_seq += 1
        if scope_changed:
            ctrl._emit_domain_unlocked("scope")
        ctrl._emit_domain_unlocked("session_status")
        return (
            post_lock_proc,
            active_prov,
            post_lock_api_key,
            post_lock_bypass,
            scope_changed,
        )

    def _complete_ready_handoff(
        self,
        gen: int,
        ev: dict,
        post_lock_proc: subprocess.Popen | None,
        active_prov: str,
        initial_api_key: tuple[str, str] | None,
        initial_bypass: bool | None,
        scope_changed: bool,
    ) -> None:
        """Sync API key, bypass, and LLM history with container while still in 'starting'."""
        ctrl = self._ctrl
        pending_key = initial_api_key
        sent_key = initial_api_key[1] if initial_api_key is not None else ""
        pending_bypass = initial_bypass
        history_synced = False

        for _ in range(16):
            if pending_key is not None:
                ok_key, err_key = ctrl._send_rpc_cmd(
                    {
                        "cmd": "set_api_key",
                        "provider": pending_key[0],
                        "api_key": pending_key[1],
                    },
                    expected_gen=gen,
                    expected_proc=post_lock_proc,
                )
                with ctrl._lock:
                    if gen != ctrl._session_gen:
                        return
                    if not ok_key:
                        err_msg = err_key or "Ошибка передачи API-ключа контейнеру сессии"
                        ctrl._append_log_unlocked("error", err_msg)
                        ctrl._session["status"] = "error"
                        ctrl._session["last_error"] = err_msg
                        ctrl._state_seq += 1
                        if scope_changed:
                            ctrl._emit_domain_unlocked("scope")
                        ctrl._emit_domain_unlocked("session_status")
                        return
                    sent_key = pending_key[1]
                    pending_key = None

            if pending_bypass is not None:
                ok_byp, err_byp = ctrl._send_rpc_cmd(
                    {"cmd": "set_bypass", "enabled": pending_bypass},
                    expected_gen=gen,
                    expected_proc=post_lock_proc,
                )
                with ctrl._lock:
                    if gen != ctrl._session_gen:
                        return
                    if not ok_byp:
                        err_msg = err_byp or "Ошибка синхронизации set_bypass при запуске"
                        ctrl._append_log_unlocked("error", err_msg)
                        ctrl._session["status"] = "error"
                        ctrl._session["last_error"] = err_msg
                        if "bypass_permissions" in ev:
                            ctrl._session["flags"]["bypass_permissions"] = bool(
                                ev["bypass_permissions"]
                            )
                        ctrl._pending_bypass_override = None
                        ctrl._state_seq += 1
                        if scope_changed:
                            ctrl._emit_domain_unlocked("scope")
                        ctrl._emit_domain_unlocked("session_status")
                        return
                    else:
                        confirmed_byp = pending_bypass
                        pending_bypass = None
                        if (
                            ctrl._pending_bypass_override is not None
                            and ctrl._pending_bypass_override != confirmed_byp
                        ):
                            pending_bypass = ctrl._pending_bypass_override
                            ctrl._pending_bypass_override = None
                            ctrl._session["flags"]["bypass_permissions"] = pending_bypass

            history_payload: dict | None = None
            with ctrl._lock:
                if gen != ctrl._session_gen:
                    return
                if ctrl._pending_bypass_override is not None:
                    pending_bypass = ctrl._pending_bypass_override
                    ctrl._pending_bypass_override = None
                    ctrl._session["flags"]["bypass_permissions"] = pending_bypass
                if active_prov in ("aimlapi", "openai") and post_lock_proc is not None:
                    cur_key, _ = ctrl._effective_api_key_unlocked(active_prov)
                    if cur_key != sent_key:
                        pending_key = (active_prov, cur_key)
                if pending_key is None and pending_bypass is None:
                    if post_lock_proc is not None and not history_synced:
                        eff_history = ctrl._history_for_ready_sync_unlocked()
                        if eff_history:
                            history_payload = {
                                "cmd": "set_history",
                                "history": copy.deepcopy(eff_history),
                                "session_state": copy.deepcopy(ctrl._llm_session_state),
                            }
                    if history_payload is None:
                        ctrl._preserve_history_on_start = False
                        ctrl._session["status"] = "running"
                        ctrl._append_log_unlocked("session", "Сессия готова к работе.")
                        ctrl._state_seq += 1
                        if scope_changed:
                            ctrl._emit_domain_unlocked("scope")
                        ctrl._emit_domain_unlocked("session_status")
                        return

            if history_payload is not None:
                ok_hist, err_hist = ctrl._send_rpc_cmd(
                    history_payload,
                    expected_gen=gen,
                    expected_proc=post_lock_proc,
                )
                with ctrl._lock:
                    if gen != ctrl._session_gen:
                        return
                    if not ok_hist:
                        err_msg = (
                            err_hist or "Ошибка синхронизации истории сессии при запуске"
                        )
                        ctrl._append_log_unlocked("error", err_msg)
                        ctrl._session["status"] = "error"
                        ctrl._session["last_error"] = err_msg
                        ctrl._state_seq += 1
                        if scope_changed:
                            ctrl._emit_domain_unlocked("scope")
                        ctrl._emit_domain_unlocked("session_status")
                        return
                    history_synced = True

        with ctrl._lock:
            if gen != ctrl._session_gen:
                return
            err_msg = "Превышен лимит синхронизации параметров запуска сессии"
            ctrl._append_log_unlocked("error", err_msg)
            ctrl._session["status"] = "error"
            ctrl._session["last_error"] = err_msg
            ctrl._state_seq += 1
            if scope_changed:
                ctrl._emit_domain_unlocked("scope")
            ctrl._emit_domain_unlocked("session_status")

    def _on_bypass_changed(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        ctrl._session["flags"]["bypass_permissions"] = bool(ev.get("enabled"))
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_browser_takeover_changed(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        ctrl._session["browser_takeover"] = bool(ev.get("enabled"))
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _summarize_active_tool_unlocked(
        self, name: str, args: dict | None
    ) -> dict | None:
        tool_name = str(name or "").strip()
        if not tool_name:
            return None
        target = ""
        if isinstance(args, dict):
            raw_url = args.get("url")
            if isinstance(raw_url, str) and raw_url.strip():
                target = self._redact_text_unlocked(
                    redact_url_credentials(raw_url.strip())
                )
            elif (
                tool_name == "browser_type"
                or args.get("element")
                or args.get("ref")
            ):
                elem = str(args.get("element") or "").strip()
                ref = str(args.get("ref") or "").strip()
                raw_target = (
                    f"{elem} ({ref})"
                    if (elem and ref)
                    else (elem or ref)
                )
                if raw_target:
                    target = self._redact_text_unlocked(raw_target)
            elif isinstance(args.get("command"), str) and args["command"].strip():
                target = self._redact_text_unlocked(args["command"].strip())
            elif isinstance(args.get("action"), str) and args["action"].strip():
                target = self._redact_text_unlocked(args["action"].strip())
        if target:
            target = " ".join(target.split())
            if len(target) > 120:
                target = target[:117] + "..."
        return {"name": tool_name, "target": target}

    def _on_step_progress(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        raw_step = ev.get("step")
        if (
            isinstance(raw_step, int)
            and not isinstance(raw_step, bool)
            and raw_step >= 0
        ):
            ctrl._session["step"] = raw_step
        raw_max = ev.get("max_steps")
        if (
            isinstance(raw_max, int)
            and not isinstance(raw_max, bool)
            and raw_max > 0
        ):
            ctrl._session["max_steps"] = raw_max
        ctrl._session["step_limit_reached"] = False
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_step_limit(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        ctrl._session["step_limit_reached"] = True
        raw_steps = ev.get("steps")
        if (
            isinstance(raw_steps, int)
            and not isinstance(raw_steps, bool)
            and raw_steps > 0
        ):
            ctrl._session["step"] = raw_steps
            ctrl._session["max_steps"] = raw_steps
        notice = str(ev.get("message") or "").strip()
        if ctrl._messages and ctrl._messages[-1].get("role") == "assistant":
            last = ctrl._messages[-1]
            last_id = str(last.get("id") or "")
            if last_id.startswith("step_limit_") or (
                notice and str(last.get("content") or "").strip() == notice
            ):
                last["step_limit"] = True
                ctrl._dirty = True
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("message", msg=last)
                return
        if notice:
            notice_msg = new_assistant_message(
                f"step_limit_{uuid.uuid4().hex[:8]}",
                content=notice,
                streaming=False,
                step_limit=True,
            )
            trimmed = self.append_message_unlocked(notice_msg)
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked(
                "state" if trimmed else "message", msg=notice_msg
            )
            return
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_tool_start(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        call_id = ev.get("id")
        args = ev.get("arguments")
        if call_id is not None and isinstance(args, dict):
            ctrl._pending_args_by_id[str(call_id)] = args
        tool_name = str(ev.get("name") or "")
        ctrl._session["phase"] = "running_tool"
        ctrl._session["active_tool"] = self._summarize_active_tool_unlocked(
            tool_name, args if isinstance(args, dict) else None
        )
        ctrl._state_seq += 1
        if ev.get("auto_approved"):
            ctrl._append_log_unlocked("tool", f"Запуск {ev.get('name')} (Bypass)")
        ctrl._emit_domain_unlocked("session_status")

    def _on_status(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        new_phase = str(ev.get("state") or "idle")
        ctrl._session["phase"] = new_phase
        if new_phase == "idle":
            ctrl._session["step"] = 0
            ctrl._session["active_tool"] = None
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_assistant_start(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        msg_id = str(ev.get("id") or "")
        existing = ctrl._streaming_msg_by_id.get(msg_id)
        if existing is None:
            existing = (
                self.find_message_unlocked(msg_id)
                if msg_id
                else self.find_message_unlocked("", streaming_only_if_empty=True)
            )
        trimmed = False
        if existing is None:
            msg = new_assistant_message(msg_id, streaming=True)
            trimmed = self.append_message_unlocked(msg)
        else:
            msg = existing
            msg["streaming"] = True
        ctrl._streaming_msg_by_id[msg_id] = msg
        ctrl._session["phase"] = "streaming"
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("state" if trimmed else "message", msg=msg)

    def _handle_stream_delta_unlocked(
        self,
        ev: dict,
        *,
        field: str,
        sse_event: str,
        force_streaming_phase: bool,
    ) -> None:
        ctrl = self._ctrl
        if ctrl._session.get("status") != "running":
            return
        if ctrl._session.get("phase") not in ("thinking", "streaming"):
            return
        msg_id = str(ev.get("id") or "")
        raw_delta = ev.get("delta")
        secrets_tuple = self._all_live_secrets_unlocked()
        delta = "" if raw_delta is None else str(raw_delta)
        if delta and secrets_tuple:
            delta = redact_secret(delta, extra_secrets=secrets_tuple)
        msg = ctrl._streaming_msg_by_id.get(msg_id)
        if msg is None:
            existing = (
                self.find_message_unlocked(msg_id)
                if msg_id
                else self.find_message_unlocked("", streaming_only_if_empty=True)
            )
            if existing is not None:
                if existing.get("streaming") is not True:
                    return
                msg = existing
        created = False
        trimmed = False
        if msg is None:
            msg = new_assistant_message(msg_id, streaming=True)
            trimmed = self.append_message_unlocked(msg)
            created = True
        accumulated = (msg.get(field) or "") + delta
        if accumulated and secrets_tuple:
            accumulated = redact_secret(accumulated, extra_secrets=secrets_tuple)
        msg[field] = accumulated
        msg["streaming"] = True
        ctrl._streaming_msg_by_id[msg_id] = msg
        if force_streaming_phase:
            ctrl._session["phase"] = "streaming"
        elif ctrl._session.get("phase") != "streaming":
            ctrl._session["phase"] = "thinking"
        delta_seq = ctrl._bump_state_seq_unlocked(mark_dirty=True)
        if not ctrl.is_shutting_down():
            if trimmed:
                ctrl._emit_domain_unlocked("state")
            elif created:
                ctrl._emit_domain_unlocked("message", msg=msg)
            else:
                delta_payload = json.dumps(
                    {"id": msg_id, "delta": delta, "state_seq": delta_seq},
                    ensure_ascii=False,
                )
                ctrl._publish_unlocked(sse_event, delta_payload, state_seq=delta_seq)

    def _on_reasoning_delta(self, _gen: int, ev: dict) -> None:
        self._handle_stream_delta_unlocked(
            ev,
            field="reasoning",
            sse_event="reasoning_delta",
            force_streaming_phase=False,
        )

    def _on_assistant_delta(self, _gen: int, ev: dict) -> None:
        self._handle_stream_delta_unlocked(
            ev,
            field="content",
            sse_event="assistant_delta",
            force_streaming_phase=True,
        )

    def _on_assistant(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        msg_id = str(ev.get("id") or "")
        secrets_tuple = self._all_live_secrets_unlocked()
        content = str(ev.get("content") or "")
        raw_tool_calls = list(ev.get("tool_calls") or [])
        tool_calls = (
            redact_recursive(copy.deepcopy(raw_tool_calls), secrets_tuple)
            if raw_tool_calls and secrets_tuple
            else raw_tool_calls
        )
        raw_usage = ev.get("usage")
        usage = dict(raw_usage) if isinstance(raw_usage, dict) else None
        raw_fr = ev.get("finish_reason")
        finish_reason = str(raw_fr) if raw_fr is not None else None
        raw_reasoning = ev.get("reasoning")
        if not (isinstance(raw_reasoning, str) and raw_reasoning):
            raw_reasoning = ev.get("reasoning_content")
        reasoning = (
            raw_reasoning
            if isinstance(raw_reasoning, str) and raw_reasoning
            else None
        )
        if secrets_tuple:
            content = redact_secret(content, extra_secrets=secrets_tuple)
            if reasoning is not None:
                reasoning = redact_secret(reasoning, extra_secrets=secrets_tuple)
        is_truncated = bool(ev.get("truncated"))
        is_incomplete = bool(ev.get("incomplete_stream"))
        is_step_limit = bool(
            ctrl._session.get("step_limit_reached")
            and msg_id.startswith("step_limit_")
        )

        # If a synthetic step_limit notice preceded a matching assistant notice, update in place.
        if (
            is_step_limit
            and ctrl._messages
            and ctrl._messages[-1].get("role") == "assistant"
            and ctrl._messages[-1].get("step_limit") is True
            and str(ctrl._messages[-1].get("id") or "").startswith("step_limit_")
            and str(ctrl._messages[-1].get("content") or "").strip() == content.strip()
        ):
            existing = ctrl._messages[-1]
            existing["id"] = msg_id
            ctrl._streaming_msg_by_id.pop(msg_id, None)
        else:
            existing = ctrl._streaming_msg_by_id.pop(msg_id, None)
            if existing is None:
                existing = self.find_message_unlocked(msg_id, streaming_only_if_empty=True)

        trimmed = False
        if existing is not None:
            existing["content"] = content
            existing["tool_calls"] = tool_calls
            existing["streaming"] = False
            existing["ts"] = now_iso()
            if usage is not None:
                existing["usage"] = usage
            if finish_reason is not None:
                existing["finish_reason"] = finish_reason
            if reasoning is not None:
                existing["reasoning"] = reasoning
            if is_truncated:
                existing["truncated"] = True
            if is_incomplete:
                existing["incomplete_stream"] = True
            if is_step_limit:
                existing["step_limit"] = True
            final_msg = existing
        else:
            final_msg = new_assistant_message(
                msg_id or str(uuid.uuid4()),
                content=content,
                tool_calls=tool_calls,
                streaming=False,
                usage=usage,
                finish_reason=finish_reason,
                reasoning=reasoning,
                truncated=is_truncated,
                incomplete_stream=is_incomplete,
                step_limit=is_step_limit,
            )
            trimmed = self.append_message_unlocked(final_msg)
        final_msg["usage_date"] = now_utc_iso()[:10]
        final_msg["usage_model"] = model_key(ctrl._session["flags"])
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("state" if trimmed else "message", msg=final_msg)

    def _on_approval_request(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        call_id = str(ev.get("id") or uuid.uuid4())
        name = str(ev.get("name") or "")
        args = ev.get("arguments")
        if not isinstance(args, dict):
            args = {}
        raw_allow_bypass = ev.get("allow_bypass")
        allow_bypass = True if raw_allow_bypass is None else bool(raw_allow_bypass)
        ctrl._session["phase"] = "waiting_approval"
        ctrl._pending_approval = {
            "id": call_id,
            "name": name,
            "arguments": args,
            "allow_bypass": allow_bypass,
        }
        ctrl._pending_args_by_id[call_id] = args
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_tool_result(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        call_id = str(ev.get("id") or uuid.uuid4())
        name = str(ev.get("name") or "")
        approved = bool(ev.get("approved"))
        auto_approved = bool(ev.get("auto_approved"))
        raw_output = str(ev.get("output") or "")
        secrets_tuple = self._all_live_secrets_unlocked()
        output = truncate_tool_output(raw_output)
        if secrets_tuple:
            output = redact_secret(output, extra_secrets=secrets_tuple)
        args = ctrl._pending_args_by_id.pop(call_id, None)
        if (
            ctrl._pending_approval is not None
            and ctrl._pending_approval.get("id") == call_id
        ):
            if args is None:
                args = ctrl._pending_approval.get("arguments")
            ctrl._pending_approval = None
        if (
            ctrl._session["phase"] == "waiting_approval"
            and ctrl._pending_approval is None
        ):
            ctrl._session["phase"] = "thinking"
        ctrl._session["active_tool"] = None
        safe_args = (
            redact_recursive(copy.deepcopy(args), secrets_tuple)
            if args is not None and secrets_tuple
            else copy.deepcopy(args)
            if args is not None
            else None
        )
        msg: dict = {
            "id": call_id,
            "role": "tool",
            "name": name,
            "approved": approved,
            "auto_approved": auto_approved,
            "content": output,
            "ts": now_iso(),
        }
        if safe_args is not None:
            msg["arguments"] = safe_args
        trimmed = self.append_message_unlocked(msg)
        health_changed = False
        if name.startswith("browser_") and (
            "credentials.cc" in raw_output
            or (
                "Permission denied" in raw_output
                and "Target page, context or browser has been closed" in raw_output
            )
        ):
            eff_sec_cur = ctrl._session.get("effective_security")
            sandbox_err = (
                f"Chromium sandbox заблокирован. "
                f"{ctrl._sandbox_recovery_hint(eff_sec_cur)} и перезапустите сессию."
            )
            ctrl._session["last_error"] = sandbox_err
            if eff_sec_cur == "apparmor":
                ctrl._docker_apparmor_ok = False
                if isinstance(ctrl._health.get("docker"), dict):
                    ctrl._health["docker"]["apparmor_loaded"] = False
                    health_changed = True
            ctrl._append_log_unlocked("error", sandbox_err)
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("state" if trimmed else "message", msg=msg)
        if health_changed:
            ctrl._emit_domain_unlocked("health")

    def _on_history_limit(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        notice = str(ev.get("message") or "Лимит истории. Начни заново через /new.")
        ctrl._session["last_error"] = notice
        limit_msg = {
            "id": str(uuid.uuid4()),
            "role": "error",
            "content": notice,
            "ts": now_iso(),
        }
        trimmed = self.append_message_unlocked(limit_msg)
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("state" if trimmed else "message", msg=limit_msg)

    def _on_history_state(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
        raw_history = ev.get("history")
        if isinstance(raw_history, list):
            ctrl._llm_history = sanitize_llm_history(
                raw_history, extra_secrets=secrets_tuple
            )
        raw_ss = ev.get("session_state")
        if isinstance(raw_ss, dict):
            ctrl._llm_session_state = sanitize_session_state(raw_ss)
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        if ctrl._session.get("history_bytes", 0) <= 0 and ctrl._llm_history:
            ctrl._session["history_bytes"] = compute_history_bytes(ctrl._llm_history)
        ctrl._active_session_updated_at = now_utc_iso()
        if ctrl._state_file is not None and (ctrl._messages or ctrl._llm_history):
            rec = ctrl._build_active_session_record_unlocked(
                secrets_tuple,
                updated_at=ctrl._active_session_updated_at,
                include_logs=False,
            )
            ctrl._sessions_cache[ctrl._active_session_id] = build_session_summary(
                rec,
                active_session_id=ctrl._active_session_id,
                extra_secrets=secrets_tuple,
            )
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_history_synced(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("session_status")

    def _on_history_cleared(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        archive_record: dict | None = None
        if (ctrl._messages or ctrl._llm_history) and ctrl._history is not None:
            secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
            archive_record = ctrl._build_active_session_record_unlocked(secrets_tuple)
        new_id = str(uuid.uuid4())
        if archive_record is not None:
            ctrl._sessions_cache[archive_record["id"]] = build_session_summary(
                archive_record,
                active_session_id=new_id,
                extra_secrets=secrets_tuple,
            )
            ctrl._queue_archive_unlocked(archive_record)
        ctrl._reset_active_session_unlocked(new_id=new_id)
        sync_history_bytes_unlocked(ctrl._session, ev, default_zero=True)
        sync_history_limit_unlocked(ctrl._session, ev)
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._append_log_unlocked("session", "История чата очищена (/new).")
        ctrl._emit_domain_unlocked("state")

    def _cleanup_trailing_unresolved_tool_calls_unlocked(self) -> bool:
        """Drop trailing unresolved assistant.tool_calls (and empty tail placeholder) on cancel."""
        msgs = self._ctrl._messages
        if not msgs:
            return False
        turn_start = next(
            (i + 1 for i in range(len(msgs) - 1, -1, -1) if msgs[i].get("role") == "user"),
            0,
        )
        changed = False
        for i in range(turn_start, len(msgs)):
            msg = msgs[i]
            if msg.get("role") != "assistant":
                continue
            raw_tcs = msg.get("tool_calls")
            if not isinstance(raw_tcs, list) or not raw_tcs:
                continue
            resolved_ids: set[str] = set()
            for j in range(i + 1, len(msgs)):
                nxt = msgs[j]
                if nxt.get("role") == "assistant":
                    break
                if nxt.get("role") == "tool" and nxt.get("id"):
                    resolved_ids.add(str(nxt["id"]))
            kept = [
                tc
                for tc in raw_tcs
                if isinstance(tc, dict) and tc.get("id") and str(tc["id"]) in resolved_ids
            ]
            if len(kept) != len(raw_tcs):
                msg["tool_calls"] = kept
                changed = True
        while (
            len(msgs) > turn_start
            and msgs[-1].get("role") == "assistant"
            and not msgs[-1].get("tool_calls")
            and not str(msgs[-1].get("content") or "").strip()
        ):
            msgs.pop()
            changed = True
        return changed

    def _on_cancelled(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        had_streaming = bool(ctrl._streaming_msg_by_id) or any(
            m.get("streaming") for m in ctrl._messages
        )
        self.finalize_streaming_messages_unlocked()
        removed_dangling_user = False
        if (
            (ev.get("before_turn") is True or not had_streaming)
            and ctrl._messages
            and ctrl._messages[-1].get("role") == "user"
        ):
            ctrl._messages.pop()
            removed_dangling_user = True
        cleaned_tool_calls = self._cleanup_trailing_unresolved_tool_calls_unlocked()
        ctrl._pending_approval = None
        ctrl._pending_args_by_id.clear()
        ctrl._session["phase"] = "idle"
        ctrl._session["step"] = 0
        ctrl._session["step_limit_reached"] = False
        ctrl._session["active_tool"] = None
        ctrl._session["active_tool"] = None
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._append_log_unlocked("session", "Текущий шаг отменён.")
        ctrl._emit_domain_unlocked(
            "state"
            if (had_streaming or removed_dangling_user or cleaned_tool_calls)
            else "session_status"
        )

    def _on_error(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        sync_history_bytes_unlocked(ctrl._session, ev)
        sync_history_limit_unlocked(ctrl._session, ev)
        removed_partial = False
        preserved_partial = False
        is_partial_ev = bool(ev.get("partial"))
        raw_err_id = ev.get("id")
        if raw_err_id is not None:
            err_id = str(raw_err_id)
            cached_msg = ctrl._streaming_msg_by_id.get(err_id)
            if cached_msg is not None and cached_msg.get("streaming") is True:
                ctrl._streaming_msg_by_id.pop(err_id, None)
            kept_msgs: list[dict] = []
            for m in ctrl._messages:
                if m.get("id") == err_id and m.get("streaming") is True:
                    has_content = bool(str(m.get("content") or ""))
                    has_reasoning = bool(str(m.get("reasoning") or ""))
                    if not has_content and not has_reasoning and not is_partial_ev:
                        removed_partial = True
                        continue
                    m["streaming"] = False
                    m["interrupted"] = True
                    preserved_partial = True
                kept_msgs.append(m)
            ctrl._messages = kept_msgs
        had_streaming = bool(ctrl._streaming_msg_by_id) or any(
            m.get("streaming") for m in ctrl._messages
        )
        if ctrl._session["phase"] in (
            "thinking",
            "streaming",
            "running_tool",
            "waiting_approval",
            "waiting_takeover",
        ):
            ctrl._session["phase"] = "idle"
            ctrl._session["step"] = 0
            self.finalize_streaming_messages_unlocked(
                mark_interrupted_if_nonempty=True,
                force_interrupted=is_partial_ev,
            )
        ctrl._session["active_tool"] = None
        ctrl._pending_approval = None
        ctrl._pending_args_by_id.clear()
        err_msg = self._redact_text_unlocked(
            str(ev.get("message") or "Неизвестная ошибка")
        )
        ctrl._session["last_error"] = err_msg
        err_entry = {
            "id": str(uuid.uuid4()),
            "role": "error",
            "content": err_msg,
            "ts": now_iso(),
        }
        trimmed = self.append_message_unlocked(err_entry)
        ctrl._dirty = True
        ctrl._state_seq += 1
        ctrl._append_log_unlocked("error", err_msg)
        ctrl._emit_domain_unlocked(
            "state"
            if (removed_partial or preserved_partial or trimmed or had_streaming)
            else "message",
            msg=err_entry,
        )

    def _on_api_key_status(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        key_set = bool(ev.get("api_key_set"))
        llm_health = dict(ctrl._health.get("llm") or {})
        llm_health["api_key_set"] = key_set
        if not key_set and llm_health.get("provider") in ("aimlapi", "openai"):
            llm_health["key_source"] = "none"
        ctrl._health["llm"] = llm_health
        ctrl._state_seq += 1
        ctrl._append_log_unlocked(
            "session",
            "API-ключ передан контейнеру сессии."
            if key_set
            else "API-ключ в контейнере сессии очищен.",
        )
        ctrl._emit_domain_unlocked("health")

    def _all_live_secrets_unlocked(self) -> tuple[str, ...]:
        eff_key, _ = self._ctrl._effective_api_key_unlocked()
        known = self._ctrl._all_persisted_redact_secrets_unlocked()
        if eff_key and eff_key not in known:
            return (eff_key, *known)
        return known

    def _redact_text_unlocked(self, text: str) -> str:
        secrets_tuple = self._all_live_secrets_unlocked()
        if not secrets_tuple:
            return text
        return redact_secret(text, extra_secrets=secrets_tuple)

    def _on_warning(self, _gen: int, ev: dict) -> None:
        warn_msg = self._redact_text_unlocked(str(ev.get("message") or "").strip())
        if warn_msg:
            self._ctrl._append_log_unlocked("warning", warn_msg)

    def _on_retry(self, _gen: int, ev: dict) -> None:
        ctrl = self._ctrl
        reset_msgs: list[dict] = []
        for msg in ctrl._messages:
            if (
                msg.get("streaming") is True
                and not str(msg.get("content") or "")
                and bool(str(msg.get("reasoning") or ""))
            ):
                msg["reasoning"] = ""
                reset_msgs.append(msg)
        if reset_msgs:
            ctrl._dirty = True
            ctrl._state_seq += 1
            if len(reset_msgs) == 1:
                ctrl._emit_domain_unlocked("message", msg=reset_msgs[0])
            else:
                ctrl._emit_domain_unlocked("state")

        reason = self._redact_text_unlocked(str(ev.get("reason") or "").strip())
        attempt = ev.get("attempt")
        max_retries = ev.get("max_retries")
        delay = ev.get("delay")
        parts: list[str] = []
        if attempt is not None and max_retries is not None:
            parts.append(f"попытка {attempt}/{max_retries}")
        elif attempt is not None:
            parts.append(f"попытка {attempt}")
        if delay is not None:
            parts.append(f"ожидание {delay}с")
        meta = f" ({', '.join(parts)})" if parts else ""
        msg = (
            f"Повторный запрос LLM{meta}: {reason}"
            if reason
            else f"Повторный запрос LLM{meta}."
        )
        ctrl._append_log_unlocked("warning", msg)
