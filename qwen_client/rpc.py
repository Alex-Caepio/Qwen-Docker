"""Conversation turn runner, interactive CLI (/bypass, /scope, /new, /quit), and RPC loop."""

from __future__ import annotations

import asyncio
from collections import deque
import copy
import inspect
import json
import math
import re
import sys
import threading
import uuid
import httpx

from qwen_common import (
    DEFAULT_CLOUD_MAX_TOOL_STEPS,
    MAX_TOOL_STEPS,
    parse_optional_positive_int_env,
    redact_secret,
    redact_url_credentials,
)
from qwen_client.config import (
    CONTEXT_OVERFLOW_RE,
    HISTORY_LIMIT,
    SCOPE_MAX_BYTES,
    _DEFAULT_SCOPE_READER,
    _emit,
    _read_scope,
    _read_scope_with_status,
    _resolve_bypass_state,
    _resolve_llm_config,
    _write_stream_delta,
    _write_stream_end,
    cap_scope_for_history,
    format_system_prompt,
    show,
)
from qwen_client.assessment_tools import public_assessment_args, public_assessment_tool_calls
from qwen_client.history import (
    _compact_history_if_needed,
    _effective_limits,
    _estimate_tokens,
    _estimate_tools_tokens,
    _history_bytes,
    _history_over_budget,
    _strip_think_blocks,
    ensure_valid_history_tail,
)
from qwen_client.loop_guard import ToolLoopGuard
from qwen_client.redaction import extract_assessment_secrets
from qwen_client.rpc_protocol import (
    _AsyncLineReader,
    _AsyncStdinDispatcher,
    _apply_set_bypass,
    _read_rpc_command,
    _wait_for_approval,
    reset_assessment_dispatcher,
    set_assessment_dispatcher,
)
from qwen_client.tool_guardrails import (
    _build_redaction_secrets,
    _get_read_scope_fn,
    _handle_tool_call,
    _invoke_call_fn,
    _redact_arg_value,
    _tool_start_args,
    _validate_tool_args,
    _validate_tool_target_url,
)


def _redact_tool_call_arguments(raw_args, secrets: tuple[str, ...]):
    """Redact credentials in non-assessment tool_call arguments without changing dict/str shape."""
    if isinstance(raw_args, dict):
        return _redact_arg_value(raw_args, secrets)
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped:
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return json.dumps(
                        _redact_arg_value(parsed, secrets), ensure_ascii=False
                    )
            except ValueError:
                pass
        return redact_secret(raw_args, extra_secrets=secrets)
    return raw_args


def _prepare_visible_tool_calls(
    tool_calls: list, secrets: tuple[str, ...]
) -> tuple[list, list]:
    """Return (event_tool_calls, history_tool_calls) with secrets redacted and dict args preserved in history."""
    base_calls = public_assessment_tool_calls(tool_calls, preserve_dict_args=True)
    event_calls: list = []
    history_calls: list = []
    for orig_call, clean_call in zip(tool_calls, base_calls):
        if not isinstance(clean_call, dict):
            event_calls.append(clean_call)
            history_calls.append(clean_call)
            continue
        fn = clean_call.get("function")
        if not isinstance(fn, dict):
            event_calls.append(clean_call)
            history_calls.append(clean_call)
            continue
        if fn.get("name") == "assessment_run":
            orig_fn = orig_call.get("function") if isinstance(orig_call, dict) else {}
            raw_orig_args = orig_fn.get("arguments") if isinstance(orig_fn, dict) else None
            pub_dict = (
                fn["arguments"]
                if isinstance(fn.get("arguments"), dict)
                else public_assessment_args(raw_orig_args)
            )
            ev_call = dict(clean_call)
            ev_call["function"] = dict(fn)
            event_calls.append(ev_call)
            hist_call = dict(clean_call)
            hist_call["function"] = {**fn, "arguments": pub_dict}
            history_calls.append(hist_call)
            continue

        redacted_args = _redact_tool_call_arguments(fn.get("arguments"), secrets)
        redacted_call = dict(clean_call)
        redacted_call["function"] = {**fn, "arguments": redacted_args}
        event_calls.append(redacted_call)
        history_calls.append(
            {**redacted_call, "function": dict(redacted_call["function"])}
        )
    return event_calls, history_calls


_MAX_AUTO_CONTINUATIONS = 3


_OPTIONAL_CHAT_KWARGS = ("on_reasoning_delta", "on_retry", "cancel_event")


def _rejected_optional_chat_kwarg(exc: TypeError, active_kwargs: dict) -> str | None:
    """Return optional callback kwarg rejected by a **kwargs wrapper's inner call, else None."""
    msg = str(exc)
    if "unexpected keyword argument" not in msg:
        return None
    for kw_name in _OPTIONAL_CHAT_KWARGS:
        if kw_name in active_kwargs and kw_name in msg:
            return kw_name
    return None


def _call_chat_fn(
    chat_fn,
    h,
    registry,
    on_delta,
    *,
    cancel_event=None,
    on_retry=None,
    on_reasoning_delta=None,
):
    """Invoke chat_fn forwarding on_delta / cancel_event / on_retry / on_reasoning_delta only if accepted."""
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
    if on_retry is not None and ("on_retry" in params or has_varkw):
        kwargs["on_retry"] = on_retry
    if on_reasoning_delta is not None and ("on_reasoning_delta" in params or has_varkw):
        kwargs["on_reasoning_delta"] = on_reasoning_delta

    def _invoke(kw: dict):
        if kw and ("on_delta" in kw):
            return chat_fn(h, registry, **kw)
        positional = [
            p
            for p in params.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        if len(positional) >= 3 or any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
        ):
            extra = {k: v for k, v in kw.items() if k != "on_delta"}
            return chat_fn(h, registry, on_delta, **extra)
        return chat_fn(h, registry)

    cur_kwargs = dict(kwargs)
    while True:
        try:
            return _invoke(cur_kwargs)
        except TypeError as exc:
            bad_kw = _rejected_optional_chat_kwarg(exc, cur_kwargs)
            if bad_kw is None:
                raise
            cur_kwargs.pop(bad_kw, None)


def _prepare_turn_scope(
    h: list,
    text: str,
    history_limit: int,
    *,
    is_rpc: bool,
) -> tuple[list, str]:
    """Load and bound SCOPE.md into system prompt, returning (updated_history, raw_scope)."""
    scope_fn = _get_read_scope_fn()
    if scope_fn is _read_scope:
        raw_scope, scope_truncated_at_read = _read_scope_with_status()
    else:
        raw_scope = scope_fn()
        scope_truncated_at_read = (
            f"[SCOPE.md truncated to {SCOPE_MAX_BYTES} bytes]" in raw_scope
        )
    fitted_scope, scope_truncated_for_limit = cap_scope_for_history(
        raw_scope, history_limit, user_text=text
    )
    if scope_truncated_at_read or scope_truncated_for_limit:
        warn_msg = (
            f"Предупреждение: SCOPE.md усечён до {len(fitted_scope.encode('utf-8'))} "
            f"байт для соблюдения лимита истории ({history_limit} байт)."
            if scope_truncated_for_limit
            else f"Предупреждение: SCOPE.md превысил SCOPE_MAX_BYTES ({SCOPE_MAX_BYTES}) и был усечён."
        )
        if is_rpc:
            _emit({"event": "warning", "message": warn_msg})
            print(warn_msg, file=sys.stderr, flush=True)
        else:
            show(warn_msg)

    system_prompt = format_system_prompt(fitted_scope)
    if not h:
        h = [dict(role="system", content=system_prompt)]
    elif isinstance(h[0], dict) and h[0].get("role") == "system":
        h[0]["content"] = system_prompt
    else:
        h.insert(0, dict(role="system", content=system_prompt))
    h.append(dict(role="user", content=text))
    return h, raw_scope


_CONTEXT_OVERFLOW_RE = CONTEXT_OVERFLOW_RE


def _is_context_overflow_error(exc: Exception) -> bool:
    """Return True if exc is a non-retryable HTTP/SSE status error indicating context overflow."""
    if not isinstance(exc, httpx.HTTPStatusError):
        return False
    resp = getattr(exc, "response", None)
    eff_status = getattr(exc, "effective_status", None)
    status = eff_status if eff_status is not None else getattr(resp, "status_code", None)
    if status not in (400, 413, 422, 200, None):
        return False
    parts = [str(exc) or ""]
    if resp is not None:
        try:
            if getattr(resp, "is_stream_consumed", True):
                txt = getattr(resp, "text", "") or ""
                if txt:
                    parts.append(str(txt))
        except Exception:
            pass
    return _CONTEXT_OVERFLOW_RE.search("\n".join(parts)) is not None


def _compact_for_context_overflow(
    h: list,
    registry: dict,
    history_limit: int,
    current_token_limit: int | None,
    max_tokens: int | None,
    *,
    token_scale: float = 1.0,
) -> tuple[int, bool]:
    """Tighten token_limit below current prompt tokens and compact h; return (new_token_limit, shrunk)."""
    prev_bytes = _history_bytes(h)
    prev_tokens = _estimate_tokens(h)
    tools_tokens = _estimate_tools_tokens(registry)
    scale = max(1.0, float(token_scale or 1.0))
    cur_est_prompt = prev_tokens + tools_tokens
    cur_prompt_tokens = int(round(cur_est_prompt * scale))

    base_limit = (
        cur_prompt_tokens
        if current_token_limit is None
        else min(current_token_limit, cur_prompt_tokens)
    )
    target_hist_tokens = max(64, (prev_tokens * 2) // 3)
    target_scaled = int(round((target_hist_tokens + tools_tokens) * scale))
    new_token_limit = min(base_limit - 1, target_scaled)
    min_floor = int(round((tools_tokens + 64) * scale))
    new_token_limit = max(min_floor, new_token_limit)
    if new_token_limit >= cur_prompt_tokens and prev_tokens > 64:
        step_down = max(64, prev_tokens - max(1, prev_tokens // 3))
        new_token_limit = int(round((tools_tokens + step_down) * scale))

    _compact_history_if_needed(
        h,
        history_limit,
        tools=registry,
        token_limit=new_token_limit,
        max_tokens=max_tokens,
        token_scale=scale,
    )
    shrunk = _history_bytes(h) < prev_bytes or _estimate_tokens(h) < prev_tokens
    return new_token_limit, shrunk


def _check_turn_history_budget(
    h: list,
    registry: dict,
    history_limit: int,
    max_tokens: int | None,
    *,
    token_limit: int | None = None,
    token_scale: float = 1.0,
    is_rpc: bool,
) -> bool:
    """Compact history and report True if it still exceeds the effective turn budget."""
    _compact_history_if_needed(
        h,
        history_limit,
        tools=registry,
        token_limit=token_limit,
        max_tokens=max_tokens,
        token_scale=token_scale,
    )
    effective_byte_limit, effective_token_limit = _effective_limits(
        history_limit,
        tools=registry,
        token_limit=token_limit,
        max_tokens=max_tokens,
        token_scale=token_scale,
    )
    if not _history_over_budget(h, effective_byte_limit, effective_token_limit):
        return False

    limit_msg = "Лимит истории. Начни заново через /new."
    ensure_valid_history_tail(h, limit_msg)
    if is_rpc:
        _emit(
            {
                "event": "history_limit",
                "message": limit_msg,
                "history_bytes": _history_bytes(h),
                "history_limit": history_limit,
            }
        )
    else:
        show(limit_msg)
    return True


def _update_usage_calibration(
    m: dict,
    sent_est_tokens: int,
    active_token_scale: float,
    active_turn_state: dict,
    *,
    is_rpc: bool,
) -> float:
    """Track usage.prompt_tokens against _estimate_tokens and warn on significant underestimation."""
    usage = m.get("usage")
    if not isinstance(usage, dict):
        return active_token_scale
    raw_pt = usage.get("prompt_tokens")
    if isinstance(raw_pt, bool) or not isinstance(raw_pt, int) or raw_pt <= 0:
        return active_token_scale
    active_turn_state["last_prompt_tokens"] = raw_pt
    if sent_est_tokens <= 0:
        return active_token_scale
    ratio = raw_pt / sent_est_tokens
    if ratio > 1.25 and (raw_pt - sent_est_tokens) >= 100:
        new_scale = min(5.0, max(active_token_scale, ratio))
        warned_scale = float(active_turn_state.get("calibration_warned_scale") or 1.0)
        if new_scale > warned_scale * 1.15:
            active_turn_state["calibration_warned_scale"] = new_scale
            warn_msg = (
                f"Предупреждение: фактическое число токенов промпта ({raw_pt}) "
                f"значительно превышает оценку ({sent_est_tokens}, коэффициент {new_scale:.2f}x); "
                "порог сжатия истории скорректирован."
            )
            if is_rpc:
                _emit({"event": "warning", "message": warn_msg})
            else:
                show(warn_msg)
        active_turn_state["token_scale"] = new_scale
        return new_scale
    return active_token_scale


def _make_delta_callback(
    stream_id: str,
    streamed: list[bool],
    *,
    is_rpc: bool,
    cancel_event: threading.Event | None,
    turn_state: dict | None,
):
    """Prepare stream output state for one step and return its chunk delta callback."""
    if is_rpc:
        _emit({"event": "status", "state": "thinking"})
        _emit({"event": "assistant_start", "id": stream_id})

        def on_rpc_delta(delta, sid=stream_id, state=streamed):
            if not delta:
                return
            if cancel_event is not None and cancel_event.is_set():
                return
            if turn_state is not None and turn_state.get("cancelled"):
                return
            state[0] = True
            if turn_state is not None and isinstance(turn_state.get("partial_content"), list):
                turn_state["partial_content"].append(delta)
            _emit({"event": "assistant_delta", "id": sid, "delta": delta})

        return on_rpc_delta

    def on_cli_delta(delta, state=streamed):
        if not delta:
            return
        if cancel_event is not None and cancel_event.is_set():
            return
        if turn_state is not None and turn_state.get("cancelled"):
            return
        state[0] = True
        if turn_state is not None and isinstance(turn_state.get("partial_content"), list):
            turn_state["partial_content"].append(delta)
        _write_stream_delta(delta)

    return on_cli_delta


def _make_reasoning_delta_callback(
    stream_id: str,
    *,
    is_rpc: bool,
    cancel_event: threading.Event | None,
    turn_state: dict | None,
):
    """Return RPC reasoning_delta callback (without marking content streamed_any), or None for CLI."""
    if not is_rpc:
        return None

    def on_rpc_reasoning_delta(delta, sid=stream_id):
        if not delta:
            return
        if cancel_event is not None and cancel_event.is_set():
            return
        if turn_state is not None and turn_state.get("cancelled"):
            return
        if turn_state is not None and isinstance(turn_state.get("partial_reasoning"), list):
            turn_state["partial_reasoning"].append(delta)
        _emit({"event": "reasoning_delta", "id": sid, "delta": delta})

    return on_rpc_reasoning_delta


async def _invoke_turn_chat(
    chat_fn,
    h: list,
    registry: dict,
    on_delta,
    *,
    cancel_event: threading.Event | None,
    on_retry,
    on_reasoning_delta=None,
):
    """Execute sync or async chat_fn without blocking the asyncio event loop."""
    active_opt = {
        "cancel_event": cancel_event,
        "on_retry": on_retry,
        "on_reasoning_delta": on_reasoning_delta,
    }
    while True:
        try:
            if inspect.iscoroutinefunction(chat_fn):
                return await _call_chat_fn(
                    chat_fn,
                    h,
                    registry,
                    on_delta,
                    cancel_event=active_opt["cancel_event"],
                    on_retry=active_opt["on_retry"],
                    on_reasoning_delta=active_opt["on_reasoning_delta"],
                )
            result = await asyncio.to_thread(
                _call_chat_fn,
                chat_fn,
                h,
                registry,
                on_delta,
                cancel_event=active_opt["cancel_event"],
                on_retry=active_opt["on_retry"],
                on_reasoning_delta=active_opt["on_reasoning_delta"],
            )
            if inspect.isawaitable(result):
                result = await result
            return result
        except TypeError as exc:
            non_none = {k: v for k, v in active_opt.items() if v is not None}
            bad_kw = _rejected_optional_chat_kwarg(exc, non_none)
            if bad_kw is None:
                raise
            active_opt[bad_kw] = None


def _rollback_chat_cancel(
    h: list,
    step: int,
    step_base_len: int,
    prev_len: int,
    *,
    is_rpc: bool,
    cancel_event: threading.Event | None,
    turn_state: dict | None,
) -> None:
    """Cleanly preserve partial output or roll back history when chat_fn is cancelled."""
    if turn_state is not None:
        turn_state["cancelled"] = True
    if cancel_event is not None:
        cancel_event.set()
    del h[step_base_len:]
    if is_rpc and turn_state is not None and turn_state.get("stream_id"):
        partial = "".join(turn_state.get("partial_content") or [])
        h.append(
            {
                "role": "assistant",
                "content": partial or "[Запрос отменён пользователем]",
            }
        )
        turn_state["history"] = h
    elif step == 0:
        del h[prev_len:]
    else:
        ensure_valid_history_tail(h, "[Запрос отменён пользователем]")


def _handle_chat_error(
    h: list,
    exc: Exception,
    step: int,
    prev_len: int,
    stream_id: str,
    streamed: list[bool],
    turn_secrets: set[str],
    history_limit: int,
    *,
    is_rpc: bool,
    turn_state: dict | None,
) -> None:
    """Redact, repair history, and emit/display a model error (re-raising non-HTTP CLI bugs)."""
    if not is_rpc and not isinstance(exc, (httpx.HTTPError, ValueError)):
        if streamed[0]:
            _write_stream_end()
        raise exc
    err_msg = redact_secret(
        str(exc) or type(exc).__name__,
        extra_secrets=_build_redaction_secrets(turn_secrets),
    )
    partial_list = (
        turn_state.get("partial_content")
        if turn_state is not None and isinstance(turn_state.get("partial_content"), list)
        else []
    )
    partial_text = "".join(partial_list)
    has_partial = bool(streamed[0] or partial_text)
    if step == 0:
        if has_partial:
            h.append(
                {
                    "role": "assistant",
                    "content": partial_text
                    or f"[Частичный ответ прерван из-за ошибки: {err_msg}]",
                }
            )
        else:
            del h[prev_len:]
    else:
        if has_partial and partial_text:
            h.append({"role": "assistant", "content": partial_text})
        else:
            ensure_valid_history_tail(h, f"[Запрос прерван из-за ошибки: {err_msg}]")
    if turn_state is not None:
        turn_state["stream_id"] = None
        turn_state["history"] = h
    if is_rpc:
        _emit(
            {
                "event": "error",
                "id": stream_id,
                "message": err_msg,
                "partial": has_partial,
                "history_bytes": _history_bytes(h),
                "history_limit": history_limit,
            }
        )
        return
    if streamed[0]:
        _write_stream_end()
    show(err_msg)


def _collect_and_prepare_step_tools(
    tool_calls: list,
    step: int,
    turn_secrets: set[str],
) -> tuple[list, list]:
    """Normalize tool call IDs/types and produce redacted event/history call lists."""
    step_call_secrets: list[str] = list(turn_secrets)
    for idx, call in enumerate(tool_calls):
        if not isinstance(call, dict):
            continue
        raw_id = call.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            call["id"] = f"call_{step}_{idx}"
        call.setdefault("type", "function")
        fn = call.get("function")
        if isinstance(fn, dict) and fn.get("name") == "assessment_run":
            step_call_secrets.extend(extract_assessment_secrets(fn.get("arguments")))
    step_secrets = _build_redaction_secrets(step_call_secrets)
    return _prepare_visible_tool_calls(tool_calls, step_secrets)


def _emit_step_assistant_output(
    m: dict,
    content: str,
    visible_tool_calls: list,
    stream_id: str,
    streamed: list[bool],
    h: list,
    history_limit: int,
    *,
    is_rpc: bool,
) -> None:
    """Emit/print the assistant step result and any generation-truncation warning."""
    if is_rpc:
        assistant_ev: dict = {
            "event": "assistant",
            "id": stream_id,
            "content": content,
            "tool_calls": visible_tool_calls,
            "history_bytes": _history_bytes(h),
            "history_limit": history_limit,
        }
        if m.get("finish_reason"):
            assistant_ev["finish_reason"] = m["finish_reason"]
        reasoning = m.get("reasoning") or m.get("reasoning_content")
        if isinstance(reasoning, str) and reasoning:
            assistant_ev["reasoning"] = reasoning
        if isinstance(m.get("usage"), dict):
            assistant_ev["usage"] = m["usage"]
        _emit(assistant_ev)
    elif streamed[0]:
        _write_stream_end()
    elif content:
        show(content)

    if m.get("truncated") or m.get("finish_reason") in ("length", "max_tokens"):
        trunc_msg = (
            "Предупреждение: ответ модели был обрезан по лимиту генерации "
            f"(finish_reason={m.get('finish_reason')})."
        )
        if is_rpc:
            _emit({"event": "warning", "message": trunc_msg})
            print(trunc_msg, file=sys.stderr, flush=True)
        else:
            show(trunc_msg)


def _handle_loop_guard_stop(
    m: dict,
    content: str,
    stop_notice: str,
    stream_id: str,
    streamed: list[bool],
    h: list,
    history_limit: int,
    *,
    is_rpc: bool,
    active_turn_state: dict,
) -> None:
    """Finalize turn cleanly when ToolLoopGuard aborts a repetitive/stagnant loop."""
    stripped_text = _strip_think_blocks(content, has_tool_calls=False)
    combined_notice = (
        f"{stripped_text.rstrip()}\n\n{stop_notice}"
        if stripped_text and stripped_text != "[thinking omitted]"
        else stop_notice
    )
    h.append({"role": m.get("role") or "assistant", "content": combined_notice})
    active_turn_state["stream_id"] = None
    if is_rpc:
        _emit({"event": "warning", "message": stop_notice})
        _emit_step_assistant_output(
            m,
            combined_notice,
            [],
            stream_id,
            streamed,
            h,
            history_limit,
            is_rpc=True,
        )
        return
    if streamed[0]:
        _write_stream_end()
        show(stop_notice)
    else:
        show(combined_notice)


def _rollback_tool_cancel(
    h: list,
    hist_msg: dict,
    history_tool_calls: list,
    visible_tool_calls: list,
    content: str,
    step: int,
    step_base_len: int,
    prev_len: int,
    stream_id: str,
    *,
    is_rpc: bool,
    cancel_event: threading.Event | None,
    turn_state: dict | None,
) -> None:
    """Preserve completed tool calls or cleanly unwind the cancelled step."""
    if turn_state is not None:
        turn_state["cancelled"] = True
    if cancel_event is not None:
        cancel_event.set()
    completed_count = max(0, len(h) - (step_base_len + 1))
    if completed_count > 0:
        hist_msg["tool_calls"] = history_tool_calls[:completed_count]
        ensure_valid_history_tail(h, "[Запрос отменён пользователем]")
        if is_rpc and turn_state is not None:
            turn_state["history"] = h
            turn_state["cancelled_assistant_id"] = stream_id
            turn_state["cancelled_assistant_content"] = content
            turn_state["cancelled_assistant_tool_calls"] = visible_tool_calls[
                :completed_count
            ]
        return

    del h[step_base_len:]
    if is_rpc:
        cancel_content = content or "[Запрос отменён пользователем]"
        h.append({"role": "assistant", "content": cancel_content})
        if turn_state is not None:
            turn_state["history"] = h
            turn_state["cancelled_assistant_id"] = stream_id
            turn_state["cancelled_assistant_content"] = cancel_content
            turn_state["cancelled_assistant_tool_calls"] = []
    elif step == 0:
        del h[prev_len:]
    else:
        ensure_valid_history_tail(h, "[Запрос отменён пользователем]")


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
    max_tokens: int | None = None,
    token_limit: int | None = None,
    token_scale: float = 1.0,
    cancel_event: threading.Event | None = None,
    redact_secrets=(),
    turn_state: dict | None = None,
    emit_idle: bool = True,
):
    """Run one conversation turn (up to max_steps iterations) for CLI or RPC."""
    if bypass_state is None:
        bypass_state = {"enabled": False}
    turn_secrets: set[str] = set(redact_secrets or ())
    active_max_steps = MAX_TOOL_STEPS if max_steps is None else max_steps
    active_token_limit = (
        token_limit
        if token_limit is not None
        else parse_optional_positive_int_env("LLM_TOKEN_LIMIT")
    )
    had_system_prefix = bool(
        h and isinstance(h[0], dict) and h[0].get("role") == "system"
    )
    prev_len = len(h)

    h, _ = _prepare_turn_scope(h, text, history_limit, is_rpc=is_rpc)
    if prev_len > 0 and not had_system_prefix:
        prev_len += 1
    active_turn_state = turn_state if turn_state is not None else {}
    active_turn_state["assessment_runs"] = 0
    active_turn_state["learned_token_limit"] = active_token_limit
    active_token_scale = float(active_turn_state.get("token_scale") or token_scale or 1.0)
    if active_token_scale < 1.0:
        active_token_scale = 1.0
    active_turn_state["token_scale"] = active_token_scale
    if turn_state is not None:
        turn_state["history"] = h
        turn_state["cancelled"] = False

    on_retry = (lambda info: _emit({"event": "retry", **info})) if is_rpc else None
    length_continuations = 0
    last_step_had_tools = False
    last_step_truncated_at_limit = False
    completed_all_steps = True
    loop_guard = ToolLoopGuard()

    for step in range(active_max_steps):
        last_step_had_tools = False
        last_step_truncated_at_limit = False
        if _check_turn_history_budget(
            h,
            registry,
            history_limit,
            max_tokens,
            token_limit=active_token_limit,
            token_scale=active_token_scale,
            is_rpc=is_rpc,
        ):
            completed_all_steps = False
            break
        if step == 0:
            prev_len = min(prev_len, max(0, len(h) - 1))

        if is_rpc:
            _emit(
                {
                    "event": "step_progress",
                    "step": step + 1,
                    "max_steps": active_max_steps,
                }
            )

        step_base_len = len(h)
        stream_id = f"step_{step}_{uuid.uuid4().hex[:8]}"
        streamed = [False]
        active_turn_state["stream_id"] = stream_id if is_rpc else None
        active_turn_state["partial_content"] = []
        active_turn_state["partial_reasoning"] = []

        on_delta = _make_delta_callback(
            stream_id,
            streamed,
            is_rpc=is_rpc,
            cancel_event=cancel_event,
            turn_state=active_turn_state,
        )
        on_reasoning_delta = _make_reasoning_delta_callback(
            stream_id,
            is_rpc=is_rpc,
            cancel_event=cancel_event,
            turn_state=active_turn_state,
        )

        m = None
        step_failed = False
        for overflow_attempt in range(3):
            sent_est_tokens = _estimate_tokens(h) + _estimate_tools_tokens(registry)
            try:
                m = await _invoke_turn_chat(
                    chat_fn,
                    h,
                    registry,
                    on_delta,
                    cancel_event=cancel_event,
                    on_retry=on_retry,
                    on_reasoning_delta=on_reasoning_delta,
                )
                active_token_scale = _update_usage_calibration(
                    m,
                    sent_est_tokens,
                    active_token_scale,
                    active_turn_state,
                    is_rpc=is_rpc,
                )
                if overflow_attempt > 0 and active_token_limit is not None:
                    usage_obj = m.get("usage")
                    raw_pt = (
                        usage_obj.get("prompt_tokens")
                        if isinstance(usage_obj, dict)
                        else None
                    )
                    if (
                        isinstance(raw_pt, int)
                        and not isinstance(raw_pt, bool)
                        and raw_pt > 0
                    ):
                        post_prompt_tokens = raw_pt
                    else:
                        post_prompt_tokens = int(
                            round(sent_est_tokens * active_token_scale)
                        )
                    if post_prompt_tokens > active_token_limit:
                        active_token_limit = post_prompt_tokens
                        active_turn_state["learned_token_limit"] = active_token_limit
                break
            except asyncio.CancelledError:
                _rollback_chat_cancel(
                    h,
                    step,
                    step_base_len,
                    prev_len,
                    is_rpc=is_rpc,
                    cancel_event=cancel_event,
                    turn_state=turn_state,
                )
                raise
            except Exception as exc:
                if (
                    overflow_attempt < 2
                    and not streamed[0]
                    and _is_context_overflow_error(exc)
                ):
                    active_token_limit, shrunk = _compact_for_context_overflow(
                        h,
                        registry,
                        history_limit,
                        active_token_limit,
                        max_tokens,
                        token_scale=active_token_scale,
                    )
                    if shrunk:
                        active_turn_state["learned_token_limit"] = active_token_limit
                        if step == 0:
                            prev_len = min(prev_len, max(0, len(h) - 1))
                        step_base_len = len(h)
                        active_turn_state["history"] = h
                        active_turn_state["partial_content"] = []
                        active_turn_state["partial_reasoning"] = []
                        warn_msg = (
                            "Превышен лимит контекста модели; история сжата, "
                            f"повторная попытка ({overflow_attempt + 1}/2)."
                        )
                        if is_rpc:
                            _emit({"event": "warning", "message": warn_msg})
                        else:
                            show(warn_msg)
                        continue
                _handle_chat_error(
                    h,
                    exc,
                    step,
                    prev_len,
                    stream_id,
                    streamed,
                    turn_secrets,
                    history_limit,
                    is_rpc=is_rpc,
                    turn_state=active_turn_state,
                )
                completed_all_steps = False
                step_failed = True
                break

        if step_failed or m is None:
            break

        content = m.get("content") or ""
        tool_calls = m.get("tool_calls") or []
        if tool_calls:
            is_truncated_step = bool(
                m.get("truncated")
                or m.get("finish_reason") in ("length", "max_tokens")
            )
            should_stop_loop, _loop_kind, stop_notice = loop_guard.check_before_tools(
                tool_calls,
                step=step,
                active_max_steps=active_max_steps,
                truncated=is_truncated_step,
            )
            if should_stop_loop and stop_notice:
                _handle_loop_guard_stop(
                    m,
                    content,
                    stop_notice,
                    stream_id,
                    streamed,
                    h,
                    history_limit,
                    is_rpc=is_rpc,
                    active_turn_state=active_turn_state,
                )
                completed_all_steps = False
                break

        visible_tool_calls, history_tool_calls = _collect_and_prepare_step_tools(
            tool_calls, step, turn_secrets
        )
        hist_content = _strip_think_blocks(content, has_tool_calls=bool(tool_calls))
        hist_msg: dict = {
            "role": m.get("role") or "assistant",
            "content": hist_content,
        }
        if tool_calls:
            hist_msg["tool_calls"] = history_tool_calls
        h.append(hist_msg)

        active_turn_state["stream_id"] = None

        _emit_step_assistant_output(
            m,
            content,
            visible_tool_calls,
            stream_id,
            streamed,
            h,
            history_limit,
            is_rpc=is_rpc,
        )

        if not tool_calls:
            is_truncated = bool(
                m.get("truncated")
                or m.get("finish_reason") in ("length", "max_tokens")
            )
            if is_truncated:
                if (
                    step + 1 < active_max_steps
                    and length_continuations < _MAX_AUTO_CONTINUATIONS
                ):
                    length_continuations += 1
                    h.append(
                        {
                            "role": "user",
                            "content": "Продолжай с места остановки, не повторяя уже написанное.",
                        }
                    )
                    active_turn_state["history"] = h
                    continue
                if (
                    step + 1 >= active_max_steps
                    and length_continuations < _MAX_AUTO_CONTINUATIONS
                ):
                    last_step_truncated_at_limit = True
                    break
            completed_all_steps = False
            break

        step_tool_results: list[tuple[str, bool]] = []
        try:
            for idx, c in enumerate(tool_calls):
                active_turn_state["last_tool_is_error"] = False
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
                    redact_secrets=turn_secrets,
                    turn_state=active_turn_state,
                )
                if should_quit:
                    del h[step_base_len:]
                    ensure_valid_history_tail(h, "[Сессия завершена]")
                    return h, True
                h.append(tool_msg)
                step_tool_results.append(
                    (
                        str(tool_msg.get("content") or ""),
                        bool(active_turn_state.get("last_tool_is_error")),
                    )
                )
        except asyncio.CancelledError:
            _rollback_tool_cancel(
                h,
                hist_msg,
                history_tool_calls,
                visible_tool_calls,
                content,
                step,
                step_base_len,
                prev_len,
                stream_id,
                is_rpc=is_rpc,
                cancel_event=cancel_event,
                turn_state=turn_state,
            )
            raise
        _nudge_kind, nudge_text = loop_guard.record_after_tools(
            tool_calls,
            step_tool_results,
            step=step,
            active_max_steps=active_max_steps,
        )
        if nudge_text and h and isinstance(h[-1], dict) and h[-1].get("role") == "tool":
            h[-1]["content"] = f"{h[-1].get('content') or ''}{nudge_text}"
            if is_rpc:
                _emit({"event": "warning", "message": nudge_text.strip("[]\n ")})
        last_step_had_tools = True

    if (
        completed_all_steps
        and active_max_steps > 0
        and (last_step_had_tools or last_step_truncated_at_limit)
    ):
        notice = (
            f"Достигнут лимит шагов за один запрос ({active_max_steps}). "
            "Напишите «продолжай», чтобы продолжить работу."
        )
        if last_step_had_tools:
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
        if is_rpc:
            _emit(
                {
                    "event": "step_limit",
                    "steps": active_max_steps,
                    "message": notice,
                }
            )
        else:
            show(notice)

    if is_rpc and emit_idle:
        _emit({"event": "status", "state": "idle"})
    return h, False


def _new_session_token_state(initial_token_limit: int | None) -> dict:
    """Create session-scoped token limit and calibration state across turns."""
    return {
        "learned_token_limit": initial_token_limit,
        "token_scale": 1.0,
        "calibration_warned_scale": 1.0,
    }


def _seed_turn_token_state(
    turn_state: dict,
    session_state: dict | None,
    fallback_token_limit: int | None,
) -> tuple[int | None, float]:
    """Populate turn_state with session token limit/calibration and return (token_limit, token_scale)."""
    eff_limit = (
        session_state.get("learned_token_limit")
        if session_state is not None and session_state.get("learned_token_limit") is not None
        else fallback_token_limit
    )
    eff_scale = (
        float(session_state.get("token_scale") or 1.0)
        if session_state is not None
        else 1.0
    )
    eff_warned = (
        float(session_state.get("calibration_warned_scale") or 1.0)
        if session_state is not None
        else 1.0
    )
    turn_state["learned_token_limit"] = eff_limit
    turn_state["token_scale"] = eff_scale
    turn_state["calibration_warned_scale"] = eff_warned
    return eff_limit, eff_scale


def _sync_session_token_state(session_state: dict | None, turn_state: dict) -> None:
    """Persist learned token limit and calibration values back into session_state."""
    if session_state is None:
        return
    for key in ("learned_token_limit", "token_scale", "calibration_warned_scale"):
        if turn_state.get(key) is not None:
            session_state[key] = turn_state[key]


async def _run_cli(
    cur,
    registry: dict,
    chat_fn,
    call_fn,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
    max_steps: int | None = None,
    llm_config: dict | None = None,
) -> None:
    """Run the interactive CLI chat loop."""
    bypass_state = _resolve_bypass_state(cur, bypass_state)
    active_max_steps = max_steps
    if active_max_steps is None:
        if llm_config and llm_config.get("max_steps") is not None:
            active_max_steps = llm_config["max_steps"]
        else:
            try:
                active_max_steps = _resolve_llm_config(cur)["max_steps"]
            except Exception:
                active_max_steps = MAX_TOOL_STEPS
    active_secrets: tuple[str, ...] = ()
    if isinstance(llm_config, dict):
        cli_key = str(llm_config.get("api_key") or "").strip()
        if cli_key:
            active_secrets = (cli_key,)
    cli_max_tokens = llm_config.get("max_tokens") if isinstance(llm_config, dict) else None
    cli_token_limit = llm_config.get("token_limit") if isinstance(llm_config, dict) else None
    session_state = _new_session_token_state(cli_token_limit)
    show(
        "/new очищает историю, /bypass переключает авто-разрешение, "
        "/scope показывает SCOPE.md, /quit завершает чат. Сеть Bash "
        + ("включена" if getattr(cur, "network", False) else "выключена")
    )
    h: list = []
    while True:
        try:
            q = await asyncio.to_thread(input, "> ")
        except (EOFError, KeyboardInterrupt, asyncio.CancelledError):
            return
        cmd_text = q.strip()
        if not cmd_text:
            continue
        if cmd_text == "/quit":
            return
        if cmd_text == "/new":
            h = []
            show("История очищена.")
            continue
        if cmd_text == "/bypass":
            bypass_state["enabled"] = not bool(bypass_state.get("enabled"))
            show(
                "Авто-разрешение инструментов: "
                + ("ВКЛ" if bypass_state["enabled"] else "ВЫКЛ")
            )
            continue
        if cmd_text == "/scope":
            scope_fn = _get_read_scope_fn()
            if scope_fn is _read_scope:
                _DEFAULT_SCOPE_READER._reset_cache()
            scope_text = scope_fn().strip()
            show(scope_text if scope_text else "SCOPE.md не задан или пуст.")
            continue
        turn_state: dict = {}
        eff_token_limit, eff_token_scale = _seed_turn_token_state(
            turn_state, session_state, cli_token_limit
        )
        try:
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
                max_tokens=cli_max_tokens,
                token_limit=eff_token_limit,
                token_scale=eff_token_scale,
                redact_secrets=active_secrets,
                turn_state=turn_state,
            )
        except asyncio.CancelledError:
            show("Запрос отменён.")
            return
        finally:
            _sync_session_token_state(session_state, turn_state)


def _normalize_redacted_content(
    raw_content: object, secrets: tuple[str, ...]
) -> str:
    """Coerce message content to string and scrub secrets."""
    if raw_content is None:
        text = ""
    elif isinstance(raw_content, str):
        text = raw_content
    else:
        text = str(raw_content)
    return redact_secret(text, extra_secrets=secrets)


def _redact_rpc_tool_call_args(
    fn_name: object, raw_args: object, secrets: tuple[str, ...]
):
    """Redact tool_call arguments including extracted assessment_run credentials."""
    tc_secrets = secrets
    if fn_name == "assessment_run":
        extra = extract_assessment_secrets(raw_args)
        if extra:
            tc_secrets = _build_redaction_secrets((*secrets, *extra))
    return _redact_tool_call_arguments(raw_args, tc_secrets)


def _sanitize_rpc_tool_calls(
    raw_calls: object,
    msg_idx: int,
    secrets: tuple[str, ...],
) -> list[dict]:
    """Validate and redact assistant tool_calls entries for RPC history restore."""
    if not isinstance(raw_calls, list) or not raw_calls:
        return []
    sanitized_calls: list[dict] = []
    used_ids: set[str] = set()
    for tc_idx, tc in enumerate(raw_calls):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict):
            continue
        raw_name = fn.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        fn_name = raw_name.strip()

        raw_id = tc.get("id")
        tc_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else ""
        if not tc_id or tc_id in used_ids:
            candidate = f"call_{msg_idx}_{tc_idx}"
            suffix = 0
            while candidate in used_ids:
                suffix += 1
                candidate = f"call_{msg_idx}_{tc_idx}_{suffix}"
            tc_id = candidate
        used_ids.add(tc_id)

        raw_args = fn.get("arguments")
        if raw_args is None:
            norm_args: object = {}
        elif isinstance(raw_args, (dict, str)):
            norm_args = raw_args
        else:
            norm_args = str(raw_args)

        sanitized_calls.append(
            {
                "id": tc_id,
                "type": "function",
                "function": {
                    "name": fn_name,
                    "arguments": _redact_rpc_tool_call_args(
                        fn_name, norm_args, secrets
                    ),
                },
            }
        )
    return sanitized_calls


def _sanitize_rpc_history(raw_history: list, secrets=()) -> list[dict]:
    """Validate, redact, and repair restored RPC conversation history messages."""
    if not isinstance(raw_history, list):
        return []
    norm_secrets = _build_redaction_secrets(secrets)
    sanitized: list[dict] = []
    pending_tool_call_ids: deque[str] = deque()

    for msg_idx, msg in enumerate(raw_history):
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role not in ("user", "assistant", "tool"):
            continue

        content = _normalize_redacted_content(msg.get("content"), norm_secrets)

        if role == "user":
            pending_tool_call_ids.clear()
            sanitized.append({"role": "user", "content": content})
            continue

        if role == "assistant":
            pending_tool_call_ids.clear()
            entry: dict = {"role": "assistant", "content": content}
            tool_calls = _sanitize_rpc_tool_calls(
                msg.get("tool_calls"), msg_idx, norm_secrets
            )
            if tool_calls:
                entry["tool_calls"] = tool_calls
                for tc in tool_calls:
                    pending_tool_call_ids.append(tc["id"])
            sanitized.append(entry)
            continue

        if not pending_tool_call_ids:
            continue
        raw_tc_id = msg.get("tool_call_id")
        tc_id = (
            raw_tc_id.strip()
            if isinstance(raw_tc_id, str) and raw_tc_id.strip()
            else ""
        )
        if tc_id:
            if tc_id not in pending_tool_call_ids:
                continue
            pending_tool_call_ids.remove(tc_id)
        else:
            tc_id = pending_tool_call_ids.popleft()

        tool_entry: dict = {"role": "tool"}
        raw_tool_name = msg.get("tool_name")
        if isinstance(raw_tool_name, str) and raw_tool_name.strip():
            tool_entry["tool_name"] = redact_secret(
                raw_tool_name.strip(), extra_secrets=norm_secrets
            )
        tool_entry["tool_call_id"] = tc_id
        tool_entry["content"] = content
        sanitized.append(tool_entry)

    ensure_valid_history_tail(sanitized, "[Сессия восстановлена]")
    return sanitized


def _export_rpc_history(h: list, secrets=()) -> list[dict]:
    """Return deep-copied, secret-redacted non-system conversation history for RPC sync."""
    if not isinstance(h, list):
        return []
    norm_secrets = _build_redaction_secrets(secrets)
    exported: list[dict] = []
    for msg in h:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role == "system" or not isinstance(role, str) or not role:
            continue
        entry = copy.deepcopy(msg)
        entry["content"] = _normalize_redacted_content(
            entry.get("content"), norm_secrets
        )
        raw_tcs = entry.get("tool_calls")
        if isinstance(raw_tcs, list):
            for tc in raw_tcs:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function")
                if not isinstance(fn, dict):
                    continue
                if "arguments" in fn:
                    fn["arguments"] = _redact_rpc_tool_call_args(
                        fn.get("name"), fn.get("arguments"), norm_secrets
                    )
        if role == "tool" and isinstance(entry.get("tool_name"), str):
            entry["tool_name"] = redact_secret(
                entry["tool_name"], extra_secrets=norm_secrets
            )
        exported.append(entry)
    return exported


def _restore_rpc_session_state(
    session_state: dict,
    raw_state: object,
    *,
    default_token_limit: int | None = None,
) -> None:
    """Safely validate and apply restored session_state token calibration fields."""
    if not isinstance(raw_state, dict):
        return
    if "learned_token_limit" in raw_state:
        raw_limit = raw_state.get("learned_token_limit")
        if raw_limit is None:
            session_state["learned_token_limit"] = default_token_limit
        elif (
            isinstance(raw_limit, int)
            and not isinstance(raw_limit, bool)
            and raw_limit > 0
        ):
            session_state["learned_token_limit"] = raw_limit

    for scale_key in ("token_scale", "calibration_warned_scale"):
        if scale_key not in raw_state:
            continue
        raw_val = raw_state.get(scale_key)
        if raw_val is None or isinstance(raw_val, bool):
            continue
        if not isinstance(raw_val, (int, float)):
            continue
        val = float(raw_val)
        if not math.isfinite(val):
            continue
        session_state[scale_key] = val if val >= 1.0 else 1.0


def _emit_history_state(
    h: list,
    secrets,
    active_history_limit: int,
    session_state: dict,
) -> None:
    """Emit history_state event containing redacted non-system messages and session state."""
    _emit(
        {
            "event": "history_state",
            "history": _export_rpc_history(h, secrets),
            "history_bytes": _history_bytes(h),
            "history_limit": active_history_limit,
            "session_state": dict(session_state),
        }
    )


def _apply_set_api_key(msg: dict, cfg: dict, active_secrets: set[str]) -> bool:
    """Update cfg['api_key'] when provider matches active provider, without echoing key."""
    req_prov = str(msg.get("provider") or "").strip().lower()
    active_prov = str(cfg.get("provider") or "").strip().lower()
    raw_key = msg.get("api_key")
    new_key = "" if raw_key is None else str(raw_key).strip()
    if req_prov and req_prov == active_prov:
        old_key = str(cfg.get("api_key") or "").strip()
        if old_key:
            active_secrets.add(old_key)
        if new_key:
            active_secrets.add(new_key)
        cfg["api_key"] = new_key
        cfg["api_key_source"] = "rpc" if new_key else "none"
    else:
        warn_msg = (
            f"set_api_key игнорирован: запрошен провайдер {req_prov or '?'!r}, "
            f"активен {active_prov or '?'!r}."
        )
        _emit({"event": "warning", "message": warn_msg})
    api_key_set = bool(cfg.get("api_key"))
    _emit({"event": "api_key_status", "api_key_set": api_key_set})
    return api_key_set


def _emit_rpc_ready(
    cur,
    cfg: dict,
    bypass_state: dict,
    registry: dict,
    active_history_limit: int,
    active_max_steps: int,
) -> None:
    """Emit the initial ready event with capabilities and SCOPE.md text."""
    ready_scope = _get_read_scope_fn()()
    _emit(
        {
            "event": "ready",
            "network": bool(getattr(cur, "network", False)),
            "login": bool(getattr(cur, "login", False)),
            "bypass_permissions": bool(bypass_state["enabled"]),
            "provider": cfg["provider"],
            "model": cfg["model"],
            "base_url": redact_url_credentials(cfg["base_url"]),
            "api_key_set": bool(cfg["api_key"]),
            "history_limit": active_history_limit,
            "max_steps": active_max_steps,
            "tools": list(registry.keys()),
            "scope": ready_scope,
        }
    )


def _emit_cancelled_turn_events(
    h: list,
    active_history_limit: int,
    turn_state: dict,
    *,
    emit_idle: bool = True,
) -> list:
    """Repair cancelled history, finalize any open assistant message, and emit idle."""
    h = turn_state.get("history", h)
    ensure_valid_history_tail(h, "[Запрос отменён пользователем]")
    open_sid = turn_state.get("stream_id")
    cancelled_aid = turn_state.get("cancelled_assistant_id")
    if open_sid:
        partial = "".join(turn_state.get("partial_content") or [])
        _emit(
            {
                "event": "assistant",
                "id": open_sid,
                "content": partial or "[Запрос отменён пользователем]",
                "tool_calls": [],
                "finish_reason": "cancelled",
                "history_bytes": _history_bytes(h),
                "history_limit": active_history_limit,
            }
        )
    elif cancelled_aid:
        _emit(
            {
                "event": "assistant",
                "id": cancelled_aid,
                "content": turn_state.get("cancelled_assistant_content", ""),
                "tool_calls": turn_state.get("cancelled_assistant_tool_calls", []),
                "finish_reason": "cancelled",
                "history_bytes": _history_bytes(h),
                "history_limit": active_history_limit,
            }
        )
    _emit(
        {
            "event": "cancelled",
            "message": "Запрос отменён",
            "history_bytes": _history_bytes(h),
            "history_limit": active_history_limit,
        }
    )
    if emit_idle:
        _emit({"event": "status", "state": "idle"})
    return h


async def _run_rpc_prompt(
    msg: dict,
    h: list,
    dispatcher: _AsyncStdinDispatcher,
    registry: dict,
    chat_fn,
    call_fn,
    bypass_state: dict,
    active_history_limit: int,
    active_max_steps: int,
    cfg: dict,
    active_secrets: set[str],
    *,
    session_state: dict | None = None,
    emit_idle: bool = True,
) -> tuple[list, bool]:
    """Execute one RPC prompt command and return (updated_history, should_quit)."""
    if dispatcher.consume_prompt_cancelled(msg):
        dispatcher.cancel_event.clear()
        _emit(
            {
                "event": "cancelled",
                "message": "Запрос отменён",
                "before_turn": True,
                "history_bytes": _history_bytes(h),
                "history_limit": active_history_limit,
            }
        )
        if emit_idle:
            _emit({"event": "status", "state": "idle"})
        return h, False

    dispatcher.cancel_event.clear()
    raw_text = msg.get("text")
    text = (
        ""
        if raw_text is None
        else (raw_text if isinstance(raw_text, str) else str(raw_text))
    )
    if not text.strip():
        _emit(
            {
                "event": "error",
                "message": "Empty prompt",
                "history_bytes": _history_bytes(h),
                "history_limit": active_history_limit,
            }
        )
        if emit_idle:
            _emit({"event": "status", "state": "idle"})
        return h, False

    cancel_ev = threading.Event()
    turn_state: dict = {
        "stream_id": None,
        "partial_content": [],
        "partial_reasoning": [],
        "cancelled_assistant_id": None,
        "cancelled_assistant_content": "",
        "cancelled_assistant_tool_calls": [],
        "history": h,
        "cancelled": False,
    }
    eff_token_limit, eff_token_scale = _seed_turn_token_state(
        turn_state, session_state, cfg.get("token_limit")
    )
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
            max_tokens=cfg.get("max_tokens"),
            token_limit=eff_token_limit,
            token_scale=eff_token_scale,
            cancel_event=cancel_ev,
            redact_secrets=active_secrets,
            turn_state=turn_state,
            emit_idle=emit_idle,
        )
    )
    dispatcher.set_active_turn(turn_task, cancel_ev)
    try:
        return await turn_task
    except asyncio.CancelledError:
        was_user_cancel = dispatcher.cancel_event.is_set() or cancel_ev.is_set()
        turn_state["cancelled"] = True
        cancel_ev.set()
        if dispatcher.quit_event.is_set() or dispatcher.eof_event.is_set():
            updated_h = turn_state.get("history", h)
            ensure_valid_history_tail(updated_h, "[Сессия завершена]")
            return updated_h, True
        if was_user_cancel:
            dispatcher.cancel_event.clear()
            return _emit_cancelled_turn_events(
                h, active_history_limit, turn_state, emit_idle=emit_idle
            ), False
        raise
    finally:
        dispatcher.set_active_turn(None, None)
        _sync_session_token_state(session_state, turn_state)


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
        cfg = llm_config if llm_config is not None else _resolve_llm_config(cur)
    except ValueError as exc:
        _emit({"event": "error", "message": str(exc)})
        return

    active_secrets: set[str] = set()
    initial_key = str(cfg.get("api_key") or "").strip()
    if initial_key:
        active_secrets.add(initial_key)

    active_history_limit = (
        cfg["history_limit"] if history_limit is None else history_limit
    )
    if max_steps is not None:
        active_max_steps = max_steps
    elif cfg.get("max_steps") is not None:
        active_max_steps = cfg["max_steps"]
    else:
        active_max_steps = DEFAULT_CLOUD_MAX_TOOL_STEPS

    _emit_rpc_ready(
        cur, cfg, bypass_state, registry, active_history_limit, active_max_steps
    )

    h: list = []
    session_state = _new_session_token_state(cfg.get("token_limit"))
    reader = _AsyncLineReader(sys.stdin)
    dispatcher = _AsyncStdinDispatcher(
        reader,
        bypass_state,
        get_history_stats=lambda: (_history_bytes(h), active_history_limit),
    )
    dispatcher_token = set_assessment_dispatcher(dispatcher)
    dispatcher.start()
    try:
        while True:
            msg = await dispatcher.next_command()
            if msg is None:
                return
            cmd = msg.get("cmd")
            if cmd == "quit":
                return
            if cmd == "set_api_key":
                _apply_set_api_key(msg, cfg, active_secrets)
                continue
            if cmd == "cancel":
                dispatcher.cancel_event.clear()
                _emit({"event": "status", "state": "idle"})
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
            if cmd == "set_history":
                raw_history = msg.get("history")
                if not isinstance(raw_history, list):
                    _emit(
                        {
                            "event": "error",
                            "message": "Invalid set_history: expected list",
                            "history_bytes": _history_bytes(h),
                            "history_limit": active_history_limit,
                        }
                    )
                    continue
                h = _sanitize_rpc_history(raw_history, active_secrets)
                _restore_rpc_session_state(
                    session_state,
                    msg.get("session_state"),
                    default_token_limit=cfg.get("token_limit"),
                )
                _emit(
                    {
                        "event": "history_synced",
                        "history_bytes": _history_bytes(h),
                        "history_limit": active_history_limit,
                    }
                )
                _emit_history_state(
                    h, active_secrets, active_history_limit, session_state
                )
                continue
            if cmd == "prompt":
                h, should_quit = await _run_rpc_prompt(
                    msg,
                    h,
                    dispatcher,
                    registry,
                    chat_fn,
                    call_fn,
                    bypass_state,
                    active_history_limit,
                    active_max_steps,
                    cfg,
                    active_secrets,
                    session_state=session_state,
                    emit_idle=False,
                )
                if not should_quit or (
                    not dispatcher.eof_event.is_set()
                    and not dispatcher.quit_event.is_set()
                ):
                    _emit_history_state(
                        h, active_secrets, active_history_limit, session_state
                    )
                if should_quit:
                    return
                _emit({"event": "status", "state": "idle"})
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
        reset_assessment_dispatcher(dispatcher_token)
        await dispatcher.close()
        reader.close()


__all__ = [
    "_AsyncLineReader",
    "_AsyncStdinDispatcher",
    "_apply_set_api_key",
    "_apply_set_bypass",
    "_build_redaction_secrets",
    "_call_chat_fn",
    "_export_rpc_history",
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_invoke_call_fn",
    "_read_rpc_command",
    "_run_cli",
    "_run_rpc",
    "_run_turn",
    "_sanitize_rpc_history",
    "_tool_start_args",
    "_validate_tool_args",
    "_validate_tool_target_url",
    "_wait_for_approval",
]
