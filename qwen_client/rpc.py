"""Conversation turn runner, interactive CLI (/bypass, /scope, /new, /quit), and RPC loop."""

from __future__ import annotations

import asyncio
import inspect
import json
import sys
import threading
import uuid
import httpx

from qwen_common import (
    DEFAULT_CLOUD_MAX_TOOL_STEPS,
    MAX_TOOL_STEPS,
    redact_secret,
    redact_url_credentials,
)
from qwen_client.config import (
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
    _history_bytes,
    _history_over_budget,
    ensure_valid_history_tail,
)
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
    _read_caido_access_token,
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


def _call_chat_fn(
    chat_fn,
    h,
    registry,
    on_delta,
    *,
    cancel_event=None,
    on_retry=None,
):
    """Invoke chat_fn forwarding on_delta / cancel_event / on_retry only if accepted."""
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
        extra = {k: v for k, v in kwargs.items() if k != "on_delta"}
        return chat_fn(h, registry, on_delta, **extra)
    return chat_fn(h, registry)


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
    h.append(dict(role="user", content=text))
    return h, raw_scope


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
    cancel_event: threading.Event | None = None,
    redact_secrets=(),
    turn_state: dict | None = None,
):
    """Run one conversation turn (up to max_steps iterations) for CLI or RPC."""
    if bypass_state is None:
        bypass_state = {"enabled": False}
    turn_secrets: set[str] = set(redact_secrets or ())
    active_max_steps = MAX_TOOL_STEPS if max_steps is None else max_steps
    prev_len = len(h)

    h, raw_scope = _prepare_turn_scope(h, text, history_limit, is_rpc=is_rpc)
    active_turn_state = turn_state if turn_state is not None else {}
    active_turn_state["assessment_runs"] = 0
    if turn_state is not None:
        turn_state["history"] = h
        turn_state["cancelled"] = False

    on_retry = (lambda info: _emit({"event": "retry", **info})) if is_rpc else None
    last_step_had_tools = False
    completed_all_steps = True

    for step in range(active_max_steps):
        last_step_had_tools = False
        _compact_history_if_needed(
            h, history_limit, tools=registry, max_tokens=max_tokens
        )
        effective_byte_limit, effective_token_limit = _effective_limits(
            history_limit, tools=registry, max_tokens=max_tokens
        )
        if _history_over_budget(h, effective_byte_limit, effective_token_limit):
            ensure_valid_history_tail(h, "Лимит истории. Начни заново через /new.")
            if is_rpc:
                _emit(
                    {
                        "event": "history_limit",
                        "message": "Лимит истории. Начни заново через /new.",
                        "history_bytes": _history_bytes(h),
                        "history_limit": history_limit,
                    }
                )
            else:
                show("Лимит истории. Начни заново через /new.")
            completed_all_steps = False
            break

        step_base_len = len(h)
        stream_id = f"step_{step}_{uuid.uuid4().hex[:8]}"
        streamed = [False]
        if turn_state is not None:
            turn_state["stream_id"] = stream_id if is_rpc else None
            turn_state["partial_content"] = []

        if is_rpc:
            _emit({"event": "status", "state": "thinking"})
            _emit({"event": "assistant_start", "id": stream_id})

            def on_delta(delta, sid=stream_id):
                if not delta:
                    return
                if cancel_event is not None and cancel_event.is_set():
                    return
                if turn_state is not None and turn_state.get("cancelled"):
                    return
                if turn_state is not None:
                    turn_state["partial_content"].append(delta)
                _emit({"event": "assistant_delta", "id": sid, "delta": delta})
        else:

            def on_delta(delta, state=streamed):
                if not delta:
                    return
                if cancel_event is not None and cancel_event.is_set():
                    return
                state[0] = True
                _write_stream_delta(delta)

        try:
            if inspect.iscoroutinefunction(chat_fn):
                m = await _call_chat_fn(
                    chat_fn,
                    h,
                    registry,
                    on_delta,
                    cancel_event=cancel_event,
                    on_retry=on_retry,
                )
            else:
                m = await asyncio.to_thread(
                    _call_chat_fn,
                    chat_fn,
                    h,
                    registry,
                    on_delta,
                    cancel_event=cancel_event,
                    on_retry=on_retry,
                )
                if inspect.isawaitable(m):
                    m = await m
        except asyncio.CancelledError:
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
            raise
        except Exception as exc:
            if not is_rpc and not isinstance(exc, (httpx.HTTPError, ValueError)):
                if streamed[0]:
                    _write_stream_end()
                raise
            err_msg = redact_secret(
                str(exc) or type(exc).__name__,
                extra_secrets=_build_redaction_secrets(turn_secrets),
            )
            if step == 0:
                del h[prev_len:]
            else:
                ensure_valid_history_tail(
                    h, f"[Запрос прерван из-за ошибки: {err_msg}]"
                )
            if turn_state is not None:
                turn_state["stream_id"] = None
                turn_state["history"] = h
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

        content = m.get("content") or ""
        tool_calls = m.get("tool_calls") or []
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
                step_call_secrets.extend(
                    extract_assessment_secrets(fn.get("arguments"))
                )
        step_secrets = _build_redaction_secrets(step_call_secrets)
        visible_tool_calls, history_tool_calls = _prepare_visible_tool_calls(
            tool_calls, step_secrets
        )
        hist_msg: dict = {
            "role": m.get("role") or "assistant",
            "content": content,
        }
        if tool_calls:
            hist_msg["tool_calls"] = history_tool_calls
        h.append(hist_msg)

        if turn_state is not None:
            turn_state["stream_id"] = None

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
            if isinstance(m.get("usage"), dict):
                assistant_ev["usage"] = m["usage"]
            _emit(assistant_ev)
        else:
            if streamed[0]:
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

        if not tool_calls:
            completed_all_steps = False
            break

        try:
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
                    redact_secrets=turn_secrets,
                    turn_state=active_turn_state,
                )
                if should_quit:
                    del h[step_base_len:]
                    ensure_valid_history_tail(h, "[Сессия завершена]")
                    return h, True
                h.append(tool_msg)
        except asyncio.CancelledError:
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
            else:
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
            raise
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
                redact_secrets=active_secrets,
            )
        except asyncio.CancelledError:
            show("Запрос отменён.")
            return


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

    scope_fn = _get_read_scope_fn()
    ready_scope = scope_fn()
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
            "base_url": redact_url_credentials(cfg["base_url"]),
            "api_key_set": bool(cfg["api_key"]),
            "history_limit": active_history_limit,
            "max_steps": active_max_steps,
            "tools": list(registry.keys()),
            "scope": ready_scope,
        }
    )

    h: list = []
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
            if cmd == "prompt":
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
                    _emit({"event": "status", "state": "idle"})
                    continue
                dispatcher.cancel_event.clear()
                text = msg.get("text")
                text = (
                    ""
                    if text is None
                    else (text if isinstance(text, str) else str(text))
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
                    _emit({"event": "status", "state": "idle"})
                    continue
                cancel_ev = threading.Event()
                turn_state: dict = {
                    "stream_id": None,
                    "partial_content": [],
                    "cancelled_assistant_id": None,
                    "cancelled_assistant_content": "",
                    "cancelled_assistant_tool_calls": [],
                    "history": h,
                    "cancelled": False,
                }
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
                        cancel_event=cancel_ev,
                        redact_secrets=active_secrets,
                        turn_state=turn_state,
                    )
                )
                dispatcher.set_active_turn(turn_task, cancel_ev)
                try:
                    h, should_quit = await turn_task
                except asyncio.CancelledError:
                    was_user_cancel = (
                        dispatcher.cancel_event.is_set() or cancel_ev.is_set()
                    )
                    turn_state["cancelled"] = True
                    cancel_ev.set()
                    if dispatcher.quit_event.is_set() or dispatcher.eof_event.is_set():
                        return
                    if was_user_cancel:
                        dispatcher.cancel_event.clear()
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
                                    "content": turn_state.get(
                                        "cancelled_assistant_content", ""
                                    ),
                                    "tool_calls": turn_state.get(
                                        "cancelled_assistant_tool_calls", []
                                    ),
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
                        _emit({"event": "status", "state": "idle"})
                        continue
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
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_invoke_call_fn",
    "_read_caido_access_token",
    "_read_rpc_command",
    "_run_cli",
    "_run_rpc",
    "_run_turn",
    "_tool_start_args",
    "_validate_tool_args",
    "_validate_tool_target_url",
    "_wait_for_approval",
]
