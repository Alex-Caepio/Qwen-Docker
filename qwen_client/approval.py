"""Tool argument validation, confirmation gating, redaction binding, and dispatch."""

from __future__ import annotations

import asyncio
import inspect
import json
import sys

from qwen_common import redact_secret
from qwen_client.assessment_tools import public_assessment_args
from qwen_client.config import (
    DEFAULT_MAX_ASSESSMENT_RUNS_PER_TURN,
    HISTORY_LIMIT,
    _sanitize_text,
    resolve_positive_int_env,
    show as _default_show,
)
from qwen_client.raw_http_guard import validate_tool_target_url
from qwen_client.redaction import (
    build_redaction_secrets,
    extract_assessment_secrets,
    redact_arg_value,
    tool_start_args,
)
from qwen_client.rpc_protocol import (
    _rpc_emit as _default_rpc_emit,
    _wait_for_approval as _default_wait_for_approval,
    get_assessment_dispatcher,
    reset_assessment_dispatcher,
    reset_assessment_secrets,
    set_assessment_dispatcher,
    set_assessment_secrets,
)
from qwen_client.scope_policy import get_policy_scope_fn

MAX_ASSESSMENT_RUNS_PER_TURN = resolve_positive_int_env(
    "QWEN_MAX_ASSESSMENT_RUNS", DEFAULT_MAX_ASSESSMENT_RUNS_PER_TURN
)
_INITIAL_MAX_ASSESSMENT_RUNS = MAX_ASSESSMENT_RUNS_PER_TURN
_ORIG_RPC_EMIT = _default_rpc_emit


def _resolve_max_assessment_runs_per_turn() -> int:
    if MAX_ASSESSMENT_RUNS_PER_TURN != _INITIAL_MAX_ASSESSMENT_RUNS:
        return max(1, int(MAX_ASSESSMENT_RUNS_PER_TURN))
    tg_mod = sys.modules.get("qwen_client.tool_guardrails")
    if tg_mod is not None:
        tg_val = getattr(
            tg_mod, "MAX_ASSESSMENT_RUNS_PER_TURN", _INITIAL_MAX_ASSESSMENT_RUNS
        )
        if tg_val != _INITIAL_MAX_ASSESSMENT_RUNS:
            return max(1, int(tg_val))
    return resolve_positive_int_env(
        "QWEN_MAX_ASSESSMENT_RUNS", MAX_ASSESSMENT_RUNS_PER_TURN
    )


def _emit_rpc(payload: dict) -> None:
    """Emit RPC event, honoring monkeypatches on qwen_client.tool_guardrails._rpc_emit."""
    tg_mod = sys.modules.get("qwen_client.tool_guardrails")
    if tg_mod is not None:
        fn = getattr(tg_mod, "_rpc_emit", None)
        if callable(fn) and fn is not _ORIG_RPC_EMIT:
            fn(payload)
            return
    _default_rpc_emit(payload)


def _show_output(text) -> None:
    """Display CLI tool output, honoring monkeypatches on tool_guardrails._show_output or rpc.show."""
    tg_mod = sys.modules.get("qwen_client.tool_guardrails")
    if tg_mod is not None:
        tg_show = getattr(tg_mod, "_show_output", None)
        if callable(tg_show) and tg_show is not _show_output:
            tg_show(text)
            return
    rpc_mod = sys.modules.get("qwen_client.rpc")
    fn = getattr(rpc_mod, "show", _default_show) if rpc_mod is not None else _default_show
    fn(text)


def _resolve_wait_for_approval():
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        fn = getattr(rpc_mod, "_wait_for_approval", _default_wait_for_approval)
        if callable(fn):
            return fn
    return _default_wait_for_approval


def validate_tool_args(tool_name: str, raw_args) -> tuple[dict | None, str | None]:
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


async def invoke_call_fn(call_fn, name: str, args: dict) -> tuple[str, bool]:
    """Invoke call_fn supporting both str and (str, is_error) return values."""
    res = await call_fn(name, args)
    if isinstance(res, tuple) and len(res) == 2:
        return str(res[0]), bool(res[1])
    return str(res), False


def _emit_tool_start(
    call_id: str,
    name: str,
    arguments: dict,
    *,
    auto_approved: bool,
) -> None:
    _emit_rpc(
        {
            "event": "tool_start",
            "id": call_id,
            "name": name,
            "arguments": arguments,
            "auto_approved": auto_approved,
        }
    )


async def invoke_wait_for_approval(
    wait_fn,
    reader,
    history_bytes: int,
    call_id: str,
    name: str,
    safe_args: dict,
    *,
    bypass_state: dict,
    history_limit: int,
    allow_bypass: bool,
) -> tuple[bool | None, bool]:
    """Invoke wait_fn compatibly and atomically return (allow, via_bypass)."""
    supports_allow_bypass = False
    supports_return_via_bypass = False
    try:
        sig = inspect.signature(wait_fn)
        params = sig.parameters
        has_varkw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
        supports_allow_bypass = "allow_bypass" in params or has_varkw
        supports_return_via_bypass = "return_via_bypass" in params or has_varkw
    except (TypeError, ValueError):
        supports_allow_bypass = False
        supports_return_via_bypass = False

    eff_bypass = (
        bypass_state if (allow_bypass or supports_allow_bypass) else {"enabled": False}
    )
    call_kwargs: dict = {
        "bypass_state": eff_bypass,
        "history_limit": history_limit,
    }
    if supports_allow_bypass:
        call_kwargs["allow_bypass"] = allow_bypass
    if supports_return_via_bypass:
        call_kwargs["return_via_bypass"] = True

    res = await wait_fn(
        reader,
        history_bytes,
        call_id,
        name,
        safe_args,
        **call_kwargs,
    )
    if isinstance(res, tuple) and len(res) == 2:
        allow_val, via_bypass = res
        return allow_val, bool(allow_val and allow_bypass and via_bypass)
    return res, False


_MAX_PREVIEW_STRING_CHARS = 1024
_MAX_PREVIEW_CONTAINER_ITEMS = 32
_MAX_PREVIEW_JSON_BYTES = 4096


def _cap_preview_value(
    val,
    *,
    max_str: int = _MAX_PREVIEW_STRING_CHARS,
    max_items: int = _MAX_PREVIEW_CONTAINER_ITEMS,
    _depth: int = 0,
):
    """Bound preview strings and container sizes for non-assessment approval/tool_start logs."""
    if isinstance(val, str):
        if len(val) <= max_str:
            return val
        return val[:max_str] + "...[truncated]"
    if _depth >= 6:
        if isinstance(val, (dict, list, tuple)):
            return "...[truncated]"
        return val
    if isinstance(val, dict):
        out: dict = {}
        for idx, (k, v) in enumerate(val.items()):
            if idx >= max_items:
                out["_truncated_keys"] = f"...[{len(val) - max_items} more keys]"
                break
            out[k] = _cap_preview_value(
                v, max_str=max_str, max_items=max_items, _depth=_depth + 1
            )
        return out
    if isinstance(val, (list, tuple)):
        items = [
            _cap_preview_value(
                item, max_str=max_str, max_items=max_items, _depth=_depth + 1
            )
            for item in val[:max_items]
        ]
        if len(val) > max_items:
            items.append(f"...[{len(val) - max_items} more items]")
        return items
    return val


def _cap_preview_dict(preview: dict) -> dict:
    """Ensure redacted preview dict fits within _MAX_PREVIEW_JSON_BYTES."""
    capped = _cap_preview_value(preview)
    if not isinstance(capped, dict):
        return preview
    try:
        serialized = json.dumps(capped, ensure_ascii=False)
    except (TypeError, ValueError):
        return {"_truncated": True, "_raw": str(capped)[:512] + "...[truncated]"}
    if len(serialized.encode("utf-8", errors="replace")) <= _MAX_PREVIEW_JSON_BYTES:
        return capped
    tighter = _cap_preview_value(preview, max_str=256, max_items=12)
    try:
        tight_json = json.dumps(tighter, ensure_ascii=False)
    except (TypeError, ValueError):
        tight_json = str(tighter)
    if (
        isinstance(tighter, dict)
        and len(tight_json.encode("utf-8", errors="replace")) <= _MAX_PREVIEW_JSON_BYTES
    ):
        return tighter
    return {
        "_truncated": True,
        "preview": tight_json[: _MAX_PREVIEW_JSON_BYTES - 128] + "...[truncated]",
    }


def _safe_public_args(name: str, raw_or_parsed, secrets: tuple[str, ...]) -> dict:
    if name == "assessment_run":
        return public_assessment_args(raw_or_parsed)
    if isinstance(raw_or_parsed, dict):
        return _cap_preview_dict(redact_arg_value(raw_or_parsed, secrets))
    return _cap_preview_dict(tool_start_args(raw_or_parsed, precomputed_secrets=secrets))


def _validate_assessment_delay(args: dict) -> str | None:
    if "delay_ms" not in args:
        return None
    delay_val = args.get("delay_ms")
    if delay_val is not None and (
        not isinstance(delay_val, int)
        or isinstance(delay_val, bool)
        or delay_val < 0
        or delay_val > 2000
    ):
        return "Ошибка: некорректные аргументы assessment_run"
    return None


async def _wait_if_browser_takeover(name: str, reader, *, is_rpc: bool) -> bool:
    """Pause browser_* execution while user browser takeover is enabled."""
    if not is_rpc or not name.startswith("browser_") or reader is None:
        return True
    t_state = getattr(reader, "takeover_state", None)
    if not isinstance(t_state, dict) or not t_state.get("enabled"):
        return True
    wait_fn = getattr(reader, "wait_for_takeover_release", None)
    if not callable(wait_fn):
        return True
    _emit_rpc({"event": "status", "state": "waiting_takeover"})
    return bool(await wait_fn())


async def _authorize_tool_call(
    call_id: str,
    name: str,
    args: dict,
    safe_args: dict,
    *,
    is_rpc: bool,
    reader,
    history_bytes: int,
    bypass_state: dict,
    history_limit: int,
) -> tuple[bool, bool, bool]:
    """Run takeover pause, bypass/manual confirmation returning (allow, auto_approved, should_quit)."""
    if not await _wait_if_browser_takeover(name, reader, is_rpc=is_rpc):
        return False, False, True

    is_auto_allowed = name == "assessment_catalog"
    allow_bypass = True

    if is_auto_allowed:
        if is_rpc:
            _emit_tool_start(call_id, name, safe_args, auto_approved=True)
        return True, True, False

    if allow_bypass and bypass_state.get("enabled"):
        if is_rpc:
            _emit_tool_start(call_id, name, safe_args, auto_approved=True)
        else:
            _show_output("[Bypass] Авто-разрешение: " + name)
        return True, True, False

    if is_rpc:
        wait_fn = _resolve_wait_for_approval()
        allow, via_bypass = await invoke_wait_for_approval(
            wait_fn,
            reader,
            history_bytes,
            call_id,
            name,
            safe_args,
            bypass_state=bypass_state,
            history_limit=history_limit,
            allow_bypass=allow_bypass,
        )
        if allow is None:
            return False, False, True
        auto_approved = bool(allow and allow_bypass and via_bypass)
        _emit_tool_start(call_id, name, safe_args, auto_approved=auto_approved)
        return bool(allow), auto_approved, False

    try:
        reply = await asyncio.to_thread(input, "Разрешить? [y/N] ")
        return reply.strip().lower() == "y", False, False
    except (EOFError, KeyboardInterrupt):
        return False, False, True


async def _execute_approved_tool(
    call_fn,
    name: str,
    args: dict,
    *,
    reader,
    secrets: tuple[str, ...],
) -> tuple[str, bool]:
    """Execute call_fn with dispatcher and secrets ContextVars bound cleanly."""
    disp_token = None
    if hasattr(reader, "register_assessment") and get_assessment_dispatcher() is None:
        disp_token = set_assessment_dispatcher(reader)
    sec_token = set_assessment_secrets(secrets)
    try:
        return await invoke_call_fn(call_fn, name, args)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return str(exc) or type(exc).__name__, True
    finally:
        reset_assessment_secrets(sec_token)
        if disp_token is not None:
            reset_assessment_dispatcher(disp_token)


def _prepare_call_secrets(name: str, raw_args, redact_secrets) -> tuple[str, ...]:
    assessment_secrets = extract_assessment_secrets(raw_args) if name == "assessment_run" else ()
    if (
        isinstance(redact_secrets, set)
        and assessment_secrets
        and len(redact_secrets) < 512
    ):
        redact_secrets.update(assessment_secrets)
    return build_redaction_secrets((*tuple(redact_secrets or ()), *assessment_secrets))


async def handle_tool_call(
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
    scope_text: str | None = None,
    redact_secrets=(),
    turn_state: dict | None = None,
):
    """Approve and execute a single tool call, returning (tool_message, should_quit)."""
    if bypass_state is None:
        bypass_state = {"enabled": False}
    if not isinstance(c, dict):
        c = {}
    fn = c.get("function") if isinstance(c.get("function"), dict) else {}
    n = str(fn.get("name") or "")
    raw_args = fn.get("arguments")
    call_id = c.get("id") or f"call_{step}_{idx}"
    c["id"] = call_id
    c.setdefault("type", "function")

    secrets = _prepare_call_secrets(n, raw_args, redact_secrets)
    if not is_rpc:
        shown_fn = (
            {**fn, "arguments": public_assessment_args(raw_args)}
            if n == "assessment_run"
            else redact_arg_value(fn, secrets)
        )
        _show_output(json.dumps(shown_fn, ensure_ascii=False))

    approved = False
    auto_approved = False
    is_error = False
    out = ""

    if n not in registry:
        if is_rpc:
            _emit_tool_start(
                call_id, n, _safe_public_args(n, raw_args, secrets), auto_approved=False
            )
        out = redact_secret(
            f"Ошибка: неизвестный инструмент {n!r}", extra_secrets=secrets
        )
        is_error = True
    else:
        args, args_error = validate_tool_args(n, raw_args)
        if args_error is None and n == "assessment_run" and args is not None:
            args_error = _validate_assessment_delay(args)
        if args_error is not None or args is None:
            if is_rpc:
                _emit_tool_start(
                    call_id, n, _safe_public_args(n, raw_args, secrets), auto_approved=False
                )
            out = (
                "Ошибка: некорректные аргументы assessment_run"
                if n == "assessment_run"
                else redact_secret(args_error, extra_secrets=secrets)
            )
            is_error = True
        else:
            safe_args = _safe_public_args(n, args, secrets)
            active_scope = get_policy_scope_fn()() if scope_text is None else scope_text
            url_error = await asyncio.to_thread(
                validate_tool_target_url, n, args, scope_text=active_scope
            )
            max_assessment_runs = (
                _resolve_max_assessment_runs_per_turn()
                if (n == "assessment_run" and turn_state is not None)
                else 0
            )
            if url_error is not None:
                if is_rpc:
                    _emit_tool_start(call_id, n, safe_args, auto_approved=False)
                out = redact_secret(url_error, extra_secrets=secrets)
                is_error = True
            elif (
                n == "assessment_run"
                and turn_state is not None
                and int(turn_state.get("assessment_runs") or 0)
                >= max_assessment_runs
            ):
                if is_rpc:
                    _emit_tool_start(call_id, n, safe_args, auto_approved=False)
                out = (
                    f"Ошибка безопасности: превышен лимит вызовов {n} за один ход "
                    f"(максимум {max_assessment_runs})."
                )
                is_error = True
            else:
                allow, auto_approved, should_quit = await _authorize_tool_call(
                    call_id,
                    n,
                    args,
                    safe_args,
                    is_rpc=is_rpc,
                    reader=reader,
                    history_bytes=history_bytes,
                    bypass_state=bypass_state,
                    history_limit=history_limit,
                )
                if should_quit:
                    return None, True
                if allow:
                    if not await _wait_if_browser_takeover(n, reader, is_rpc=is_rpc):
                        return None, True
                    approved = True
                    if n == "assessment_run" and turn_state is not None:
                        turn_state["assessment_runs"] = (
                            int(turn_state.get("assessment_runs") or 0) + 1
                        )
                    if is_rpc:
                        _emit_rpc({"event": "status", "state": "running_tool"})
                    out, is_error = await _execute_approved_tool(
                        call_fn, n, args, reader=reader, secrets=secrets
                    )
                else:
                    out = "Отказано"
                out = redact_secret(out, extra_secrets=secrets)

    if turn_state is not None:
        turn_state["last_tool_is_error"] = bool(is_error)

    if is_rpc:
        _emit_rpc(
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
        _show_output(out)
    return dict(role="tool", tool_name=n, tool_call_id=call_id, content=out), False


__all__ = [
    "MAX_ASSESSMENT_RUNS_PER_TURN",
    "_show_output",
    "handle_tool_call",
    "invoke_call_fn",
    "invoke_wait_for_approval",
    "validate_tool_args",
]
