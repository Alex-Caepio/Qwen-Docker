"""LLM provider HTTP clients (sync + AsyncClient), SSE/JSON stream parsers, and tool-call merging."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import os
import re
import threading
import urllib.parse
import httpx

from qwen_common import (
    DEFAULT_AIMLAPI_MODEL,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_CLOUD_MAX_TOKENS,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENAI_URL,
    VALID_PROVIDERS,
    is_loopback_host,
    openai_chat_url,
    openai_models_url,
    parse_positive_int_env,
    provider_env_key_name,
    resolve_llm_config,
    should_send_api_key,
    validate_base_url,
)
from qwen_client.config import (
    CONTEXT_OVERFLOW_RE,
    OPENAI_TIMEOUT,
    RETRYABLE_HTTP_STATUSES,
    RuntimeConfig,
)
from qwen_client.history import _format_openai_messages, infer_model_context_limit
from qwen_client.http_transport import (
    _ORIG_HTTPX_ASYNC_CLIENT,
    _ORIG_HTTPX_CLIENT,
    _ORIG_HTTPX_STREAM,
    _aread_bounded_error_detail,
    _asleep_retry,
    _read_bounded_error_detail,
    _resolve_ssl_verify_key,
    _sleep_retry,
    _timeout_key,
    aclose_http_clients,
    close_http_clients,
    run_async_stream_with_retries,
    run_sync_stream_with_retries,
)
from qwen_client import redaction as _redaction
from qwen_client.redaction import (
    _raise_provider_error,
    _redact_secret,
    _retry_delay_seconds,
)

_ORIG_RETRY_DELAY_SECONDS = _retry_delay_seconds
_get_timeout = RuntimeConfig.resolve_timeout
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_OPENAI_REASONING_MODEL_RE = re.compile(
    r"^(?:[^/]+/)?(?:o1|o3|o4|gpt-5)(?:$|[.-])",
    re.IGNORECASE,
)
_SAMPLING_THINKING_MODEL_RE = re.compile(
    r"(?:qwen|qwq|deepseek|gguf|uncensored|thinking|reasoner|(?:^|[/_.-])r1(?:$|[/_.-]))",
    re.IGNORECASE,
)
_THINK_SPAN_RE = re.compile(r"<think\b[^>]*>.*?</think>", re.IGNORECASE | re.DOTALL)
_UNCLOSED_THINK_START_RE = re.compile(
    r"(?:\A|\n)\s*<think\b[^>]*>", re.IGNORECASE
)
_UNCLOSED_THINK_ANY_RE = re.compile(r"(?<!`)<think\b[^>]*>", re.IGNORECASE)
_TOOL_CALL_TAG_RE = re.compile(
    r"<tool_call\b[^>]*>(.*?)</tool_call>", re.IGNORECASE | re.DOTALL
)
_TOOL_CALL_OPEN_TAG_RE = re.compile(r"<tool_call\b[^>]*>", re.IGNORECASE)
_CODE_FENCE_RE = re.compile(
    r"^\s*```(?:json|xml)?\s*(.*?)\s*```\s*$", re.IGNORECASE | re.DOTALL
)
_UNCLOSED_CODE_FENCE_RE = re.compile(
    r"^\s*```(?:json|xml)?\s*(.*)$", re.IGNORECASE | re.DOTALL
)
_FENCED_BLOCK_RE = re.compile(
    r"(?:^|\n)[ \t]*```[^\n]*\n(?:.*?\n)?[ \t]*```[ \t]*(?=\n|$)|(?:^|\n)[ \t]*```[^\n]*\n.*$",
    re.DOTALL,
)
_INLINE_BACKTICK_RE = re.compile(r"`[^`\n]+`")
_FUNCTION_XML_RE = re.compile(
    r"<function\s*=\s*(?:\"([^\s\">=]+)\"|'([^\s'>=]+)'|([^\s>\"'=]+))\s*>(.*?)</function>",
    re.IGNORECASE | re.DOTALL,
)
_PARAMETER_XML_RE = re.compile(
    r"<parameter\s*=\s*(?:\"([^\s\">=]+)\"|'([^\s'>=]+)'|([^\s>\"'=]+))\s*>(.*?)</parameter>",
    re.IGNORECASE | re.DOTALL,
)
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]*$")
_PARAM_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]*$")
_JSON_NUMBER_RE = re.compile(r"^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$")


def _run_coro_sync(coro_fn):
    """Execute an async factory cleanly whether or not an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_fn())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(coro_fn())).result()


def _parse_optional_positive_float_env(name: str) -> float | None:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive finite number") from exc
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return val


def _resolve_provider_timeout(attr: str, default: httpx.Timeout) -> httpx.Timeout:
    """Resolve provider timeout honoring client overrides, LLM_TIMEOUT, and LLM_READ_TIMEOUT."""
    resolved = _get_timeout(attr, default)
    if resolved is not default:
        return resolved
    total_to = _parse_optional_positive_float_env("LLM_TIMEOUT")
    read_to = _parse_optional_positive_float_env("LLM_READ_TIMEOUT")
    if total_to is None and read_to is None:
        return resolved
    connect = min(float(resolved.connect or 10.0), total_to) if total_to is not None else resolved.connect
    write = total_to if total_to is not None else resolved.write
    pool = min(float(resolved.pool or 10.0), total_to) if total_to is not None else resolved.pool
    read = read_to if read_to is not None else total_to
    return httpx.Timeout(connect=connect, read=read, write=write, pool=pool)


def _resolve_temperature(default: float = 0.0) -> float:
    raw = (os.getenv("LLM_TEMPERATURE") or "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError("LLM_TEMPERATURE must be a finite number between 0 and 2") from exc
    if not math.isfinite(val) or val < 0.0 or val > 2.0:
        raise ValueError("LLM_TEMPERATURE must be a finite number between 0 and 2")
    return val


def _is_openai_reasoning_model(model_name: str | None) -> bool:
    if not isinstance(model_name, str) or not model_name.strip():
        return False
    return _OPENAI_REASONING_MODEL_RE.match(model_name.strip()) is not None


def _default_temperature_for_model(model_name: str | None) -> float:
    """Avoid greedy 0.0 repetition loops on Qwen/GGUF/thinking models unless overridden."""
    if isinstance(model_name, str) and _SAMPLING_THINKING_MODEL_RE.search(model_name):
        return 0.6
    return 0.0


def _sync_sleep_proxy(delay: float, cancel_event: threading.Event | None = None) -> bool:
    return _sleep_retry(delay, cancel_event)


async def _async_sleep_proxy(delay: float, cancel_event: threading.Event | None = None) -> bool:
    return await _asleep_retry(delay, cancel_event)


def _resolve_retry_delay_fn():
    if _retry_delay_seconds is not _ORIG_RETRY_DELAY_SECONDS:
        return _retry_delay_seconds
    return _redaction._retry_delay_seconds


def _merge_tool_call(target: dict, src: dict) -> None:
    """Merge partial or complete tool_call fields from src into target."""
    for key, val in src.items():
        if key == "index":
            continue
        if key == "function" and isinstance(val, dict):
            fn = target.setdefault("function", {})
            for fkey, fval in val.items():
                if fkey == "arguments":
                    if isinstance(fval, str):
                        cur = fn.get("arguments")
                        if cur is None or (cur == {} and fval.strip()):
                            fn["arguments"] = fval
                        elif isinstance(cur, str):
                            fn["arguments"] = cur + fval
                        elif isinstance(cur, dict) and fval.strip():
                            try:
                                parsed = json.loads(fval)
                                if isinstance(parsed, dict):
                                    cur.update(parsed)
                            except ValueError:
                                pass
                    elif isinstance(fval, dict):
                        cur = fn.get("arguments")
                        if isinstance(cur, dict):
                            cur.update(fval)
                        else:
                            fn["arguments"] = dict(fval)
                    elif fval is not None and "arguments" not in fn:
                        fn["arguments"] = fval
                elif fkey == "name":
                    if isinstance(fval, str) and fval:
                        cur_name = fn.get("name")
                        if not cur_name:
                            fn["name"] = fval
                        elif fval != cur_name:
                            if len(fval) > len(cur_name) and fval.startswith(cur_name):
                                fn["name"] = fval
                            else:
                                fn["name"] = cur_name + fval
                elif fval is not None and (fkey not in fn or fn[fkey] is None):
                    fn[fkey] = fval
        elif isinstance(val, str):
            if val and target.get(key) in (None, ""):
                target[key] = val
        elif val is not None and target.get(key) is None:
            target[key] = val


def _is_complete_tool_call(tc: dict) -> bool:
    """Return True if a tool_call has a name and non-empty, parseable JSON object arguments."""
    fn = tc.get("function")
    if not isinstance(fn, dict) or not fn.get("name"):
        return False
    args = fn.get("arguments")
    if isinstance(args, dict):
        return bool(args)
    if isinstance(args, str):
        stripped = args.strip()
        if not stripped:
            return False
        try:
            parsed = json.loads(stripped)
            return isinstance(parsed, dict)
        except ValueError:
            return False
    return False


def _parse_tool_index(val) -> int | None:
    """Return non-negative int index from int or ASCII digit string, else None."""
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isascii() and s.isdigit():
            return int(s)
    return None


def _has_nonempty_args(fn: dict) -> bool:
    args = fn.get("arguments")
    if isinstance(args, dict):
        return bool(args)
    if isinstance(args, str):
        return bool(args.strip())
    return False


def _normalized_args_for_cmp(fn: dict):
    args = fn.get("arguments")
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        s = args.strip()
        if not s:
            return None
        try:
            return json.loads(s)
        except ValueError:
            return s
    return None


def _has_tool_call_fields(tc: dict, fn: dict) -> bool:
    return bool(
        _is_complete_tool_call(tc)
        or (isinstance(fn.get("name"), str) and fn.get("name"))
        or _has_nonempty_args(fn)
    )


def _classify_tool_slot_action(slot: dict, tc: dict, fn: dict) -> str:
    """Return 'new', 'skip', or 'merge' for an incoming tool_call chunk against slot."""
    slot_id = slot.get("id")
    tc_id = tc.get("id")
    has_slot_id = isinstance(slot_id, str) and bool(slot_id.strip())
    has_tc_id = isinstance(tc_id, str) and bool(tc_id.strip())
    if has_slot_id and has_tc_id:
        if slot_id.strip() != tc_id.strip():
            return "new"
        if _is_complete_tool_call(slot):
            return "skip"
        return "merge"

    slot_fn = slot.get("function") if isinstance(slot.get("function"), dict) else {}
    slot_name = slot_fn.get("name") if isinstance(slot_fn.get("name"), str) else ""
    tc_name = fn.get("name") if isinstance(fn.get("name"), str) else ""

    if _is_complete_tool_call(slot):
        if not tc_name and not has_tc_id:
            return "skip"
        if has_slot_id and not has_tc_id and tc_name == slot_name:
            if not _has_nonempty_args(fn) or (
                _normalized_args_for_cmp(slot_fn) == _normalized_args_for_cmp(fn)
            ):
                return "skip"
        if not has_slot_id and not has_tc_id and tc_name == slot_name:
            if not _has_nonempty_args(fn) and _has_nonempty_args(slot_fn):
                return "skip"
        if _has_tool_call_fields(tc, fn):
            return "new"
        return "skip"

    if slot_name and tc_name and not _has_nonempty_args(slot_fn):
        if tc_name != slot_name:
            if not _has_nonempty_args(fn) or _is_complete_tool_call(tc):
                return "new"
        elif not _has_nonempty_args(fn):
            if has_slot_id and not has_tc_id:
                return "skip"
            if not has_slot_id and not has_tc_id:
                return "new"

    return "merge"


def _collect_tool_calls(tool_calls: list, indexed: dict, incoming) -> None:
    """Collect complete tool_call dicts or merge incremental indexed/unindexed chunks."""
    if not isinstance(incoming, list):
        return
    for tc in incoming:
        if not isinstance(tc, dict):
            continue
        top_idx = _parse_tool_index(tc.get("index"))
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        fn_idx = _parse_tool_index(fn.get("index"))
        if top_idx is not None:
            key: int | tuple[str, int] = top_idx
        elif fn_idx is not None:
            key = ("fn", fn_idx)
        else:
            key = ("_unindexed", 0)

        slot = indexed.get(key)
        if slot is None:
            slot = {}
            indexed[key] = slot
            tool_calls.append(slot)
            _merge_tool_call(slot, tc)
            continue

        action = _classify_tool_slot_action(slot, tc, fn)
        if action == "skip":
            continue
        if action == "new":
            slot = {}
            indexed[key] = slot
            tool_calls.append(slot)
        _merge_tool_call(slot, tc)


def _finalize_tool_calls(tool_calls: list) -> None:
    """Normalize tool_call function arguments into dicts (with _raw fallback if invalid)."""
    for tc in tool_calls:
        fn = tc.get("function")
        if not isinstance(fn, dict):
            continue
        args = fn.get("arguments")
        if isinstance(args, dict):
            continue
        if args is None:
            fn["arguments"] = {}
        elif isinstance(args, str):
            stripped = args.strip()
            if not stripped:
                fn["arguments"] = {}
            else:
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        fn["arguments"] = parsed
                    else:
                        fn["arguments"] = {"_raw": args}
                except ValueError:
                    fn["arguments"] = {"_raw": args}
        else:
            fn["arguments"] = {"_raw": args}


def _openai_chat_url(base_url: str | None, default_base: str = DEFAULT_OPENAI_URL) -> str:
    """Build an OpenAI-compatible /chat/completions endpoint URL from base_url."""
    return openai_chat_url(base_url, default_base=default_base)


def _extract_text_parts(val) -> str:
    """Extract concatenated text from string or OpenAI-style list of content parts."""
    if isinstance(val, str):
        return val
    if not isinstance(val, list):
        return ""
    parts: list[str] = []
    for item in val:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            text = item.get("text")
            if isinstance(text, str):
                parts.append(text)
            elif isinstance(text, dict) and isinstance(text.get("value"), str):
                parts.append(text["value"])
            elif isinstance(item.get("content"), str):
                parts.append(item["content"])
    return "".join(parts)


_RETRYABLE_STATUS_IN_TEXT_RE = re.compile(
    rf"\b({'|'.join(str(code) for code in sorted(RETRYABLE_HTTP_STATUSES))})\b"
    r"(?!\s*(?:tokens?|bytes?|chars?|characters?)\b)"
)
_ERROR_PHRASE_STATUS_RULES = (
    (("rate_limit", "rate limit", "too many requests"), 429),
    (("gateway timeout", "gateway time-out", "origin timeout"), 504),
    (("bad gateway",), 502),
    (
        (
            "overloaded",
            "unavailable",
            "server_error",
            "internal server error",
            "internal_server_error",
        ),
        503,
    ),
    (("timeout", "timed out"), 408),
)


def _extract_error_status(err, *, _depth: int = 0) -> int | None:
    """Infer an HTTP-like status code from a JSON error payload for retry decisions."""
    if isinstance(err, dict):
        for key in ("status", "status_code", "statusCode", "code"):
            raw = err.get(key)
            if isinstance(raw, int) and not isinstance(raw, bool) and 100 <= raw <= 599:
                return raw
            if isinstance(raw, str) and raw.strip().isdigit():
                code = int(raw.strip())
                if 100 <= code <= 599:
                    return code
        if _depth == 0 and isinstance(err.get("error"), (dict, str)):
            nested = _extract_error_status(err["error"], _depth=1)
            if nested is not None:
                return nested
        hint = " ".join(
            str(err.get(k) or "")
            for k in ("type", "code", "message", "detail", "msg")
        ).lower()
    else:
        hint = str(err or "").lower()
    if CONTEXT_OVERFLOW_RE.search(hint):
        return None
    status_m = _RETRYABLE_STATUS_IN_TEXT_RE.search(hint)
    if status_m is not None:
        return int(status_m.group(1))
    for phrases, status_code in _ERROR_PHRASE_STATUS_RULES:
        if any(phrase in hint for phrase in phrases):
            return status_code
    return None


def _is_unwrapped_error_payload(data: dict) -> bool:
    """Return True if a choices-less response dict is a top-level API error object."""
    if data.get("object") == "error":
        return True
    err_type = data.get("type")
    return (
        isinstance(err_type, str)
        and "error" in err_type.lower()
        and bool(data.get("message"))
    )


class _RetryableStreamError(httpx.HTTPStatusError):
    """HTTPStatusError carrying an effective status code inferred from an error payload."""

    def __init__(self, message: str, *, request, response, effective_status: int | None) -> None:
        super().__init__(message, request=request, response=response)
        self.effective_status = effective_status


def _raise_stream_payload_error(r, err, *, label: str, api_key: str = ""):
    detail = err if isinstance(err, str) else json.dumps(err, ensure_ascii=False)
    eff_status = _extract_error_status(err)
    try:
        _raise_provider_error(r, detail, label=label, api_key=api_key)
    except httpx.HTTPStatusError as exc:
        if eff_status is not None:
            raise _RetryableStreamError(
                str(exc),
                request=exc.request,
                response=exc.response,
                effective_status=eff_status,
            ) from None
        raise


def _init_openai_state() -> dict:
    return {
        "role": "assistant",
        "content_parts": [],
        "reasoning_parts": [],
        "refusal_parts": [],
        "tool_calls": [],
        "indexed_tool_calls": {},
        "has_structured_tool_calls": False,
        "sse_parse_error": None,
        "finish_reason": None,
        "usage": None,
        "streamed_any": False,
        "saw_sse": False,
        "saw_done": False,
        "saw_non_sse_json": False,
    }


def _consume_openai_chunk(
    data: dict,
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
    on_reasoning_delta=None,
) -> None:
    """Process one parsed OpenAI SSE chunk or non-streaming JSON response object."""
    if data.get("error") and not data.get("choices"):
        _raise_stream_payload_error(
            r, data["error"], label=provider_label, api_key=api_key
        )
    if not data.get("choices") and _is_unwrapped_error_payload(data):
        _raise_stream_payload_error(
            r, data, label=provider_label, api_key=api_key
        )
    usage = data.get("usage")
    if isinstance(usage, dict) and usage:
        cleaned_usage = {
            k: usage[k]
            for k in ("prompt_tokens", "completion_tokens", "total_tokens")
            if isinstance(usage.get(k), int) and not isinstance(usage.get(k), bool)
        }
        details = usage.get("prompt_tokens_details")
        cached = details.get("cached_tokens") if isinstance(details, dict) else usage.get("cached_tokens")
        if cleaned_usage and type(cached) is int and cached >= 0:
            cleaned_usage["cached_tokens"] = cached
        state["usage"] = cleaned_usage or dict(usage)

    choices = data.get("choices")
    choice = (
        choices[0]
        if isinstance(choices, list) and choices and isinstance(choices[0], dict)
        else {}
    )
    fr = choice.get("finish_reason")
    if isinstance(fr, str) and fr:
        state["finish_reason"] = fr
    raw_delta = choice.get("delta") or choice.get("message") or {}
    delta_obj = raw_delta if isinstance(raw_delta, dict) else {}
    if isinstance(delta_obj.get("role"), str) and delta_obj["role"]:
        state["role"] = delta_obj["role"]

    delta_text = _extract_text_parts(delta_obj.get("content"))
    if delta_text:
        state["streamed_any"] = True
        state["content_parts"].append(delta_text)
        if on_delta is not None:
            on_delta(delta_text)

    reasoning = _extract_text_parts(delta_obj.get("reasoning_content")) or _extract_text_parts(
        delta_obj.get("reasoning")
    )
    if reasoning:
        state["reasoning_parts"].append(reasoning)
        if on_reasoning_delta is not None:
            on_reasoning_delta(reasoning)

    refusal = _extract_text_parts(delta_obj.get("refusal"))
    if refusal:
        state["refusal_parts"].append(refusal)

    fc = delta_obj.get("function_call")
    if delta_obj.get("tool_calls"):
        state["has_structured_tool_calls"] = True
        _collect_tool_calls(
            state["tool_calls"], state["indexed_tool_calls"], delta_obj.get("tool_calls")
        )
    elif (
        isinstance(fc, dict)
        and not state.get("has_structured_tool_calls")
        and (fc.get("name") or fc.get("arguments") not in (None, ""))
    ):
        _collect_tool_calls(
            state["tool_calls"],
            state["indexed_tool_calls"],
            [{"index": 0, "type": "function", "function": fc}],
        )


def _prepare_openai_request(
    messages,
    tools,
    *,
    provider: str = "aimlapi",
    model_name=None,
    base_url=None,
    api_key: str = "",
    max_tokens=None,
) -> tuple[str, str, dict, dict, httpx.Timeout]:
    prov = str(provider or "aimlapi").strip().lower()
    if prov not in VALID_PROVIDERS:
        raise ValueError(
            f"Unsupported LLM provider: {prov!r} (expected one of {', '.join(VALID_PROVIDERS)})"
        )
    default_url = DEFAULT_AIMLAPI_URL if prov == "aimlapi" else DEFAULT_OPENAI_URL
    default_model = DEFAULT_AIMLAPI_MODEL if prov == "aimlapi" else DEFAULT_OPENAI_MODEL
    resolved_base = (base_url or "").strip() or default_url
    if not validate_base_url(resolved_base):
        raise ValueError(
            "Некорректный base_url (ожидается http:// или https:// без userinfo)"
        )
    clean_api_key = str(api_key or "").strip()
    is_loopback = is_loopback_host(urllib.parse.urlsplit(resolved_base).hostname)
    if not clean_api_key and not is_loopback:
        raise httpx.HTTPError(f"Не задан API-ключ {provider_env_key_name(prov)}")

    if max_tokens is None:
        resolved_max_tokens = parse_positive_int_env(
            "LLM_MAX_TOKENS", DEFAULT_CLOUD_MAX_TOKENS
        )
    else:
        resolved_max_tokens = int(max_tokens)
        if resolved_max_tokens <= 0:
            raise ValueError("LLM_MAX_TOKENS must be a positive integer")

    provider_label = "AI/ML API" if prov == "aimlapi" else "OpenAI API"
    chat_url = _openai_chat_url(resolved_base, default_base=default_url)
    if not validate_base_url(chat_url):
        raise ValueError(
            "Некорректный chat URL (ожидается http:// или https:// без userinfo)"
        )
    resolved_model = model_name or default_model
    if clean_api_key and not should_send_api_key(chat_url):
        raise httpx.HTTPError(
            f"{provider_label}: передача API-ключа по незащищённому HTTP запрещена "
            "(используйте HTTPS или loopback-адрес)"
        )
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
    }
    if clean_api_key:
        headers["Authorization"] = f"Bearer {clean_api_key}"

    payload: dict = {
        "model": resolved_model,
        "messages": _format_openai_messages(messages),
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    if _is_openai_reasoning_model(resolved_model):
        payload["max_completion_tokens"] = resolved_max_tokens
    else:
        payload["temperature"] = _resolve_temperature(
            _default_temperature_for_model(resolved_model)
        )
        payload["max_tokens"] = resolved_max_tokens
    if tools:
        payload["tools"] = tools

    timeout = _resolve_provider_timeout("OPENAI_TIMEOUT", OPENAI_TIMEOUT)
    return provider_label, chat_url, headers, payload, timeout


def _read_bounded_body(
    r, *, provider_label: str, max_bytes: int = _MAX_RESPONSE_BYTES
) -> bytes:
    """Read response body synchronously up to max_bytes, preventing upstream OOM."""
    iter_bytes = getattr(r, "iter_bytes", None)
    if callable(iter_bytes):
        chunks: list[bytes] = []
        total = 0
        for chunk in iter_bytes():
            if not chunk:
                continue
            bchunk = chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8", errors="replace")
            total += len(bchunk)
            if total > max_bytes:
                raise httpx.HTTPError(
                    f"{provider_label}: тело ответа превышает лимит {max_bytes} байт"
                )
            chunks.append(bchunk)
        if chunks:
            return b"".join(chunks)
    raw = r.read()
    braw = raw if isinstance(raw, (bytes, bytearray)) else str(raw or "").encode("utf-8", errors="replace")
    if len(braw) > max_bytes:
        raise httpx.HTTPError(
            f"{provider_label}: тело ответа превышает лимит {max_bytes} байт"
        )
    return bytes(braw)


async def _aread_bounded_body(
    r, *, provider_label: str, max_bytes: int = _MAX_RESPONSE_BYTES
) -> bytes:
    """Read response body asynchronously up to max_bytes, preventing upstream OOM."""
    aiter_bytes = getattr(r, "aiter_bytes", None)
    if callable(aiter_bytes):
        chunks: list[bytes] = []
        total = 0
        async for chunk in aiter_bytes():
            if not chunk:
                continue
            bchunk = chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8", errors="replace")
            total += len(bchunk)
            if total > max_bytes:
                raise httpx.HTTPError(
                    f"{provider_label}: тело ответа превышает лимит {max_bytes} байт"
                )
            chunks.append(bchunk)
        if chunks:
            return b"".join(chunks)
    raw = await r.aread()
    braw = raw if isinstance(raw, (bytes, bytearray)) else str(raw or "").encode("utf-8", errors="replace")
    if len(braw) > max_bytes:
        raise httpx.HTTPError(
            f"{provider_label}: тело ответа превышает лимит {max_bytes} байт"
        )
    return bytes(braw)


def _process_openai_json_body(
    raw_body,
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
    on_reasoning_delta=None,
) -> None:
    body_text = (
        raw_body
        if isinstance(raw_body, str)
        else raw_body.decode("utf-8", errors="replace")
    ).strip()
    if not body_text:
        return
    try:
        data = json.loads(body_text)
    except json.JSONDecodeError as exc:
        detail = _redact_secret(exc.msg, api_key)
        raise httpx.HTTPError(
            f"{provider_label}: некорректный JSON в ответе ({detail})"
        ) from None
    state["saw_non_sse_json"] = True
    if isinstance(data, dict):
        _consume_openai_chunk(
            data,
            r,
            provider_label=provider_label,
            api_key=api_key,
            state=state,
            on_delta=on_delta,
            on_reasoning_delta=on_reasoning_delta,
        )


def _flush_sse_data_buffer(
    sse_data_buf: list[str],
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
    on_reasoning_delta=None,
) -> None:
    """Parse buffered multi-line SSE data payload as JSON and consume it."""
    if not sse_data_buf:
        return
    payload_str = "\n".join(sse_data_buf).strip()
    sse_data_buf.clear()
    if not payload_str:
        return
    try:
        data = json.loads(payload_str)
    except json.JSONDecodeError as exc:
        state["sse_parse_error"] = _redact_secret(exc.msg, api_key)
        return
    if isinstance(data, dict):
        _consume_openai_chunk(
            data,
            r,
            provider_label=provider_label,
            api_key=api_key,
            state=state,
            on_delta=on_delta,
            on_reasoning_delta=on_reasoning_delta,
        )


def _process_openai_sse_line(
    raw_line,
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
    non_sse_lines: list[str],
    saw_sse_box: list[bool],
    sse_data_buf: list[str] | None = None,
    non_sse_bytes_box: list[int] | None = None,
    on_reasoning_delta=None,
) -> bool:
    """Process one SSE line (supporting multi-line data: events); returns True if [DONE]."""
    line = (
        raw_line.strip()
        if isinstance(raw_line, str)
        else raw_line.decode("utf-8", errors="replace").strip()
    )
    if not line:
        if sse_data_buf:
            _flush_sse_data_buffer(
                sse_data_buf,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        return False
    if line.startswith(":"):
        return False
    if line.startswith(("event:", "id:", "retry:")):
        return False
    if not line.startswith("data:"):
        cur_bytes = non_sse_bytes_box[0] if non_sse_bytes_box is not None else sum(len(x) for x in non_sse_lines)
        new_bytes = cur_bytes + len(line.encode("utf-8", errors="replace")) + 1
        if new_bytes > _MAX_RESPONSE_BYTES:
            raise httpx.HTTPError(
                f"{provider_label}: поток ответа превышает лимит {_MAX_RESPONSE_BYTES} байт"
            )
        if non_sse_bytes_box is not None:
            non_sse_bytes_box[0] = new_bytes
        non_sse_lines.append(line)
        return False
    saw_sse_box[0] = True
    state["saw_sse"] = True
    payload_str = line[5:].strip()
    if not payload_str:
        return False
    if payload_str == "[DONE]":
        state["saw_done"] = True
        if sse_data_buf:
            _flush_sse_data_buffer(
                sse_data_buf,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        return True

    if sse_data_buf is None:
        try:
            data = json.loads(payload_str)
        except json.JSONDecodeError as exc:
            detail = _redact_secret(exc.msg, api_key)
            raise httpx.HTTPError(
                f"{provider_label}: некорректный JSON в потоке ответа ({detail})"
            ) from None
        if isinstance(data, dict):
            _consume_openai_chunk(
                data,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        return False

    sse_data_buf.append(payload_str)
    if sum(len(part) for part in sse_data_buf) > _MAX_RESPONSE_BYTES:
        raise httpx.HTTPError(
            f"{provider_label}: SSE-событие превышает лимит {_MAX_RESPONSE_BYTES} байт"
        )
    joined = "\n".join(sse_data_buf)
    try:
        data = json.loads(joined)
    except json.JSONDecodeError:
        if len(sse_data_buf) > 1:
            try:
                single = json.loads(payload_str)
            except json.JSONDecodeError:
                single = None
            if isinstance(single, dict) and (
                isinstance(single.get("choices"), list)
                or "error" in single
                or _is_unwrapped_error_payload(single)
                or single.get("object") in ("chat.completion.chunk", "chat.completion")
            ):
                sse_data_buf.clear()
                _consume_openai_chunk(
                    single,
                    r,
                    provider_label=provider_label,
                    api_key=api_key,
                    state=state,
                    on_delta=on_delta,
                    on_reasoning_delta=on_reasoning_delta,
                )
        return False
    sse_data_buf.clear()
    if isinstance(data, dict):
        _consume_openai_chunk(
            data,
            r,
            provider_label=provider_label,
            api_key=api_key,
            state=state,
            on_delta=on_delta,
            on_reasoning_delta=on_reasoning_delta,
        )
    return False


def _strip_tool_call_code_fence(
    raw_inner: str, *, allow_unclosed_fence: bool = False
) -> str:
    body = (raw_inner or "").strip()
    if not body:
        return ""
    fence_m = _CODE_FENCE_RE.match(body)
    if fence_m:
        return fence_m.group(1).strip()
    if allow_unclosed_fence:
        unclosed_m = _UNCLOSED_CODE_FENCE_RE.match(body)
        if unclosed_m:
            return unclosed_m.group(1).strip()
    return body


def _dict_to_tool_call(parsed: dict) -> dict | None:
    """Validate one parsed JSON dict and convert to an OpenAI-style tool_call dict."""
    if not isinstance(parsed, dict):
        return None

    allowed_outer_keys = {
        "name",
        "arguments",
        "parameters",
        "args",
        "id",
        "type",
        "function",
    }
    if not set(parsed.keys()).issubset(allowed_outer_keys):
        return None

    fn_raw = parsed.get("function") if isinstance(parsed.get("function"), dict) else parsed
    if not set(fn_raw.keys()).issubset(
        {"name", "arguments", "parameters", "args", "id", "type"}
    ):
        return None

    name = fn_raw.get("name")
    if not isinstance(name, str):
        return None
    clean_name = name.strip()
    if not clean_name or any(ch.isspace() for ch in clean_name):
        return None

    arg_keys = [k for k in ("arguments", "parameters", "args") if k in fn_raw]
    if arg_keys:
        args = fn_raw.get(arg_keys[0])
        if args is not None and not isinstance(args, (dict, str)):
            return None
    elif set(fn_raw.keys()) != {"name"}:
        return None
    else:
        args = {}

    tc: dict = {
        "type": "function",
        "function": {
            "name": clean_name,
            "arguments": {} if args is None else args,
        },
    }
    tc_id = parsed.get("id")
    if not (isinstance(tc_id, str) and tc_id.strip()):
        tc_id = fn_raw.get("id") if fn_raw is not parsed else None
    if isinstance(tc_id, str) and tc_id.strip():
        tc["id"] = tc_id.strip()
    return tc


def _parse_tool_call_json_items(
    raw_inner: str, *, allow_unclosed_fence: bool = False
) -> list[dict]:
    """Parse a JSON object or JSON array of tool calls from a <tool_call> body."""
    body = _strip_tool_call_code_fence(
        raw_inner, allow_unclosed_fence=allow_unclosed_fence
    )
    if not body:
        return []
    if body.startswith("{"):
        try:
            parsed = json.loads(body)
        except ValueError:
            return []
        tc = _dict_to_tool_call(parsed)
        return [tc] if tc is not None else []
    if body.startswith("["):
        try:
            parsed = json.loads(body)
        except ValueError:
            return []
        if not isinstance(parsed, list) or not parsed:
            return []
        items: list[dict] = []
        for elem in parsed:
            tc = _dict_to_tool_call(elem)
            if tc is None:
                return []
            items.append(tc)
        return items
    return []


def _schema_param_types(tools) -> dict[str, dict[str, set[str]]]:
    """Build {tool_name: {param_name: {json_types...}}} from OpenAI tool definitions."""
    mapping: dict[str, dict[str, set[str]]] = {}
    if not isinstance(tools, list):
        return mapping
    for entry in tools:
        if not isinstance(entry, dict):
            continue
        fn = entry.get("function") if isinstance(entry.get("function"), dict) else entry
        name = fn.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        params = fn.get("parameters")
        props = params.get("properties") if isinstance(params, dict) else None
        if not isinstance(props, dict):
            continue
        per_tool: dict[str, set[str]] = {}
        for pkey, pspec in props.items():
            if not isinstance(pkey, str) or not isinstance(pspec, dict):
                continue
            types: set[str] = set()
            ptype = pspec.get("type")
            if isinstance(ptype, str):
                types.add(ptype.lower())
            elif isinstance(ptype, list):
                types.update(t.lower() for t in ptype if isinstance(t, str))
            any_of = pspec.get("anyOf") or pspec.get("oneOf")
            if isinstance(any_of, list):
                for sub in any_of:
                    if isinstance(sub, dict) and isinstance(sub.get("type"), str):
                        types.add(sub["type"].lower())
            if types:
                per_tool[pkey] = types
        if per_tool:
            mapping[name.strip()] = per_tool
    return mapping


def _parse_xml_parameter_value(
    raw_val: str, param_types: set[str] | None = None
):
    """Parse one XML <parameter=KEY>VALUE</parameter> preserving string schemas."""
    val = (raw_val or "").strip()
    if param_types == {"string"}:
        return val
    if val == "true" or (param_types and "boolean" in param_types and val.lower() == "true"):
        return True
    if val == "false" or (param_types and "boolean" in param_types and val.lower() == "false"):
        return False
    if val == "null":
        return None
    if _JSON_NUMBER_RE.match(val):
        try:
            if "." not in val and "e" not in val.lower():
                return int(val)
            return float(val)
        except ValueError:
            pass
    if (val.startswith("{") and val.endswith("}")) or (
        val.startswith("[") and val.endswith("]")
    ):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, (dict, list)):
                return parsed
        except ValueError:
            pass
    return val


def _parse_xml_function_block(
    func_name: str, body: str, schema_map: dict[str, dict[str, set[str]]]
) -> dict | None:
    """Parse <function=NAME><parameter=KEY>VAL</parameter>...</function> if purely valid XML."""
    clean_name = (func_name or "").strip()
    if not clean_name or not _TOOL_NAME_RE.match(clean_name):
        return None
    tool_schema = schema_map.get(clean_name, {})
    args: dict = {}
    leftover_parts: list[str] = []
    cursor = 0
    for pm in _PARAMETER_XML_RE.finditer(body):
        leftover_parts.append(body[cursor:pm.start()])
        cursor = pm.end()
        pkey = (pm.group(1) or pm.group(2) or pm.group(3) or "").strip()
        if not pkey or not _PARAM_KEY_RE.match(pkey):
            return None
        args[pkey] = _parse_xml_parameter_value(pm.group(4), tool_schema.get(pkey))
    leftover_parts.append(body[cursor:])
    if "".join(leftover_parts).strip():
        return None
    return {
        "type": "function",
        "function": {
            "name": clean_name,
            "arguments": args,
        },
    }


def _parse_xml_function_calls(
    raw_inner: str,
    schema_map: dict[str, dict[str, set[str]]],
    *,
    allow_unclosed_fence: bool = False,
) -> list[dict]:
    """Parse one or more <function=NAME>...</function> calls inside <tool_call>."""
    body = _strip_tool_call_code_fence(
        raw_inner, allow_unclosed_fence=allow_unclosed_fence
    )
    if not body or "<function" not in body.lower():
        return []
    tcs: list[dict] = []
    leftover_parts: list[str] = []
    cursor = 0
    for fm in _FUNCTION_XML_RE.finditer(body):
        leftover_parts.append(body[cursor:fm.start()])
        cursor = fm.end()
        fname = (fm.group(1) or fm.group(2) or fm.group(3) or "").strip()
        tc = _parse_xml_function_block(fname, fm.group(4), schema_map)
        if tc is None:
            return []
        tcs.append(tc)
    leftover_parts.append(body[cursor:])
    if not tcs or "".join(leftover_parts).strip():
        return []
    return tcs


def _parse_tool_call_inner(
    raw_inner: str,
    schema_map: dict[str, dict[str, set[str]]],
    *,
    allow_unclosed_fence: bool = False,
) -> list[dict]:
    """Parse JSON object, JSON array, or XML <function=...> calls from <tool_call> body."""
    tcs = _parse_tool_call_json_items(
        raw_inner, allow_unclosed_fence=allow_unclosed_fence
    )
    if tcs:
        return tcs
    return _parse_xml_function_calls(
        raw_inner, schema_map, allow_unclosed_fence=allow_unclosed_fence
    )


def _find_think_spans(text: str, *, ignore_think: bool) -> list[tuple[int, int]]:
    """Return closed and unclosed <think> spans, including unclosed <think> after </think>."""
    if not ignore_think:
        return []
    lower = text.lower()
    if "<think" not in lower:
        return []
    think_spans = [m.span() for m in _THINK_SPAN_RE.finditer(text)]
    last_close_idx = lower.rfind("</think>")
    if last_close_idx != -1:
        tail_start = last_close_idx + len("</think>")
        unclosed_m = _UNCLOSED_THINK_ANY_RE.search(text, tail_start)
        if unclosed_m:
            think_spans.append((unclosed_m.start(), len(text)))
    else:
        unclosed_m = _UNCLOSED_THINK_START_RE.search(text)
        if unclosed_m:
            think_spans.append((unclosed_m.start(), len(text)))
    return think_spans


def _overlaps_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < se and end > ss for ss, se in spans)


def _starts_in_any(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(ss <= pos < se for ss, se in spans)


def _extract_xml_tool_calls(
    text: str, *, ignore_think: bool = True, tools=None
) -> tuple[str, list[dict]]:
    """Extract <tool_call> JSON/XML and bare <function=...> calls outside <think>/code spans."""
    lower = text.lower() if text else ""
    if not text or ("<tool_call" not in lower and "<function" not in lower):
        return text, []

    think_spans = _find_think_spans(text, ignore_think=ignore_think)
    inline_code_spans = [m.span() for m in _INLINE_BACKTICK_RE.finditer(text)]
    fenced_code_spans = [m.span() for m in _FENCED_BLOCK_RE.finditer(text)]
    code_spans = fenced_code_spans + inline_code_spans
    schema_map = _schema_param_types(tools)

    extracted_blocks: list[tuple[int, int, list[dict]]] = []
    tool_call_spans: list[tuple[int, int]] = []

    for m in _TOOL_CALL_TAG_RE.finditer(text):
        ms, me = m.span()
        if _starts_in_any(ms, think_spans) or _starts_in_any(ms, code_spans):
            continue
        tool_call_spans.append((ms, me))
        parsed_tcs = _parse_tool_call_inner(
            m.group(1), schema_map, allow_unclosed_fence=False
        )
        if parsed_tcs:
            extracted_blocks.append((ms, me, parsed_tcs))

    last_close_tc = lower.rfind("</tool_call>")
    tc_tail_start = last_close_tc + len("</tool_call>") if last_close_tc != -1 else 0
    if "<tool_call" in lower[tc_tail_start:]:
        open_matches = list(_TOOL_CALL_OPEN_TAG_RE.finditer(text, tc_tail_start))
        if open_matches:
            last_open = open_matches[-1]
            ms = last_open.start()
            me = len(text)
            if not _starts_in_any(ms, think_spans) and not _starts_in_any(
                ms, code_spans
            ):
                parsed_tcs = _parse_tool_call_inner(
                    text[last_open.end():], schema_map, allow_unclosed_fence=True
                )
                if parsed_tcs:
                    tool_call_spans.append((ms, me))
                    extracted_blocks.append((ms, me, parsed_tcs))

    if "<function" in lower:
        for fm in _FUNCTION_XML_RE.finditer(text):
            ms, me = fm.span()
            if (
                _starts_in_any(ms, think_spans)
                or _overlaps_any(ms, me, tool_call_spans)
                or _starts_in_any(ms, code_spans)
            ):
                continue
            fname = (fm.group(1) or fm.group(2) or fm.group(3) or "").strip()
            parsed_tc = _parse_xml_function_block(fname, fm.group(4), schema_map)
            if parsed_tc is not None:
                extracted_blocks.append((ms, me, [parsed_tc]))

    if not extracted_blocks:
        return text, []

    extracted_blocks.sort(key=lambda item: item[0])
    extracted: list[dict] = []
    remove_spans: list[tuple[int, int]] = []
    for rs, re_idx, tcs in extracted_blocks:
        extracted.extend(tcs)
        remove_spans.append((rs, re_idx))

    parts: list[str] = []
    cursor = 0
    for rs, re_idx in remove_spans:
        parts.append(text[cursor:rs])
        cursor = re_idx
    parts.append(text[cursor:])
    cleaned = re.sub(r"\n{3,}", "\n\n", "".join(parts)).strip()
    return cleaned, extracted


def _finalize_openai_result(
    state: dict, *, provider_label: str, on_delta, tools=None
) -> dict:
    content = "".join(state["content_parts"])
    tool_calls = list(state["tool_calls"])
    reasoning = "".join(state["reasoning_parts"])
    refusal = "".join(state["refusal_parts"])
    reasoning_fallback = False
    had_raw_output = bool(content or tool_calls)

    if content and not tool_calls:
        content, parsed_tcs = _extract_xml_tool_calls(
            content, ignore_think=True, tools=tools
        )
        if parsed_tcs:
            tool_calls.extend(parsed_tcs)

    if not content and not tool_calls:
        if refusal:
            content = refusal
            if on_delta is not None and not state["streamed_any"]:
                on_delta(content)
        elif reasoning:
            _, reasoning_tcs = _extract_xml_tool_calls(
                reasoning, ignore_think=False, tools=tools
            )
            if reasoning_tcs:
                tool_calls.extend(reasoning_tcs)
            elif state["finish_reason"] in ("length", "max_tokens"):
                content = (
                    "[Модель исчерпала лимит токенов на размышления (max_tokens); "
                    "итоговый ответ не сформирован.]"
                )
                reasoning_fallback = True
                if on_delta is not None and not state["streamed_any"]:
                    on_delta(content)
            else:
                content = reasoning
                reasoning_fallback = True
                if on_delta is not None and not state["streamed_any"]:
                    on_delta(content)

    if not content and not tool_calls:
        if state.get("sse_parse_error"):
            raise httpx.HTTPError(
                f"{provider_label}: некорректный JSON в потоке ответа ({state['sse_parse_error']})"
            )
        raise httpx.HTTPError(
            f"{provider_label} вернул пустой ответ "
            f"(finish_reason={state['finish_reason'] or 'unknown'})"
        )

    incomplete_stream = bool(
        (
            state.get("saw_sse")
            and not state.get("saw_done")
            and not state.get("saw_non_sse_json")
            and state["finish_reason"] is None
        )
        or (
            state.get("sse_parse_error")
            and (state["finish_reason"] is None or not had_raw_output)
        )
    )

    result: dict = {"role": state["role"], "content": content}
    if reasoning:
        result["reasoning"] = reasoning
        result["reasoning_content"] = reasoning
    if reasoning_fallback:
        result["reasoning_fallback"] = True
    if state["finish_reason"]:
        result["finish_reason"] = state["finish_reason"]
        if state["finish_reason"] in ("length", "max_tokens"):
            result["truncated"] = True
    if incomplete_stream:
        result["truncated"] = True
        result["incomplete_stream"] = True
    if state["usage"]:
        result["usage"] = state["usage"]
    if tool_calls:
        _finalize_tool_calls(tool_calls)
        result["tool_calls"] = tool_calls
    return result


_STREAM_OPTIONS_ERR_RE = re.compile(
    r"(?:stream_options|include_usage|extra[_\s-]*inputs?[_\s-]*are[_\s-]*not[_\s-]*permitted)",
    re.IGNORECASE,
)
_MAX_TOKENS_REJECTION_RE = re.compile(
    r"max_tokens.*(?:unsupported|not\s*supported|max_completion_tokens|extra[_\s-]*inputs?[_\s-]*are[_\s-]*not[_\s-]*permitted)|max_completion_tokens.*instead\s*of.*max_tokens",
    re.IGNORECASE,
)
_TEMPERATURE_REJECTION_RE = re.compile(
    r"temperature.*(?:unsupported|not\s*supported|only\s*(?:the\s*)?default|does\s*not\s*support|extra[_\s-]*inputs?[_\s-]*are[_\s-]*not[_\s-]*permitted)",
    re.IGNORECASE,
)


def _build_compat_fallback_payload(payload: dict, exc: BaseException) -> dict | None:
    """Return a stripped/translated payload for HTTP 400/422 gateway parameter rejections, else None."""
    if not isinstance(exc, httpx.HTTPStatusError):
        return None
    resp = getattr(exc, "response", None)
    status = getattr(resp, "status_code", None)
    if status not in (400, 422):
        return None
    err_text = str(exc)
    if "stream_options" in payload and _STREAM_OPTIONS_ERR_RE.search(err_text):
        return {k: v for k, v in payload.items() if k != "stream_options"}
    if "max_tokens" in payload and _MAX_TOKENS_REJECTION_RE.search(err_text):
        nxt = {k: v for k, v in payload.items() if k != "max_tokens"}
        nxt.setdefault("max_completion_tokens", payload["max_tokens"])
        return nxt
    if "temperature" in payload and _TEMPERATURE_REJECTION_RE.search(err_text):
        return {k: v for k, v in payload.items() if k != "temperature"}
    return None


def _ensure_nonempty_response_state(state: dict, *, provider_label: str) -> None:
    """Raise a retryable TransportError when HTTP 200 stream finished without any output or tool calls."""
    if (
        state.get("content_parts")
        or state.get("tool_calls")
        or state.get("reasoning_parts")
        or state.get("refusal_parts")
        or state.get("sse_parse_error")
    ):
        return
    raise httpx.RemoteProtocolError(
        f"{provider_label} вернул пустой ответ "
        f"(finish_reason={state.get('finish_reason') or 'unknown'})"
    )


def _post_chat_openai_sync(
    messages,
    tools,
    on_delta=None,
    *,
    provider="aimlapi",
    model_name=None,
    base_url=None,
    api_key="",
    max_tokens=None,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    on_reasoning_delta=None,
) -> dict:
    api_key = str(api_key or "").strip()
    provider_label, chat_url, headers, payload, timeout = _prepare_openai_request(
        messages,
        tools,
        provider=provider,
        model_name=model_name,
        base_url=base_url,
        api_key=api_key,
        max_tokens=max_tokens,
    )

    def _handle_response(r, state: dict) -> None:
        if r.is_error:
            detail = _read_bounded_error_detail(r)
            _raise_provider_error(r, detail, label=provider_label, api_key=api_key)
        if hasattr(r, "raise_for_status"):
            r.raise_for_status()

        resp_headers = getattr(r, "headers", None)
        ctype = ""
        if resp_headers is not None and hasattr(resp_headers, "get"):
            ctype = str(resp_headers.get("content-type") or "").lower()

        if "application/json" in ctype and "text/event-stream" not in ctype:
            raw_body = _read_bounded_body(r, provider_label=provider_label)
            _process_openai_json_body(
                raw_body,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
            return

        saw_sse_box = [False]
        non_sse_lines: list[str] = []
        non_sse_bytes_box = [0]
        sse_data_buf: list[str] = []
        for raw_line in r.iter_lines():
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван")
            if _process_openai_sse_line(
                raw_line,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                non_sse_lines=non_sse_lines,
                saw_sse_box=saw_sse_box,
                sse_data_buf=sse_data_buf,
                non_sse_bytes_box=non_sse_bytes_box,
                on_reasoning_delta=on_reasoning_delta,
            ):
                break
        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        if sse_data_buf:
            _flush_sse_data_buffer(
                sse_data_buf,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        if not saw_sse_box[0] and non_sse_lines:
            _process_openai_json_body(
                "\n".join(non_sse_lines),
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        _ensure_nonempty_response_state(state, provider_label=provider_label)

    def _run_sync(req_payload: dict) -> dict:
        return run_sync_stream_with_retries(
            "POST",
            chat_url,
            label="openai",
            timeout=timeout,
            request_kwargs={"headers": headers, "trust_env": False, "json": req_payload},
            init_state=_init_openai_state,
            handle_response=_handle_response,
            api_key=api_key,
            cancel_event=cancel_event,
            on_retry=on_retry,
            sleep_fn=_sync_sleep_proxy,
            delay_fn=_resolve_retry_delay_fn(),
        )

    active_payload = payload
    for _compat_attempt in range(4):
        try:
            final_state = _run_sync(active_payload)
            break
        except httpx.HTTPStatusError as exc:
            next_payload = _build_compat_fallback_payload(active_payload, exc)
            if next_payload is None:
                raise
            active_payload = next_payload
    return _finalize_openai_result(
        final_state, provider_label=provider_label, on_delta=on_delta, tools=tools
    )


async def _apost_chat_openai(
    messages,
    tools,
    on_delta=None,
    *,
    provider="aimlapi",
    model_name=None,
    base_url=None,
    api_key="",
    max_tokens=None,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    on_reasoning_delta=None,
) -> dict:
    """Async stream or parse OpenAI-compatible /chat/completions via httpx.AsyncClient."""
    api_key = str(api_key or "").strip()
    provider_label, chat_url, headers, payload, timeout = _prepare_openai_request(
        messages,
        tools,
        provider=provider,
        model_name=model_name,
        base_url=base_url,
        api_key=api_key,
        max_tokens=max_tokens,
    )

    async def _handle_response(r, state: dict) -> None:
        if r.is_error:
            detail = await _aread_bounded_error_detail(r)
            _raise_provider_error(r, detail, label=provider_label, api_key=api_key)
        if hasattr(r, "raise_for_status"):
            r.raise_for_status()

        resp_headers = getattr(r, "headers", None)
        ctype = ""
        if resp_headers is not None and hasattr(resp_headers, "get"):
            ctype = str(resp_headers.get("content-type") or "").lower()

        if "application/json" in ctype and "text/event-stream" not in ctype:
            raw_body = await _aread_bounded_body(r, provider_label=provider_label)
            _process_openai_json_body(
                raw_body,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
            return

        saw_sse_box = [False]
        non_sse_lines: list[str] = []
        non_sse_bytes_box = [0]
        sse_data_buf: list[str] = []
        async for raw_line in r.aiter_lines():
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван")
            if _process_openai_sse_line(
                raw_line,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                non_sse_lines=non_sse_lines,
                saw_sse_box=saw_sse_box,
                sse_data_buf=sse_data_buf,
                non_sse_bytes_box=non_sse_bytes_box,
                on_reasoning_delta=on_reasoning_delta,
            ):
                break
        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        if sse_data_buf:
            _flush_sse_data_buffer(
                sse_data_buf,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        if not saw_sse_box[0] and non_sse_lines:
            _process_openai_json_body(
                "\n".join(non_sse_lines),
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
                on_reasoning_delta=on_reasoning_delta,
            )
        _ensure_nonempty_response_state(state, provider_label=provider_label)

    async def _run_async(req_payload: dict) -> dict:
        return await run_async_stream_with_retries(
            "POST",
            chat_url,
            label="openai",
            timeout=timeout,
            request_kwargs={"headers": headers, "trust_env": False, "json": req_payload},
            init_state=_init_openai_state,
            handle_response=_handle_response,
            api_key=api_key,
            cancel_event=cancel_event,
            on_retry=on_retry,
            asleep_fn=_async_sleep_proxy,
            delay_fn=_resolve_retry_delay_fn(),
        )

    active_payload = payload
    for _compat_attempt in range(4):
        try:
            final_state = await _run_async(active_payload)
            break
        except httpx.HTTPStatusError as exc:
            next_payload = _build_compat_fallback_payload(active_payload, exc)
            if next_payload is None:
                raise
            active_payload = next_payload
    return _finalize_openai_result(
        final_state, provider_label=provider_label, on_delta=on_delta, tools=tools
    )


def _post_chat_openai(
    messages,
    tools,
    on_delta=None,
    *,
    provider="aimlapi",
    model_name=None,
    base_url=None,
    api_key="",
    max_tokens=None,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    on_reasoning_delta=None,
):
    """Stream or parse OpenAI-compatible /chat/completions, preserving sync httpx.Client mocks."""
    if httpx.stream is not _ORIG_HTTPX_STREAM or httpx.Client is not _ORIG_HTTPX_CLIENT:
        return _post_chat_openai_sync(
            messages,
            tools,
            on_delta=on_delta,
            provider=provider,
            model_name=model_name,
            base_url=base_url,
            api_key=api_key,
            max_tokens=max_tokens,
            cancel_event=cancel_event,
            on_retry=on_retry,
            on_reasoning_delta=on_reasoning_delta,
        )

    async def _run():
        try:
            return await _apost_chat_openai(
                messages,
                tools,
                on_delta=on_delta,
                provider=provider,
                model_name=model_name,
                base_url=base_url,
                api_key=api_key,
                max_tokens=max_tokens,
                cancel_event=cancel_event,
                on_retry=on_retry,
                on_reasoning_delta=on_reasoning_delta,
            )
        finally:
            await aclose_http_clients()

    return _run_coro_sync(_run)


async def _apost_chat(
    messages,
    tools,
    on_delta=None,
    *,
    config=None,
    cancel_event=None,
    on_retry=None,
    on_reasoning_delta=None,
):
    """Async dispatch for streaming chat completion via httpx.AsyncClient."""
    cfg = dict(config) if config is not None else resolve_llm_config()
    prov = str(cfg.get("provider") or "aimlapi").strip().lower()
    if prov not in VALID_PROVIDERS:
        raise ValueError(
            f"Unsupported LLM provider: {prov!r} (expected one of {', '.join(VALID_PROVIDERS)})"
        )
    return await _apost_chat_openai(
        messages,
        tools,
        on_delta=on_delta,
        provider=prov,
        model_name=cfg.get("model"),
        base_url=cfg.get("base_url"),
        api_key=cfg.get("api_key", ""),
        max_tokens=cfg.get("max_tokens"),
        cancel_event=cancel_event,
        on_retry=on_retry,
        on_reasoning_delta=on_reasoning_delta,
    )


def _post_chat(
    messages,
    tools,
    on_delta=None,
    *,
    config=None,
    cancel_event=None,
    on_retry=None,
    on_reasoning_delta=None,
):
    """Dispatch streaming chat completion to the active provider."""
    cfg = dict(config) if config is not None else resolve_llm_config()
    prov = str(cfg.get("provider") or "aimlapi").strip().lower()
    if prov not in VALID_PROVIDERS:
        raise ValueError(
            f"Unsupported LLM provider: {prov!r} (expected one of {', '.join(VALID_PROVIDERS)})"
        )
    return _post_chat_openai(
        messages,
        tools,
        on_delta=on_delta,
        provider=prov,
        model_name=cfg.get("model"),
        base_url=cfg.get("base_url"),
        api_key=cfg.get("api_key", ""),
        max_tokens=cfg.get("max_tokens"),
        cancel_event=cancel_event,
        on_retry=on_retry,
        on_reasoning_delta=on_reasoning_delta,
    )


_MODEL_CONTEXT_LOCK = threading.Lock()
_MODEL_CONTEXT_CACHE: dict[tuple[str, str], int] = {}
_MIN_MODEL_CONTEXT_LIMIT = 256
_MAX_MODEL_CONTEXT_LIMIT = 20_000_000
_DIRECT_CONTEXT_KEYS = (
    "context_length",
    "max_model_len",
    "context_window",
    "input_token_limit",
    "max_context_length",
    "max_input_tokens",
    "n_ctx",
    "ctx_size",
)


def _model_context_cache_key(
    base_url: str | None, model_name: str | None
) -> tuple[str, str] | None:
    model = str(model_name or "").strip().lower()
    if not model:
        return None
    base = str(base_url or "").strip().rstrip("/").lower()
    return (base, model)


def _normalize_model_context_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        num = value
    elif isinstance(value, float) and value.is_integer():
        num = int(value)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw.isdigit():
            return None
        num = int(raw)
    else:
        return None
    if _MIN_MODEL_CONTEXT_LIMIT <= num <= _MAX_MODEL_CONTEXT_LIMIT:
        return num
    return None


def get_cached_model_context_limit(
    base_url: str | None, model_name: str | None
) -> int | None:
    """Return previously discovered or overflow-learned context window for (base_url, model)."""
    key = _model_context_cache_key(base_url, model_name)
    if key is None:
        return None
    with _MODEL_CONTEXT_LOCK:
        return _MODEL_CONTEXT_CACHE.get(key)


def remember_model_context_limit(
    base_url: str | None,
    model_name: str | None,
    context_limit: int | None,
    *,
    force: bool = False,
) -> int | None:
    """Record a validated model context limit, tightening existing cache entries unless force=True."""
    num = _normalize_model_context_int(context_limit)
    if num is None:
        return None
    key = _model_context_cache_key(base_url, model_name)
    if key is None:
        return num
    with _MODEL_CONTEXT_LOCK:
        prev = _MODEL_CONTEXT_CACHE.get(key)
        resolved = num if (force or prev is None) else min(prev, num)
        _MODEL_CONTEXT_CACHE[key] = resolved
        return resolved


def resolve_model_context_limit(
    base_url: str | None,
    model_name: str | None,
    explicit_limit: int | None = None,
) -> int | None:
    """Resolve best known model context window from runtime cache, explicit metadata, or model name."""
    explicit = _normalize_model_context_int(explicit_limit)
    cached = get_cached_model_context_limit(base_url, model_name)
    if cached is not None and explicit is not None:
        return min(cached, explicit)
    if cached is not None:
        return cached
    if explicit is not None:
        return explicit
    return infer_model_context_limit(model_name)


def _extract_entry_context_limit(entry: dict) -> int | None:
    for key in _DIRECT_CONTEXT_KEYS:
        val = _normalize_model_context_int(entry.get(key))
        if val is not None:
            return val
    for nested_key, candidate_keys in (
        ("top_provider", ("context_length", "max_context_length")),
        ("architecture", ("context_length", "max_context_length")),
        ("limits", ("max_context_window_tokens", "context_length", "max_input_tokens")),
    ):
        nested = entry.get(nested_key)
        if isinstance(nested, dict):
            for key in candidate_keys:
                val = _normalize_model_context_int(nested.get(key))
                if val is not None:
                    return val
    caps = entry.get("capabilities")
    if isinstance(caps, dict):
        cap_limits = caps.get("limits")
        if isinstance(cap_limits, dict):
            for key in ("max_context_window_tokens", "context_length", "max_input_tokens"):
                val = _normalize_model_context_int(cap_limits.get(key))
                if val is not None:
                    return val
    model_info = entry.get("model_info")
    if isinstance(model_info, dict):
        for k, v in model_info.items():
            k_low = str(k).lower()
            if k_low == "context_length" or k_low.endswith(".context_length"):
                val = _normalize_model_context_int(v)
                if val is not None:
                    return val
    return None


def _extract_models_context_limit(payload: object, model_name: str | None) -> int | None:
    """Extract context length for model_name from an OpenAI-compatible /models JSON payload."""
    target = str(model_name or "").strip().lower()
    if not target:
        return None
    target_tail = target.rsplit("/", 1)[-1]
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        raw_data = payload.get("data")
        raw_models = payload.get("models")
        if isinstance(raw_data, list):
            items = raw_data
        elif isinstance(raw_models, list):
            items = raw_models
        else:
            items = [payload]
    else:
        return None

    fallback_limit: int | None = None
    for entry in items:
        if not isinstance(entry, dict):
            continue
        ids = [
            str(entry.get(field) or "").strip().lower()
            for field in ("id", "name", "model")
            if isinstance(entry.get(field), str) and entry.get(field).strip()
        ]
        if not ids:
            continue
        limit = _extract_entry_context_limit(entry)
        if limit is None:
            continue
        if target in ids:
            return limit
        if fallback_limit is None and (
            f"models/{target}" in ids
            or ("/" not in target and any(cid.rsplit("/", 1)[-1] == target_tail for cid in ids))
            or f"models/{target_tail}" in ids
        ):
            fallback_limit = limit
    return fallback_limit


async def async_probe_model_context_limit(
    llm_cfg: dict | None,
    *,
    timeout: float = 1.5,
) -> int | None:
    """Best-effort async GET /models discovery for model context length; never raises on failure."""
    if not isinstance(llm_cfg, dict):
        return None
    prov = str(llm_cfg.get("provider") or "aimlapi").strip().lower()
    if prov not in VALID_PROVIDERS:
        return None
    default_url = DEFAULT_AIMLAPI_URL if prov == "aimlapi" else DEFAULT_OPENAI_URL
    default_model = DEFAULT_AIMLAPI_MODEL if prov == "aimlapi" else DEFAULT_OPENAI_MODEL
    resolved_base = str(llm_cfg.get("base_url") or "").strip() or default_url
    resolved_model = str(llm_cfg.get("model") or "").strip() or default_model
    cached = get_cached_model_context_limit(resolved_base, resolved_model)
    if cached is not None:
        return cached
    if not validate_base_url(resolved_base):
        return None
    models_url = openai_models_url(resolved_base, default_base=default_url)
    if not validate_base_url(models_url):
        return None
    clean_api_key = str(llm_cfg.get("api_key") or "").strip()
    is_loopback = is_loopback_host(urllib.parse.urlsplit(models_url).hostname)
    if clean_api_key:
        if not should_send_api_key(models_url):
            return None
    elif not is_loopback:
        return None

    headers = {
        "Accept": "application/json",
        "User-Agent": "Qwen-Docker/1.0",
    }
    if clean_api_key:
        headers["Authorization"] = f"Bearer {clean_api_key}"

    try:
        client_timeout = httpx.Timeout(max(0.2, float(timeout)))
        async with httpx.AsyncClient(
            trust_env=False, timeout=client_timeout, follow_redirects=False
        ) as client:
            resp = await client.get(models_url, headers=headers)
        if resp.status_code != 200:
            return None
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > _MAX_RESPONSE_BYTES:
            return None
        data = resp.json()
    except Exception:
        return None

    limit = _extract_models_context_limit(data, resolved_model)
    if limit is None:
        return None
    remember_model_context_limit(resolved_base, resolved_model, limit)
    return limit


__all__ = [
    "_ORIG_HTTPX_ASYNC_CLIENT",
    "_ORIG_HTTPX_CLIENT",
    "_ORIG_HTTPX_STREAM",
    "_apost_chat",
    "_apost_chat_openai",
    "_aread_bounded_error_detail",
    "_asleep_retry",
    "_collect_tool_calls",
    "_finalize_tool_calls",
    "_is_complete_tool_call",
    "_merge_tool_call",
    "_openai_chat_url",
    "_parse_tool_index",
    "_post_chat",
    "_post_chat_openai",
    "_read_bounded_error_detail",
    "_resolve_ssl_verify_key",
    "_sleep_retry",
    "_timeout_key",
    "aclose_http_clients",
    "async_probe_model_context_limit",
    "close_http_clients",
    "get_cached_model_context_limit",
    "remember_model_context_limit",
    "resolve_model_context_limit",
]
