"""LLM provider HTTP clients (sync + AsyncClient), SSE/JSON stream parsers, and tool-call merging."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import os
import re
import threading
import httpx

from qwen_common import (
    DEFAULT_AIMLAPI_MODEL,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_CLOUD_MAX_TOKENS,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENAI_URL,
    VALID_PROVIDERS,
    openai_chat_url,
    parse_positive_int_env,
    provider_env_key_name,
    resolve_llm_config,
    should_send_api_key,
    validate_base_url,
)
from qwen_client.config import (
    OPENAI_TIMEOUT,
    RuntimeConfig,
)
from qwen_client.history import _format_openai_messages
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
_UNCLOSED_THINK_SPAN_RE = re.compile(
    r"^\s*<think\b[^>]*>.*$", re.IGNORECASE | re.DOTALL
)
_TOOL_CALL_TAG_RE = re.compile(
    r"<tool_call\b[^>]*>(.*?)</tool_call>", re.IGNORECASE | re.DOTALL
)
_CODE_FENCE_RE = re.compile(
    r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.IGNORECASE | re.DOTALL
)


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
                        if cur is None or cur == {}:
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
    """Return True if a tool_call has a name and non-empty, parseable arguments."""
    fn = tc.get("function")
    if not isinstance(fn, dict) or not fn.get("name"):
        return False
    args = fn.get("arguments")
    if isinstance(args, dict):
        return True
    if isinstance(args, str):
        stripped = args.strip()
        if not stripped:
            return False
        try:
            json.loads(stripped)
            return True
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


def _has_tool_call_fields(tc: dict, fn: dict) -> bool:
    return bool(
        _is_complete_tool_call(tc)
        or (isinstance(fn.get("name"), str) and fn.get("name"))
        or (isinstance(fn.get("arguments"), str) and fn.get("arguments") != "")
        or isinstance(fn.get("arguments"), dict)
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
    if _is_complete_tool_call(slot) and _has_tool_call_fields(tc, fn):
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


def _extract_error_status(err) -> int | None:
    """Infer an HTTP-like status code from a JSON error payload for retry decisions."""
    if isinstance(err, dict):
        for key in ("status", "status_code", "code"):
            raw = err.get(key)
            if isinstance(raw, int) and 100 <= raw <= 599:
                return raw
            if isinstance(raw, str) and raw.strip().isdigit():
                code = int(raw.strip())
                if 100 <= code <= 599:
                    return code
        hint = f"{err.get('type', '')} {err.get('code', '')} {err.get('message', '')}".lower()
    else:
        hint = str(err or "").lower()
    if any(k in hint for k in ("rate_limit", "rate limit", "too many requests", "429")):
        return 429
    if any(k in hint for k in ("overloaded", "unavailable", "server_error", "bad gateway", "503", "502", "504")):
        return 503
    if "timeout" in hint:
        return 408
    return None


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
    }


def _consume_openai_chunk(
    data: dict,
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
) -> None:
    """Process one parsed OpenAI SSE chunk or non-streaming JSON response object."""
    if data.get("error") and not data.get("choices"):
        _raise_stream_payload_error(
            r, data["error"], label=provider_label, api_key=api_key
        )
    usage = data.get("usage")
    if isinstance(usage, dict):
        state["usage"] = {
            k: usage[k]
            for k in ("prompt_tokens", "completion_tokens", "total_tokens")
            if isinstance(usage.get(k), int)
        } or dict(usage)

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
    if not clean_api_key:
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
    if not should_send_api_key(chat_url):
        raise httpx.HTTPError(
            f"{provider_label}: передача API-ключа по незащищённому HTTP запрещена "
            "(используйте HTTPS или loopback-адрес)"
        )
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "Authorization": f"Bearer {clean_api_key}",
    }

    payload: dict = {
        "model": resolved_model,
        "messages": _format_openai_messages(messages),
        "stream": True,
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
    raw_body, r, *, provider_label: str, api_key: str, state: dict, on_delta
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
    if isinstance(data, dict):
        _consume_openai_chunk(
            data,
            r,
            provider_label=provider_label,
            api_key=api_key,
            state=state,
            on_delta=on_delta,
        )


def _flush_sse_data_buffer(
    sse_data_buf: list[str],
    r,
    *,
    provider_label: str,
    api_key: str,
    state: dict,
    on_delta,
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
    payload_str = line[5:].strip()
    if not payload_str:
        return False
    if payload_str == "[DONE]":
        if sse_data_buf:
            _flush_sse_data_buffer(
                sse_data_buf,
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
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
        )
    return False


def _parse_single_tool_call_json(raw_inner: str) -> dict | None:
    """Parse one <tool_call> JSON body into an OpenAI-style tool_call dict, or None."""
    body = (raw_inner or "").strip()
    if not body:
        return None
    fence_m = _CODE_FENCE_RE.match(body)
    if fence_m:
        body = fence_m.group(1).strip()
    if not body.startswith("{"):
        return None
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None

    allowed_outer_keys = {"name", "arguments", "id", "type", "function"}
    if not set(parsed.keys()).issubset(allowed_outer_keys):
        return None

    fn_raw = parsed.get("function") if isinstance(parsed.get("function"), dict) else parsed
    if not set(fn_raw.keys()).issubset({"name", "arguments", "id", "type"}):
        return None

    name = fn_raw.get("name")
    if not isinstance(name, str):
        return None
    clean_name = name.strip()
    if not clean_name or any(ch.isspace() for ch in clean_name):
        return None

    if "arguments" in fn_raw:
        args = fn_raw.get("arguments")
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
    if isinstance(tc_id, str) and tc_id.strip():
        tc["id"] = tc_id.strip()
    return tc


def _extract_xml_tool_calls(
    text: str, *, ignore_think: bool = True
) -> tuple[str, list[dict]]:
    """Extract valid <tool_call>...</tool_call> JSON calls outside <think> spans."""
    if not text or "<tool_call" not in text.lower():
        return text, []

    think_spans: list[tuple[int, int]] = []
    if ignore_think and "<think" in text.lower():
        think_spans = [m.span() for m in _THINK_SPAN_RE.finditer(text)]
        if "</think>" not in text.lower():
            unclosed_m = _UNCLOSED_THINK_SPAN_RE.match(text)
            if unclosed_m:
                think_spans.append(unclosed_m.span())

    extracted: list[dict] = []
    remove_spans: list[tuple[int, int]] = []
    for m in _TOOL_CALL_TAG_RE.finditer(text):
        ms, me = m.span()
        if any(ms < te and me > ts for ts, te in think_spans):
            continue
        parsed_tc = _parse_single_tool_call_json(m.group(1))
        if parsed_tc is not None:
            extracted.append(parsed_tc)
            remove_spans.append((ms, me))

    if not extracted:
        return text, []

    parts: list[str] = []
    cursor = 0
    for rs, re_idx in remove_spans:
        parts.append(text[cursor:rs])
        cursor = re_idx
    parts.append(text[cursor:])
    cleaned = re.sub(r"\n{3,}", "\n\n", "".join(parts)).strip()
    return cleaned, extracted


def _finalize_openai_result(state: dict, *, provider_label: str, on_delta) -> dict:
    content = "".join(state["content_parts"])
    tool_calls = list(state["tool_calls"])
    reasoning = "".join(state["reasoning_parts"])
    refusal = "".join(state["refusal_parts"])
    reasoning_fallback = False

    if content and not tool_calls:
        content, parsed_tcs = _extract_xml_tool_calls(content, ignore_think=True)
        if parsed_tcs:
            tool_calls.extend(parsed_tcs)

    if not content and not tool_calls:
        if refusal:
            content = refusal
            if on_delta is not None and not state["streamed_any"]:
                on_delta(content)
        elif reasoning:
            _, reasoning_tcs = _extract_xml_tool_calls(reasoning, ignore_think=False)
            if reasoning_tcs:
                tool_calls.extend(reasoning_tcs)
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
    if state["usage"]:
        result["usage"] = state["usage"]
    if tool_calls:
        _finalize_tool_calls(tool_calls)
        result["tool_calls"] = tool_calls
    return result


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
            )
        if not saw_sse_box[0] and non_sse_lines:
            _process_openai_json_body(
                "\n".join(non_sse_lines),
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
            )

    final_state = run_sync_stream_with_retries(
        "POST",
        chat_url,
        label="openai",
        timeout=timeout,
        request_kwargs={"headers": headers, "trust_env": False, "json": payload},
        init_state=_init_openai_state,
        handle_response=_handle_response,
        api_key=api_key,
        cancel_event=cancel_event,
        on_retry=on_retry,
        sleep_fn=_sync_sleep_proxy,
        delay_fn=_resolve_retry_delay_fn(),
    )
    return _finalize_openai_result(final_state, provider_label=provider_label, on_delta=on_delta)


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
            )
        if not saw_sse_box[0] and non_sse_lines:
            _process_openai_json_body(
                "\n".join(non_sse_lines),
                r,
                provider_label=provider_label,
                api_key=api_key,
                state=state,
                on_delta=on_delta,
            )

    final_state = await run_async_stream_with_retries(
        "POST",
        chat_url,
        label="openai",
        timeout=timeout,
        request_kwargs={"headers": headers, "trust_env": False, "json": payload},
        init_state=_init_openai_state,
        handle_response=_handle_response,
        api_key=api_key,
        cancel_event=cancel_event,
        on_retry=on_retry,
        asleep_fn=_async_sleep_proxy,
        delay_fn=_resolve_retry_delay_fn(),
    )
    return _finalize_openai_result(final_state, provider_label=provider_label, on_delta=on_delta)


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
    )


def _post_chat(
    messages,
    tools,
    on_delta=None,
    *,
    config=None,
    cancel_event=None,
    on_retry=None,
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
    )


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
    "close_http_clients",
]
