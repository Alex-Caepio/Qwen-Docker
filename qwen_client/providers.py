"""LLM provider HTTP clients, SSE/JSON stream parsers, and tool-call merging."""

from __future__ import annotations

import atexit
import json
import sys
import threading
import time
import httpx

from qwen_common import (
    DEFAULT_AIMLAPI_MODEL,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_CLOUD_MAX_TOKENS,
    DEFAULT_OLLAMA_NUM_CTX,
    DEFAULT_OLLAMA_NUM_PREDICT,
    DEFAULT_OLLAMA_URL,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENAI_URL,
    MODEL,
    openai_chat_url,
    parse_positive_int_env,
    resolve_llm_config,
)
from qwen_client.config import (
    OLLAMA_TIMEOUT,
    OPENAI_TIMEOUT,
    RETRYABLE_HTTP_STATUSES,
)
from qwen_client.history import _format_ollama_messages, _format_openai_messages
from qwen_client.redaction import (
    _extract_error_detail,
    _raise_provider_error,
    _raise_redacted_http_error,
    _redact_secret,
    _retry_delay_seconds,
)

_ORIG_HTTPX_STREAM = httpx.stream
_ORIG_HTTPX_CLIENT = httpx.Client
_ORIG_TIME_SLEEP = time.sleep

_CLIENT_LOCK = threading.Lock()
_HTTP_CLIENTS: dict[tuple[str, float, float, float, float], httpx.Client] = {}


def _timeout_key(label: str, timeout: httpx.Timeout) -> tuple[str, float, float, float, float]:
    return (
        label,
        float(timeout.connect or 0.0),
        float(timeout.read or 0.0),
        float(timeout.write or 0.0),
        float(timeout.pool or 0.0),
    )


def _get_timeout(attr: str, default: httpx.Timeout) -> httpx.Timeout:
    client_mod = sys.modules.get("client")
    if client_mod is not None:
        val = getattr(client_mod, attr, None)
        if isinstance(val, httpx.Timeout):
            return val
    return default


def _get_default_ollama_model() -> str:
    client_mod = sys.modules.get("client")
    if client_mod is not None:
        val = getattr(client_mod, "model", None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return MODEL


def _stream_request(method: str, url: str, *, label: str, timeout: httpx.Timeout, **kwargs):
    """Open an httpx streaming request, pooling real clients while preserving test mocks."""
    if httpx.stream is not _ORIG_HTTPX_STREAM:
        return httpx.stream(method, url, timeout=timeout, **kwargs)
    if httpx.Client is not _ORIG_HTTPX_CLIENT:
        trust_env = kwargs.pop("trust_env", False)
        client = httpx.Client(trust_env=trust_env, timeout=timeout)
        return _OwnedClientStream(client, method, url, **kwargs)

    trust_env = kwargs.pop("trust_env", False)
    if trust_env:
        client = httpx.Client(trust_env=True, timeout=timeout)
        return _OwnedClientStream(client, method, url, **kwargs)

    key = _timeout_key(label, timeout)
    with _CLIENT_LOCK:
        client = _HTTP_CLIENTS.get(key)
        if client is None or client.is_closed:
            client = httpx.Client(trust_env=False, timeout=timeout)
            _HTTP_CLIENTS[key] = client
    return client.stream(method, url, **kwargs)


class _OwnedClientStream:
    """Context manager wrapping stream() on a one-shot client so it closes on exit."""

    def __init__(self, client: httpx.Client, method: str, url: str, **kwargs) -> None:
        self._client = client
        self._ctx = client.stream(method, url, **kwargs)

    def __enter__(self):
        try:
            return self._ctx.__enter__()
        except BaseException:
            self._client.close()
            raise

    def __exit__(self, exc_type, exc, tb):
        try:
            return self._ctx.__exit__(exc_type, exc, tb)
        finally:
            self._client.close()


def close_http_clients() -> None:
    """Close all pooled httpx.Client instances."""
    with _CLIENT_LOCK:
        clients = list(_HTTP_CLIENTS.values())
        _HTTP_CLIENTS.clear()
    for client in clients:
        try:
            client.close()
        except Exception:
            pass


atexit.register(close_http_clients)


def _sleep_retry(delay: float, cancel_event: threading.Event | None = None) -> bool:
    """Sleep for retry backoff, waking early if cancel_event is set."""
    if delay <= 0:
        return not (cancel_event is not None and cancel_event.is_set())
    if cancel_event is not None and time.sleep is _ORIG_TIME_SLEEP:
        return not cancel_event.wait(delay)
    time.sleep(delay)
    return not (cancel_event is not None and cancel_event.is_set())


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
                    if isinstance(fval, str) and fval and not fn.get("name"):
                        fn["name"] = fval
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


def _collect_tool_calls(tool_calls: list, indexed: dict, incoming) -> None:
    """Collect complete tool_call dicts or merge incremental indexed chunks."""
    if not isinstance(incoming, list):
        return
    for tc in incoming:
        if not isinstance(tc, dict):
            continue
        top_idx = _parse_tool_index(tc.get("index"))
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        fn_idx = _parse_tool_index(fn.get("index"))
        if top_idx is not None:
            slot = indexed.get(top_idx)
            if slot is None:
                slot = {}
                indexed[top_idx] = slot
                tool_calls.append(slot)
            _merge_tool_call(slot, tc)
        elif fn_idx is not None:
            key = ("fn", fn_idx)
            slot = indexed.get(key)
            if slot is None:
                slot = {}
                indexed[key] = slot
                tool_calls.append(slot)
                _merge_tool_call(slot, tc)
            elif not (_is_complete_tool_call(slot) and _is_complete_tool_call(tc)):
                _merge_tool_call(slot, tc)
            else:
                new_slot: dict = {}
                _merge_tool_call(new_slot, tc)
                tool_calls.append(new_slot)
        else:
            new_slot = {}
            _merge_tool_call(new_slot, tc)
            tool_calls.append(new_slot)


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


def _post_chat_ollama(
    messages,
    tools,
    on_delta=None,
    *,
    model_name=None,
    base_url=None,
    num_ctx=None,
    num_predict=None,
    cancel_event: threading.Event | None = None,
):
    """Stream /api/chat from Ollama, invoking on_delta per content chunk."""
    resolved_url = (
        (base_url or os_getenv_nonempty("OLLAMA_URL") or DEFAULT_OLLAMA_URL)
        .strip()
        .rstrip("/")
    )
    chat_url = resolved_url + "/api/chat"
    resolved_model = model_name or _get_default_ollama_model()
    resolved_num_ctx = (
        int(num_ctx)
        if num_ctx is not None
        else parse_positive_int_env("LLM_NUM_CTX", DEFAULT_OLLAMA_NUM_CTX)
    )
    resolved_num_predict = (
        int(num_predict)
        if num_predict is not None
        else parse_positive_int_env("LLM_NUM_PREDICT", DEFAULT_OLLAMA_NUM_PREDICT)
    )
    if resolved_num_ctx <= 0:
        raise ValueError("LLM_NUM_CTX must be a positive integer")
    if resolved_num_predict <= 0:
        raise ValueError("LLM_NUM_PREDICT must be a positive integer")

    payload = dict(
        model=resolved_model,
        messages=_format_ollama_messages(messages),
        tools=tools,
        think=False,
        stream=True,
        options=dict(
            num_ctx=resolved_num_ctx,
            num_predict=resolved_num_predict,
            temperature=0,
        ),
    )

    max_retries = 3
    role = "assistant"
    content_parts: list[str] = []
    tool_calls: list[dict] = []
    timeout = _get_timeout("OLLAMA_TIMEOUT", OLLAMA_TIMEOUT)

    for attempt in range(max_retries + 1):
        role = "assistant"
        content_parts = []
        tool_calls = []
        indexed_tool_calls: dict = {}
        streamed_any = False
        retry_delay: float | None = None

        try:
            with _stream_request(
                "POST",
                chat_url,
                label="ollama",
                trust_env=False,
                timeout=timeout,
                json=payload,
            ) as r:
                if r.is_error:
                    r.read()
                    _raise_provider_error(r, _extract_error_detail(r), label="Ollama")
                if hasattr(r, "raise_for_status"):
                    r.raise_for_status()

                for raw_line in r.iter_lines():
                    if cancel_event is not None and cancel_event.is_set():
                        raise httpx.HTTPError("Запрос прерван")
                    line = (
                        raw_line.strip()
                        if isinstance(raw_line, str)
                        else raw_line.decode("utf-8", errors="replace").strip()
                    )
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise httpx.HTTPError(
                            f"Ollama: некорректный JSON в потоке ответа ({exc.msg})"
                        ) from None
                    if not isinstance(data, dict):
                        continue
                    if data.get("error"):
                        _raise_stream_payload_error(r, data["error"], label="Ollama")
                    msg = data.get("message") or {}
                    if not isinstance(msg, dict):
                        continue
                    if msg.get("role"):
                        role = msg["role"]
                    delta = _extract_text_parts(msg.get("content"))
                    if delta:
                        streamed_any = True
                        content_parts.append(delta)
                        if on_delta is not None:
                            on_delta(delta)
                    if msg.get("tool_calls"):
                        _collect_tool_calls(
                            tool_calls, indexed_tool_calls, msg.get("tool_calls")
                        )
            break
        except httpx.HTTPStatusError as exc:
            resp = getattr(exc, "response", None)
            eff_status = getattr(exc, "effective_status", None)
            status = eff_status if eff_status is not None else getattr(resp, "status_code", None)
            if (
                not streamed_any
                and not tool_calls
                and attempt < max_retries
                and status in RETRYABLE_HTTP_STATUSES
            ):
                retry_delay = _retry_delay_seconds(resp, float(2 ** (attempt + 1)))
            else:
                _raise_redacted_http_error(exc, "")
        except httpx.TransportError as exc:
            if not streamed_any and not tool_calls and attempt < max_retries:
                retry_delay = float(2 ** (attempt + 1))
            else:
                _raise_redacted_http_error(exc, "")
        except httpx.HTTPError as exc:
            _raise_redacted_http_error(exc, "")

        if retry_delay is not None:
            if not _sleep_retry(retry_delay, cancel_event):
                raise httpx.HTTPError("Запрос прерван")

    content = "".join(content_parts)
    if not content and not tool_calls:
        raise httpx.HTTPError("Ollama вернул пустой ответ")

    result: dict = {"role": role, "content": content}
    if tool_calls:
        _finalize_tool_calls(tool_calls)
        result["tool_calls"] = tool_calls
    return result


def os_getenv_nonempty(name: str) -> str:
    import os

    return (os.getenv(name) or "").strip()


def _is_official_openai_url(url: str) -> bool:
    return url.rstrip("/").startswith("https://api.openai.com")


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

    if delta_obj.get("tool_calls"):
        _collect_tool_calls(
            state["tool_calls"], state["indexed_tool_calls"], delta_obj.get("tool_calls")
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
):
    """Stream or parse OpenAI-compatible /chat/completions, invoking on_delta per chunk."""
    default_url = DEFAULT_AIMLAPI_URL if provider == "aimlapi" else DEFAULT_OPENAI_URL
    default_model = DEFAULT_AIMLAPI_MODEL if provider == "aimlapi" else DEFAULT_OPENAI_MODEL
    resolved_base = (base_url or "").strip() or default_url
    if provider == "aimlapi" and not api_key:
        raise httpx.HTTPError("Не задан API-ключ AIMLAPI_API_KEY")
    if provider == "openai" and not api_key and _is_official_openai_url(resolved_base):
        raise httpx.HTTPError("Не задан API-ключ OPENAI_API_KEY")

    if max_tokens is None:
        resolved_max_tokens = parse_positive_int_env(
            "LLM_MAX_TOKENS", DEFAULT_CLOUD_MAX_TOKENS
        )
    else:
        resolved_max_tokens = int(max_tokens)
        if resolved_max_tokens <= 0:
            raise ValueError("LLM_MAX_TOKENS must be a positive integer")

    provider_label = "AI/ML API" if provider == "aimlapi" else "OpenAI API"
    chat_url = _openai_chat_url(resolved_base, default_base=default_url)
    resolved_model = model_name or default_model
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload: dict = {
        "model": resolved_model,
        "messages": _format_openai_messages(messages),
        "stream": True,
        "temperature": 0,
        "max_tokens": resolved_max_tokens,
    }
    if tools:
        payload["tools"] = tools

    max_retries = 3
    timeout = _get_timeout("OPENAI_TIMEOUT", OPENAI_TIMEOUT)
    final_state: dict = {
        "role": "assistant",
        "content_parts": [],
        "reasoning_parts": [],
        "refusal_parts": [],
        "tool_calls": [],
        "indexed_tool_calls": {},
        "finish_reason": None,
        "streamed_any": False,
    }

    for attempt in range(max_retries + 1):
        state: dict = {
            "role": "assistant",
            "content_parts": [],
            "reasoning_parts": [],
            "refusal_parts": [],
            "tool_calls": [],
            "indexed_tool_calls": {},
            "finish_reason": None,
            "streamed_any": False,
        }
        retry_delay: float | None = None

        try:
            with _stream_request(
                "POST",
                chat_url,
                label="openai",
                headers=headers,
                trust_env=False,
                timeout=timeout,
                json=payload,
            ) as r:
                if r.is_error:
                    r.read()
                    _raise_provider_error(
                        r,
                        _extract_error_detail(r),
                        label=provider_label,
                        api_key=api_key,
                    )
                if hasattr(r, "raise_for_status"):
                    r.raise_for_status()

                resp_headers = getattr(r, "headers", None)
                ctype = ""
                if resp_headers is not None and hasattr(resp_headers, "get"):
                    ctype = str(resp_headers.get("content-type") or "").lower()

                if "application/json" in ctype and "text/event-stream" not in ctype:
                    raw_body = r.read()
                    body_text = (
                        raw_body
                        if isinstance(raw_body, str)
                        else raw_body.decode("utf-8", errors="replace")
                    ).strip()
                    if body_text:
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
                else:
                    saw_sse_data = False
                    non_sse_lines: list[str] = []
                    for raw_line in r.iter_lines():
                        if cancel_event is not None and cancel_event.is_set():
                            raise httpx.HTTPError("Запрос прерван")
                        line = (
                            raw_line.strip()
                            if isinstance(raw_line, str)
                            else raw_line.decode("utf-8", errors="replace").strip()
                        )
                        if not line or line.startswith(":"):
                            continue
                        if line.startswith(("event:", "id:", "retry:")):
                            continue
                        if not line.startswith("data:"):
                            non_sse_lines.append(line)
                            continue
                        saw_sse_data = True
                        payload_str = line[5:].strip()
                        if not payload_str:
                            continue
                        if payload_str == "[DONE]":
                            break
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

                    if not saw_sse_data and non_sse_lines:
                        body_text = "\n".join(non_sse_lines).strip()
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
            final_state = state
            break
        except httpx.HTTPStatusError as exc:
            resp = getattr(exc, "response", None)
            eff_status = getattr(exc, "effective_status", None)
            status = (
                eff_status
                if eff_status is not None
                else getattr(resp, "status_code", None)
            )
            if (
                not state["streamed_any"]
                and not state["tool_calls"]
                and attempt < max_retries
                and status in RETRYABLE_HTTP_STATUSES
            ):
                retry_delay = _retry_delay_seconds(resp, float(2 ** (attempt + 1)))
            else:
                _raise_redacted_http_error(exc, api_key)
        except httpx.TransportError as exc:
            if not state["streamed_any"] and not state["tool_calls"] and attempt < max_retries:
                retry_delay = float(2 ** (attempt + 1))
            else:
                _raise_redacted_http_error(exc, api_key)
        except httpx.HTTPError as exc:
            _raise_redacted_http_error(exc, api_key)

        if retry_delay is not None:
            if not _sleep_retry(retry_delay, cancel_event):
                raise httpx.HTTPError("Запрос прерван")

    content = "".join(final_state["content_parts"])
    tool_calls = final_state["tool_calls"]
    if not content and not tool_calls:
        fallback = "".join(final_state["refusal_parts"]) or "".join(
            final_state["reasoning_parts"]
        )
        if fallback:
            content = fallback
            if on_delta is not None and not final_state["streamed_any"]:
                on_delta(content)

    if not content and not tool_calls:
        raise httpx.HTTPError(
            f"{provider_label} вернул пустой ответ "
            f"(finish_reason={final_state['finish_reason'] or 'unknown'})"
        )

    result: dict = {"role": final_state["role"], "content": content}
    if final_state["reasoning_parts"]:
        result["reasoning_content"] = "".join(final_state["reasoning_parts"])
    if tool_calls:
        _finalize_tool_calls(tool_calls)
        result["tool_calls"] = tool_calls
    return result


def _post_chat(messages, tools, on_delta=None, *, config=None, cancel_event=None):
    """Dispatch streaming chat completion to the active provider."""
    cfg = dict(config) if config is not None else resolve_llm_config()
    if cfg["provider"] == "ollama":
        return _post_chat_ollama(
            messages,
            tools,
            on_delta=on_delta,
            model_name=cfg["model"],
            base_url=cfg["base_url"],
            num_ctx=cfg.get("num_ctx"),
            num_predict=cfg.get("num_predict"),
            cancel_event=cancel_event,
        )
    return _post_chat_openai(
        messages,
        tools,
        on_delta=on_delta,
        provider=cfg["provider"],
        model_name=cfg["model"],
        base_url=cfg["base_url"],
        api_key=cfg["api_key"],
        max_tokens=cfg.get("max_tokens"),
        cancel_event=cancel_event,
    )


__all__ = [
    "_collect_tool_calls",
    "_finalize_tool_calls",
    "_is_complete_tool_call",
    "_merge_tool_call",
    "_openai_chat_url",
    "_parse_tool_index",
    "_post_chat",
    "_post_chat_ollama",
    "_post_chat_openai",
    "close_http_clients",
]
