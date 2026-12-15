"""Shared sync/async httpx client pooling, bounded error readers, and retry transport."""

from __future__ import annotations

import asyncio
import atexit
from contextlib import contextmanager
import inspect
import os
import socket
import threading
import time
import weakref
import httpx

from qwen_client.config import RETRYABLE_HTTP_STATUSES
from qwen_client.redaction import (
    _extract_error_detail,
    _raise_redacted_http_error,
    _redact_secret,
    _retry_delay_seconds,
)

_ORIG_HTTPX_STREAM = httpx.stream
_ORIG_HTTPX_CLIENT = httpx.Client
_ORIG_HTTPX_ASYNC_CLIENT = httpx.AsyncClient
_ORIG_TIME_SLEEP = time.sleep

_ERROR_BODY_MAX_BYTES = 65536
_DEFAULT_HTTP_LIMITS = httpx.Limits(
    max_connections=20,
    max_keepalive_connections=10,
    keepalive_expiry=120.0,
)

_CLIENT_LOCK = threading.Lock()
_HTTP_CLIENTS: dict[tuple, httpx.Client] = {}
_ASYNC_CLIENT_LOCK = threading.Lock()
_ASYNC_HTTP_CLIENTS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, dict[tuple, httpx.AsyncClient]
] = weakref.WeakKeyDictionary()


def _pop_stale_cert_clients(pool: dict, key: tuple) -> list:
    """Remove pooled clients whose SSL_CERT_FILE mtime has been superseded by key."""
    stale_keys = [k for k in pool if k[:6] == key[:6] and k[6] != key[6]]
    return [pool.pop(k) for k in stale_keys]


def _resolve_ssl_verify_key() -> tuple[str, int]:
    """Return (SSL_CERT_FILE path, mtime_ns) so pooled clients track CA file changes."""
    cert_path = (os.getenv("SSL_CERT_FILE") or "").strip()
    if not cert_path:
        return ("", -1)
    try:
        return (cert_path, os.stat(cert_path).st_mtime_ns)
    except OSError:
        return (cert_path, -1)


def _timeout_key(label: str, timeout: httpx.Timeout) -> tuple:
    """Build cache key for pooled httpx clients including timeout and CA mtime."""
    cert_path, cert_mtime = _resolve_ssl_verify_key()
    return (
        label,
        float(timeout.connect or 0.0),
        float(timeout.read or 0.0),
        float(timeout.write or 0.0),
        float(timeout.pool or 0.0),
        cert_path,
        cert_mtime,
    )


def _stream_request(
    method: str, url: str, *, label: str, timeout: httpx.Timeout, **kwargs
):
    """Open a sync httpx streaming request, pooling real clients while preserving mocks."""
    if httpx.stream is not _ORIG_HTTPX_STREAM:
        return httpx.stream(method, url, timeout=timeout, **kwargs)
    if httpx.Client is not _ORIG_HTTPX_CLIENT:
        trust_env = kwargs.pop("trust_env", False)
        client = httpx.Client(
            trust_env=trust_env, timeout=timeout, limits=_DEFAULT_HTTP_LIMITS
        )
        return _OwnedClientStream(client, method, url, **kwargs)

    trust_env = kwargs.pop("trust_env", False)
    if trust_env:
        client = httpx.Client(
            trust_env=True, timeout=timeout, limits=_DEFAULT_HTTP_LIMITS
        )
        return _OwnedClientStream(client, method, url, **kwargs)

    key = _timeout_key(label, timeout)
    stale_clients: list[httpx.Client] = []
    with _CLIENT_LOCK:
        stale_clients = _pop_stale_cert_clients(_HTTP_CLIENTS, key)
        client = _HTTP_CLIENTS.get(key)
        if client is None or client.is_closed:
            client = httpx.Client(
                trust_env=False, timeout=timeout, limits=_DEFAULT_HTTP_LIMITS
            )
            _HTTP_CLIENTS[key] = client
    for old in stale_clients:
        try:
            old.close()
        except Exception:
            pass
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


def _astream_request(
    method: str, url: str, *, label: str, timeout: httpx.Timeout, **kwargs
):
    """Open an async httpx streaming request, pooling per-loop AsyncClients."""
    trust_env = kwargs.pop("trust_env", False)
    if httpx.AsyncClient is not _ORIG_HTTPX_ASYNC_CLIENT or trust_env:
        client = httpx.AsyncClient(
            trust_env=trust_env, timeout=timeout, limits=_DEFAULT_HTTP_LIMITS
        )
        return _OwnedAsyncClientStream(client, method, url, **kwargs)

    loop = asyncio.get_running_loop()
    key = _timeout_key(label, timeout)
    with _ASYNC_CLIENT_LOCK:
        pool = _ASYNC_HTTP_CLIENTS.get(loop)
        if pool is None:
            pool = {}
            _ASYNC_HTTP_CLIENTS[loop] = pool
        stale_clients = _pop_stale_cert_clients(pool, key)
        client = pool.get(key)
        if client is None or client.is_closed:
            client = httpx.AsyncClient(
                trust_env=False, timeout=timeout, limits=_DEFAULT_HTTP_LIMITS
            )
            pool[key] = client
    stream_ctx = client.stream(method, url, **kwargs)
    if stale_clients:
        return _EvictingAsyncClientStream(stream_ctx, stale_clients)
    return stream_ctx


class _EvictingAsyncClientStream:
    """Async context manager closing superseded cert-mtime clients before entering stream()."""

    def __init__(self, ctx, stale_clients: list[httpx.AsyncClient]) -> None:
        self._ctx = ctx
        self._stale = stale_clients

    async def __aenter__(self):
        for old in self._stale:
            try:
                await old.aclose()
            except Exception:
                pass
        return await self._ctx.__aenter__()

    async def __aexit__(self, exc_type, exc, tb):
        return await self._ctx.__aexit__(exc_type, exc, tb)


class _OwnedAsyncClientStream:
    """Async context manager wrapping stream() on a one-shot AsyncClient."""

    def __init__(
        self, client: httpx.AsyncClient, method: str, url: str, **kwargs
    ) -> None:
        self._client = client
        self._ctx = client.stream(method, url, **kwargs)

    async def __aenter__(self):
        try:
            return await self._ctx.__aenter__()
        except BaseException:
            await self._client.aclose()
            raise

    async def __aexit__(self, exc_type, exc, tb):
        try:
            return await self._ctx.__aexit__(exc_type, exc, tb)
        finally:
            await self._client.aclose()


def close_http_clients() -> None:
    """Close all pooled sync httpx.Client instances."""
    with _CLIENT_LOCK:
        clients = list(_HTTP_CLIENTS.values())
        _HTTP_CLIENTS.clear()
    for client in clients:
        try:
            client.close()
        except Exception:
            pass


async def aclose_http_clients(
    loop: asyncio.AbstractEventLoop | None = None,
) -> None:
    """Close pooled httpx.AsyncClient instances for the given (or current) loop."""
    try:
        target_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        target_loop = None

    clients: list[httpx.AsyncClient] = []
    with _ASYNC_CLIENT_LOCK:
        if target_loop is None:
            for pool in _ASYNC_HTTP_CLIENTS.values():
                clients.extend(pool.values())
            _ASYNC_HTTP_CLIENTS.clear()
        else:
            pool = _ASYNC_HTTP_CLIENTS.pop(target_loop, None)
            if pool:
                clients.extend(pool.values())
    for client in clients:
        try:
            await client.aclose()
        except Exception:
            pass


atexit.register(close_http_clients)


def _sleep_retry(delay: float, cancel_event: threading.Event | None = None) -> bool:
    """Sleep for sync retry backoff, waking early if cancel_event is set."""
    if delay <= 0:
        return not (cancel_event is not None and cancel_event.is_set())
    if cancel_event is not None and time.sleep is _ORIG_TIME_SLEEP:
        return not cancel_event.wait(delay)
    time.sleep(delay)
    return not (cancel_event is not None and cancel_event.is_set())


async def _asleep_retry(
    delay: float, cancel_event: threading.Event | None = None
) -> bool:
    """Sleep for async retry backoff, waking cleanly on cancel_event or task cancellation."""
    if delay <= 0:
        return not (cancel_event is not None and cancel_event.is_set())
    if cancel_event is None:
        await asyncio.sleep(delay)
        return True
    remaining = float(delay)
    while remaining > 0:
        if cancel_event.is_set():
            return False
        step = min(remaining, 0.05)
        await asyncio.sleep(step)
        remaining -= step
    return not cancel_event.is_set()


class _BoundedChunkCollector:
    """Collect byte chunks up to max_bytes without buffering unbounded payloads."""

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max(0, int(max_bytes))
        self._chunks: list[bytes] = []
        self._total = 0

    def add(self, chunk) -> bool:
        """Append up to remaining budget; return True once max_bytes is reached."""
        if not chunk:
            return self._total >= self._max_bytes
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        take = chunk[: max(0, self._max_bytes - self._total)]
        if take:
            self._chunks.append(take)
            self._total += len(take)
        return self._total >= self._max_bytes

    def has_data(self) -> bool:
        return bool(self._chunks)

    def to_bytes(self) -> bytes:
        return b"".join(self._chunks)


def _read_bounded_error_detail(r, max_bytes: int = _ERROR_BODY_MAX_BYTES) -> str:
    """Read at most max_bytes of an HTTP error response body and extract error detail."""
    iter_bytes = getattr(r, "iter_bytes", None)
    if callable(iter_bytes):
        collector = _BoundedChunkCollector(max_bytes)
        try:
            for chunk in iter_bytes():
                if collector.add(chunk):
                    break
        except Exception:
            pass
        if collector.has_data():
            return _extract_error_detail(r, raw_bytes=collector.to_bytes())
    try:
        r.read()
    except Exception:
        pass
    return _extract_error_detail(r)


async def _aread_bounded_error_detail(
    r, max_bytes: int = _ERROR_BODY_MAX_BYTES
) -> str:
    """Async bounded read of an HTTP error response body (up to max_bytes)."""
    aiter_bytes = getattr(r, "aiter_bytes", None)
    if callable(aiter_bytes):
        collector = _BoundedChunkCollector(max_bytes)
        try:
            async for chunk in aiter_bytes():
                if collector.add(chunk):
                    break
        except Exception:
            pass
        if collector.has_data():
            return _extract_error_detail(r, raw_bytes=collector.to_bytes())
    aread = getattr(r, "aread", None)
    if callable(aread):
        try:
            raw = await aread()
            if isinstance(raw, (bytes, bytearray)):
                return _extract_error_detail(r, raw_bytes=bytes(raw[:max_bytes]))
        except Exception:
            pass
    return _extract_error_detail(r)


def _classify_stream_error(
    exc: httpx.HTTPError,
    state: dict,
    *,
    attempt: int,
    max_retries: int,
    api_key: str,
    delay_fn,
) -> tuple[float, str]:
    """Return (retry_delay, reason) for retryable failures before stream output, else raise."""
    has_partial = bool(
        state.get("streamed_any")
        or state.get("tool_calls")
        or state.get("reasoning_parts")
    )
    if isinstance(exc, httpx.HTTPStatusError):
        resp = getattr(exc, "response", None)
        eff_status = getattr(exc, "effective_status", None)
        status = (
            eff_status
            if eff_status is not None
            else getattr(resp, "status_code", None)
        )
        if not has_partial and attempt < max_retries and status in RETRYABLE_HTTP_STATUSES:
            return float(delay_fn(resp, float(2 ** (attempt + 1)))), f"HTTP {status}"
        _raise_redacted_http_error(exc, api_key)
    if isinstance(exc, httpx.TransportError):
        if not has_partial and attempt < max_retries:
            return (
                float(delay_fn(None, float(2 ** (attempt + 1)))),
                type(exc).__name__,
            )
        _raise_redacted_http_error(exc, api_key)
    _raise_redacted_http_error(exc, api_key)


def _build_retry_info(
    attempt: int,
    max_retries: int,
    delay: float,
    reason: str,
    api_key: str,
) -> dict:
    return {
        "attempt": attempt,
        "max_retries": max_retries,
        "delay": round(float(delay), 2),
        "reason": _redact_secret(reason, api_key),
    }


def _abort_sync_response_socket(resp) -> None:
    """Best-effort shutdown of underlying network socket to unblock sync iter_lines()."""
    ext = getattr(resp, "extensions", None)
    ns = ext.get("network_stream") if isinstance(ext, dict) else None
    sock = getattr(ns, "_sock", None) if ns is not None else None
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
            return
        except OSError:
            pass
    close_fn = getattr(resp, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


@contextmanager
def _sync_cancel_watcher(resp, cancel_event: threading.Event | None):
    """Watch cancel_event during a sync stream and abort the underlying socket if triggered."""
    if cancel_event is None:
        yield
        return
    if cancel_event.is_set():
        _abort_sync_response_socket(resp)
        raise httpx.HTTPError("Запрос прерван")

    done_ev = threading.Event()
    aborted = {"done": False}

    def _watch() -> None:
        while not done_ev.is_set():
            if cancel_event.wait(0.05):
                if not done_ev.is_set() and not aborted["done"]:
                    aborted["done"] = True
                    _abort_sync_response_socket(resp)
                return

    watcher = threading.Thread(target=_watch, daemon=True)
    watcher.start()
    try:
        yield
    finally:
        done_ev.set()
        watcher.join(timeout=0.5)


async def _run_async_response_with_cancel(
    coro, resp, cancel_event: threading.Event | None
):
    """Run async handle_response while honoring cancel_event even without task.cancel()."""
    if cancel_event is None:
        return await coro
    if cancel_event.is_set():
        coro.close()
        raise httpx.HTTPError("Запрос прерван")

    main_task = asyncio.ensure_future(coro)

    async def _poll_cancel() -> None:
        try:
            while not main_task.done():
                if cancel_event.is_set():
                    aclose = getattr(resp, "aclose", None)
                    if callable(aclose):
                        try:
                            await aclose()
                        except Exception:
                            pass
                    main_task.cancel()
                    return
                await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            return

    watch_task = asyncio.create_task(_poll_cancel())
    try:
        return await main_task
    except asyncio.CancelledError:
        if cancel_event.is_set() and not asyncio.current_task().cancelling():
            raise httpx.HTTPError("Запрос прерван") from None
        raise
    finally:
        if not watch_task.done():
            watch_task.cancel()
        await asyncio.gather(watch_task, return_exceptions=True)


def run_sync_stream_with_retries(
    method: str,
    url: str,
    *,
    label: str,
    timeout: httpx.Timeout,
    request_kwargs: dict,
    init_state,
    handle_response,
    api_key: str = "",
    max_retries: int = 3,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    sleep_fn=None,
    delay_fn=None,
) -> dict:
    """Execute a sync streaming request with uniform retry handling and cancellation."""
    active_sleep = _sleep_retry if sleep_fn is None else sleep_fn
    active_delay = _retry_delay_seconds if delay_fn is None else delay_fn
    final_state = init_state()

    for attempt in range(max_retries + 1):
        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        state = init_state()
        try:
            with _stream_request(
                method,
                url,
                label=label,
                timeout=timeout,
                **request_kwargs,
            ) as r:
                with _sync_cancel_watcher(r, cancel_event):
                    handle_response(r, state)
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван")
            return state
        except httpx.HTTPError as exc:
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван") from None
            retry_delay, retry_reason = _classify_stream_error(
                exc,
                state,
                attempt=attempt,
                max_retries=max_retries,
                api_key=api_key,
                delay_fn=active_delay,
            )

        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        if on_retry is not None:
            on_retry(
                _build_retry_info(
                    attempt + 1, max_retries, retry_delay, retry_reason, api_key
                )
            )
        if not active_sleep(retry_delay, cancel_event):
            raise httpx.HTTPError("Запрос прерван")

    return final_state


async def run_async_stream_with_retries(
    method: str,
    url: str,
    *,
    label: str,
    timeout: httpx.Timeout,
    request_kwargs: dict,
    init_state,
    handle_response,
    api_key: str = "",
    max_retries: int = 3,
    cancel_event: threading.Event | None = None,
    on_retry=None,
    asleep_fn=None,
    delay_fn=None,
) -> dict:
    """Execute an async streaming request with uniform retry handling and cancellation."""
    active_asleep = _asleep_retry if asleep_fn is None else asleep_fn
    active_delay = _retry_delay_seconds if delay_fn is None else delay_fn
    final_state = init_state()

    for attempt in range(max_retries + 1):
        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        state = init_state()
        try:
            async with _astream_request(
                method,
                url,
                label=label,
                timeout=timeout,
                **request_kwargs,
            ) as r:
                await _run_async_response_with_cancel(
                    handle_response(r, state), r, cancel_event
                )
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван")
            return state
        except httpx.HTTPError as exc:
            if cancel_event is not None and cancel_event.is_set():
                raise httpx.HTTPError("Запрос прерван") from None
            retry_delay, retry_reason = _classify_stream_error(
                exc,
                state,
                attempt=attempt,
                max_retries=max_retries,
                api_key=api_key,
                delay_fn=active_delay,
            )

        if cancel_event is not None and cancel_event.is_set():
            raise httpx.HTTPError("Запрос прерван")
        if on_retry is not None:
            res = on_retry(
                _build_retry_info(
                    attempt + 1, max_retries, retry_delay, retry_reason, api_key
                )
            )
            if inspect.isawaitable(res):
                await res
        if not await active_asleep(retry_delay, cancel_event):
            raise httpx.HTTPError("Запрос прерван")

    return final_state


__all__ = [
    "_ERROR_BODY_MAX_BYTES",
    "_ORIG_HTTPX_ASYNC_CLIENT",
    "_ORIG_HTTPX_CLIENT",
    "_ORIG_HTTPX_STREAM",
    "_ORIG_TIME_SLEEP",
    "_aread_bounded_error_detail",
    "_asleep_retry",
    "_astream_request",
    "_read_bounded_error_detail",
    "_resolve_ssl_verify_key",
    "_sleep_retry",
    "_stream_request",
    "_timeout_key",
    "aclose_http_clients",
    "close_http_clients",
    "run_async_stream_with_retries",
    "run_sync_stream_with_retries",
]
