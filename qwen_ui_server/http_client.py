"""Shared redirect-blocking urllib opener, SSRF/DNS-pinning transport, and API-key guards."""

from __future__ import annotations

from contextlib import contextmanager
import atexit
import concurrent.futures
import contextvars
import errno
import http.client
import ipaddress
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Callable

from .constants import DEFAULT_PORT
from qwen_common import (  # noqa: F401 - shared primitives & backward-compatible re-exports
    DISALLOWED_TRANSPORT_HEADER_NAMES,
    HOP_BY_HOP_HEADER_NAMES,
    SENSITIVE_HEADER_MARKERS as _SENSITIVE_HEADER_MARKERS,
    SSRF_BLOCKED_CATEGORIES,
    _SENSITIVE_HEADER_NAMES,
    classify_ip_address as _common_classify_ip_address,
    is_loopback_host,
    is_metadata_host_or_ip,
    is_sensitive_header_name,
    parse_ip_literal,
    should_send_api_key,
    strip_host_brackets_and_zone,
    try_classify_ip_address,
    unwrap_ip_address,
    validate_custom_headers_core,
)


class SSRFBlockedError(ValueError):
    """Raised when a target matches a blocked SSRF metadata/non-routable IP or obfuscated IP literal."""


class RequestCancelledError(OSError):
    """Raised when an active HTTP/DNS operation is cancelled."""


_ACTIVE_CANCEL_EVENT: contextvars.ContextVar[threading.Event | None] = (
    contextvars.ContextVar("qwen_http_cancel_event", default=None)
)

_BLOCKED_LOOPBACK_PORTS: contextvars.ContextVar[frozenset[int] | None] = (
    contextvars.ContextVar("qwen_blocked_loopback_ports", default=None)
)


def get_blocked_loopback_ports() -> frozenset[int]:
    """Return loopback ports blocked for outbound assessment/probe HTTP requests."""
    ports = _BLOCKED_LOOPBACK_PORTS.get()
    return ports if ports is not None else frozenset({DEFAULT_PORT})


@contextmanager
def scoped_blocked_loopback_ports(*ports: int | None):
    """Bind blocked UI loopback ports (falling back to DEFAULT_PORT when none given) into contextvars."""
    clean = {
        port
        for port in ports
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    }
    if not clean:
        clean = {DEFAULT_PORT}
    token = _BLOCKED_LOOPBACK_PORTS.set(frozenset(clean))
    try:
        yield
    finally:
        _BLOCKED_LOOPBACK_PORTS.reset(token)


@contextmanager
def scoped_cancel_event(cancel_event: threading.Event | None):
    """Bind cancel_event for pinned socket/DNS resolution inside the current context."""
    if cancel_event is None:
        yield
        return
    token = _ACTIVE_CANCEL_EVENT.set(cancel_event)
    try:
        yield
    finally:
        _ACTIVE_CANCEL_EVENT.reset(token)


_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,128}$")
HOP_BY_HOP_HEADERS = HOP_BY_HOP_HEADER_NAMES
DISALLOWED_CUSTOM_HEADERS = DISALLOWED_TRANSPORT_HEADER_NAMES | frozenset(
    {
        "host",
        "content-type",
        "authorization",
        "cookie",
        "set-cookie",
        "expect",
        "max-forwards",
        "range",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "forwarded",
        "via",
        "x-http-method-override",
        "x-method-override",
        "x-original-url",
        "x-rewrite-url",
        "x-qwen-token",
        "x-qwen-csrf",
        "x-qwen-assessment-token",
    }
)
SENSITIVE_CUSTOM_HEADERS = frozenset(
    {
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-api-token",
        "x-access-token",
        "x-secret-key",
        "x-csrf-token",
        "x-xsrf-token",
        "private-token",
        "x-gitlab-token",
        "x-github-token",
        "api-secret",
    }
)
_strip_host_brackets_and_zone = strip_host_brackets_and_zone
SAFE_REPLAY_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "api-key",
        "api-version",
        "if-match",
        "if-none-match",
        "origin",
        "user-agent",
        "x-api-key",
        "x-api-token",
        "x-api-version",
        "x-auth-token",
        "x-client-version",
        "x-correlation-id",
        "x-csrf-token",
        "x-org-id",
        "x-request-id",
        "x-requested-with",
        "x-tenant-id",
        "x-workspace-id",
        "x-xsrf-token",
    }
)


def validate_header_value(value: object, name: str) -> str:
    """Validate an HTTP header value is printable ASCII without CR/LF/control chars."""
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or any(ord(char) < 32 or ord(char) > 126 for char in value)
    ):
        raise ValueError(f"Некорректное значение {name}.")
    return value


def validate_custom_headers(
    raw_headers: object,
    *,
    max_headers: int = 16,
    max_total_bytes: int = 8192,
) -> dict[str, str]:
    """Validate optional custom_headers dict, reusing qwen_common.validate_custom_headers_core."""
    if raw_headers is None or raw_headers == "":
        return {}
    cleaned, err_code, detail = validate_custom_headers_core(
        raw_headers,
        max_headers=max_headers,
        max_total_bytes=max_total_bytes,
        max_value_len=2048,
        max_name_len=128,
        disallowed_names=DISALLOWED_CUSTOM_HEADERS,
        disallowed_prefixes=("proxy-", "x-qwen-"),
        ascii_names_only=True,
        ascii_values_only=True,
    )
    if err_code is None and cleaned is not None:
        return cleaned
    if err_code == "not_dict":
        raise ValueError("custom_headers должен быть словарём заголовков.")
    if err_code == "too_many":
        raise ValueError(f"Слишком много custom_headers (максимум {max_headers}).")
    if err_code in ("invalid_name", "invalid_type"):
        raise ValueError("Некорректное имя заголовка в custom_headers.")
    if err_code == "duplicate":
        raise ValueError("Повторяющийся заголовок в custom_headers.")
    if err_code == "disallowed":
        raise ValueError(f"Заголовок {detail} запрещён в custom_headers.")
    if err_code == "invalid_value":
        raise ValueError(f"Некорректное значение заголовка {detail}.")
    if err_code == "too_large":
        raise ValueError("Суммарный размер custom_headers превышает лимит.")
    raise ValueError("Некорректные custom_headers.")


def classify_ip_address(
    ip_str: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Classify an IP address into SSRF policy categories using qwen_common."""
    try:
        return _common_classify_ip_address(ip_str)
    except ValueError as exc:
        raise SSRFBlockedError("Некорректный IP-адрес цели.") from exc


def is_local_or_private_http_host(hostname: str | None) -> bool:
    """Return True for loopback hosts and explicit non-obfuscated private/loopback IP literals."""
    if is_loopback_host(hostname):
        return True
    norm = strip_host_brackets_and_zone(hostname or "")
    if not norm or is_metadata_host_or_ip(norm):
        return False
    lit = parse_ip_literal(norm)
    if lit is None or not lit[1]:
        return False
    try:
        category, _ = classify_ip_address(str(unwrap_ip_address(lit[0])))
    except SSRFBlockedError:
        return False
    return category in ("loopback", "private")


def default_ip_validator(host: str, ip_str: str) -> None:
    """SSRF validator allowing public/loopback/private IPs while blocking metadata/reserved/multicast."""
    norm_host = strip_host_brackets_and_zone(host)
    if is_metadata_host_or_ip(norm_host):
        raise SSRFBlockedError(
            "Запрос к метаданным облака или запрещённому адресу заблокирован политикой SSRF."
        )
    lit = parse_ip_literal(norm_host)
    if lit is not None and not lit[1]:
        raise SSRFBlockedError(
            "Обфусцированный IP-адрес цели заблокирован политикой SSRF."
        )
    category, _ = classify_ip_address(ip_str)
    if category in SSRF_BLOCKED_CATEGORIES or category not in ("public", "loopback", "private"):
        raise SSRFBlockedError(
            f"Запрос к запрещённому адресу ({category}) заблокирован политикой SSRF."
        )


_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_MAX_WORKERS = 16
_DNS_CACHE_TTL = 10.0
_DNS_CACHE_MAX = 256
_DNS_SLOT_MAX_WAIT = 0.5
_DNS_EXECUTOR_LOCK = threading.RLock()
_DNS_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_MAX_WORKERS)
_DNS_CACHE: dict[tuple[str, int], tuple[float, list]] = {}
_DNS_INFLIGHT: dict[tuple[int, str, int], concurrent.futures.Future] = {}


def _get_dns_executor_unlocked() -> concurrent.futures.ThreadPoolExecutor:
    global _DNS_EXECUTOR
    if _DNS_EXECUTOR is None:
        _DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
            max_workers=_DNS_MAX_WORKERS, thread_name_prefix="qwen-dns-resolve"
        )
        atexit.register(_shutdown_dns_executor)
    return _DNS_EXECUTOR


def _shutdown_dns_executor() -> None:
    """Shut down DNS resolver pool cleanly on interpreter exit."""
    global _DNS_EXECUTOR
    with _DNS_EXECUTOR_LOCK:
        pool = _DNS_EXECUTOR
        _DNS_EXECUTOR = None
        _DNS_CACHE.clear()
        _DNS_INFLIGHT.clear()
    if pool is not None:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


def resolve_and_validate_host(
    host: str,
    port: int,
    *,
    ip_validator: Callable[[str, str], None] | None = None,
    timeout: float | None = None,
    cancel_event: threading.Event | None = None,
) -> list[tuple[int, int, int, str, tuple]]:
    """Resolve host via getaddrinfo with inflight dedupe, short-TTL cache, and SSRF pinning."""
    cleaned_host = str(host or "").strip().lower().rstrip(".")
    if cleaned_host.startswith("[") and cleaned_host.endswith("]"):
        cleaned_host = cleaned_host[1:-1]
    if not cleaned_host:
        raise SSRFBlockedError("Пустое имя хоста цели.")

    eff_cancel = cancel_event if cancel_event is not None else _ACTIVE_CANCEL_EVENT.get()
    if eff_cancel is not None and eff_cancel.is_set():
        raise RequestCancelledError("Проверка отменена")

    eff_timeout = (
        float(timeout)
        if timeout is not None
        and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT
        and isinstance(timeout, (int, float))
        and timeout > 0
        else None
    )

    getaddrinfo_fn = socket.getaddrinfo
    is_default_resolver = getaddrinfo_fn is _ORIG_GETADDRINFO
    cache_key = (cleaned_host, int(port))
    cache_hit = False
    infos: list = []

    if is_default_resolver:
        now = time.monotonic()
        with _DNS_EXECUTOR_LOCK:
            cached = _DNS_CACHE.get(cache_key)
            if cached is not None:
                if now < cached[0]:
                    infos = list(cached[1])
                    cache_hit = True
                else:
                    _DNS_CACHE.pop(cache_key, None)

    if not cache_hit:
        if eff_timeout is None and eff_cancel is None:
            infos = getaddrinfo_fn(cleaned_host, port, type=socket.SOCK_STREAM)
        else:
            deadline = time.monotonic() + eff_timeout if eff_timeout is not None else None
            inflight_key = (id(getaddrinfo_fn), cleaned_host, int(port))
            created_future = False
            with _DNS_EXECUTOR_LOCK:
                fut = _DNS_INFLIGHT.get(inflight_key)

            if fut is None:
                slot_wait_deadline = time.monotonic() + _DNS_SLOT_MAX_WAIT
                if deadline is not None:
                    slot_wait_deadline = min(slot_wait_deadline, deadline)
                while not _DNS_SLOTS.acquire(blocking=False):
                    if eff_cancel is not None and eff_cancel.is_set():
                        raise RequestCancelledError("Проверка отменена")
                    now_s = time.monotonic()
                    if deadline is not None and now_s >= deadline:
                        raise TimeoutError("Превышен таймаут DNS-разрешения цели")
                    if now_s >= slot_wait_deadline:
                        raise TimeoutError("Пул DNS-разрешения перегружен зависшими запросами")
                    time.sleep(min(0.02, max(0.001, slot_wait_deadline - now_s)))

                with _DNS_EXECUTOR_LOCK:
                    fut = _DNS_INFLIGHT.get(inflight_key)
                    if fut is not None:
                        _DNS_SLOTS.release()
                    else:
                        def _lookup():
                            try:
                                return (getaddrinfo_fn(cleaned_host, port, type=socket.SOCK_STREAM), None)
                            except BaseException as exc:  # noqa: BLE001 - propagated back to caller
                                return (None, exc)
                            finally:
                                _DNS_SLOTS.release()

                        try:
                            fut = _get_dns_executor_unlocked().submit(_lookup)
                        except (OSError, RuntimeError):
                            _DNS_SLOTS.release()
                            raise
                        _DNS_INFLIGHT[inflight_key] = fut
                        created_future = True

                        def _cleanup(_done_fut, key=inflight_key) -> None:
                            with _DNS_EXECUTOR_LOCK:
                                if _DNS_INFLIGHT.get(key) is _done_fut:
                                    _DNS_INFLIGHT.pop(key, None)

                        fut.add_done_callback(_cleanup)

            try:
                while not fut.done():
                    if eff_cancel is not None and eff_cancel.is_set():
                        raise RequestCancelledError("Проверка отменена")
                    wait_step = 0.05
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError("Превышен таймаут DNS-разрешения цели")
                        wait_step = min(wait_step, rem)
                    concurrent.futures.wait((fut,), timeout=wait_step)
                if eff_cancel is not None and eff_cancel.is_set():
                    raise RequestCancelledError("Проверка отменена")
                res_list, err = fut.result()
                if err is not None:
                    raise err
                infos = res_list or []
            finally:
                if created_future and fut.done():
                    with _DNS_EXECUTOR_LOCK:
                        if _DNS_INFLIGHT.get(inflight_key) is fut:
                            _DNS_INFLIGHT.pop(inflight_key, None)

    validator = ip_validator or default_ip_validator
    blocked_ports = get_blocked_loopback_ports()
    validated: list[tuple[int, int, int, str, tuple]] = []
    seen: set[tuple[int, int, int, tuple]] = set()
    for family, socktype, proto, canonname, sockaddr in infos:
        if not isinstance(sockaddr, tuple) or not sockaddr:
            continue
        ip_raw = str(sockaddr[0])
        validator(cleaned_host, ip_raw)
        if port in blocked_ports:
            try:
                ip_category, _ = classify_ip_address(ip_raw)
            except SSRFBlockedError:
                ip_category = ""
            if ip_category == "loopback":
                raise SSRFBlockedError(
                    f"Запрос к локальному порту UI ({port}) заблокирован политикой безопасности."
                )
        if len(sockaddr) >= 2 and not sockaddr[1]:
            sockaddr = (sockaddr[0], port, *sockaddr[2:])
        key = (family, socktype, proto, sockaddr)
        if key not in seen:
            seen.add(key)
            validated.append((family, socktype, proto, canonname, sockaddr))
    if not validated:
        raise OSError(f"Не удалось разрешить IP-адрес для {cleaned_host}")
    if is_default_resolver and not cache_hit and infos:
        with _DNS_EXECUTOR_LOCK:
            if len(_DNS_CACHE) >= _DNS_CACHE_MAX:
                _DNS_CACHE.clear()
            _DNS_CACHE[cache_key] = (time.monotonic() + _DNS_CACHE_TTL, list(infos))
    return validated


def _connect_pinned(conn: http.client.HTTPConnection, ip_validator) -> None:
    """Resolve once, validate IPs, and connect directly to the pinned IP sockaddr."""
    sys.audit("http.client.connect", conn, conn.host, conn.port)
    eff_cancel = _ACTIVE_CANCEL_EVENT.get()
    if eff_cancel is not None and eff_cancel.is_set():
        raise RequestCancelledError("Проверка отменена")
    conn_timeout = (
        conn.timeout
        if conn.timeout is not None
        and conn.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT
        and isinstance(conn.timeout, (int, float))
        else None
    )
    addrs = resolve_and_validate_host(
        conn.host,
        conn.port,
        ip_validator=ip_validator,
        timeout=conn_timeout,
        cancel_event=eff_cancel,
    )
    last_err: OSError | None = None
    sock: socket.socket | None = None
    for family, socktype, proto, _, sockaddr in addrs:
        if eff_cancel is not None and eff_cancel.is_set():
            raise RequestCancelledError("Проверка отменена")
        candidate: socket.socket | None = None
        try:
            candidate = socket.socket(family, socktype, proto)
            if conn.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                candidate.settimeout(conn.timeout)
            if conn.source_address:
                candidate.bind(conn.source_address)
            candidate.connect(sockaddr)
            sock = candidate
            last_err = None
            break
        except OSError as exc:
            last_err = exc
            if candidate is not None:
                try:
                    candidate.close()
                except OSError:
                    pass
    if last_err is not None or sock is None:
        raise last_err if last_err is not None else OSError("Не удалось подключиться к цели")
    conn.sock = sock
    try:
        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError as exc:
        if exc.errno != errno.ENOPROTOOPT:
            raise
    if conn._tunnel_host:
        conn._tunnel()


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that resolves and pins validated non-rebinding IPs at connect time."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
        blocksize: int = 8192,
        *,
        ip_validator: Callable[[str, str], None] | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._ip_validator = ip_validator

    def connect(self) -> None:
        _connect_pinned(self, self._ip_validator)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that wraps a validated pinned TCP socket with TLS SNI/hostname check."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
        *,
        context=None,
        blocksize: int = 8192,
        ip_validator: Callable[[str, str], None] | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._ip_validator = ip_validator

    def connect(self) -> None:
        _connect_pinned(self, self._ip_validator)
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        try:
            self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)
        except Exception:
            if self.sock is not None:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
            raise


def format_network_error(exc: BaseException) -> str | None:
    """Map TLS, DNS, timeout, and connection exceptions to concise messages without internal paths."""
    root: object = (
        exc.reason
        if isinstance(exc, urllib.error.URLError) and exc.reason is not None
        else exc
    )
    if isinstance(root, RequestCancelledError):
        return "Проверка отменена"
    if isinstance(root, SSRFBlockedError):
        return str(root)
    if isinstance(root, ssl.SSLCertVerificationError):
        return "Ошибка TLS: проверка сертификата цели не пройдена"
    if isinstance(root, ssl.SSLError):
        return "Ошибка TLS-соединения с целью"
    if isinstance(root, socket.gaierror):
        return "Ошибка DNS: не удалось разрешить имя хоста цели"
    if isinstance(root, TimeoutError):
        return "Превышен таймаут соединения или ответа цели"
    if isinstance(root, ConnectionRefusedError):
        return "Ошибка соединения: цель отклонила подключение"
    if isinstance(root, ConnectionResetError):
        return "Ошибка соединения: цель разорвала соединение"
    if isinstance(root, ConnectionError):
        return "Ошибка сетевого соединения с целью"
    if isinstance(root, http.client.HTTPException):
        return f"Некорректный HTTP-ответ цели ({type(root).__name__})"
    if isinstance(root, OSError):
        err_no = getattr(root, "errno", None)
        if err_no == errno.ETIMEDOUT:
            return "Превышен таймаут соединения или ответа цели"
        if err_no == errno.ECONNREFUSED:
            return "Ошибка соединения: цель отклонила подключение"
        if err_no in (errno.ECONNRESET, errno.ECONNABORTED, errno.EPIPE):
            return "Ошибка соединения: цель разорвала соединение"
        if err_no in (
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.ENETDOWN,
            errno.EHOSTDOWN,
        ):
            return "Сеть или узел цели недоступны"
        return f"Ошибка сетевого запроса ({type(root).__name__})"
    if isinstance(exc, urllib.error.URLError):
        return "Ошибка запроса: не удалось открыть соединение с целью"
    return None


class PinnedHTTPHandler(urllib.request.HTTPHandler):
    """urllib HTTPHandler using PinnedHTTPConnection."""

    def __init__(
        self,
        *,
        ip_validator: Callable[[str, str], None] | None = None,
        debuglevel: int = 0,
    ) -> None:
        super().__init__(debuglevel=debuglevel)
        self._ip_validator = ip_validator

    def http_open(self, req):
        return self.do_open(self._make_connection, req)

    def _make_connection(self, host, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, **kwargs):
        return PinnedHTTPConnection(
            host,
            timeout=timeout,
            ip_validator=self._ip_validator,
            **kwargs,
        )


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler using PinnedHTTPSConnection."""

    def __init__(
        self,
        *,
        ip_validator: Callable[[str, str], None] | None = None,
        debuglevel=None,
        context=None,
        check_hostname=None,
    ) -> None:
        super().__init__(
            debuglevel=debuglevel, context=context, check_hostname=check_hostname
        )
        self._ip_validator = ip_validator

    def https_open(self, req):
        return self.do_open(self._make_connection, req, context=self._context)

    def _make_connection(self, host, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, **kwargs):
        return PinnedHTTPSConnection(
            host,
            timeout=timeout,
            ip_validator=self._ip_validator,
            **kwargs,
        )


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that disables HTTP 30x following cleanly."""

    def __init__(self, *, raise_on_redirect: bool = True) -> None:
        self._raise_on_redirect = raise_on_redirect

    def _block(self, req, fp, code, headers):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked",
            headers,
            None,
        )

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self._raise_on_redirect:
            return None
        self._block(req, fp, code, headers)

    def http_error_301(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_301(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_302(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_302(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_303(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_303(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_307(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_307(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_308(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_308(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)


def build_safe_opener(
    *extra_handlers: urllib.request.BaseHandler,
    raise_on_redirect: bool = True,
    ip_validator: Callable[[str, str], None] | None = None,
    enforce_ssrf: bool = False,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener with proxy disabled, redirects blocked, and optional SSRF pinning."""
    handlers: list[urllib.request.BaseHandler] = list(extra_handlers)
    if enforce_ssrf or ip_validator is not None:
        if not any(isinstance(h, urllib.request.HTTPHandler) for h in handlers):
            handlers.append(PinnedHTTPHandler(ip_validator=ip_validator))
        if hasattr(http.client, "HTTPSConnection") and not any(
            isinstance(h, urllib.request.HTTPSHandler) for h in handlers
        ):
            handlers.append(PinnedHTTPSHandler(ip_validator=ip_validator))
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(raise_on_redirect=raise_on_redirect),
        *handlers,
    )
