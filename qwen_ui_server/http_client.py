"""Shared redirect-blocking urllib opener, SSRF/DNS-pinning transport, and API-key guards."""

from __future__ import annotations

from contextlib import contextmanager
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

from qwen_common import _SENSITIVE_HEADER_NAMES, is_loopback_host, should_send_api_key  # noqa: F401


class SSRFBlockedError(ValueError):
    """Raised when a target resolves to or specifies a blocked non-public IP."""


class RequestCancelledError(OSError):
    """Raised when an active HTTP/DNS operation is cancelled."""


_ACTIVE_CANCEL_EVENT: contextvars.ContextVar[threading.Event | None] = (
    contextvars.ContextVar("qwen_http_cancel_event", default=None)
)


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
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
DISALLOWED_CUSTOM_HEADERS = HOP_BY_HOP_HEADERS | frozenset(
    {
        "host",
        "content-length",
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
        "x-caido-token",
        "api-secret",
    }
)
_SENSITIVE_HEADER_MARKERS = (
    "api-key",
    "apikey",
    "api_key",
    "auth",
    "token",
    "secret",
    "cookie",
    "session",
    "passwd",
    "password",
    "passphrase",
    "csrf",
    "xsrf",
    "credential",
)


def is_sensitive_header_name(name: str) -> bool:
    """Return True if an HTTP header name denotes credentials, tokens, cookies, or session keys."""
    if not isinstance(name, str):
        return False
    low = name.strip().lower()
    if not low:
        return False
    if low in _SENSITIVE_HEADER_NAMES or low in SENSITIVE_CUSTOM_HEADERS:
        return True
    return any(marker in low for marker in _SENSITIVE_HEADER_MARKERS)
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
    """Validate optional custom_headers dict, rejecting smuggling, Host, and hop-by-hop headers."""
    if raw_headers is None or raw_headers == "":
        return {}
    if not isinstance(raw_headers, dict):
        raise ValueError("custom_headers должен быть словарём заголовков.")
    if len(raw_headers) > max_headers:
        raise ValueError(f"Слишком много custom_headers (максимум {max_headers}).")
    cleaned: dict[str, str] = {}
    seen_lower: set[str] = set()
    total_bytes = 0
    for raw_name, raw_value in raw_headers.items():
        if not isinstance(raw_name, str) or not _HEADER_NAME_RE.fullmatch(raw_name):
            raise ValueError("Некорректное имя заголовка в custom_headers.")
        lower_name = raw_name.lower()
        if lower_name in seen_lower:
            raise ValueError("Повторяющийся заголовок в custom_headers.")
        if lower_name in DISALLOWED_CUSTOM_HEADERS:
            raise ValueError(f"Заголовок {raw_name} запрещён в custom_headers.")
        val = validate_header_value(raw_value, f"заголовка {raw_name}")
        seen_lower.add(lower_name)
        total_bytes += len(raw_name.encode("ascii")) + len(val.encode("ascii"))
        if total_bytes > max_total_bytes:
            raise ValueError("Суммарный размер custom_headers превышает лимит.")
        cleaned[lower_name] = val
    return cleaned


_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_UNSPECIFIED_V4 = ipaddress.ip_network("0.0.0.0/8")
_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_RESERVED_NETWORKS = (
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2002::/16"),
)


def _strip_host_brackets_and_zone(raw_host: str) -> str:
    host = str(raw_host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host = host.split("%", 1)[0]
    return host


def parse_ip_literal(
    raw_host: str,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, bool] | None:
    """Parse canonical or obfuscated IP literal; returns (ip_obj, is_canonical) or None."""
    cleaned = _strip_host_brackets_and_zone(raw_host)
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned), True
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(cleaned)
        return ipaddress.IPv4Address(packed), False
    except OSError:
        return None


def unwrap_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses to their IPv4 address."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def classify_ip_address(
    ip_str: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Classify an IP address into SSRF policy categories."""
    cleaned = _strip_host_brackets_and_zone(ip_str)
    try:
        ip_obj = unwrap_ip_address(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise SSRFBlockedError("Некорректный IP-адрес цели.") from exc

    if any(ip_obj in net for net in _METADATA_NETWORKS):
        return "link_local", ip_obj
    if ip_obj.is_multicast:
        return "multicast", ip_obj
    if ip_obj.is_unspecified or (ip_obj.version == 4 and ip_obj in _UNSPECIFIED_V4):
        return "unspecified", ip_obj
    if any(ip_obj in net for net in _LOOPBACK_NETWORKS):
        return "loopback", ip_obj
    if any(ip_obj in net for net in _PRIVATE_NETWORKS):
        return "private", ip_obj
    if (
        ip_obj.is_reserved
        or any(ip_obj in net for net in _RESERVED_NETWORKS)
        or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_site_local)
        or not ip_obj.is_global
    ):
        return "reserved", ip_obj
    return "public", ip_obj


def default_ip_validator(host: str, ip_str: str) -> None:
    """Fail-closed validator that allows only public globally routable IPs."""
    category, _ = classify_ip_address(ip_str)
    if category != "public":
        raise SSRFBlockedError(
            f"Запрос к непубличному адресу ({category}) заблокирован политикой SSRF."
        )


def resolve_and_validate_host(
    host: str,
    port: int,
    *,
    ip_validator: Callable[[str, str], None] | None = None,
    timeout: float | None = None,
    cancel_event: threading.Event | None = None,
) -> list[tuple[int, int, int, str, tuple]]:
    """Resolve host via getaddrinfo, validate all returned IPs, and return pinned addrs."""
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

    if eff_timeout is None and eff_cancel is None:
        infos = socket.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM)
    else:
        done = threading.Event()
        result_box: list[tuple[list | None, BaseException | None]] = []

        def _lookup() -> None:
            try:
                res = socket.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM)
                result_box.append((res, None))
            except BaseException as exc:  # noqa: BLE001 - propagated back to caller
                result_box.append((None, exc))
            finally:
                done.set()

        threading.Thread(target=_lookup, name="qwen-dns-resolve", daemon=True).start()
        deadline = time.monotonic() + eff_timeout if eff_timeout is not None else None
        while not done.is_set():
            if eff_cancel is not None and eff_cancel.is_set():
                raise RequestCancelledError("Проверка отменена")
            wait_step = 0.05
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Превышен таймаут DNS-разрешения цели")
                wait_step = min(wait_step, rem)
            done.wait(timeout=wait_step)
        if eff_cancel is not None and eff_cancel.is_set():
            raise RequestCancelledError("Проверка отменена")
        res_list, err = result_box[0]
        if err is not None:
            raise err
        infos = res_list or []

    validator = ip_validator or default_ip_validator
    validated: list[tuple[int, int, int, str, tuple]] = []
    seen: set[tuple[int, int, int, tuple]] = set()
    for family, socktype, proto, canonname, sockaddr in infos:
        if not isinstance(sockaddr, tuple) or not sockaddr:
            continue
        ip_raw = str(sockaddr[0])
        validator(cleaned_host, ip_raw)
        if len(sockaddr) >= 2 and not sockaddr[1]:
            sockaddr = (sockaddr[0], port, *sockaddr[2:])
        key = (family, socktype, proto, sockaddr)
        if key not in seen:
            seen.add(key)
            validated.append((family, socktype, proto, canonname, sockaddr))
    if not validated:
        raise OSError(f"Не удалось разрешить IP-адрес для {cleaned_host}")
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
