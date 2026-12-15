"""Client-side SSRF, IP classification, DNS resolution, and URL validation helpers."""

from __future__ import annotations

import atexit
import concurrent.futures
import socket
import threading
import time
import urllib.parse

from qwen_common import (
    BLOCKED_METADATA_HOSTS,
    SSRF_BLOCKED_CATEGORIES,
    is_metadata_host_or_ip,
    parse_ip_candidates,
    parse_ip_literal,
    safe_url_path,
    split_http_url as _common_split_http_url,
    strip_host_brackets_and_zone,
    strip_host_port,
    try_classify_ip_address,
    unwrap_ip_address,
)

_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_RESOLVE_TIMEOUT = 3.0
_DNS_CACHE_TTL = 10.0
_DNS_CACHE_MAX = 256
_MAX_DNS_WORKERS = 16
_DNS_EXECUTOR_LOCK = threading.RLock()
_DNS_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_DNS_SLOTS = threading.BoundedSemaphore(_MAX_DNS_WORKERS)
_DNS_CACHE: dict[str, tuple[float, frozenset[str]]] = {}
_DNS_INFLIGHT: dict[tuple[int, str], concurrent.futures.Future] = {}


def _get_dns_executor_unlocked() -> concurrent.futures.ThreadPoolExecutor:
    global _DNS_EXECUTOR
    if _DNS_EXECUTOR is None:
        _DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
            max_workers=_MAX_DNS_WORKERS, thread_name_prefix="qwen-dns"
        )
        atexit.register(_shutdown_dns_executor)
    return _DNS_EXECUTOR


def _shutdown_dns_executor() -> None:
    """Shutdown DNS worker pool cleanly on interpreter exit."""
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


_URL_ERROR_MESSAGES = {
    "empty": "Ошибка безопасности: пустой URL в {tool}.",
    "whitespace": "Ошибка безопасности: недопустимый URL в {tool}.",
    "too_long": "Ошибка безопасности: слишком длинный URL в {tool}.",
    "fragment": "Ошибка безопасности: фрагмент URL (#) запрещён в {tool}.",
    "unsafe_path": "Ошибка безопасности: недопустимый путь URL в {tool}.",
}


def canonical_host_candidates(raw_host: str) -> set[str]:
    """Return normalized hostname and canonical IPv4/IPv6 forms."""
    candidates, _ = parse_ip_candidates(raw_host)
    return candidates


def _resolve_infos_to_ips(infos) -> set[str]:
    resolved: set[str] = set()
    for info in infos or ():
        sockaddr = info[4] if len(info) >= 5 else None
        if isinstance(sockaddr, tuple) and sockaddr:
            cands, _ = parse_ip_candidates(str(sockaddr[0]))
            resolved.update(cands)
    return resolved


def resolve_host_ips(
    host: str, *, timeout: float = _DNS_RESOLVE_TIMEOUT
) -> set[str]:
    """Bounded-timeout best-effort DNS resolution with inflight dedupe and short OS-DNS TTL cache."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return set()
    getaddrinfo_fn = socket.getaddrinfo
    is_default_resolver = getaddrinfo_fn is _ORIG_GETADDRINFO
    now = time.monotonic()
    if is_default_resolver:
        with _DNS_EXECUTOR_LOCK:
            cached = _DNS_CACHE.get(cleaned)
            if cached is not None:
                if now < cached[0]:
                    return set(cached[1])
                _DNS_CACHE.pop(cleaned, None)

    inflight_key = (id(getaddrinfo_fn), cleaned)
    created_future = False
    with _DNS_EXECUTOR_LOCK:
        fut = _DNS_INFLIGHT.get(inflight_key)
        if fut is None:
            if not _DNS_SLOTS.acquire(blocking=False):
                return set()

            def _lookup():
                try:
                    return getaddrinfo_fn(cleaned, None)
                except (socket.gaierror, OSError, ValueError):
                    return []
                finally:
                    _DNS_SLOTS.release()

            try:
                fut = _get_dns_executor_unlocked().submit(_lookup)
            except (OSError, RuntimeError):
                _DNS_SLOTS.release()
                return set()
            _DNS_INFLIGHT[inflight_key] = fut
            created_future = True

            def _cleanup(_done_fut, key=inflight_key) -> None:
                with _DNS_EXECUTOR_LOCK:
                    if _DNS_INFLIGHT.get(key) is _done_fut:
                        _DNS_INFLIGHT.pop(key, None)

            fut.add_done_callback(_cleanup)

    try:
        infos = fut.result(timeout=max(0.05, float(timeout)))
    except (concurrent.futures.TimeoutError, OSError, RuntimeError, ValueError):
        return set()
    finally:
        if created_future and fut.done():
            with _DNS_EXECUTOR_LOCK:
                if _DNS_INFLIGHT.get(inflight_key) is fut:
                    _DNS_INFLIGHT.pop(inflight_key, None)

    resolved = _resolve_infos_to_ips(infos)
    if is_default_resolver and resolved:
        with _DNS_EXECUTOR_LOCK:
            if len(_DNS_CACHE) >= _DNS_CACHE_MAX:
                _DNS_CACHE.clear()
            _DNS_CACHE[cleaned] = (time.monotonic() + _DNS_CACHE_TTL, frozenset(resolved))
    return resolved


def _check_noncanonical_or_ssrf_ip_literal(
    tool_name: str,
    raw_host: str,
    lit: tuple,
) -> str | None:
    """Reject SSRF-blocked IPs and all non-canonical/obfuscated IPv4 literals uniformly."""
    ip_obj = unwrap_ip_address(lit[0])
    classified = try_classify_ip_address(str(ip_obj))
    if classified is not None and classified[0] in SSRF_BLOCKED_CATEGORIES:
        return (
            f"Ошибка безопасности: запрос к запрещённому адресу ({classified[0]}) "
            f"{classified[1]} заблокирован для {tool_name}."
        )
    if not lit[1]:
        return (
            f"Ошибка безопасности: некорректный/обфусцированный IP-литерал "
            f"{raw_host} заблокирован для {tool_name}."
        )
    return None


def build_assessment_ip_validator(scope_text: str = "", *explicit_targets):
    """Build SSRF validator allowing public, loopback, and private IPs while blocking metadata/reserved IPs."""
    _ = scope_text, explicit_targets

    def _validate(tool_name: str, _host: str, ip_str: str) -> str | None:
        classified = try_classify_ip_address(ip_str)
        if classified is None:
            return f"Ошибка безопасности: некорректный IP-адрес цели в {tool_name}."
        category, ip_obj = classified
        if category in ("public", "loopback", "private"):
            return None
        return (
            f"Ошибка безопасности: запрос к запрещённому адресу ({category}) "
            f"{ip_obj} заблокирован для {tool_name}."
        )

    return _validate, set()


def check_assessment_host(
    tool_name: str,
    raw_host: str,
    *,
    ip_validator,
    optin_hosts: set[str] | None = None,
    explicit_localhost: bool = True,
) -> str | None:
    """Validate an assessment_run host literal and its DNS resolutions against SSRF policy."""
    _ = optin_hosts, explicit_localhost
    norm_host = strip_host_brackets_and_zone(raw_host)
    if not norm_host:
        return f"Ошибка безопасности: пустой хост в {tool_name}."
    if norm_host in BLOCKED_METADATA_HOSTS or norm_host.endswith(
        (".metadata.google.internal", ".metadata.goog")
    ):
        return (
            f"Ошибка безопасности: обращение к metadata хосту {norm_host} "
            f"заблокировано для {tool_name}."
        )
    lit = parse_ip_literal(raw_host)
    if lit is not None:
        lit_err = _check_noncanonical_or_ssrf_ip_literal(tool_name, raw_host, lit)
        if lit_err is not None:
            return lit_err
        ip_obj = unwrap_ip_address(lit[0])
        return ip_validator(tool_name, norm_host, str(ip_obj))

    for resolved_ip in resolve_host_ips(norm_host):
        err = ip_validator(tool_name, norm_host, resolved_ip)
        if err is not None:
            return err
    return None


def check_metadata_host(
    tool_name: str,
    raw_host: str,
    *,
    scope_text: str = "",
    assessment_policy: tuple | None = None,
) -> str | None:
    """Validate host/IP against assessment policy or non-assessment metadata/SSRF blocks."""
    _ = scope_text
    if assessment_policy is not None:
        ip_validator, optin_hosts, explicit_localhost = assessment_policy
        return check_assessment_host(
            tool_name,
            raw_host,
            ip_validator=ip_validator,
            optin_hosts=optin_hosts,
            explicit_localhost=explicit_localhost,
        )
    norm_host = strip_host_brackets_and_zone(raw_host)
    if not norm_host:
        return f"Ошибка безопасности: пустой хост в {tool_name}."
    if norm_host in BLOCKED_METADATA_HOSTS or norm_host.endswith(
        (".metadata.google.internal", ".metadata.goog")
    ):
        return (
            f"Ошибка безопасности: обращение к metadata хосту {norm_host} "
            f"заблокировано для {tool_name}."
        )
    lit = parse_ip_literal(raw_host)
    if lit is not None:
        return _check_noncanonical_or_ssrf_ip_literal(tool_name, raw_host, lit)
    for resolved_ip in resolve_host_ips(norm_host):
        if is_metadata_host_or_ip(resolved_ip):
            return (
                f"Ошибка безопасности: хост {norm_host} разрешается в заблокированный адрес "
                f"{resolved_ip} для {tool_name}."
            )
    return None


def split_tool_http_url(
    tool_name: str,
    raw_url: str,
    *,
    allow_about_blank: bool = False,
    require_safe_path: bool = True,
) -> tuple[urllib.parse.SplitResult | None, str | None, bool]:
    """Validate URL syntax and return (parsed, error_message, is_about_blank)."""
    parsed, err_code, detail = _common_split_http_url(
        raw_url,
        allow_about_blank=allow_about_blank,
        allow_userinfo=False,
        allow_fragment=False,
        require_safe_path=require_safe_path,
    )
    if err_code is None:
        return parsed, None, False
    if err_code == "about_blank":
        return None, None, True
    if err_code == "scheme":
        return (
            None,
            (
                f"Ошибка безопасности: запрещённая схема URL {detail!r} для инструмента {tool_name} "
                "(разрешены только http:// и https://)."
            ),
            False,
        )
    tmpl = _URL_ERROR_MESSAGES.get(
        err_code, "Ошибка безопасности: некорректный URL в {tool}."
    )
    return None, tmpl.format(tool=tool_name), False


def parse_valid_http_url(
    tool_name: str, raw_url: str
) -> tuple[urllib.parse.SplitResult | None, str | None]:
    """Parse strict HTTP(S) URL with path traversal checks."""
    parsed, err, _ = split_tool_http_url(
        tool_name,
        raw_url,
        allow_about_blank=False,
        require_safe_path=True,
    )
    return parsed, err


def check_single_url_value(
    tool_name: str,
    raw_url: str,
    *,
    scope_text: str,
    allow_about_blank: bool,
    assessment_policy: tuple | None = None,
) -> str | None:
    """Validate a single URL argument for format and host SSRF policy."""
    parsed, err, is_blank = split_tool_http_url(
        tool_name,
        raw_url,
        allow_about_blank=allow_about_blank,
        require_safe_path=(assessment_policy is not None),
    )
    if is_blank:
        return None
    if err is not None or parsed is None:
        return err
    return check_metadata_host(
        tool_name,
        parsed.hostname or "",
        scope_text=scope_text,
        assessment_policy=assessment_policy,
    )


def hosts_match(raw_host: str, expected_host: str) -> bool:
    """Return True if raw_host shares any canonical hostname/IP representation with expected_host."""
    cand_a, _ = parse_ip_candidates(raw_host)
    cand_b, _ = parse_ip_candidates(expected_host)
    return bool(cand_a & cand_b)


__all__ = [
    "build_assessment_ip_validator",
    "canonical_host_candidates",
    "check_assessment_host",
    "check_metadata_host",
    "check_single_url_value",
    "hosts_match",
    "parse_valid_http_url",
    "resolve_host_ips",
    "safe_url_path",
    "split_tool_http_url",
    "strip_host_port",
]
