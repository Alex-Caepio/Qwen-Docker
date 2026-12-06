"""Client-side SSRF, IP classification, DNS resolution, and URL validation helpers."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse

from qwen_common import (
    BLOCKED_METADATA_HOSTS,
    SSRF_BLOCKED_CATEGORIES,
    is_metadata_host_or_ip,
    parse_ip_candidates,
    parse_ip_literal,
    parse_scope_private_ip_opt_ins,
    safe_url_path,
    split_http_url as _common_split_http_url,
    strip_host_brackets_and_zone,
    strip_host_port,
    try_classify_ip_address,
    unwrap_ip_address,
)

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


def resolve_host_ips(host: str) -> set[str]:
    """Best-effort DNS resolution for hostnames; returns canonical resolved IP strings."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return set()
    try:
        infos = socket.getaddrinfo(cleaned, None)
    except (socket.gaierror, OSError, ValueError):
        return set()
    resolved: set[str] = set()
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else None
        if isinstance(sockaddr, tuple) and sockaddr:
            cands, _ = parse_ip_candidates(str(sockaddr[0]))
            resolved.update(cands)
    return resolved


def build_assessment_ip_validator(scope_text: str, *explicit_targets):
    """Build strict SSRF validator matching assessment_runner._build_scope_ip_validator."""
    optin_hosts, optin_nets = parse_scope_private_ip_opt_ins(scope_text)
    explicit_localhost = False
    explicit_target_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for target in explicit_targets:
        if target is None:
            continue
        host = (target.hostname or "").lower().rstrip(".")
        if not host:
            continue
        if host == "localhost":
            explicit_localhost = True
            continue
        lit = parse_ip_literal(host)
        if lit is not None and lit[1]:
            ip_obj = unwrap_ip_address(lit[0])
            classified = try_classify_ip_address(str(ip_obj))
            if classified is not None and classified[0] in ("loopback", "private"):
                explicit_target_ips.add(ip_obj)

    def _validate(tool_name: str, host: str, ip_str: str) -> str | None:
        classified = try_classify_ip_address(ip_str)
        if classified is None:
            return f"Ошибка безопасности: некорректный IP-адрес цели в {tool_name}."
        category, ip_obj = classified
        if category == "public":
            return None
        if category in SSRF_BLOCKED_CATEGORIES:
            return (
                f"Ошибка безопасности: запрос к запрещённому адресу ({category}) "
                f"{ip_obj} заблокирован для {tool_name}."
            )
        norm_host = strip_host_brackets_and_zone(host)
        if category == "loopback" and norm_host == "localhost" and explicit_localhost:
            return None
        lit = parse_ip_literal(norm_host)
        if (
            lit is not None
            and lit[1]
            and unwrap_ip_address(lit[0]) == ip_obj
            and ip_obj in explicit_target_ips
        ):
            return None
        if norm_host in optin_hosts or any(ip_obj in net for net in optin_nets):
            return None
        return (
            f"Ошибка безопасности: обращение к локальному/приватному адресу ({category}) "
            f"{ip_obj} для {norm_host or ip_str} заблокировано для {tool_name} (не указан в SCOPE.md)."
        )

    return _validate, optin_hosts


def check_assessment_host(
    tool_name: str,
    raw_host: str,
    *,
    ip_validator,
    optin_hosts: set[str],
    explicit_localhost: bool,
) -> str | None:
    """Validate an assessment_run host literal and its DNS resolutions against SSRF policy."""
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
        ip_obj = unwrap_ip_address(lit[0])
        if not lit[1]:
            classified = try_classify_ip_address(str(ip_obj))
            if classified is not None and classified[0] in SSRF_BLOCKED_CATEGORIES:
                return (
                    f"Ошибка безопасности: запрос к запрещённому адресу ({classified[0]}) "
                    f"{ip_obj} заблокирован для {tool_name}."
                )
            if classified is not None and classified[0] != "public":
                return (
                    f"Ошибка безопасности: некорректный/обфусцированный IP-литерал "
                    f"{raw_host} заблокирован для {tool_name}."
                )
        return ip_validator(tool_name, norm_host, str(ip_obj))

    is_exact_localhost = norm_host == "localhost"
    is_sub_localhost = norm_host.endswith(".localhost")
    if is_exact_localhost and not (explicit_localhost or "localhost" in optin_hosts):
        return (
            f"Ошибка безопасности: обращение к локальному хосту {norm_host} "
            f"заблокировано для {tool_name} (не указан в SCOPE.md)."
        )
    if is_sub_localhost and norm_host not in optin_hosts:
        return (
            f"Ошибка безопасности: обращение к локальному хосту {norm_host} "
            f"заблокировано для {tool_name} (не указан в SCOPE.md)."
        )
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
        ip_obj = unwrap_ip_address(lit[0])
        classified = try_classify_ip_address(str(ip_obj))
        if classified is not None:
            category, norm_ip = classified
            if category in SSRF_BLOCKED_CATEGORIES:
                return (
                    f"Ошибка безопасности: запрос к запрещённому адресу ({category}) "
                    f"{norm_ip} заблокирован для {tool_name}."
                )
            if not lit[1] and category != "public":
                return (
                    f"Ошибка безопасности: некорректный/обфусцированный IP-литерал "
                    f"{raw_host} заблокирован для {tool_name}."
                )
        return None
    for resolved_ip in resolve_host_ips(norm_host):
        if is_metadata_host_or_ip(resolved_ip):
            return (
                f"Ошибка безопасности: хост {norm_host} разрешается в заблокированный адрес "
                f"{resolved_ip} для {tool_name}."
            )
    return None


def split_http_url(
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
    parsed, err, _ = split_http_url(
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
    parsed, err, is_blank = split_http_url(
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
    "split_http_url",
    "strip_host_port",
]
