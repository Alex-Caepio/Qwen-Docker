"""Tool argument validation, SSRF/URL guardrails, secret redaction, and approval dispatch."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import threading
import urllib.parse

from qwen_common import _SENSITIVE_HEADER_NAMES, redact_secret
from qwen_client.assessment_tools import public_assessment_args
from qwen_client.config import (
    HISTORY_LIMIT,
    _read_scope as _default_read_scope,
    _sanitize_text,
    default_auth_home,
    get_client_override,
    show as _default_show,
)
from qwen_client.rpc_protocol import (
    _rpc_emit,
    _wait_for_approval as _default_wait_for_approval,
    get_assessment_dispatcher,
    reset_assessment_dispatcher,
    set_assessment_dispatcher,
)

_ORIG_READ_SCOPE = _default_read_scope

_BLOCKED_URL_SCHEMES = frozenset(
    {"file", "javascript", "data", "chrome", "view-source"}
)
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "169.254.169.250",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
    }
)
_URL_GUARDED_TOOLS = frozenset(
    {"browser_navigate", "caido_send_request", "assessment_run"}
)
_ASSESSMENT_NON_SECRET_ACCOUNT_KEYS = frozenset(
    {"url", "request_method", "parameter_location", "content_type", "body", "raw_request"}
)
_ASSESSMENT_RAW_SECRET_HEADERS = _SENSITIVE_HEADER_NAMES
_CUSTOM_HEADER_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_SECRET_HEADER_WORDS = frozenset(
    {
        "auth",
        "authorization",
        "token",
        "key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "pwd",
        "cookie",
        "session",
        "jwt",
        "csrf",
        "xsrf",
        "bearer",
        "signature",
    }
)
MAX_ASSESSMENT_RUNS_PER_TURN = 6
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READ_ONLY_RAW_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MUTATING_ASSESSMENT_CHECKS = frozenset({"nosql_operator", "mass_assignment"})
_CAIDO_TOKEN_MAX_BYTES = 65536
_CAIDO_TOKEN_CACHE_LOCK = threading.Lock()
_CAIDO_TOKEN_CACHE: dict[Path, tuple[int, int, tuple[str, ...]]] = {}

_HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")
_NEG_SECTION_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing|es)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bden(?:y|ied)\b"
    r"|\brestrict(?:ed|ions)?\b"
    r"|\bblock(?:ed)?\b"
    r"|\bdo\s+not\s+(?:test|access|touch|scan|hit)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_NEG_CLAUSE_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bdeny\b"
    r"|\bdo\s+not\b"
    r"|\bdon't\b"
    r"|\bnever\s+(?:access|test|touch|scan|hit|request)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|нельзя"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_FORWARDED_HOST_RE = re.compile(
    r'(?:^|[;,\s])host=(?:"([^"]+)"|([^;,\s]+))',
    re.IGNORECASE,
)


def _show_output(text) -> None:
    rpc_mod = sys.modules.get("qwen_client.rpc")
    fn = getattr(rpc_mod, "show", _default_show) if rpc_mod is not None else _default_show
    fn(text)


def _get_read_scope_fn():
    """Return effective scope reader, honoring client._read_scope or rpc._read_scope patches."""
    client_fn = get_client_override("_read_scope", None, _ORIG_READ_SCOPE)
    if callable(client_fn):
        return client_fn
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        rpc_fn = getattr(rpc_mod, "_read_scope", _ORIG_READ_SCOPE)
        if callable(rpc_fn) and rpc_fn is not _ORIG_READ_SCOPE:
            return rpc_fn
    return _ORIG_READ_SCOPE


def _resolve_wait_for_approval():
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        fn = getattr(rpc_mod, "_wait_for_approval", _default_wait_for_approval)
        if callable(fn):
            return fn
    return _default_wait_for_approval


def _validate_tool_args(tool_name: str, raw_args) -> tuple[dict | None, str | None]:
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


async def _invoke_call_fn(call_fn, name: str, args: dict) -> tuple[str, bool]:
    """Invoke call_fn supporting both str and (str, is_error) return values."""
    res = await call_fn(name, args)
    if isinstance(res, tuple) and len(res) == 2:
        return str(res[0]), bool(res[1])
    return str(res), False


def _parse_ip_candidates(raw_host: str) -> tuple[set[str], bool]:
    """Return (canonical_candidates, is_ip_literal) stripping brackets and IPv6 zone IDs."""
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return set(), False
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host_no_zone = host.split("%", 1)[0]
    else:
        host_no_zone = host
    candidates = {host}
    if host_no_zone:
        candidates.add(host_no_zone)
    for candidate in (host_no_zone, host):
        if not candidate:
            continue
        try:
            ip_obj = ipaddress.ip_address(candidate)
            candidates.add(str(ip_obj))
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                candidates.add(str(ip_obj.ipv4_mapped))
            return candidates, True
        except ValueError:
            pass
    try:
        packed = socket.inet_aton(host)
        candidates.add(str(ipaddress.IPv4Address(packed)))
        return candidates, True
    except OSError:
        return candidates, False


def _canonical_host_candidates(raw_host: str) -> set[str]:
    """Return normalized hostname and canonical IPv4/IPv6 forms (catching hex/dec/IPv4-mapped)."""
    candidates, _ = _parse_ip_candidates(raw_host)
    return candidates


def _resolve_host_ips(host: str) -> set[str]:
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
            ip_raw = str(sockaddr[0])
            cands, _ = _parse_ip_candidates(ip_raw)
            resolved.update(cands)
    return resolved


def _is_blocked_metadata_candidate(candidate: str) -> bool:
    """Return True if candidate is a blocked metadata host or link-local/metadata IP."""
    if not candidate:
        return False
    if candidate in _BLOCKED_METADATA_HOSTS:
        return True
    if candidate.endswith(".metadata.google.internal") or candidate.endswith(".metadata.goog"):
        return True
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if ip_obj.is_link_local or str(ip_obj) in _BLOCKED_METADATA_HOSTS:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if mapped.is_link_local or str(mapped) in _BLOCKED_METADATA_HOSTS:
            return True
    return False


def _extract_allowed_scope_text(scope_text: str) -> str:
    """Extract only allowed/in-scope lines from SCOPE.md, dropping negative/excluded blocks."""
    if not scope_text:
        return ""
    kept: list[str] = []
    excluded_heading_level: int | None = None
    in_neg_list = False

    for line in scope_text.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            lvl = len(heading_match.group(1))
            title = heading_match.group(2)
            in_neg_list = False
            if _NEG_SECTION_RE.search(title):
                if excluded_heading_level is None or lvl <= excluded_heading_level:
                    excluded_heading_level = lvl
                continue
            if excluded_heading_level is not None and lvl <= excluded_heading_level:
                excluded_heading_level = None
            kept.append(line)
            continue

        if excluded_heading_level is not None:
            continue

        stripped = line.strip()
        if not stripped:
            in_neg_list = False
            continue

        if in_neg_list:
            if stripped.startswith(("-", "*", "+")) or re.match(r"^\d+[.)]\s", stripped):
                continue
            in_neg_list = False

        if stripped.endswith(":") and _NEG_SECTION_RE.search(stripped):
            in_neg_list = True
            continue

        neg_match = _NEG_CLAUSE_RE.search(line)
        if neg_match:
            prefix = line[: neg_match.start()].strip()
            if prefix:
                kept.append(prefix)
            continue

        kept.append(line)

    return "\n".join(kept)


def _scope_allows_host(scope_text: str, host: str) -> bool:
    allowed_text = _extract_allowed_scope_text(scope_text)
    if not allowed_text or not host:
        return False
    pattern = rf"(?<![0-9a-zA-Z._-]){re.escape(host)}(?![0-9a-zA-Z._-])"
    return re.search(pattern, allowed_text, re.IGNORECASE) is not None


def _strip_host_port(raw_host: str) -> str:
    cleaned = raw_host.strip()
    if not cleaned:
        return ""
    try:
        parsed = urllib.parse.urlsplit(f"//{cleaned}")
        if parsed.hostname:
            return parsed.hostname
    except ValueError:
        pass
    host_only = cleaned.rsplit("@", 1)[-1].strip()
    if host_only.startswith("[") and "]" in host_only:
        return host_only[1 : host_only.index("]")]
    if host_only.count(":") == 1:
        return host_only.split(":", 1)[0]
    return host_only


_ASSESSMENT_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_ASSESSMENT_UNSPECIFIED_V4 = ipaddress.ip_network("0.0.0.0/8")
_ASSESSMENT_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
_ASSESSMENT_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_ASSESSMENT_RESERVED_NETWORKS = (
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
_ASSESSMENT_BLOCKED_CATEGORIES = frozenset(
    {"link_local", "multicast", "unspecified", "reserved"}
)


def _strip_host_brackets_and_zone(raw_host: str) -> str:
    host = str(raw_host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host = host.split("%", 1)[0]
    return host


def _parse_ip_literal(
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


def _unwrap_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _classify_assessment_ip(
    ip_str: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    """Classify an IP address into SSRF policy categories matching qwen_ui_server.http_client."""
    cleaned = _strip_host_brackets_and_zone(ip_str)
    try:
        ip_obj = _unwrap_ip_address(ipaddress.ip_address(cleaned))
    except ValueError:
        return None
    if any(ip_obj in net for net in _ASSESSMENT_METADATA_NETWORKS):
        return "link_local", ip_obj
    if ip_obj.is_multicast:
        return "multicast", ip_obj
    if ip_obj.is_unspecified or (ip_obj.version == 4 and ip_obj in _ASSESSMENT_UNSPECIFIED_V4):
        return "unspecified", ip_obj
    if any(ip_obj in net for net in _ASSESSMENT_LOOPBACK_NETWORKS):
        return "loopback", ip_obj
    if any(ip_obj in net for net in _ASSESSMENT_PRIVATE_NETWORKS):
        return "private", ip_obj
    if ip_obj.is_reserved or any(ip_obj in net for net in _ASSESSMENT_RESERVED_NETWORKS):
        return "reserved", ip_obj
    return "public", ip_obj


def _parse_private_ip_opt_ins(
    scope_text: str,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Parse explicit `- ` bullets inside ## Разрешённые локальные адреса / ## allow private ips."""
    allowed_hosts: set[str] = set()
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    in_section = False
    for line in (scope_text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            in_section = " ".join(stripped.lower().split()) in (
                "## разрешённые локальные адреса",
                "## allow private ips",
            )
            continue
        if not in_section or not stripped.startswith("- "):
            continue
        item = stripped[2:].strip()
        if not item:
            continue
        if "://" in item:
            try:
                entry = urllib.parse.urlsplit(item)
                entry_port = entry.port
            except ValueError:
                continue
            if entry.scheme.lower() not in _ALLOWED_URL_SCHEMES or (entry_port is not None and entry_port < 1):
                continue
            host = (entry.hostname or "").lower().rstrip(".")
            if host:
                lit = _parse_ip_literal(host)
                if lit is not None and lit[1]:
                    ip_obj = _unwrap_ip_address(lit[0])
                    allowed_nets.append(
                        ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}")
                    )
                else:
                    allowed_hosts.add(host)
            continue
        cleaned = item[1:-1] if item.startswith("[") and item.endswith("]") else item
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            host = cleaned.lower().rstrip(".")
            if (
                host
                and re.fullmatch(r"[a-z0-9._-]+", host)
                and any(ch.isalpha() for ch in host)
            ):
                allowed_hosts.add(host)
            continue
        if net.prefixlen <= 0:
            continue
        if (
            isinstance(net, ipaddress.IPv6Network)
            and net.prefixlen == 128
            and net.network_address.ipv4_mapped is not None
        ):
            mapped = net.network_address.ipv4_mapped
            net = ipaddress.ip_network(f"{mapped}/{mapped.max_prefixlen}")
        allowed_nets.append(net)
    return allowed_hosts, allowed_nets


def _build_assessment_ip_validator(scope_text: str, *explicit_targets):
    """Build strict SSRF validator matching assessment_runner._build_scope_ip_validator."""
    optin_hosts, optin_nets = _parse_private_ip_opt_ins(scope_text)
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
        lit = _parse_ip_literal(host)
        if lit is not None and lit[1]:
            ip_obj = _unwrap_ip_address(lit[0])
            classified = _classify_assessment_ip(str(ip_obj))
            if classified is not None and classified[0] in ("loopback", "private"):
                explicit_target_ips.add(ip_obj)

    def _validate(tool_name: str, host: str, ip_str: str) -> str | None:
        classified = _classify_assessment_ip(ip_str)
        if classified is None:
            return f"Ошибка безопасности: некорректный IP-адрес цели в {tool_name}."
        category, ip_obj = classified
        if category == "public":
            return None
        if category in _ASSESSMENT_BLOCKED_CATEGORIES:
            return (
                f"Ошибка безопасности: запрос к запрещённому адресу ({category}) "
                f"{ip_obj} заблокирован для {tool_name}."
            )
        norm_host = _strip_host_brackets_and_zone(host)
        if category == "loopback" and norm_host == "localhost" and explicit_localhost:
            return None
        lit = _parse_ip_literal(norm_host)
        if (
            lit is not None
            and lit[1]
            and _unwrap_ip_address(lit[0]) == ip_obj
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


def _safe_url_path(path: str) -> bool:
    """Reject traversal, backslash, and NUL-byte smuggling across URL decode passes."""
    decoded = path or ""
    for _ in range(4):
        if (
            "\\" in decoded
            or "\x00" in decoded
            or any(part.split(";", 1)[0] in (".", "..") for part in decoded.split("/"))
        ):
            return False
        next_path = urllib.parse.unquote(decoded)
        if next_path == decoded:
            return True
        decoded = next_path
    return (
        "%" not in decoded
        and "\\" not in decoded
        and "\x00" not in decoded
        and not any(part.split(";", 1)[0] in (".", "..") for part in decoded.split("/"))
    )


def _normalized_url_origin(
    parsed: urllib.parse.SplitResult,
) -> tuple[str, str, int]:
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    host = (parsed.hostname or "").lower().rstrip(".")
    return parsed.scheme.lower(), host, port


def _query_matches_scope(target_query: str, entry_query: str) -> bool:
    if not entry_query:
        return True
    entry_pairs = urllib.parse.parse_qsl(entry_query, keep_blank_values=True)
    target_pairs = urllib.parse.parse_qsl(target_query, keep_blank_values=True)
    remaining = list(target_pairs)
    for pair in entry_pairs:
        try:
            remaining.remove(pair)
        except ValueError:
            return False
    return True


def _scope_has_targets_section(scope_text: str) -> bool:
    for line in (scope_text or "").splitlines():
        if " ".join(line.strip().lower().split()) in (
            "## разрешённые цели",
            "## allowed targets",
        ):
            return True
    return False


def _assessment_url_in_scope_targets(
    parsed: urllib.parse.SplitResult, scope_text: str
) -> bool:
    """Validate URL against strict `- ` bullets in ## Разрешённые цели / ## Allowed targets."""
    if not _safe_url_path(parsed.path):
        return False
    target_origin = _normalized_url_origin(parsed)
    target_path = parsed.path or "/"
    in_targets = False
    for line in (scope_text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            in_targets = " ".join(stripped.lower().split()) in (
                "## разрешённые цели",
                "## allowed targets",
            )
            continue
        if not in_targets or not stripped.startswith("- "):
            continue
        candidate = stripped[2:].strip()
        try:
            entry = urllib.parse.urlsplit(candidate)
            entry_port = entry.port
        except ValueError:
            continue
        if (
            entry.scheme.lower() not in _ALLOWED_URL_SCHEMES
            or not entry.hostname
            or (entry_port is not None and entry_port < 1)
            or not _safe_url_path(entry.path)
        ):
            continue
        base = entry.path or "/"
        if (
            target_origin == _normalized_url_origin(entry)
            and (
                target_path == base
                or base == "/"
                or target_path.startswith(base.rstrip("/") + "/")
            )
            and _query_matches_scope(parsed.query, entry.query)
        ):
            return True
    return False


def _check_assessment_host(
    tool_name: str,
    raw_host: str,
    *,
    ip_validator,
    optin_hosts: set[str],
    explicit_localhost: bool,
) -> str | None:
    """Validate an assessment_run host literal and its DNS resolutions against SSRF policy."""
    norm_host = _strip_host_brackets_and_zone(raw_host)
    if not norm_host:
        return f"Ошибка безопасности: пустой хост в {tool_name}."
    if norm_host in _BLOCKED_METADATA_HOSTS or norm_host.endswith(
        (".metadata.google.internal", ".metadata.goog")
    ):
        return (
            f"Ошибка безопасности: обращение к metadata хосту {norm_host} "
            f"заблокировано для {tool_name}."
        )
    lit = _parse_ip_literal(raw_host)
    if lit is not None:
        ip_obj = _unwrap_ip_address(lit[0])
        if not lit[1]:
            classified = _classify_assessment_ip(str(ip_obj))
            if classified is not None and classified[0] in _ASSESSMENT_BLOCKED_CATEGORIES:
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

    is_localhost = norm_host == "localhost" or norm_host.endswith(".localhost")
    if is_localhost and not (explicit_localhost or norm_host in optin_hosts):
        return (
            f"Ошибка безопасности: обращение к локальному хосту {norm_host} "
            f"заблокировано для {tool_name} (не указан в SCOPE.md)."
        )
    for resolved_ip in _resolve_host_ips(norm_host):
        err = ip_validator(tool_name, norm_host, resolved_ip)
        if err is not None:
            return err
    return None


def _check_metadata_host(
    tool_name: str,
    raw_host: str,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
) -> str | None:
    if assessment_policy is not None:
        ip_validator, optin_hosts, explicit_localhost = assessment_policy
        return _check_assessment_host(
            tool_name,
            raw_host,
            ip_validator=ip_validator,
            optin_hosts=optin_hosts,
            explicit_localhost=explicit_localhost,
        )
    candidates, is_ip = _parse_ip_candidates(raw_host)
    for candidate in candidates:
        if _is_blocked_metadata_candidate(candidate) and not _scope_allows_host(
            scope_text, candidate
        ):
            return (
                f"Ошибка безопасности: обращение к metadata/link-local хосту {candidate} "
                f"заблокировано для {tool_name} (не указан в SCOPE.md)."
            )
    if not is_ip and raw_host.strip():
        host = raw_host.strip().lower().rstrip(".")
        for resolved_ip in _resolve_host_ips(host):
            if _is_blocked_metadata_candidate(resolved_ip) and not _scope_allows_host(
                scope_text, resolved_ip
            ):
                return (
                    f"Ошибка безопасности: хост {host} разрешается в заблокированный адрес "
                    f"{resolved_ip} для {tool_name} (не указан в SCOPE.md)."
                )
    return None


def _check_single_url_value(
    tool_name: str,
    raw_url: str,
    *,
    scope_text: str,
    allow_about_blank: bool,
    assessment_policy: tuple | None = None,
) -> str | None:
    cleaned = raw_url.strip()
    if not cleaned:
        return f"Ошибка безопасности: пустой URL в {tool_name}."
    if allow_about_blank and cleaned.lower() == "about:blank":
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return f"Ошибка безопасности: недопустимый URL в {tool_name}."
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return f"Ошибка безопасности: некорректный URL в {tool_name}."
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_URL_SCHEMES or scheme not in _ALLOWED_URL_SCHEMES:
        return (
            f"Ошибка безопасности: запрещённая схема URL {scheme!r} для инструмента {tool_name} "
            "(разрешены только http:// и https://)."
        )
    if not parsed.hostname or (port is not None and port < 1):
        return f"Ошибка безопасности: некорректный URL в {tool_name}."
    if assessment_policy is not None and not _safe_url_path(parsed.path):
        return f"Ошибка безопасности: недопустимый путь URL в {tool_name}."
    return _check_metadata_host(
        tool_name,
        parsed.hostname,
        scope_text=scope_text,
        assessment_policy=assessment_policy,
    )


def _hosts_match(raw_host: str, expected_host: str) -> bool:
    cand_a, _ = _parse_ip_candidates(raw_host)
    cand_b, _ = _parse_ip_candidates(expected_host)
    return bool(cand_a & cand_b)


def _validate_raw_http_request(
    tool_name: str,
    raw_http: str,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
) -> str | None:
    """Inspect HTTP request-line target and all headers up to the header/body boundary."""
    lines = raw_http.lstrip("\r\n").splitlines()
    if not lines:
        return None

    req_parts = lines[0].split()
    if len(req_parts) >= 2:
        method = req_parts[0].upper()
        req_target = req_parts[1]
        if method == "CONNECT":
            target_host = _strip_host_port(req_target)
            err = _check_metadata_host(
                tool_name,
                target_host,
                scope_text=scope_text,
                assessment_policy=assessment_policy,
            )
            if err is not None:
                return err
            if expected_host and not _hosts_match(target_host, expected_host):
                return (
                    f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
                )
        elif "://" in req_target or (
            ":" in req_target
            and req_target.split(":", 1)[0].lower() in _BLOCKED_URL_SCHEMES
        ):
            err = _check_single_url_value(
                tool_name,
                req_target,
                scope_text=scope_text,
                allow_about_blank=False,
                assessment_policy=assessment_policy,
            )
            if err is not None:
                return err
            if expected_host:
                try:
                    req_host = urllib.parse.urlsplit(req_target.strip()).hostname or ""
                except ValueError:
                    req_host = ""
                if not req_host or not _hosts_match(req_host, expected_host):
                    return (
                        f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
                    )
        elif assessment_policy is not None:
            path_part = req_target.split("?", 1)[0]
            if not _safe_url_path(path_part):
                return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."

    for line in lines[1:]:
        if line == "":
            break
        if ":" not in line:
            continue
        hdr_name, hdr_val = line.split(":", 1)
        hdr_lower = hdr_name.strip().lower()
        if hdr_lower in ("host", "x-forwarded-host"):
            hdr_host = _strip_host_port(hdr_val)
            err = _check_metadata_host(
                tool_name,
                hdr_host,
                scope_text=scope_text,
                assessment_policy=assessment_policy,
            )
            if err is not None:
                return err
            if (
                hdr_lower == "host"
                and expected_host
                and hdr_host
                and not _hosts_match(hdr_host, expected_host)
            ):
                return (
                    f"Ошибка безопасности: Host в raw_request не совпадает с URL цели в {tool_name}."
                )
        elif hdr_lower == "forwarded":
            for match in _FORWARDED_HOST_RE.finditer(hdr_val):
                fwd_host = match.group(1) or match.group(2) or ""
                if fwd_host:
                    err = _check_metadata_host(
                        tool_name,
                        _strip_host_port(fwd_host),
                        scope_text=scope_text,
                        assessment_policy=assessment_policy,
                    )
                    if err is not None:
                        return err
    return None


def _iter_assessment_raw_requests(
    args: dict,
    *,
    default_host: str = "",
    owner_host: str = "",
    other_host: str = "",
    setup_host: str = "",
):
    """Yield (raw_request, expected_host) tuples from top-level, accounts, and setup_request."""
    top_raw = args.get("raw_request")
    if isinstance(top_raw, str) and top_raw:
        yield top_raw, default_host
    acct_hosts = {"owner": owner_host or default_host, "other": other_host or default_host}
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if isinstance(acct, dict):
            acct_raw = acct.get("raw_request")
            if isinstance(acct_raw, str) and acct_raw:
                yield acct_raw, acct_hosts[acct_key]
    setup = args.get("setup_request")
    if isinstance(setup, dict):
        setup_raw = setup.get("raw_request")
        if isinstance(setup_raw, str) and setup_raw:
            yield setup_raw, (setup_host or default_host)


def _raw_http_method(raw_http: object) -> str:
    """Extract uppercase HTTP method token from the first line of raw_request, or ''."""
    if not isinstance(raw_http, str) or not raw_http.strip():
        return ""
    lines = raw_http.lstrip("\r\n").splitlines()
    if not lines:
        return ""
    parts = lines[0].strip().split()
    return parts[0].upper() if parts else ""


def _is_mutating_assessment(args: dict) -> bool:
    """Return True if assessment_run performs mutating requests or checks requiring manual confirmation."""
    if not isinstance(args, dict):
        return False
    checks = args.get("checks")
    if isinstance(checks, list) and any(
        isinstance(chk, str) and chk in _MUTATING_ASSESSMENT_CHECKS for chk in checks
    ):
        return True
    req_method = args.get("request_method")
    norm_req_method = req_method.strip().upper() if isinstance(req_method, str) else ""
    if norm_req_method in _MUTATING_HTTP_METHODS:
        return True
    raw_method = _raw_http_method(args.get("raw_request"))
    if raw_method and raw_method not in _READ_ONLY_RAW_METHODS:
        return True
    if isinstance(checks, list) and "graphql_schema" in checks:
        explicit_get = (raw_method == "GET") if raw_method else (norm_req_method == "GET")
        if not explicit_get:
            return True
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if not isinstance(acct, dict):
            continue
        acct_method = acct.get("request_method")
        if isinstance(acct_method, str) and acct_method.strip().upper() in _MUTATING_HTTP_METHODS:
            return True
        acct_raw_method = _raw_http_method(acct.get("raw_request"))
        if acct_raw_method and acct_raw_method not in _READ_ONLY_RAW_METHODS:
            return True
    setup = args.get("setup_request")
    if isinstance(setup, dict) and setup:
        setup_raw_method = _raw_http_method(setup.get("raw_request"))
        if setup_raw_method and setup_raw_method not in _READ_ONLY_RAW_METHODS:
            return True
        setup_method = setup.get("method") or setup.get("request_method")
        if isinstance(setup_method, str) and setup_method.strip().upper() in _MUTATING_HTTP_METHODS:
            return True
        if not setup_method and not setup_raw_method and (
            setup.get("body") or setup.get("json_body")
        ):
            return True
    elif setup is not None and setup != {} and setup != "":
        return True
    return False


def _validate_custom_headers(
    tool_name: str,
    raw_headers: object,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
) -> str | None:
    """Validate optional custom_headers dict against CRLF smuggling and SSRF host overrides."""
    if raw_headers is None:
        return None
    if not isinstance(raw_headers, dict):
        return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k.strip():
            return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in k) or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in v
        ):
            return f"Ошибка безопасности: недопустимые управляющие символы в custom_headers для {tool_name}."
        hdr_lower = k.strip().lower()
        if hdr_lower in ("transfer-encoding", "content-length"):
            return f"Ошибка безопасности: заголовок {k.strip()} запрещён в custom_headers для {tool_name}."
        if hdr_lower in ("host", "x-forwarded-host"):
            hdr_host = _strip_host_port(v)
            err = _check_metadata_host(
                tool_name,
                hdr_host,
                scope_text=scope_text,
                assessment_policy=assessment_policy,
            )
            if err is not None:
                return err
            if (
                hdr_lower == "host"
                and expected_host
                and hdr_host
                and not _hosts_match(hdr_host, expected_host)
            ):
                return (
                    f"Ошибка безопасности: Host в custom_headers не совпадает с URL цели в {tool_name}."
                )
        elif hdr_lower == "forwarded":
            for match in _FORWARDED_HOST_RE.finditer(v):
                fwd_host = match.group(1) or match.group(2) or ""
                if fwd_host:
                    err = _check_metadata_host(
                        tool_name,
                        _strip_host_port(fwd_host),
                        scope_text=scope_text,
                        assessment_policy=assessment_policy,
                    )
                    if err is not None:
                        return err
    return None


def _parse_valid_http_url(
    tool_name: str, raw_url: str
) -> tuple[urllib.parse.SplitResult | None, str | None]:
    cleaned = raw_url.strip()
    if not cleaned:
        return None, f"Ошибка безопасности: пустой URL в {tool_name}."
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None, f"Ошибка безопасности: недопустимый URL в {tool_name}."
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None, f"Ошибка безопасности: некорректный URL в {tool_name}."
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_URL_SCHEMES or scheme not in _ALLOWED_URL_SCHEMES:
        return None, (
            f"Ошибка безопасности: запрещённая схема URL {scheme!r} для инструмента {tool_name} "
            "(разрешены только http:// и https://)."
        )
    if not parsed.hostname or (port is not None and port < 1):
        return None, f"Ошибка безопасности: некорректный URL в {tool_name}."
    if not _safe_url_path(parsed.path):
        return None, f"Ошибка безопасности: недопустимый путь URL в {tool_name}."
    return parsed, None


def _validate_scoped_optional_url(
    tool_name: str,
    raw_val: object,
    label: str,
    *,
    scope_text: str,
    has_targets_section: bool,
) -> tuple[urllib.parse.SplitResult | None, str | None]:
    """Validate an optional HTTP(S) URL field against format and SCOPE.md targets."""
    if raw_val is None or raw_val == "":
        return None, None
    if not isinstance(raw_val, str):
        return None, f"Ошибка безопасности: некорректен {label} в {tool_name}."
    parsed, err = _parse_valid_http_url(tool_name, raw_val)
    if err is not None or parsed is None:
        return None, err
    if has_targets_section and not _assessment_url_in_scope_targets(parsed, scope_text):
        return (
            None,
            f"Ошибка безопасности: {label} отсутствует в разделе «Разрешённые цели» файла SCOPE.md.",
        )
    return parsed, None


def _validate_assessment_target_urls(
    tool_name: str, args: dict, *, scope_text: str
) -> str | None:
    """Validate url, readback_url, other_url, setup_request, custom_headers, raw_request, and SCOPE.md."""
    url_val = args.get("url")
    if not isinstance(url_val, str):
        return f"Ошибка безопасности: отсутствует или некорректен URL в {tool_name}."
    parsed_url, parse_err = _parse_valid_http_url(tool_name, url_val)
    if parse_err is not None or parsed_url is None:
        return parse_err

    has_targets_section = _scope_has_targets_section(scope_text)
    if has_targets_section and not _assessment_url_in_scope_targets(
        parsed_url, scope_text
    ):
        return (
            "Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
        )

    parsed_rb, rb_err = _validate_scoped_optional_url(
        tool_name,
        args.get("readback_url"),
        "readback_url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if rb_err is not None:
        return rb_err

    parsed_other, other_err = _validate_scoped_optional_url(
        tool_name,
        args.get("other_url"),
        "other_url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if other_err is not None:
        return other_err

    parsed_openapi, openapi_err = _validate_scoped_optional_url(
        tool_name,
        args.get("openapi_url"),
        "openapi_url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if openapi_err is not None:
        return openapi_err

    owner_dict = args.get("owner") if isinstance(args.get("owner"), dict) else {}
    other_dict = args.get("other") if isinstance(args.get("other"), dict) else {}
    parsed_owner, owner_err = _validate_scoped_optional_url(
        tool_name,
        owner_dict.get("url"),
        "owner.url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if owner_err is not None:
        return owner_err

    parsed_other_acct, other_acct_err = _validate_scoped_optional_url(
        tool_name,
        other_dict.get("url"),
        "other.url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if other_acct_err is not None:
        return other_acct_err

    setup_dict = (
        args.get("setup_request")
        if isinstance(args.get("setup_request"), dict)
        else {}
    )
    parsed_setup, setup_err = _validate_scoped_optional_url(
        tool_name,
        setup_dict.get("url"),
        "setup_request.url",
        scope_text=scope_text,
        has_targets_section=has_targets_section,
    )
    if setup_err is not None:
        return setup_err

    all_parsed = (
        parsed_url,
        parsed_rb,
        parsed_other,
        parsed_openapi,
        parsed_owner,
        parsed_other_acct,
        parsed_setup,
    )
    # Only grant explicit target loopback/private literal exemptions when SCOPE.md
    # has an explicit ## Разрешённые цели / ## Allowed targets grant covering them.
    scoped_targets = (
        tuple(p for p in all_parsed if p is not None)
        if has_targets_section
        else ()
    )
    ip_validator, optin_hosts = _build_assessment_ip_validator(
        scope_text, *scoped_targets
    )
    explicit_localhost = any(
        (p.hostname or "").lower().rstrip(".") == "localhost" for p in scoped_targets
    )
    policy = (ip_validator, optin_hosts, explicit_localhost)

    for parsed_target in all_parsed:
        if parsed_target is None:
            continue
        err = _check_metadata_host(
            tool_name,
            parsed_target.hostname or "",
            scope_text=scope_text,
            assessment_policy=policy,
        )
        if err is not None:
            return err

    expected_host = (parsed_url.hostname or "").lower().rstrip(".")
    owner_host = ((parsed_owner or parsed_url).hostname or "").lower().rstrip(".")
    other_host = (
        ((parsed_other_acct or parsed_other or parsed_url).hostname or "")
        .lower()
        .rstrip(".")
    )
    setup_host = ((parsed_setup or parsed_url).hostname or "").lower().rstrip(".")

    for raw_http, exp_host in _iter_assessment_raw_requests(
        args,
        default_host=expected_host,
        owner_host=owner_host,
        other_host=other_host,
        setup_host=setup_host,
    ):
        err = _validate_raw_http_request(
            tool_name,
            raw_http,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=exp_host,
        )
        if err is not None:
            return err

    for hdr_obj, hdr_host in (
        (args.get("custom_headers"), expected_host),
        (owner_dict.get("custom_headers"), owner_host),
        (other_dict.get("custom_headers"), other_host),
        (setup_dict.get("custom_headers"), setup_host),
        (setup_dict.get("headers"), setup_host),
    ):
        err = _validate_custom_headers(
            tool_name,
            hdr_obj,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=hdr_host,
        )
        if err is not None:
            return err
    return None


def _validate_tool_target_url(
    tool_name: str, args: dict, *, scope_text: str = ""
) -> str | None:
    """Reject dangerous schemes, SSRF/private hosts, and disallowed targets before approval."""
    if tool_name not in _URL_GUARDED_TOOLS or not isinstance(args, dict):
        return None

    if tool_name == "assessment_run":
        return _validate_assessment_target_urls(
            tool_name, args, scope_text=scope_text
        )

    allow_blank = tool_name == "browser_navigate"
    for key in ("url", "uri", "target", "endpoint"):
        if key not in args:
            continue
        val = args.get(key)
        if val is None or isinstance(val, str):
            err = _check_single_url_value(
                tool_name,
                val or "",
                scope_text=scope_text,
                allow_about_blank=allow_blank,
            )
            if err is not None:
                return err

    if tool_name == "caido_send_request":
        for hkey in ("host", "hostname", "address"):
            hval = args.get(hkey)
            if isinstance(hval, str):
                if not hval.strip():
                    return f"Ошибка безопасности: пустой {hkey} в {tool_name}."
                if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in hval.strip()):
                    return f"Ошибка безопасности: недопустимый {hkey} в {tool_name}."
                err = _check_metadata_host(
                    tool_name, _strip_host_port(hval), scope_text=scope_text
                )
                if err is not None:
                    return err
        for rkey in ("raw", "raw_request", "rawRequest"):
            raw_http = args.get(rkey)
            if isinstance(raw_http, str) and raw_http:
                err = _validate_raw_http_request(
                    tool_name, raw_http, scope_text=scope_text
                )
                if err is not None:
                    return err
    return None


def _read_caido_tokens() -> tuple[str, ...]:
    """Best-effort bounded, cached read of Caido accessToken and refreshToken for redaction."""
    candidates: list[Path] = []
    mod_home = get_client_override("home", None)
    if mod_home:
        candidates.append(Path(str(mod_home)))
    env_home = (os.getenv("CAIDO_AUTH_HOME") or "").strip()
    if env_home:
        candidates.append(Path(env_home))
    candidates.append(Path("/state/auth"))
    candidates.append(Path(default_auth_home()))

    seen: set[Path] = set()
    for base in candidates:
        if base in seen:
            continue
        seen.add(base)
        token_path = base / ".caido-mcp" / "token.json"
        try:
            st = token_path.stat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > _CAIDO_TOKEN_MAX_BYTES:
            continue

        with _CAIDO_TOKEN_CACHE_LOCK:
            cached = _CAIDO_TOKEN_CACHE.get(token_path)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                if cached[2]:
                    return cached[2]
                continue

        try:
            with token_path.open("rb") as fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > _CAIDO_TOKEN_MAX_BYTES:
                    continue
                raw_bytes = fh.read(_CAIDO_TOKEN_MAX_BYTES + 1)
            if len(raw_bytes) > _CAIDO_TOKEN_MAX_BYTES:
                continue
            obj = json.loads(raw_bytes.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue

        tokens: list[str] = []
        if isinstance(obj, dict):
            for field in ("accessToken", "refreshToken"):
                tok = obj.get(field)
                if isinstance(tok, str) and tok.strip():
                    tokens.append(tok.strip())
        tok_tuple = tuple(dict.fromkeys(tokens))
        with _CAIDO_TOKEN_CACHE_LOCK:
            _CAIDO_TOKEN_CACHE[token_path] = (fst.st_mtime_ns, fst.st_size, tok_tuple)
        if tok_tuple:
            return tok_tuple
    return ()


def _read_caido_access_token() -> str:
    """Best-effort read of Caido accessToken from known auth directories for redaction."""
    tokens = _read_caido_tokens()
    return tokens[0] if tokens else ""


def _collect_auth_value_secrets(out: list[str], value: object) -> None:
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if not cleaned:
        return
    out.append(cleaned)
    parts = cleaned.split(None, 1)
    if len(parts) == 2 and parts[1].strip():
        out.append(parts[1].strip())


def _collect_cookie_value_secrets(out: list[str], value: object) -> None:
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if not cleaned:
        return
    out.append(cleaned)
    for segment in cleaned.split(";"):
        part = segment.strip()
        if not part:
            continue
        out.append(part)
        if "=" in part:
            _, cval = part.split("=", 1)
            cval_clean = cval.strip()
            if cval_clean:
                out.append(cval_clean)


def _collect_raw_request_secrets(out: list[str], raw_http: object) -> None:
    if not isinstance(raw_http, str) or not raw_http:
        return
    lines = raw_http.lstrip("\r\n").splitlines()
    for line in lines[1:]:
        if line == "":
            break
        if ":" not in line:
            continue
        hdr_name, hdr_val = line.split(":", 1)
        hdr_lower = hdr_name.strip().lower()
        if hdr_lower not in _ASSESSMENT_RAW_SECRET_HEADERS:
            continue
        if hdr_lower == "cookie":
            _collect_cookie_value_secrets(out, hdr_val)
        else:
            _collect_auth_value_secrets(out, hdr_val)


def _collect_custom_header_secrets(out: list[str], hdrs: object) -> None:
    if not isinstance(hdrs, dict):
        return
    for key, val in hdrs.items():
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        kl = key.strip().lower()
        if kl == "cookie":
            _collect_cookie_value_secrets(out, val)
        elif kl in _ASSESSMENT_RAW_SECRET_HEADERS or any(
            w in _SECRET_HEADER_WORDS for w in _CUSTOM_HEADER_WORD_RE.findall(kl)
        ):
            _collect_auth_value_secrets(out, val)


def _collect_url_password_secrets(out: list[str], url_val: object) -> None:
    if isinstance(url_val, str) and url_val.strip():
        try:
            parsed = urllib.parse.urlsplit(url_val.strip())
        except ValueError:
            parsed = None
        if parsed is not None and parsed.password:
            out.append(parsed.password)
            unq = urllib.parse.unquote(parsed.password)
            if unq:
                out.append(unq)


def _extract_assessment_secrets(raw_args) -> tuple[str, ...]:
    """Extract target credentials from assessment_run args so echoed tokens are masked."""
    args = raw_args
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return ()
        try:
            args = json.loads(stripped)
        except ValueError:
            return ()
    if not isinstance(args, dict):
        return ()
    found: list[str] = []
    _collect_auth_value_secrets(found, args.get("authorization"))
    _collect_cookie_value_secrets(found, args.get("cookie"))
    _collect_raw_request_secrets(found, args.get("raw_request"))
    _collect_custom_header_secrets(found, args.get("custom_headers"))
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if not isinstance(acct, dict):
            continue
        for key, val in acct.items():
            if key == "authorization":
                _collect_auth_value_secrets(found, val)
            elif key == "cookie":
                _collect_cookie_value_secrets(found, val)
            elif key == "raw_request":
                _collect_raw_request_secrets(found, val)
            elif key == "custom_headers":
                _collect_custom_header_secrets(found, val)
            elif key == "url":
                _collect_url_password_secrets(found, val)
            elif key not in _ASSESSMENT_NON_SECRET_ACCOUNT_KEYS and isinstance(val, str):
                cleaned = val.strip()
                if cleaned:
                    found.append(cleaned)
    setup = args.get("setup_request")
    if isinstance(setup, dict):
        _collect_auth_value_secrets(found, setup.get("authorization"))
        _collect_cookie_value_secrets(found, setup.get("cookie"))
        _collect_raw_request_secrets(found, setup.get("raw_request"))
        _collect_custom_header_secrets(found, setup.get("custom_headers"))
        _collect_custom_header_secrets(found, setup.get("headers"))
        _collect_url_password_secrets(found, setup.get("url"))
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        _collect_url_password_secrets(found, args.get(url_key))
    return tuple(dict.fromkeys(found))


def _build_redaction_secrets(extra_secrets=()) -> tuple[str, ...]:
    items: list[str] = []
    for item in extra_secrets or ():
        if isinstance(item, str) and item.strip():
            items.append(item.strip())
    items.extend(_read_caido_tokens())
    return tuple(dict.fromkeys(items))


def _redact_arg_value(val, secrets: tuple[str, ...]):
    """Recursively redact secrets and URL credentials in tool argument payloads for logs/RPC."""
    if isinstance(val, str):
        return redact_secret(val, extra_secrets=secrets)
    if isinstance(val, dict):
        out: dict = {}
        for k, v in val.items():
            if k == "_raw":
                raw_val = redact_secret(str(v or ""), extra_secrets=secrets)
                out[k] = _sanitize_text(raw_val)[:200]
            else:
                out[k] = _redact_arg_value(v, secrets)
        return out
    if isinstance(val, list):
        return [_redact_arg_value(item, secrets) for item in val]
    if isinstance(val, tuple):
        return [_redact_arg_value(item, secrets) for item in val]
    return val


def _sanitize_raw_dict(data: dict, secrets: tuple[str, ...]) -> dict:
    return _redact_arg_value(data, secrets)


def _tool_start_args(
    raw_args,
    *,
    redact_secrets=(),
    precomputed_secrets: tuple[str, ...] | None = None,
) -> dict:
    """Return a JSON-safe, secret-redacted dict representation of raw_args for tool_start events."""
    secrets = (
        precomputed_secrets
        if precomputed_secrets is not None
        else _build_redaction_secrets(redact_secrets)
    )
    if isinstance(raw_args, dict):
        return _sanitize_raw_dict(raw_args, secrets)
    if raw_args is None:
        return {}
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped:
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return _sanitize_raw_dict(parsed, secrets)
            except ValueError:
                pass
    safe_raw = redact_secret(str(raw_args), extra_secrets=secrets)
    return {"_raw": _sanitize_text(safe_raw)[:200]}


def _emit_tool_start(
    call_id: str,
    name: str,
    arguments: dict,
    *,
    auto_approved: bool,
) -> None:
    _rpc_emit(
        {
            "event": "tool_start",
            "id": call_id,
            "name": name,
            "arguments": arguments,
            "auto_approved": auto_approved,
        }
    )


async def _invoke_wait_for_approval(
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
) -> bool | None:
    """Invoke _wait_for_approval forwarding allow_bypass only when supported by wait_fn."""
    if allow_bypass:
        return await wait_fn(
            reader,
            history_bytes,
            call_id,
            name,
            safe_args,
            bypass_state=bypass_state,
            history_limit=history_limit,
        )
    supports_allow_bypass = False
    try:
        sig = inspect.signature(wait_fn)
        supports_allow_bypass = (
            "allow_bypass" in sig.parameters
            or any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
            )
        )
    except (TypeError, ValueError):
        supports_allow_bypass = False
    if supports_allow_bypass:
        return await wait_fn(
            reader,
            history_bytes,
            call_id,
            name,
            safe_args,
            bypass_state=bypass_state,
            history_limit=history_limit,
            allow_bypass=False,
        )
    return await wait_fn(
        reader,
        history_bytes,
        call_id,
        name,
        safe_args,
        bypass_state={"enabled": False},
        history_limit=history_limit,
    )


async def _handle_tool_call(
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
    assessment_secrets = _extract_assessment_secrets(raw_args) if n == "assessment_run" else ()
    if (
        isinstance(redact_secrets, set)
        and assessment_secrets
        and len(redact_secrets) < 256
    ):
        redact_secrets.update(assessment_secrets)
    secrets = _build_redaction_secrets((*tuple(redact_secrets or ()), *assessment_secrets))
    if not is_rpc:
        shown_fn = (
            {**fn, "arguments": public_assessment_args(raw_args)}
            if n == "assessment_run"
            else _redact_arg_value(fn, secrets)
        )
        _show_output(json.dumps(shown_fn, ensure_ascii=False))

    approved = False
    auto_approved = False
    is_error = False

    if n not in registry:
        if is_rpc:
            _emit_tool_start(
                call_id,
                n,
                (
                    public_assessment_args(raw_args)
                    if n == "assessment_run"
                    else _tool_start_args(raw_args, precomputed_secrets=secrets)
                ),
                auto_approved=False,
            )
        out = redact_secret(
            f"Ошибка: неизвестный инструмент {n!r}", extra_secrets=secrets
        )
        is_error = True
    else:
        args, args_error = _validate_tool_args(n, raw_args)
        if args_error is None and n == "assessment_run" and "delay_ms" in args:
            delay_val = args.get("delay_ms")
            if delay_val is not None and (
                not isinstance(delay_val, int) or isinstance(delay_val, bool)
            ):
                args_error = "Ошибка: некорректные аргументы assessment_run"
        if args_error is not None:
            if is_rpc:
                _emit_tool_start(
                    call_id,
                    n,
                    (
                        public_assessment_args(raw_args)
                        if n == "assessment_run"
                        else _tool_start_args(raw_args, precomputed_secrets=secrets)
                    ),
                    auto_approved=False,
                )
            out = (
                "Ошибка: некорректные аргументы assessment_run"
                if n == "assessment_run"
                else redact_secret(args_error, extra_secrets=secrets)
            )
            is_error = True
        else:
            safe_args = (
                public_assessment_args(args)
                if n == "assessment_run"
                else _redact_arg_value(args, secrets)
            )
            active_scope = (
                _get_read_scope_fn()() if scope_text is None else scope_text
            )
            url_error = _validate_tool_target_url(n, args, scope_text=active_scope)
            if url_error is not None:
                if is_rpc:
                    _emit_tool_start(call_id, n, safe_args, auto_approved=False)
                out = redact_secret(url_error, extra_secrets=secrets)
                is_error = True
            elif (
                n == "assessment_run"
                and turn_state is not None
                and int(turn_state.get("assessment_runs") or 0)
                >= MAX_ASSESSMENT_RUNS_PER_TURN
            ):
                if is_rpc:
                    _emit_tool_start(call_id, n, safe_args, auto_approved=False)
                out = (
                    f"Ошибка безопасности: превышен лимит вызовов {n} за один ход "
                    f"(максимум {MAX_ASSESSMENT_RUNS_PER_TURN})."
                )
                is_error = True
            else:
                is_auto_allowed_tool = n == "assessment_catalog"
                requires_manual_confirmation = (
                    n == "assessment_run" and _is_mutating_assessment(args)
                )
                allow_bypass = not requires_manual_confirmation
                # Re-check bypass_state immediately before executing every tool call.
                if is_auto_allowed_tool:
                    allow = True
                    auto_approved = True
                    if is_rpc:
                        _emit_tool_start(call_id, n, safe_args, auto_approved=True)
                elif allow_bypass and bypass_state.get("enabled"):
                    allow = True
                    auto_approved = True
                    if is_rpc:
                        _emit_tool_start(call_id, n, safe_args, auto_approved=True)
                    else:
                        _show_output("[Bypass] Авто-разрешение: " + n)
                elif is_rpc:
                    wait_fn = _resolve_wait_for_approval()
                    allow = await _invoke_wait_for_approval(
                        wait_fn,
                        reader,
                        history_bytes,
                        call_id,
                        n,
                        safe_args,
                        bypass_state=bypass_state,
                        history_limit=history_limit,
                        allow_bypass=allow_bypass,
                    )
                    if allow is None:
                        return None, True
                    auto_approved = (
                        bool(bypass_state.get("enabled")) if allow_bypass else False
                    )
                    _emit_tool_start(
                        call_id,
                        n,
                        safe_args,
                        auto_approved=auto_approved,
                    )
                else:
                    if requires_manual_confirmation and bypass_state.get("enabled"):
                        _show_output(
                            "[Подтверждение] Изменяющая проверка требует ручного подтверждения: "
                            + n
                        )
                    try:
                        reply = await asyncio.to_thread(input, "Разрешить? [y/N] ")
                        allow = reply.strip().lower() == "y"
                    except (EOFError, KeyboardInterrupt):
                        return None, True

                if allow:
                    approved = True
                    if n == "assessment_run" and turn_state is not None:
                        turn_state["assessment_runs"] = (
                            int(turn_state.get("assessment_runs") or 0) + 1
                        )
                    if is_rpc:
                        _rpc_emit({"event": "status", "state": "running_tool"})
                    disp_token = None
                    if (
                        hasattr(reader, "register_assessment")
                        and get_assessment_dispatcher() is None
                    ):
                        disp_token = set_assessment_dispatcher(reader)
                    try:
                        out, is_error = await _invoke_call_fn(call_fn, n, args)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        out = str(exc) or type(exc).__name__
                        is_error = True
                    finally:
                        if disp_token is not None:
                            reset_assessment_dispatcher(disp_token)
                else:
                    out = "Отказано"
                out = redact_secret(out, extra_secrets=secrets)

    if is_rpc:
        _rpc_emit(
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
    "_build_redaction_secrets",
    "_canonical_host_candidates",
    "_extract_allowed_scope_text",
    "_extract_assessment_secrets",
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_invoke_call_fn",
    "_is_mutating_assessment",
    "_read_caido_access_token",
    "_read_caido_tokens",
    "_redact_arg_value",
    "_resolve_host_ips",
    "_scope_allows_host",
    "_tool_start_args",
    "_validate_tool_args",
    "_validate_tool_target_url",
]
