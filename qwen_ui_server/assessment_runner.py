"""Bounded, opt-in HTTP checks for explicitly scoped assessment URLs."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlsplit, urlunsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request

from qwen_common import _SENSITIVE_QUERY_KEYS, is_loopback_host, redact_secret, redact_url_credentials

from .http_client import (
    NoRedirectHandler,
    RequestCancelledError,
    SAFE_REPLAY_HEADERS,
    SENSITIVE_CUSTOM_HEADERS,
    SSRFBlockedError,
    build_safe_opener,
    classify_ip_address,
    format_network_error,
    is_sensitive_header_name,
    parse_ip_literal,
    scoped_cancel_event,
    unwrap_ip_address,
    validate_custom_headers,
    validate_header_value,
)


SCENARIOS = ("headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace")
PARAMETER_SCENARIO_ORDER = ("reflection", "redirect", "sql_error", "header_injection", "template")
PARAMETER_SCENARIOS = set(PARAMETER_SCENARIO_ORDER)
GET_ONLY_SCENARIOS = ("headers", "cors", "trace")
SUPPORTED_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
MUTATING_METHOD_SET = frozenset(MUTATING_METHODS)
PARAMETER_LOCATIONS = ("query", "json", "form")
ACCESS_KINDS = ("object", "function")
MAX_HTTP_REQUESTS = 8
MAX_ACCESS_REQUESTS = 7
MAX_API_REQUESTS = 16
MAX_OPENAPI_BYTES = 512 * 1024
MAX_CUSTOM_HEADERS = 16
MAX_RESPONSE_BYTES = 128 * 1024
MAX_URL_LENGTH = 2048
MAX_REQUEST_BYTES = 16 * 1024
DEFAULT_REQUEST_DEADLINE_SECONDS = 10.0
DEFAULT_ASSESSMENT_DEADLINE_SECONDS = 30.0
_MAX_DETAIL_CHARS = 240
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
_EXTRACT_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,31})\}\}")
_ANY_PLACEHOLDER_RE = re.compile(r"\{\{([^{}]+)\}\}")


class AssessmentInputError(ValueError):
    pass


class ResponseTooLarge(ValueError):
    pass


class AssessmentCancelled(RuntimeError):
    pass


class AssessmentTimedOut(TimeoutError):
    pass


_NoRedirect = NoRedirectHandler
_CURRENT_IP_VALIDATOR: contextvars.ContextVar = contextvars.ContextVar(
    "qwen_assessment_ip_validator", default=None
)
_SETUP_SECRETS_COLLECTOR: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "qwen_assessment_setup_secrets", default=None
)
_SETUP_SECRET_NAME_RE = re.compile(
    r"(?:token|auth|secret|pass(?:word|wd)?|api[_-]?key|jwt|session|cookie|csrf|xsrf|bearer|cred)",
    re.IGNORECASE,
)


@contextmanager
def _collect_setup_secrets():
    bucket: list[str] = []
    token = _SETUP_SECRETS_COLLECTOR.set(bucket)
    try:
        yield bucket
    finally:
        _SETUP_SECRETS_COLLECTOR.reset(token)


def _is_trackable_setup_secret(val: str) -> bool:
    s = str(val or "").strip()
    if len(s) < 6:
        return False
    low = s.lower()
    if low in ("true", "false", "null", "none", "undefined"):
        return False
    if s.isalpha() and len(s) < 10:
        return False
    return True


def _record_setup_secrets(
    data: dict,
    extract_map: dict[str, str],
    text_vars: dict[str, str],
) -> tuple[str, ...]:
    if not text_vars:
        return ()
    secret_vars: set[str] = set()
    for var_name, val in text_vars.items():
        dot_path = str(extract_map.get(var_name) or "")
        if _SETUP_SECRET_NAME_RE.search(var_name) or _SETUP_SECRET_NAME_RE.search(dot_path):
            secret_vars.add(var_name)
    for hdr_key in ("authorization", "cookie"):
        raw_hdr = data.get(hdr_key)
        if isinstance(raw_hdr, str) and "{{" in raw_hdr:
            for m in _PLACEHOLDER_RE.finditer(raw_hdr):
                secret_vars.add(m.group(1))
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        raw_u = data.get(url_key)
        if isinstance(raw_u, str) and "{{" in raw_u and "?" in raw_u:
            try:
                q = urlsplit(raw_u).query
            except ValueError:
                q = ""
            for qk, qv in parse_qsl(q, keep_blank_values=True):
                if qk.strip().lower() in _SENSITIVE_QUERY_KEYS and "{{" in qv:
                    for m in _PLACEHOLDER_RE.finditer(qv):
                        secret_vars.add(m.group(1))

    collected: list[str] = []
    for var_name in secret_vars:
        val = text_vars.get(var_name)
        if isinstance(val, str) and _is_trackable_setup_secret(val):
            s = val.strip()
            if s not in collected:
                collected.append(s)
            parts = s.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token"):
                bare = parts[1].strip()
                if _is_trackable_setup_secret(bare) and bare not in collected:
                    collected.append(bare)

    collector = _SETUP_SECRETS_COLLECTOR.get()
    if collector is not None:
        for item in collected:
            if item not in collector:
                collector.append(item)
    return tuple(collected)
_VOLATILE_JSON_KEYS = frozenset(
    {
        "timestamp",
        "ts",
        "time",
        "date",
        "datetime",
        "server_time",
        "request_id",
        "requestid",
        "req_id",
        "trace_id",
        "traceid",
        "span_id",
        "spanid",
        "correlation_id",
        "correlationid",
        "nonce",
        "csrf_token",
        "csrftoken",
        "etag",
        "duration_ms",
        "latency_ms",
        "elapsed_ms",
    }
)
RULE_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "active.csp": ("API8:2023", "CWE-693"),
    "active.frame": ("API8:2023", "CWE-1021"),
    "active.nosniff": ("API8:2023", "CWE-693"),
    "active.cors": ("API8:2023", "CWE-942"),
    "active.reflection": ("API8:2023", "CWE-79"),
    "active.redirect": ("API8:2023", "CWE-601"),
    "active.sql-error": ("API8:2023", "CWE-89"),
    "active.header-injection": ("API8:2023", "CWE-113"),
    "active.template": ("API8:2023", "CWE-1336"),
    "active.trace": ("API8:2023", "CWE-693"),
    "active.access-comparison": ("API1:2023", "CWE-639"),
    "active.function-access": ("API5:2023", "CWE-285"),
    "api.sensitive-fields": ("API3:2023", "CWE-200"),
    "api.debug-error": ("API8:2023", "CWE-209"),
    "api.graphql-introspection": ("API8:2023", "CWE-200"),
    "api.graphql-suggestions": ("API8:2023", "CWE-209"),
    "api.graphql-batching": ("API4:2023", "CWE-770"),
    "api.jwt-none": ("API2:2023", "CWE-287"),
    "api.nosql-operator": ("API8:2023", "CWE-943"),
    "api.mass-assignment": ("API3:2023", "CWE-915"),
    "api.rate-limit-missing": ("API4:2023", "CWE-770"),
    "api.ssrf-surface": ("API7:2023", "CWE-918"),
    "api.openapi-exposed": ("API9:2023", "CWE-200"),
    "api.openapi-drift": ("API9:2023", "CWE-1059"),
    "api.undocumented-fields": ("API3:2023", "CWE-200"),
}
SCENARIO_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "headers": ("API8:2023", "CWE-693"),
    "cors": ("API8:2023", "CWE-942"),
    "reflection": ("API8:2023", "CWE-79"),
    "redirect": ("API8:2023", "CWE-601"),
    "sql_error": ("API8:2023", "CWE-89"),
    "header_injection": ("API8:2023", "CWE-113"),
    "template": ("API8:2023", "CWE-1336"),
    "trace": ("API8:2023", "CWE-693"),
}


@contextmanager
def _opener(ip_validator=None):
    # urllib adds HTTP(S) handlers automatically while build_safe_opener disables
    # environment proxy variables, blocks HTTP redirects, and pins validated IPs.
    validator = ip_validator if ip_validator is not None else _CURRENT_IP_VALIDATOR.get()
    yield build_safe_opener(
        raise_on_redirect=False,
        ip_validator=validator,
        enforce_ssrf=True,
    )


def _url(raw: str):
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > MAX_URL_LENGTH
        or raw != raw.strip()
    ):
        raise AssessmentInputError("Укажите HTTP(S) URL длиной до 2048 символов.")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise AssessmentInputError("Некорректный URL цели.") from exc
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or any(ord(char) < 33 for char in raw)
        or (port is not None and port < 1)
    ):
        raise AssessmentInputError("Допустим только HTTP(S) URL без учётных данных и фрагмента.")
    return parsed


def _private_header(value, name: str) -> str:
    try:
        return validate_header_value(value, name)
    except ValueError as exc:
        raise AssessmentInputError(str(exc)) from exc


def _origin(parsed) -> tuple[str, str, int]:
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, (parsed.hostname or "").lower().rstrip("."), port


def _safe_path(path: str) -> bool:
    # Reject null bytes and traversal (including matrix `;` path parameters) after repeated URL decoding;
    # downstream proxies and frameworks may normalize or decode paths again before routing.
    decoded = path
    for _ in range(4):
        if "\x00" in decoded or "\\" in decoded or any(
            part.split(";", 1)[0] in (".", "..") for part in decoded.split("/")
        ):
            return False
        next_path = unquote(decoded)
        if next_path == decoded:
            return True
        decoded = next_path
    return (
        "%" not in decoded
        and "\x00" not in decoded
        and "\\" not in decoded
        and not any(part.split(";", 1)[0] in (".", "..") for part in decoded.split("/"))
    )


def _query_matches_scope(target_query: str, entry_query: str) -> bool:
    if not entry_query:
        return True
    entry_pairs = parse_qsl(entry_query, keep_blank_values=True)
    target_pairs = parse_qsl(target_query, keep_blank_values=True)
    remaining = list(target_pairs)
    for pair in entry_pairs:
        try:
            remaining.remove(pair)
        except ValueError:
            return False
    return True


def _in_scope(target, scope_text: str) -> bool:
    # Only explicit bullet entries are grants. Prose and examples in other sections
    # do not silently authorize network traffic.
    if not _safe_path(target.path):
        return False
    allowed = False
    in_targets = False
    for line in scope_text.splitlines():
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
            entry = _url(candidate)
        except AssessmentInputError:
            continue
        base = entry.path or "/"
        path = target.path or "/"
        if not _safe_path(base):
            continue
        if (
            _origin(target) == _origin(entry)
            and (path == base or base == "/" or path.startswith(base.rstrip("/") + "/"))
            and _query_matches_scope(target.query, entry.query)
        ):
            allowed = True
    return allowed


def _mutation_allowed(parsed, scope_text: str) -> bool:
    """State-changing probes require an exact path grant in SCOPE.md."""
    target_path = parsed.path or "/"
    if not _safe_path(target_path):
        return False
    in_section = False
    for line in scope_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            in_section = " ".join(stripped.lower().split()) in (
                "## разрешённые изменения",
                "## allowed mutations",
            )
            continue
        if not in_section or not stripped.startswith("- "):
            continue
        try:
            entry = _url(stripped[2:].strip())
        except AssessmentInputError:
            continue
        entry_path = entry.path or "/"
        if not _safe_path(entry_path):
            continue
        if (
            _origin(entry) == _origin(parsed)
            and entry_path == target_path
            and _query_matches_scope(parsed.query, entry.query)
        ):
            return True
    return False


def _parse_private_ip_opt_ins(
    scope_text: str,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Parse explicit host/IP/CIDR entries from ## Разрешённые локальные адреса / ## allow private ips."""
    allowed_hosts: set[str] = set()
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    in_section = False
    for line in scope_text.splitlines():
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
                entry = _url(item)
            except AssessmentInputError:
                continue
            host = (entry.hostname or "").lower().rstrip(".")
            if host:
                lit = parse_ip_literal(host)
                if lit is not None and lit[1]:
                    ip_obj = unwrap_ip_address(lit[0])
                    allowed_nets.append(ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}"))
                else:
                    allowed_hosts.add(host)
            continue
        cleaned = item[1:-1] if item.startswith("[") and item.endswith("]") else item
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            host = cleaned.lower().rstrip(".")
            if host and re.fullmatch(r"[a-z0-9._-]+", host) and any(ch.isalpha() for ch in host):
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


def _build_scope_ip_validator(scope_text: str, *targets):
    """Build a host/IP validator honoring SCOPE.md explicit target literals and opt-ins."""
    optin_hosts, optin_nets = _parse_private_ip_opt_ins(scope_text)
    explicit_localhost = False
    explicit_target_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for target in targets:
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
            cat, _ = classify_ip_address(str(ip_obj))
            if cat in ("loopback", "private"):
                explicit_target_ips.add(ip_obj)

    def _validate(host: str, ip_str: str) -> None:
        category, ip_obj = classify_ip_address(ip_str)
        if category == "public":
            return
        if category in ("link_local", "multicast", "unspecified", "reserved"):
            raise SSRFBlockedError(
                f"Запрос к запрещённому адресу ({category}) заблокирован политикой SSRF."
            )
        norm_host = str(host or "").strip().lower().rstrip(".")
        if category == "loopback" and norm_host == "localhost" and explicit_localhost:
            return
        lit = parse_ip_literal(norm_host)
        if (
            lit is not None
            and lit[1]
            and unwrap_ip_address(lit[0]) == ip_obj
            and ip_obj in explicit_target_ips
        ):
            return
        if norm_host in optin_hosts or any(ip_obj in net for net in optin_nets):
            return
        raise SSRFBlockedError(
            f"Запрос к локальному/приватному адресу ({category}) для {norm_host} не разрешён в SCOPE.md."
        )

    return _validate


def _validate_target_ip_literal(parsed, scope_text: str, validator=None) -> None:
    """Reject disallowed IP literals (including obfuscated forms) before any network call."""
    host = (parsed.hostname or "").lower().rstrip(".")
    lit = parse_ip_literal(host)
    if lit is None:
        return
    ip_obj = unwrap_ip_address(lit[0])
    check = validator or _build_scope_ip_validator(scope_text, parsed)
    try:
        check(host, str(ip_obj))
    except SSRFBlockedError as exc:
        raise AssessmentInputError(str(exc)) from exc


@contextmanager
def _scoped_ip_policy(scope_text: str, *targets):
    active = [_build_scope_ip_validator(scope_text, *targets)]

    def _validator(host: str, ip_str: str) -> None:
        return active[0](host, ip_str)

    def _update(*new_targets) -> None:
        active[0] = _build_scope_ip_validator(scope_text, *new_targets)

    _validator.update = _update  # type: ignore[attr-defined]
    token = _CURRENT_IP_VALIDATOR.set(_validator)
    try:
        yield _validator
    finally:
        _CURRENT_IP_VALIDATOR.reset(token)


def _mutate_query(url: str, parameter: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [
        (key, val)
        for key, val in parse_qsl(parts.query, keep_blank_values=True)
        if key != parameter
    ]
    pairs.append((parameter, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def _normalize_host_header(raw_host: str, scheme: str) -> tuple[str, int] | None:
    cleaned = str(raw_host or "").strip()
    if not cleaned:
        return None
    try:
        hp = urlsplit(f"//{cleaned}")
        port = hp.port
    except ValueError:
        return None
    if (
        not hp.hostname
        or hp.username is not None
        or hp.password is not None
        or hp.path
        or hp.query
        or hp.fragment
    ):
        return None
    if port is not None and port < 1:
        return None
    eff_port = port or (443 if scheme == "https" else 80)
    return hp.hostname.lower().rstrip("."), eff_port


def _request_template(
    data: dict,
    parsed,
    *,
    defer_body_json: bool = False,
) -> tuple[str, str, str, str, str, str, dict]:
    """Validate a copied request or a typed GET/POST/PUT/PATCH/DELETE request template."""
    raw_method = data.get("request_method", "GET")
    if raw_method is None or raw_method == "":
        method = "GET"
    elif isinstance(raw_method, str):
        method = raw_method.strip().upper()
    else:
        raise AssessmentInputError("Некорректный HTTP-метод запроса.")
    raw_location = data.get("parameter_location")
    body = data.get("body", "")
    content_type = data.get("content_type", "")
    authorization = data.get("authorization", "")
    cookie = data.get("cookie", "")
    replay_headers: dict[str, str] = {}
    raw = data.get("raw_request", "")
    if raw:
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_REQUEST_BYTES or "\x00" in raw:
            raise AssessmentInputError("Скопированный запрос должен быть текстом до 16 КиБ.")
        idx_crlf = raw.find("\r\n\r\n")
        idx_lf = raw.find("\n\n")
        if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
            head, separator, body = raw.partition("\r\n\r\n")
        else:
            head, separator, body = raw.partition("\n\n")
        if not separator:
            raise AssessmentInputError("В скопированном запросе нужна пустая строка перед телом.")
        lines = head.replace("\r\n", "\n").split("\n")
        first = re.fullmatch(r"(GET|POST|PUT|PATCH|DELETE) (\S+) HTTP/1\.[01]", lines[0])
        if not first:
            raise AssessmentInputError("Поддерживаются только GET, POST, PUT, PATCH и DELETE в формате HTTP/1.x.")
        method, target = first.groups()
        expected = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
        if target != expected:
            raise AssessmentInputError("Путь и query скопированного запроса должны совпадать с URL цели.")
        fields = {}
        for line in lines[1:]:
            header = re.fullmatch(r"([A-Za-z0-9-]+):[ \t]*(.*)", line)
            if not header:
                raise AssessmentInputError("Некорректный заголовок скопированного запроса.")
            key, value = header.groups()
            key = key.lower()
            if key in fields or any(ord(char) < 32 for char in value):
                raise AssessmentInputError("Повторяющийся или некорректный HTTP-заголовок.")
            fields[key] = value
        target_scheme, target_host, target_port = _origin(parsed)
        if _normalize_host_header(fields.get("host", ""), target_scheme) != (target_host, target_port):
            raise AssessmentInputError("Host скопированного запроса должен совпадать с URL цели.")
        if "transfer-encoding" in fields:
            raise AssessmentInputError("Transfer-Encoding не поддерживается.")
        if "content-length" in fields:
            try:
                length = int(fields["content-length"])
            except ValueError as exc:
                raise AssessmentInputError("Некорректный Content-Length.") from exc
            if length != len(body.encode("utf-8")):
                raise AssessmentInputError("Content-Length не совпадает с телом запроса.")
        content_type = fields.get("content-type", "")
        authorization = fields.get("authorization", authorization)
        cookie = fields.get("cookie", cookie)
        for key in SAFE_REPLAY_HEADERS:
            if key in fields:
                replay_headers[key] = _private_header(fields[key], key)
        if method == "GET":
            location = "query"
        elif not body and not content_type:
            location = "query"
        elif content_type.split(";")[0].strip().lower() == "application/json":
            location = "json"
        else:
            location = "form"
    else:
        if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_REQUEST_BYTES:
            raise AssessmentInputError("Тело запроса должно быть текстом до 16 КиБ.")
        if not isinstance(content_type, str):
            raise AssessmentInputError("Некорректный Content-Type.")
        if raw_location is None or raw_location == "":
            if method == "GET":
                location = "query"
            elif body:
                ct_base = content_type.split(";")[0].strip().lower()
                if ct_base == "application/json" or (not ct_base and body.lstrip().startswith("{")):
                    location = "json"
                else:
                    location = "form"
            else:
                location = "query"
        elif isinstance(raw_location, str):
            location = raw_location
        else:
            raise AssessmentInputError("Некорректное расположение параметров.")

    try:
        custom_headers = validate_custom_headers(data.get("custom_headers"))
    except ValueError as exc:
        raise AssessmentInputError(str(exc)) from exc
    if custom_headers:
        replay_headers.update(custom_headers)

    if method not in SUPPORTED_METHODS or location not in PARAMETER_LOCATIONS:
        raise AssessmentInputError("Поддерживаются методы GET, POST, PUT, PATCH, DELETE и параметры query/form/json.")
    if method == "GET" and (location != "query" or body):
        raise AssessmentInputError("GET не может содержать тело проверки.")
    if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise AssessmentInputError("Тело запроса должно быть текстом до 16 КиБ.")
    if not isinstance(content_type, str):
        raise AssessmentInputError("Некорректный Content-Type.")
    if method in MUTATING_METHOD_SET:
        if location == "query" and body:
            raise AssessmentInputError("Для тела запроса выберите parameter_location form или json.")
        if location in ("json", "form"):
            expected_type = "application/json" if location == "json" else "application/x-www-form-urlencoded"
            if content_type and content_type.split(";")[0].strip().lower() != expected_type:
                raise AssessmentInputError("Content-Type не соответствует формату тела.")
            content_type = expected_type
            if location == "json":
                if not (defer_body_json and "{{" in body):
                    try:
                        decoded = json.loads(body)
                    except ValueError as exc:
                        raise AssessmentInputError("Тело должно быть корректным JSON.") from exc
                    if not isinstance(decoded, dict):
                        raise AssessmentInputError("JSON должен быть объектом.")
            else:
                try:
                    parse_qsl(body, keep_blank_values=True, strict_parsing=True)
                except ValueError as exc:
                    raise AssessmentInputError("Тело должно быть form-urlencoded.") from exc
    authorization = _private_header(authorization, "Authorization")
    cookie = _private_header(cookie, "Cookie")
    has_sensitive_replay = any(is_sensitive_header_name(key) for key in replay_headers)
    if authorization or cookie or has_sensitive_replay:
        if parsed.scheme != "https" and not is_loopback_host(parsed.hostname):
            raise AssessmentInputError("Учётные данные можно отправлять только по HTTPS или на loopback-адрес.")
    return method, location, body, content_type, authorization, cookie, replay_headers


def _mutate_body(body: str, location: str, parameter: str, value: str, *, append=False) -> bytes:
    if location == "json":
        decoded = json.loads(body)
        node = decoded
        keys = parameter.split(".")
        for key in keys[:-1]:
            if not isinstance(node, dict) or key not in node:
                raise AssessmentInputError("Путь к полю JSON не найден.")
            node = node[key]
        last = keys[-1]
        if not isinstance(node, dict) or last not in node or not isinstance(node[last], str):
            raise AssessmentInputError("Поле JSON должно существовать и содержать строку.")
        node[last] = node[last] + value if append else value
        return json.dumps(decoded, ensure_ascii=False, separators=(",", ":")).encode()
    pairs = parse_qsl(body, keep_blank_values=True)
    if not any(key == parameter for key, _ in pairs):
        raise AssessmentInputError("Поле form должно существовать в теле запроса.")
    return urlencode([(key, (old + value if append else value) if key == parameter else old)
                      for key, old in pairs]).encode()


def _delay(data: dict) -> int:
    value = data.get("delay_ms", 0)
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2000:
        raise AssessmentInputError("Пауза между запросами должна быть от 0 до 2000 мс.")
    return value


def _sleep_bounded(
    delay_ms: int,
    *,
    cancel_event: threading.Event | None = None,
    overall_deadline: float | None = None,
) -> None:
    wait_s = max(0.0, delay_ms / 1000)
    if cancel_event is not None and cancel_event.is_set():
        raise AssessmentCancelled("Проверка отменена")
    if overall_deadline is not None:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0:
            raise AssessmentTimedOut("Превышен общий лимит времени проверки")
        wait_s = min(wait_s, remaining)
    if cancel_event is not None:
        if cancel_event.wait(wait_s):
            raise AssessmentCancelled("Проверка отменена")
    elif delay_ms:
        time.sleep(wait_s)
    if overall_deadline is not None and time.monotonic() > overall_deadline:
        raise AssessmentTimedOut("Превышен общий лимит времени проверки")


def _format_fetch_error(exc: Exception) -> str:
    if isinstance(
        exc, (ResponseTooLarge, AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError)
    ):
        return str(exc)[:_MAX_DETAIL_CHARS]
    mapped = format_network_error(exc)
    if mapped:
        return mapped[:_MAX_DETAIL_CHARS]
    return f"Ошибка запроса: {type(exc).__name__}"[:_MAX_DETAIL_CHARS]


def _strip_volatile_json(value, *, depth: int = 0):
    """Strip volatile per-request keys (timestamps, trace/request IDs, nonces) recursively."""
    if depth > 32:
        return value
    if isinstance(value, dict):
        return {
            key: _strip_volatile_json(child, depth=depth + 1)
            for key, child in value.items()
            if not isinstance(key, str)
            or key.strip().lower().replace("-", "_") not in _VOLATILE_JSON_KEYS
        }
    if isinstance(value, list):
        return [_strip_volatile_json(item, depth=depth + 1) for item in value]
    return value


def _decode_json_body(headers, body: bytes, *, allow_sniff: bool = False) -> tuple[bool, object]:
    """Decode response body as JSON when Content-Type indicates JSON (or optionally sniffed)."""
    ct = (headers.get("content-type", "") if headers else "").lower()
    is_json_ct = "json" in ct
    if not is_json_ct:
        if not (allow_sniff and not ct and body.strip().startswith((b"{", b"["))):
            return False, None
    try:
        return True, json.loads(body)
    except (UnicodeDecodeError, ValueError):
        return False, None


def _has_meaningful_json_value(value, *, depth: int = 0) -> bool:
    """Return True if JSON value contains at least one non-empty scalar or true/non-zero value."""
    if depth > 32:
        return True
    if isinstance(value, dict):
        return bool(value) and any(
            _has_meaningful_json_value(child, depth=depth + 1) for child in value.values()
        )
    if isinstance(value, list):
        return bool(value) and any(
            _has_meaningful_json_value(child, depth=depth + 1) for child in value
        )
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, bool):
        return value is True
    if isinstance(value, (int, float)):
        return value != 0
    return False


def _is_meaningful_response(headers, body: bytes) -> bool:
    """Reject empty or structurally empty/zero-match baseline responses."""
    if not body or not body.strip():
        return False
    is_json, decoded = _decode_json_body(headers, body, allow_sniff=True)
    if is_json:
        return _has_meaningful_json_value(_strip_volatile_json(decoded))
    return True


def _responses_equivalent(
    status_a: int,
    headers_a,
    body_a: bytes,
    status_b: int,
    headers_b,
    body_b: bytes,
    *,
    allow_empty_2xx: bool = True,
    allow_json_sniff: bool = True,
) -> bool:
    """Compare HTTP status and body, using structural JSON comparison ignoring volatile keys."""
    if status_a != status_b:
        return False
    if not body_a and not body_b:
        return allow_empty_2xx and 200 <= status_a < 300
    if body_a == body_b:
        return True
    is_json_a, json_a = _decode_json_body(headers_a, body_a, allow_sniff=allow_json_sniff)
    is_json_b, json_b = _decode_json_body(headers_b, body_b, allow_sniff=allow_json_sniff)
    if is_json_a and is_json_b:
        return _strip_volatile_json(json_a) == _strip_volatile_json(json_b)
    return False


def _response_socket(response):
    """Return the underlying socket with settimeout() from response wrappers, or None."""
    seen: set[int] = set()
    cur = response
    for _ in range(5):
        if cur is None or id(cur) in seen:
            return None
        seen.add(id(cur))
        sock = getattr(cur, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            return sock
        raw = getattr(cur, "raw", None)
        if raw is not None:
            raw_sock = getattr(raw, "_sock", None)
            if raw_sock is not None and hasattr(raw_sock, "settimeout"):
                return raw_sock
            if hasattr(raw, "settimeout"):
                return raw
        nxt = getattr(cur, "fp", None)
        if nxt is None:
            break
        cur = nxt
    return None


def _fetch(
    client,
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    *,
    read_body: bool = True,
    body: bytes | None = None,
    request_deadline: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
    overall_deadline: float | None = None,
    cancel_event: threading.Event | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
):
    if cancel_event is not None and cancel_event.is_set():
        raise AssessmentCancelled("Проверка отменена")
    started = time.monotonic()
    effective_deadline = started + max(0.01, float(request_deadline))
    if overall_deadline is not None:
        effective_deadline = min(effective_deadline, overall_deadline)
    remaining = effective_deadline - started
    if remaining <= 0:
        raise AssessmentTimedOut("Превышен лимит времени проверки")
    sock_timeout = 5.0 if remaining >= 5.0 else max(0.05, remaining)
    byte_limit = min(max(1024, int(max_bytes)), MAX_OPENAPI_BYTES)
    request = Request(url, data=body, headers=headers or {}, method=method)
    try:
        with scoped_cancel_event(cancel_event):
            response = client.open(request, timeout=sock_timeout)
    except HTTPError as exc:
        # A redirect or 4xx/5xx response is still evidence for a scenario.
        response = exc
    except RequestCancelledError as exc:
        raise AssessmentCancelled("Проверка отменена") from exc
    except (TimeoutError, URLError) as exc:
        reason = exc.reason if isinstance(exc, URLError) else exc
        if isinstance(reason, RequestCancelledError):
            raise AssessmentCancelled("Проверка отменена") from exc
        if isinstance(reason, TimeoutError):
            raise AssessmentTimedOut("Превышен лимит времени ответа цели") from exc
        raise
    with response:
        chunks = bytearray()
        if read_body:
            raw_sock = _response_socket(response)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise AssessmentCancelled("Проверка отменена")
                now = time.monotonic()
                remaining_read = effective_deadline - now
                if remaining_read <= 0:
                    raise AssessmentTimedOut("Превышен лимит времени ответа цели")
                if raw_sock is not None:
                    chunk_timeout = min(5.0, max(0.05, remaining_read))
                    try:
                        raw_sock.settimeout(chunk_timeout)
                    except OSError:
                        pass
                try:
                    chunk = response.read(8192)
                except RequestCancelledError as exc:
                    raise AssessmentCancelled("Проверка отменена") from exc
                except TimeoutError as exc:
                    raise AssessmentTimedOut("Превышен лимит времени ответа цели") from exc
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > byte_limit:
                    limit_kib = byte_limit // 1024
                    raise ResponseTooLarge(f"Ответ цели превышает {limit_kib} КиБ")
        return response.getcode(), response.headers, bytes(chunks)


def _finding(
    rule: str,
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
    *,
    owasp_api: str | None = None,
    cwe: str | None = None,
) -> dict:
    default_owasp, default_cwe = RULE_CLASSIFICATION.get(rule, ("", ""))
    eff_owasp = (owasp_api if owasp_api is not None else default_owasp) or ""
    eff_cwe = (cwe if cwe is not None else default_cwe) or ""
    finding = {
        "rule": rule,
        "severity": severity,
        "title": title,
        "evidence": evidence[:1400],
        "recommendation": recommendation,
    }
    if eff_owasp:
        finding["owasp_api"] = eff_owasp
    if eff_cwe:
        finding["cwe"] = eff_cwe
    return finding


def _clean_content_type(headers) -> str:
    raw = (headers.get("content-type", "") if headers else "") or ""
    media = str(raw).split(";", 1)[0].strip().lower()
    return re.sub(r"[\x00-\x1f\x7f]+", " ", media)[:128]


def _safe_diag_path(raw_path: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_path or "/"))
    return (cleaned or "/")[:256]


def _sanitize_key_name(key: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(key)).strip()[:64]


def _diff_json_nodes(
    a,
    b,
    *,
    prefix: str = "",
    depth: int = 0,
    added: set[str],
    removed: set[str],
    changed: set[str],
) -> None:
    if depth > 4:
        if a != b and prefix:
            changed.add(_sanitize_key_name(prefix))
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in b:
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            if k not in a:
                added.add(_sanitize_key_name(path))
        for k in a:
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            if k not in b:
                removed.add(_sanitize_key_name(path))
            else:
                _diff_json_nodes(
                    a[k],
                    b[k],
                    prefix=path,
                    depth=depth + 1,
                    added=added,
                    removed=removed,
                    changed=changed,
                )
        return
    if a != b:
        changed.add(_sanitize_key_name(prefix or "$root"))


def _json_key_diff(
    headers_a, body_a: bytes, headers_b, body_b: bytes
) -> tuple[list[str], list[str], list[str]]:
    is_json_a, json_a = _decode_json_body(headers_a, body_a, allow_sniff=True)
    is_json_b, json_b = _decode_json_body(headers_b, body_b, allow_sniff=True)
    if not (is_json_a and is_json_b):
        return [], [], []
    clean_a = _strip_volatile_json(json_a)
    clean_b = _strip_volatile_json(json_b)
    added: set[str] = set()
    removed: set[str] = set()
    changed: set[str] = set()
    _diff_json_nodes(clean_a, clean_b, added=added, removed=removed, changed=changed)
    return (
        sorted(k for k in added if k)[:20],
        sorted(k for k in removed if k)[:20],
        sorted(k for k in changed if k)[:20],
    )


def _build_diagnostics(
    *,
    method: str,
    path: str,
    status: int | None,
    headers,
    body: bytes | None,
    duration_ms: int,
    owasp_api: str,
    cwe: str,
    baseline_resp: tuple[int, object, bytes] | None = None,
    probe_resp: tuple[int, object, bytes] | None = None,
) -> dict:
    """Build sanitized, credential-free per-result diagnostics and optional baseline-vs-probe diff."""
    diag: dict = {
        "method": re.sub(r"[\x00-\x1f\x7f]+", "", str(method or "")).strip().upper()[:32],
        "path": _safe_diag_path(path),
        "status": int(status) if isinstance(status, int) and not isinstance(status, bool) else None,
        "content_type": _clean_content_type(headers),
        "bytes": max(0, len(body)) if body is not None else 0,
        "duration_ms": max(0, int(duration_ms)),
        "owasp_api": str(owasp_api or "")[:32],
        "cwe": str(cwe or "")[:32],
    }
    if baseline_resp is not None and probe_resp is not None:
        b_st, b_hdrs, b_body = baseline_resp
        p_st, p_hdrs, p_body = probe_resp
        added_keys, removed_keys, changed_keys = _json_key_diff(
            b_hdrs, b_body or b"", p_hdrs, p_body or b""
        )
        diag["baseline_vs_probe"] = {
            "baseline_status": int(b_st),
            "baseline_bytes": max(0, len(b_body)) if b_body is not None else 0,
            "probe_status": int(p_st),
            "probe_bytes": max(0, len(p_body)) if p_body is not None else 0,
            "added_keys": added_keys,
            "removed_keys": removed_keys,
            "changed_keys": changed_keys,
        }
    return diag


def _safe_obs_url(raw_url: str) -> str:
    """Return URL sanitized for comparison observations (no userinfo/fragment, secret query masked)."""
    try:
        redacted = redact_url_credentials(str(raw_url or "").strip())
        sp = urlsplit(redacted)
    except ValueError:
        return ""
    if sp.scheme not in ("http", "https") or not sp.hostname:
        return ""
    host = f"[{sp.hostname}]" if ":" in sp.hostname else sp.hostname
    netloc = host + (f":{sp.port}" if sp.port else "")
    return urlunsplit((sp.scheme, netloc, sp.path or "/", sp.query, ""))


def _extract_json_dot_value(root, dot_path: str) -> tuple[str, object]:
    """Extract a scalar value from a JSON structure using dot notation (including list indices)."""
    cur = root
    for seg in dot_path.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit():
            idx = int(seg)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                raise AssessmentInputError(f"Индекс извлечения {dot_path} вне диапазона.")
        else:
            raise AssessmentInputError(f"Путь извлечения {dot_path} не найден в ответе setup_request.")
    if cur is None or isinstance(cur, (dict, list)):
        raise AssessmentInputError(f"Поле {dot_path} должно содержать простое значение.")
    if isinstance(cur, bool):
        text = "true" if cur else "false"
    else:
        text = str(cur)
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in text) or len(text) > 512:
        raise AssessmentInputError(f"Извлечённое значение {dot_path} содержит недопустимые символы.")
    return text, cur


def _validate_setup_request(data: dict, target_parsed, scope_text: str) -> dict | None:
    """Validate optional setup_request specification before any network calls."""
    raw_setup = data.get("setup_request")
    if raw_setup is None or raw_setup == "":
        return None
    if not isinstance(raw_setup, dict):
        raise AssessmentInputError("setup_request должен быть объектом.")
    setup_url = raw_setup.get("url")
    setup_parsed = _url(setup_url)
    if not _in_scope(setup_parsed, scope_text):
        raise AssessmentInputError("URL setup_request отсутствует в разделе «Разрешённые цели» SCOPE.md.")
    if _origin(setup_parsed) != _origin(target_parsed):
        raise AssessmentInputError("URL setup_request должен быть на том же origin, что и цель.")
    _validate_target_ip_literal(setup_parsed, scope_text)

    tmpl_input = dict(raw_setup)
    if "request_method" not in tmpl_input and "method" in tmpl_input:
        tmpl_input["request_method"] = tmpl_input["method"]
    if "authorization" not in tmpl_input and isinstance(data.get("authorization"), str):
        top_auth = data["authorization"]
        if top_auth and not _ANY_PLACEHOLDER_RE.search(top_auth):
            tmpl_input["authorization"] = top_auth
    if "cookie" not in tmpl_input and isinstance(data.get("cookie"), str):
        top_cookie = data["cookie"]
        if top_cookie and not _ANY_PLACEHOLDER_RE.search(top_cookie):
            tmpl_input["cookie"] = top_cookie
    if "custom_headers" not in tmpl_input and isinstance(data.get("custom_headers"), dict):
        tmpl_input["custom_headers"] = data["custom_headers"]

    s_method, s_loc, s_body, s_ct, s_auth, s_cookie, s_replay = _request_template(tmpl_input, setup_parsed)
    if s_method in MUTATING_METHOD_SET and not _mutation_allowed(setup_parsed, scope_text):
        raise AssessmentInputError("Для изменяющего setup_request добавьте его URL в раздел «Разрешённые изменения» SCOPE.md.")

    raw_extract = raw_setup.get("extract") or {}
    if not isinstance(raw_extract, dict) or len(raw_extract) > 8:
        raise AssessmentInputError("extract в setup_request должен быть словарём до 8 переменных.")
    extract_map: dict[str, str] = {}
    for var_name, dot_path in raw_extract.items():
        if not isinstance(var_name, str) or not _VAR_NAME_RE.fullmatch(var_name):
            raise AssessmentInputError("Некорректное имя переменной в setup_request.extract.")
        if not isinstance(dot_path, str) or not _EXTRACT_PATH_RE.fullmatch(dot_path):
            raise AssessmentInputError("Некорректный JSON-путь в setup_request.extract.")
        extract_map[var_name] = dot_path

    # Validate that any {{var}} placeholders in top-level fields refer to declared extract vars
    declared = set(extract_map.keys())
    for key in ("url", "readback_url", "other_url", "body", "json_body", "authorization", "cookie"):
        val = data.get(key)
        if isinstance(val, str) and "{{" in val:
            for m in _ANY_PLACEHOLDER_RE.finditer(val):
                name = m.group(1).strip()
                if name not in declared:
                    raise AssessmentInputError(f"Неизвестный шаблон {{{{{name}}}}} (не указан в setup_request.extract).")

    return {
        "url": setup_url,
        "parsed": setup_parsed,
        "method": s_method,
        "location": s_loc,
        "body": s_body,
        "content_type": s_ct,
        "authorization": s_auth,
        "cookie": s_cookie,
        "replay_headers": s_replay,
        "extract": extract_map,
    }


def _execute_setup_request(
    client,
    setup_spec: dict,
    *,
    request_deadline: float,
    overall_deadline: float,
    cancel_event: threading.Event | None,
) -> tuple[dict[str, str], dict[str, object]]:
    """Run validated setup_request and extract scalar variables from its JSON response."""
    req_headers = dict(setup_spec["replay_headers"])
    if setup_spec["authorization"]:
        req_headers["Authorization"] = setup_spec["authorization"]
    if setup_spec["cookie"]:
        req_headers["Cookie"] = setup_spec["cookie"]
    req_body: bytes | None = None
    if setup_spec["method"] in MUTATING_METHOD_SET and setup_spec["location"] in ("json", "form"):
        req_headers["Content-Type"] = setup_spec["content_type"]
        req_body = setup_spec["body"].encode("utf-8")
    status, resp_headers, resp_body = _fetch(
        client,
        setup_spec["url"],
        method=setup_spec["method"],
        headers=req_headers,
        body=req_body,
        request_deadline=request_deadline,
        overall_deadline=overall_deadline,
        cancel_event=cancel_event,
    )
    if status < 200 or status >= 300:
        raise AssessmentInputError(f"setup_request вернул HTTP {status}.")
    extracted_text: dict[str, str] = {}
    extracted_raw: dict[str, object] = {}
    if setup_spec["extract"]:
        if "json" not in resp_headers.get("content-type", "").lower():
            raise AssessmentInputError("Для extract ответ setup_request должен быть в формате JSON.")
        try:
            decoded = json.loads(resp_body)
        except (UnicodeDecodeError, ValueError) as exc:
            raise AssessmentInputError("Некорректный JSON в ответе setup_request.") from exc
        for var_name, dot_path in setup_spec["extract"].items():
            text_val, raw_val = _extract_json_dot_value(decoded, dot_path)
            extracted_text[var_name] = text_val
            extracted_raw[var_name] = raw_val
    _record_setup_secrets({}, setup_spec["extract"], extracted_text)
    return extracted_text, extracted_raw


def _substitute_json_text(raw_json: str, text_vars: dict[str, str], raw_vars: dict[str, object]) -> str:
    in_str = False
    escaped = False
    str_flags: list[bool] = [False] * (len(raw_json) + 1)
    for idx, ch in enumerate(raw_json):
        str_flags[idx] = in_str
        if escaped:
            escaped = False
        elif in_str and ch == "\\":
            escaped = True
        elif ch == '"':
            in_str = not in_str
    str_flags[len(raw_json)] = in_str

    def _repl(match: re.Match) -> str:
        name = match.group(1)
        if name not in text_vars:
            return match.group(0)
        start = match.start()
        if start < len(str_flags) and str_flags[start]:
            return json.dumps(text_vars[name], ensure_ascii=False)[1:-1]
        return json.dumps(raw_vars[name], ensure_ascii=False)

    return _PLACEHOLDER_RE.sub(_repl, raw_json)


def _apply_setup_vars(
    data: dict,
    text_vars: dict[str, str],
    raw_vars: dict[str, object],
    *,
    extract_map: dict[str, str] | None = None,
) -> dict:
    """Substitute extracted {{var}} placeholders into URL, headers, and request body."""
    if not text_vars:
        return dict(data)
    _record_setup_secrets(data, extract_map or {}, text_vars)
    updated = dict(data)
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        val = updated.get(url_key)
        if isinstance(val, str) and "{{" in val:
            updated[url_key] = _PLACEHOLDER_RE.sub(
                lambda m: quote(text_vars[m.group(1)], safe="") if m.group(1) in text_vars else m.group(0),
                val,
            )
    for hdr_key in ("authorization", "cookie"):
        val = updated.get(hdr_key)
        if isinstance(val, str) and "{{" in val:
            updated[hdr_key] = _PLACEHOLDER_RE.sub(
                lambda m: text_vars[m.group(1)] if m.group(1) in text_vars else m.group(0),
                val,
            )
    for body_key in ("json_body", "body"):
        val = updated.get(body_key)
        if isinstance(val, str) and "{{" in val:
            if body_key == "json_body" or updated.get("parameter_location") == "json" or val.lstrip().startswith("{"):
                updated[body_key] = _substitute_json_text(val, text_vars, raw_vars)
            else:
                updated[body_key] = _PLACEHOLDER_RE.sub(
                    lambda m: quote_plus(text_vars[m.group(1)]) if m.group(1) in text_vars else m.group(0),
                    val,
                )
    return updated


def _scrub_setup_secrets_output(output: dict, extra_secrets: tuple[str, ...]) -> dict:
    if not extra_secrets:
        return output
    for item in output.get("results") or []:
        if isinstance(item, dict):
            if isinstance(item.get("detail"), str):
                item["detail"] = redact_secret(item["detail"], extra_secrets=extra_secrets)
            diag = item.get("diagnostics")
            if isinstance(diag, dict) and isinstance(diag.get("path"), str):
                diag["path"] = redact_secret(diag["path"], extra_secrets=extra_secrets)
    for finding in output.get("findings") or []:
        if isinstance(finding, dict):
            for fkey in ("title", "evidence", "recommendation"):
                if isinstance(finding.get(fkey), str):
                    finding[fkey] = redact_secret(finding[fkey], extra_secrets=extra_secrets)
    return output


def get_assessment_catalog() -> dict:
    """Return canonical catalog of supported active HTTP, access, and API checks and limits."""
    from .api_assessment import (
        API_CHECKS,
        API_CHECK_LABELS,
        API_CHECK_RULES,
        API_MUTATING_CHECKS,
    )

    return {
        "version": 2,
        "http": {
            "scenarios": list(SCENARIOS),
            "parameter_scenarios": list(PARAMETER_SCENARIO_ORDER),
            "get_only_scenarios": list(GET_ONLY_SCENARIOS),
            "request_methods": list(SUPPORTED_METHODS),
            "mutating_methods": list(MUTATING_METHODS),
            "parameter_locations": list(PARAMETER_LOCATIONS),
            "max_requests": MAX_HTTP_REQUESTS,
        },
        "access": {
            "access_kinds": list(ACCESS_KINDS),
            "request_methods": list(SUPPORTED_METHODS),
            "mutating_methods": list(MUTATING_METHODS),
            "supports_include_unauth": True,
            "supports_other_url": True,
            "supports_verb_tampering": True,
            "max_requests": MAX_ACCESS_REQUESTS,
        },
        "api": {
            "checks": list(API_CHECKS),
            "request_methods": list(SUPPORTED_METHODS),
            "mutating_methods": list(MUTATING_METHODS),
            "mutating_checks": list(API_MUTATING_CHECKS),
            "post_unless_get_checks": ["graphql_schema"],
            "max_requests": MAX_API_REQUESTS,
            "labels": dict(API_CHECK_LABELS),
            "rules": {k: list(v) for k, v in API_CHECK_RULES.items()},
        },
        "limits": {
            "max_http_requests": MAX_HTTP_REQUESTS,
            "max_access_requests": MAX_ACCESS_REQUESTS,
            "max_api_requests": MAX_API_REQUESTS,
            "max_request_bytes": MAX_REQUEST_BYTES,
            "max_response_bytes": MAX_RESPONSE_BYTES,
            "max_url_length": MAX_URL_LENGTH,
            "max_delay_ms": 2000,
            "max_custom_headers": MAX_CUSTOM_HEADERS,
            "max_openapi_bytes": MAX_OPENAPI_BYTES,
            "request_deadline_seconds": DEFAULT_REQUEST_DEADLINE_SECONDS,
            "assessment_deadline_seconds": DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
            "summary": "HTTP до 8 запросов, доступ до 7 запросов, API до 16 запросов; проверка SCOPE.md на сервере.",
        },
    }


def run_assessment(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Run selected low-impact checks, with at most eight requests to one scoped URL."""
    url = data.get("url")
    parsed = _url(url)
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError(
            "URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
        )
    scenarios = data.get("scenarios")
    if (
        not isinstance(scenarios, list)
        or not scenarios
        or len(scenarios) > len(SCENARIOS)
        or any(
            not isinstance(item, str) or item not in SCENARIOS
            for item in scenarios
        )
        or len(set(scenarios)) != len(scenarios)
    ):
        raise AssessmentInputError("Выберите один или несколько поддерживаемых сценариев.")
    parameter = data.get("parameter", "")
    if any(item in PARAMETER_SCENARIOS for item in scenarios) and (
        not isinstance(parameter, str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", parameter)
    ):
        raise AssessmentInputError("Для проверок параметра укажите имя длиной до 64 символов.")

    setup_spec = _validate_setup_request(data, parsed, scope_text)
    has_url_placeholders = isinstance(url, str) and "{{" in url
    method, location, request_body_template, content_type, authorization, cookie, replay_headers = _request_template(
        data, parsed, defer_body_json=setup_spec is not None
    )
    delay = _delay(data)
    if method in MUTATING_METHOD_SET and not has_url_placeholders and not _mutation_allowed(parsed, scope_text):
        raise AssessmentInputError(
            f"Для {method}-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md."
        )
    _validate_target_ip_literal(parsed, scope_text)
    if method in MUTATING_METHOD_SET and any(item in GET_ONLY_SCENARIOS for item in scenarios):
        raise AssessmentInputError("Для методов изменения доступны проверки параметров; заголовки, CORS и TRACE выполняются с GET.")
    if method in MUTATING_METHOD_SET and location in ("json", "form") and not (setup_spec is not None and "{{" in request_body_template):
        _mutate_body(request_body_template, location, parameter, "")

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results: list[dict] = []
    findings: list[dict] = []
    requests = 0
    probe_id = secrets.token_hex(8)
    aborted_detail = ""
    scope_targets = (parsed, setup_spec["parsed"]) if setup_spec is not None else (parsed,)
    setup_secrets: tuple[str, ...] = ()
    with _scoped_ip_policy(scope_text, *scope_targets) as scope_policy, _opener() as client:
        if setup_spec is not None:
            requests += 1
            try:
                text_vars, raw_vars = _execute_setup_request(
                    client,
                    setup_spec,
                    request_deadline=request_deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                )
                setup_secrets = _record_setup_secrets(data, setup_spec["extract"], text_vars)
                effective_data = _apply_setup_vars(
                    data, text_vars, raw_vars, extract_map=setup_spec["extract"]
                )
                url = effective_data.get("url")
                parsed = _url(url)
                if not _in_scope(parsed, scope_text):
                    raise AssessmentInputError("Подставленный URL отсутствует в разделе «Разрешённые цели» SCOPE.md.")
                _validate_target_ip_literal(parsed, scope_text)
                scope_policy.update(parsed, setup_spec["parsed"])
                method, location, request_body_template, content_type, authorization, cookie, replay_headers = _request_template(
                    effective_data, parsed
                )
                if method in MUTATING_METHOD_SET and not _mutation_allowed(parsed, scope_text):
                    raise AssessmentInputError(
                        f"Для {method}-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md."
                    )
                if method in MUTATING_METHOD_SET and location in ("json", "form"):
                    _mutate_body(request_body_template, location, parameter, "")
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = _format_fetch_error(exc)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                aborted_detail = str(exc)[:_MAX_DETAIL_CHARS] if isinstance(exc, AssessmentInputError) else _format_fetch_error(exc)

        path = parsed.path or "/"

        def _scenario_method(scen: str) -> str:
            if scen == "cors":
                return "OPTIONS"
            if scen == "trace":
                return "TRACE"
            return method

        def _scenario_tags(scen: str, added_findings: list[dict]) -> tuple[str, str]:
            if added_findings:
                first_f = added_findings[0]
                return first_f.get("owasp_api", ""), first_f.get("cwe", "")
            return SCENARIO_CLASSIFICATION.get(scen, ("API8:2023", "CWE-693"))

        def fetch(target, request_method=None, headers=None, *, read_body=True, body=None):
            if requests > 1:
                _sleep_bounded(
                    delay,
                    cancel_event=cancel_event,
                    overall_deadline=overall_deadline,
                )
            elif cancel_event is not None and cancel_event.is_set():
                raise AssessmentCancelled("Проверка отменена")
            elif time.monotonic() > overall_deadline:
                raise AssessmentTimedOut("Превышен общий лимит времени проверки")
            request_method = request_method or method
            request_headers = {}
            if request_method not in ("OPTIONS", "TRACE"):
                request_headers.update(replay_headers)
                if authorization:
                    request_headers["Authorization"] = authorization
                if cookie:
                    request_headers["Cookie"] = cookie
            request_headers.update(headers or {})
            if request_method in MUTATING_METHOD_SET and location in ("json", "form"):
                request_headers["Content-Type"] = content_type
                body = request_body_template.encode("utf-8") if body is None else body
            return _fetch(
                client,
                target,
                request_method,
                request_headers,
                read_body=read_body,
                body=body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
            )

        baseline = None
        baseline_error = ""
        baseline_duration_ms = 0
        baseline_scenarios = {"headers", "reflection", "sql_error", "template"}
        if not aborted_detail and any(item in baseline_scenarios for item in scenarios):
            if requests >= MAX_HTTP_REQUESTS:
                baseline_error = f"Достигнут лимит {MAX_HTTP_REQUESTS} запросов за один запуск проверки."
            else:
                requests += 1
                b_started = time.monotonic()
                try:
                    needs_body = any(
                        item in scenarios for item in ("reflection", "sql_error", "template")
                    )
                    baseline = fetch(url, read_body=needs_body)
                except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                    aborted_detail = _format_fetch_error(exc)
                    baseline_error = aborted_detail
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    baseline_error = _format_fetch_error(exc)
                finally:
                    baseline_duration_ms = int(round((time.monotonic() - b_started) * 1000))

        for scenario in scenarios:
            sc_owasp, sc_cwe = _scenario_tags(scenario, [])
            if aborted_detail:
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=0,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                continue
            if cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=0,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                continue
            if time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=0,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                continue
            if scenario in baseline_scenarios and baseline is None:
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": baseline_error,
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=baseline_duration_ms,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                continue
            if scenario != "headers" and requests >= MAX_HTTP_REQUESTS:
                results.append({
                    "scenario": scenario,
                    "status": "inconclusive",
                    "detail": f"Достигнут лимит {MAX_HTTP_REQUESTS} запросов за один запуск проверки.",
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=0,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                continue
            sc_started = time.monotonic()
            last_resp = None
            bvp_baseline = None
            bvp_probe = None
            try:
                before = len(findings)
                if scenario == "headers":
                    status, headers, _ = baseline
                    last_resp = baseline
                    if status < 400 and "text/html" in headers.get("content-type", "").lower():
                        raw_csp = (
                            headers.get_all("content-security-policy")
                            if hasattr(headers, "get_all")
                            else ([headers.get("content-security-policy")] if headers.get("content-security-policy") else [])
                        )
                        csp_values = [str(v).lower() for v in (raw_csp or []) if str(v).strip()]
                        if not csp_values:
                            findings.append(_finding(
                                "active.csp", "medium", "HTML без Content Security Policy",
                                f"GET {path}: HTTP {status}; заголовок Content-Security-Policy отсутствует.",
                                "Настройте Content Security Policy для HTML-страниц.",
                            ))
                        if (
                            not headers.get("x-frame-options")
                            and not any("frame-ancestors" in v for v in csp_values)
                        ):
                            findings.append(_finding(
                                "active.frame", "low", "HTML можно встраивать без ограничений",
                                f"GET {path}: отсутствуют X-Frame-Options и frame-ancestors.",
                                "Ограничьте встраивание через frame-ancestors.",
                            ))
                    if (
                        status < 400
                        and headers.get("content-type")
                        and headers.get("x-content-type-options", "").lower() != "nosniff"
                    ):
                        findings.append(_finding(
                            "active.nosniff", "low", "Не задан X-Content-Type-Options: nosniff",
                            f"GET {path}: HTTP {status}; заголовок nosniff отсутствует.",
                            "Установите X-Content-Type-Options: nosniff.",
                        ))
                elif scenario == "cors":
                    requests += 1
                    origin = f"https://audit-{probe_id}.invalid"
                    last_resp = fetch(
                        url, "OPTIONS",
                        {"Origin": origin, "Access-Control-Request-Method": "GET"},
                        read_body=False,
                    )
                    status, headers, _ = last_resp
                    if (
                        status < 400
                        and headers.get("access-control-allow-origin") == origin
                        and headers.get("access-control-allow-credentials", "").lower() == "true"
                    ):
                        findings.append(_finding(
                            "active.cors", "medium", "CORS отражает чужой Origin с credentials",
                            f"OPTIONS {path}: HTTP {status}; Access-Control-Allow-Origin отражает пробный Origin, Access-Control-Allow-Credentials: true.",
                            "Разрешайте только доверенные Origin и проверьте необходимость credentials.",
                        ))
                elif scenario == "reflection":
                    marker = f"<qwen-audit-{probe_id}>"
                    requests += 1
                    target = _mutate_query(url, parameter, marker) if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, marker) if location in ("json", "form") else None
                    last_resp = fetch(target, body=payload)
                    bvp_baseline = baseline
                    bvp_probe = last_resp
                    status, headers, response_body = last_resp
                    baseline_body = baseline[2]
                    if (
                        status < 400
                        and "text/html" in headers.get("content-type", "").lower()
                        and marker.encode() in response_body
                        and marker.encode() not in baseline_body
                    ):
                        findings.append(_finding(
                            "active.reflection", "medium", "Параметр отражается в HTML без экранирования",
                            f"{method} {path} {location}:{parameter}=<маркер>: HTTP {status}; HTML содержит неэкранированный пробный тег. Требуется ручная проверка контекста.",
                            "Экранируйте данные в соответствии с HTML-контекстом и проверьте CSP.",
                        ))
                elif scenario == "redirect":
                    destination = f"https://audit-{probe_id}.invalid/"
                    requests += 1
                    target = _mutate_query(url, parameter, destination) if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, destination) if location in ("json", "form") else None
                    last_resp = fetch(
                        target, read_body=False, body=payload
                    )
                    status, headers, _ = last_resp
                    loc_val = headers.get("location", "").strip()
                    try:
                        loc_parsed = urlsplit(loc_val) if loc_val else None
                    except ValueError:
                        loc_parsed = None
                    if (
                        status in (301, 302, 303, 307, 308)
                        and loc_parsed is not None
                        and loc_parsed.scheme.lower() == "https"
                        and (loc_parsed.hostname or "").lower() == f"audit-{probe_id}.invalid"
                    ):
                        findings.append(_finding(
                            "active.redirect", "medium", "Возможен открытый редирект",
                            f"{method} {path} {location}:{parameter}=<пробный URL>: HTTP {status}; Location указывает на внешний пробный адрес. Переход не выполнялся.",
                            "Проверяйте и ограничивайте допустимые адреса перенаправления.",
                        ))
                elif scenario == "sql_error":
                    requests += 1
                    existing = dict(parse_qsl(parsed.query, keep_blank_values=True)).get(parameter, "")
                    target = _mutate_query(url, parameter, existing + "'") if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, "'", append=True) if location in ("json", "form") else None
                    last_resp = fetch(target, body=payload)
                    bvp_baseline = baseline
                    bvp_probe = last_resp
                    status, _, response_body = last_resp
                    baseline_text = baseline[2].decode("utf-8", "replace")
                    probe_text = response_body.decode("utf-8", "replace")
                    errors = (
                        "sql syntax", "sqlite error", "sqlite3.operationalerror",
                        "psycopg2.errors", "postgresql error", "mysql syntax",
                        "ora-01756", "unclosed quotation mark",
                    )
                    if any(
                        term in probe_text.lower() and term not in baseline_text.lower()
                        for term in errors
                    ):
                        findings.append(_finding(
                            "active.sql-error", "medium", "После кавычки раскрыта ошибка SQL",
                            f"{method} {path} {location}:{parameter}=<значение+кавычка>: HTTP {status}; ответ содержит новую сигнатуру ошибки SQL. Требуется ручная проверка.",
                            "Используйте параметризованные запросы и не показывайте ошибки БД клиенту.",
                        ))
                elif scenario == "header_injection":
                    requests += 1
                    header_name = f"X-Qwen-Audit-{probe_id}"
                    marker = f"audit-{probe_id}"
                    injected = f"probe\r\n{header_name}: {marker}"
                    target = _mutate_query(url, parameter, injected) if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, injected) if location in ("json", "form") else None
                    last_resp = fetch(
                        target, read_body=False, body=payload
                    )
                    status, headers, _ = last_resp
                    if headers.get(header_name.lower()) == marker:
                        findings.append(_finding(
                            "active.header-injection", "medium", "Параметр добавляет HTTP-заголовок ответа",
                            f"{method} {path} {location}:{parameter}=<CRLF-маркер>: HTTP {status}; ответ содержит пробный заголовок {header_name}. Требуется ручная проверка.",
                            "Запретите CR/LF в значениях заголовков и проверьте кодирование данных перед записью в ответ.",
                        ))
                elif scenario == "template":
                    requests += 1
                    marker = f"qwen-{probe_id}-"
                    probe = f"{marker}{{{{7*13}}}}-end"
                    expected = f"{marker}91-end".encode()
                    target = _mutate_query(url, parameter, probe) if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, probe) if location in ("json", "form") else None
                    last_resp = fetch(target, body=payload)
                    bvp_baseline = baseline
                    bvp_probe = last_resp
                    status, headers, response_body = last_resp
                    if (
                        status < 400
                        and expected in response_body
                        and expected not in baseline[2]
                    ):
                        findings.append(_finding(
                            "active.template", "medium", "Возможно вычисление шаблона на сервере",
                            f"{method} {path} {location}:{parameter}=<арифметический маркер>: HTTP {status}; ответ содержит результат 7×13 рядом с уникальным маркером. Требуется ручная проверка.",
                            "Не передавайте пользовательский ввод в движок шаблонов как выражение.",
                        ))
                elif scenario == "trace":
                    requests += 1
                    marker = f"audit-{probe_id}"
                    last_resp = fetch(
                        url, "TRACE", {"X-Qwen-Audit": marker}
                    )
                    status, _, body = last_resp
                    if (
                        status == 200
                        and b"x-qwen-audit" in body.lower()
                        and marker.encode() in body
                    ):
                        findings.append(_finding(
                            "active.trace", "low", "Метод TRACE отражает заголовки запроса",
                            f"TRACE {path}: HTTP {status}; в ответе отражён пробный заголовок X-Qwen-Audit.",
                            "Отключите TRACE, если он не требуется приложению.",
                        ))
                sc_owasp, sc_cwe = _scenario_tags(scenario, findings[before:])
                sc_dur = (
                    baseline_duration_ms
                    if scenario == "headers"
                    else int(round((time.monotonic() - sc_started) * 1000))
                )
                results.append({
                    "scenario": scenario,
                    "status": "finding" if len(findings) > before else "clear",
                    "detail": f"Находок: {len(findings) - before}",
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=last_resp[0] if last_resp else None,
                        headers=last_resp[1] if last_resp else None,
                        body=last_resp[2] if last_resp else None,
                        duration_ms=sc_dur,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                        baseline_resp=bvp_baseline,
                        probe_resp=bvp_probe,
                    ),
                })
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = _format_fetch_error(exc)
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=int(round((time.monotonic() - sc_started) * 1000)),
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
            except (OSError, ValueError, http.client.HTTPException) as exc:
                results.append({
                    "scenario": scenario,
                    "status": "error",
                    "detail": _format_fetch_error(exc),
                    "diagnostics": _build_diagnostics(
                        method=_scenario_method(scenario),
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=int(round((time.monotonic() - sc_started) * 1000)),
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
    return _scrub_setup_secrets_output(
        {"results": results, "findings": findings, "requests": requests, "method": method},
        setup_secrets,
    )


def _access_cred_signature(tmpl: dict) -> tuple[str, str, tuple[tuple[str, str], ...]]:
    sensitive_replay = tuple(
        sorted(
            (k, v)
            for k, v in tmpl["replay_headers"].items()
            if is_sensitive_header_name(k)
        )
    )
    return tmpl["authorization"], tmpl["cookie"], sensitive_replay


def _build_access_request(tmpl: dict) -> tuple[dict, bytes | None]:
    headers = dict(tmpl["replay_headers"])
    if tmpl["authorization"]:
        headers["Authorization"] = tmpl["authorization"]
    if tmpl["cookie"]:
        headers["Cookie"] = tmpl["cookie"]
    req_body: bytes | None = None
    if tmpl["method"] in MUTATING_METHOD_SET and (tmpl["location"] in ("json", "form") or tmpl["body"]):
        if tmpl["content_type"]:
            headers["Content-Type"] = tmpl["content_type"]
        req_body = tmpl["body"].encode("utf-8")
    return headers, req_body


def run_access_comparison(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Compare a resource as its owner and an independent account (with unauth, cross-ID, and verb checks)."""
    url = data.get("url")
    parsed = _url(url)
    access_kind = data.get("access_kind", "object")
    if access_kind not in ACCESS_KINDS:
        raise AssessmentInputError("Выберите проверку объекта (BOLA) или функции (BFLA).")
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    delay = _delay(data)
    include_unauth = data.get("include_unauth", False)
    if not isinstance(include_unauth, bool):
        raise AssessmentInputError("Поле include_unauth должно быть булевым.")
    verb_tampering = data.get("verb_tampering", True)
    if not isinstance(verb_tampering, bool):
        raise AssessmentInputError("Поле verb_tampering должно быть булевым.")
    raw_other_url = data.get("other_url", "")
    if raw_other_url is None:
        raw_other_url = ""
    if not isinstance(raw_other_url, str):
        raise AssessmentInputError("other_url должен быть строкой.")

    top_custom_headers = data.get("custom_headers")
    templates: list[dict] = []
    target_urls: list[tuple[str, object]] = []
    for label in ("owner", "other"):
        account = data.get(label)
        if not isinstance(account, dict):
            raise AssessmentInputError("Укажите две учётные записи.")
        acct_url = account.get("url")
        if acct_url is None or acct_url == "":
            acct_url = raw_other_url if (label == "other" and raw_other_url) else url
        if not isinstance(acct_url, str):
            raise AssessmentInputError(f"Некорректный URL для {label}.")
        acct_parsed = _url(acct_url)
        if not _in_scope(acct_parsed, scope_text):
            raise AssessmentInputError(f"URL для {label} отсутствует в разделе «Разрешённые цели» SCOPE.md.")
        if _origin(acct_parsed) != _origin(parsed):
            raise AssessmentInputError(f"URL для {label} должен быть на том же origin, что и основной URL.")
        _validate_target_ip_literal(acct_parsed, scope_text)
        target_urls.append((acct_url, acct_parsed))

        merged_account = dict(account)
        if not merged_account.get("raw_request") and "request_method" not in merged_account:
            for shared_key in ("request_method", "parameter_location", "body", "content_type"):
                if shared_key in data and shared_key not in merged_account:
                    merged_account[shared_key] = data[shared_key]
        if isinstance(top_custom_headers, dict):
            acct_ch = merged_account.get("custom_headers")
            if acct_ch is None or acct_ch == "":
                merged_account["custom_headers"] = dict(top_custom_headers)
            elif isinstance(acct_ch, dict):
                merged_account["custom_headers"] = {**top_custom_headers, **acct_ch}
        method, location, body_str, content_type, authorization, cookie, replay_headers = _request_template(
            merged_account, acct_parsed
        )
        has_cred_header = any(is_sensitive_header_name(k) for k in replay_headers)
        if not authorization and not cookie and not has_cred_header:
            raise AssessmentInputError(f"Для {label} укажите Authorization или Cookie.")
        templates.append(
            {
                "label": label,
                "url": acct_url,
                "parsed": acct_parsed,
                "method": method,
                "location": location,
                "body": body_str,
                "content_type": content_type,
                "authorization": authorization,
                "cookie": cookie,
                "replay_headers": replay_headers,
            }
        )
    if _access_cred_signature(templates[0]) == _access_cred_signature(templates[1]):
        raise AssessmentInputError("Для сравнения нужны разные учётные данные.")

    owner_tmpl, other_tmpl = templates[0], templates[1]
    owner_url, owner_parsed = target_urls[0]
    other_target_url, other_parsed = target_urls[1]
    has_cross_url = other_target_url != owner_url

    # Enforce _mutation_allowed on every mutating request target pair before network
    required_mutations: list[tuple[str, object]] = [(owner_tmpl["method"], owner_parsed)]
    if other_tmpl["method"] in MUTATING_METHOD_SET:
        required_mutations.append((other_tmpl["method"], owner_parsed))
    if has_cross_url:
        if other_tmpl["method"] in MUTATING_METHOD_SET:
            required_mutations.append((other_tmpl["method"], other_parsed))
        if owner_tmpl["method"] in MUTATING_METHOD_SET:
            required_mutations.append((owner_tmpl["method"], other_parsed))
    for req_method, req_parsed in required_mutations:
        if req_method in MUTATING_METHOD_SET and not _mutation_allowed(req_parsed, scope_text):
            raise AssessmentInputError(
                f"Для {req_method}-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md."
            )

    _validate_target_ip_literal(parsed, scope_text)
    scope_targets = tuple({p for p in (parsed, owner_parsed, other_parsed)})
    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    access_started = time.monotonic()
    observations: list[dict] = []
    captured_responses: list[tuple[int, object, bytes]] = []
    requests_made = 0
    rule = "active.function-access" if access_kind == "function" else "active.access-comparison"
    default_owasp, default_cwe = RULE_CLASSIFICATION[rule]
    method_label = (
        owner_tmpl["method"]
        if owner_tmpl["method"] == other_tmpl["method"]
        else f"{owner_tmpl['method']}/{other_tmpl['method']}"
    )
    findings: list[dict] = []

    def _access_diag(*, method_str: str, resp=None, baseline_r=None, probe_r=None) -> dict:
        eff_owasp = findings[0].get("owasp_api", default_owasp) if findings else default_owasp
        eff_cwe = findings[0].get("cwe", default_cwe) if findings else default_cwe
        return _build_diagnostics(
            method=method_str,
            path=owner_parsed.path or "/",
            status=resp[0] if resp else None,
            headers=resp[1] if resp else None,
            body=resp[2] if resp else None,
            duration_ms=int(round((time.monotonic() - access_started) * 1000)),
            owasp_api=eff_owasp,
            cwe=eff_cwe,
            baseline_resp=baseline_r,
            probe_resp=probe_r,
        )

    def _access_error(
        err_detail: str,
        *,
        method_str: str,
        baseline_r=None,
        probe_r=None,
    ) -> dict:
        last_r = captured_responses[-1] if captured_responses else None
        b_r = (
            baseline_r
            if baseline_r is not None
            else (captured_responses[-2] if len(captured_responses) >= 2 else None)
        )
        p_r = (
            probe_r
            if probe_r is not None
            else (captured_responses[-1] if len(captured_responses) >= 2 else None)
        )
        return {
            "results": [{
                "scenario": "access",
                "status": "error",
                "detail": err_detail,
                "diagnostics": _access_diag(method_str=method_str, resp=last_r, baseline_r=b_r, probe_r=p_r),
            }],
            "findings": findings,
            "requests": requests_made,
            "comparison": observations,
            "method": method_str,
        }

    def _run_step(client, step_url: str, req_method: str, headers: dict, req_body: bytes | None, err_idx: int):
        nonlocal requests_made
        try:
            if requests_made:
                _sleep_bounded(
                    delay,
                    cancel_event=cancel_event,
                    overall_deadline=overall_deadline,
                )
            elif cancel_event is not None and cancel_event.is_set():
                raise AssessmentCancelled("Проверка отменена")
            elif time.monotonic() > overall_deadline:
                raise AssessmentTimedOut("Превышен общий лимит времени проверки")
        except (AssessmentCancelled, AssessmentTimedOut) as exc:
            detail = f"Ошибка запроса {err_idx}: {str(exc)}"[:_MAX_DETAIL_CHARS]
            return None, detail

        requests_made += 1
        try:
            status, resp_headers, resp_body = _fetch(
                client,
                step_url,
                method=req_method,
                headers=headers,
                body=req_body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
            )
            return (status, resp_headers, resp_body), ""
        except (OSError, ValueError, http.client.HTTPException, AssessmentCancelled, AssessmentTimedOut) as exc:
            detail = f"Ошибка запроса {err_idx}: {_format_fetch_error(exc)}."[:_MAX_DETAIL_CHARS]
            return None, detail

    with _scoped_ip_policy(scope_text, *scope_targets), _opener() as client:
        # 1. Primary comparison on owner_url: owner vs other
        for index, tmpl in enumerate((owner_tmpl, other_tmpl)):
            headers, req_body = _build_access_request(tmpl)
            resp, err_detail = _run_step(client, owner_url, tmpl["method"], headers, req_body, index + 1)
            if resp is None:
                return _access_error(err_detail, method_str=owner_tmpl["method"])
            status, resp_headers, resp_body = resp
            captured_responses.append((status, resp_headers, resp_body))
            observations.append(
                {
                    "role": tmpl["label"],
                    "url": _safe_obs_url(owner_url),
                    "method": tmpl["method"],
                    "status": status,
                    "bytes": len(resp_body),
                    "sha256": hashlib.sha256(resp_body).hexdigest(),
                }
            )

        owner_resp = captured_responses[0]
        other_resp = captured_responses[1]
        same_sha256 = observations[0]["sha256"] == observations[1]["sha256"]
        same = _responses_equivalent(
            owner_resp[0], owner_resp[1], owner_resp[2],
            other_resp[0], other_resp[1], other_resp[2],
            allow_empty_2xx=True, allow_json_sniff=True,
        )
        accessible = all(200 <= item["status"] < 300 for item in observations[:2])
        both_empty = observations[0]["bytes"] == 0 and observations[1]["bytes"] == 0

        if accessible and same:
            title = (
                "Обе роли получают одинаковый ответ защищённой функции"
                if access_kind == "function"
                else "Обе учётные записи получают одинаковый объект"
            )
            if both_empty:
                match_reason = f"одинаковый HTTP {observations[0]['status']} без тела (0 байт)"
            elif same_sha256:
                match_reason = "HTTP 2xx и одинаковый SHA-256 тела"
            else:
                match_reason = "HTTP 2xx и структурно эквивалентный JSON-ответ"
            findings.append(_finding(
                rule, "medium", title,
                f"{method_label} {owner_parsed.path or '/'}: обе сессии получили {match_reason}. Проверьте, ограничен ли доступ к {'функции' if access_kind == 'function' else 'объекту'}.",
                "Проверьте авторизацию на уровне функции или объекта и подтвердите доступ с независимых учётных записей.",
            ))

        # 2. Optional unauthenticated baseline check
        unauth_matched = False
        resp_unauth = None
        if include_unauth:
            unauth_headers = {
                k: v for k, v in owner_tmpl["replay_headers"].items()
                if not is_sensitive_header_name(k)
            }
            unauth_body: bytes | None = None
            if owner_tmpl["method"] in MUTATING_METHOD_SET and (owner_tmpl["location"] in ("json", "form") or owner_tmpl["body"]):
                if owner_tmpl["content_type"]:
                    unauth_headers["Content-Type"] = owner_tmpl["content_type"]
                unauth_body = owner_tmpl["body"].encode("utf-8")
            resp_unauth, err_detail = _run_step(
                client, owner_url, owner_tmpl["method"], unauth_headers, unauth_body, requests_made + 1
            )
            if resp_unauth is None:
                return _access_error(
                    err_detail,
                    method_str=method_label,
                    baseline_r=owner_resp,
                    probe_r=other_resp,
                )
            u_status, u_headers, u_body = resp_unauth
            captured_responses.append(resp_unauth)
            observations.append(
                {
                    "role": "unauth",
                    "url": _safe_obs_url(owner_url),
                    "method": owner_tmpl["method"],
                    "status": u_status,
                    "bytes": len(u_body),
                    "sha256": hashlib.sha256(u_body).hexdigest(),
                }
            )
            if (
                200 <= owner_resp[0] < 300
                and 200 <= u_status < 300
                and _responses_equivalent(
                    owner_resp[0], owner_resp[1], owner_resp[2],
                    u_status, u_headers, u_body,
                    allow_empty_2xx=True, allow_json_sniff=True,
                )
            ):
                unauth_matched = True
                findings.append(_finding(
                    rule, "medium",
                    "Ресурс доступен без аутентификации",
                    f"{owner_tmpl['method']} {owner_parsed.path or '/'}: запрос без учётных данных получил HTTP {u_status}, эквивалентный ответу владельца.",
                    "Требуйте аутентификацию и проверяйте права доступа перед выдачей ресурса.",
                    owasp_api="API2:2023",
                    cwe="CWE-287",
                ))

        # 3. Optional cross-ID BOLA comparison when other_url != owner_url
        cross_bola_matched = False
        resp_other_own = None
        resp_owner_on_other = None
        if has_cross_url:
            other_headers, other_body = _build_access_request(other_tmpl)
            resp_other_own, err_detail = _run_step(
                client, other_target_url, other_tmpl["method"], other_headers, other_body, requests_made + 1
            )
            if resp_other_own is None:
                return _access_error(
                    err_detail,
                    method_str=method_label,
                    baseline_r=owner_resp,
                    probe_r=other_resp,
                )
            o_own_st, o_own_h, o_own_b = resp_other_own
            captured_responses.append(resp_other_own)
            observations.append(
                {
                    "role": "other_own",
                    "url": _safe_obs_url(other_target_url),
                    "method": other_tmpl["method"],
                    "status": o_own_st,
                    "bytes": len(o_own_b),
                    "sha256": hashlib.sha256(o_own_b).hexdigest(),
                }
            )

            owner_headers, owner_body = _build_access_request(owner_tmpl)
            resp_owner_on_other, err_detail = _run_step(
                client, other_target_url, owner_tmpl["method"], owner_headers, owner_body, requests_made + 1
            )
            if resp_owner_on_other is None:
                return _access_error(
                    err_detail,
                    method_str=method_label,
                    baseline_r=resp_other_own,
                    probe_r=resp_other_own,
                )
            ow_o_st, ow_o_h, ow_o_b = resp_owner_on_other
            captured_responses.append(resp_owner_on_other)
            observations.append(
                {
                    "role": "owner_on_other",
                    "url": _safe_obs_url(other_target_url),
                    "method": owner_tmpl["method"],
                    "status": ow_o_st,
                    "bytes": len(ow_o_b),
                    "sha256": hashlib.sha256(ow_o_b).hexdigest(),
                }
            )
            if (
                200 <= o_own_st < 300
                and 200 <= ow_o_st < 300
                and _responses_equivalent(
                    o_own_st, o_own_h, o_own_b,
                    ow_o_st, ow_o_h, ow_o_b,
                    allow_empty_2xx=True, allow_json_sniff=True,
                )
            ):
                cross_bola_matched = True
                findings.append(_finding(
                    rule, "medium",
                    "Перекрёстный доступ к чужому идентификатору (Cross-ID BOLA)",
                    f"{owner_tmpl['method']} {other_parsed.path or '/'}: первая запись получила HTTP {ow_o_st}, эквивалентный ответу владельца ресурса.",
                    "Привязывайте проверку владения объекта к текущей сессии для каждого идентификатора.",
                ))

        # 4. Safe HTTP verb tampering for access_kind="function" when primary access was denied
        verb_tamper_matched = False
        verb_matched_resp = None
        if (
            access_kind == "function"
            and verb_tampering
            and 200 <= owner_resp[0] < 300
            and other_resp[0] in (401, 403, 405)
            and not (accessible and same)
        ):
            alt_method = "GET" if other_tmpl["method"] != "GET" else "HEAD"
            alt_headers = dict(other_tmpl["replay_headers"])
            if other_tmpl["authorization"]:
                alt_headers["Authorization"] = other_tmpl["authorization"]
            if other_tmpl["cookie"]:
                alt_headers["Cookie"] = other_tmpl["cookie"]
            resp_alt, err_detail = _run_step(
                client, owner_url, alt_method, alt_headers, None, requests_made + 1
            )
            if resp_alt is None:
                return _access_error(err_detail, method_str=method_label)
            a_st, a_h, a_b = resp_alt
            captured_responses.append(resp_alt)
            observations.append(
                {
                    "role": "other_verb_alt",
                    "url": _safe_obs_url(owner_url),
                    "method": alt_method,
                    "status": a_st,
                    "bytes": len(a_b),
                    "sha256": hashlib.sha256(a_b).hexdigest(),
                }
            )
            if 200 <= a_st < 300 and (
                alt_method == "HEAD"
                or _responses_equivalent(
                    owner_resp[0], owner_resp[1], owner_resp[2],
                    a_st, a_h, a_b,
                    allow_empty_2xx=True, allow_json_sniff=True,
                )
            ):
                verb_tamper_matched = True
                verb_matched_resp = resp_alt
                findings.append(_finding(
                    "active.function-access", "medium",
                    "Обход проверки функции сменой HTTP-метода",
                    f"{alt_method} {owner_parsed.path or '/'}: вторая роль получила HTTP {a_st} вместо HTTP {other_resp[0]} на {other_tmpl['method']}.",
                    "Применяйте проверку прав ко всем HTTP-методам маршрута и отклоняйте неподдерживаемые глаголы.",
                ))
            elif other_tmpl["method"] != "POST" and _mutation_allowed(owner_parsed, scope_text):
                ov_headers, ov_body = _build_access_request(other_tmpl)
                ov_headers["X-HTTP-Method-Override"] = owner_tmpl["method"]
                resp_ov, err_detail = _run_step(
                    client, owner_url, "POST", ov_headers, ov_body, requests_made + 1
                )
                if resp_ov is None:
                    return _access_error(err_detail, method_str=method_label)
                ov_st, ov_h, ov_b = resp_ov
                captured_responses.append(resp_ov)
                observations.append(
                    {
                        "role": "other_method_override",
                        "url": _safe_obs_url(owner_url),
                        "method": f"POST+X-HTTP-Method-Override:{owner_tmpl['method']}",
                        "status": ov_st,
                        "bytes": len(ov_b),
                        "sha256": hashlib.sha256(ov_b).hexdigest(),
                    }
                )
                if 200 <= ov_st < 300 and _responses_equivalent(
                    owner_resp[0], owner_resp[1], owner_resp[2],
                    ov_st, ov_h, ov_b,
                    allow_empty_2xx=True, allow_json_sniff=True,
                ):
                    verb_tamper_matched = True
                    verb_matched_resp = resp_ov
                    findings.append(_finding(
                        "active.function-access", "medium",
                        "Обход проверки функции через X-HTTP-Method-Override",
                        f"POST (X-HTTP-Method-Override: {owner_tmpl['method']}) {owner_parsed.path or '/'}: вторая роль получила HTTP {ov_st} вместо HTTP {other_resp[0]}.",
                        "Отключите небезопасное переопределение метода или выполняйте авторизацию после определения итогового метода.",
                    ))

    diag_resp = other_resp
    diag_baseline = owner_resp
    diag_probe = other_resp
    if not (accessible and same):
        if unauth_matched and resp_unauth is not None:
            diag_resp = resp_unauth
            diag_baseline = owner_resp
            diag_probe = resp_unauth
        elif cross_bola_matched and resp_other_own is not None and resp_owner_on_other is not None:
            diag_resp = resp_owner_on_other
            diag_baseline = resp_other_own
            diag_probe = resp_owner_on_other
        elif verb_tamper_matched and verb_matched_resp is not None:
            diag_resp = verb_matched_resp
            diag_baseline = owner_resp
            diag_probe = verb_matched_resp

    match_label = (
        "пустые 2xx совпали"
        if both_empty and same
        else (
            "SHA-256 совпали"
            if same_sha256
            else ("JSON совпал структурно" if same else "ответы различаются")
        )
    )
    extras: list[str] = []
    if include_unauth:
        u_obs = next((o for o in observations if o.get("role") == "unauth"), None)
        if u_obs:
            extras.append(f"unauth: HTTP {u_obs['status']}" + (" (совпал)" if unauth_matched else ""))
    if has_cross_url:
        extras.append("cross-ID: найден" if cross_bola_matched else "cross-ID: закрыт")
    if verb_tamper_matched:
        extras.append("verb-tamper: найден")
    detail_str = (
        f"Владелец: HTTP {observations[0]['status']}, {observations[0]['bytes']} байт; "
        f"вторая запись: HTTP {observations[1]['status']}, {observations[1]['bytes']} байт; "
        f"{match_label}"
    )
    if extras:
        detail_str += "; " + "; ".join(extras)
    return {
        "results": [{
            "scenario": "access",
            "status": "finding" if findings else "clear",
            "detail": detail_str[:_MAX_DETAIL_CHARS],
            "diagnostics": _access_diag(
                method_str=method_label,
                resp=diag_resp,
                baseline_r=diag_baseline,
                probe_r=diag_probe,
            ),
        }],
        "findings": findings,
        "requests": requests_made,
        "comparison": observations,
        "method": method_label,
    }
