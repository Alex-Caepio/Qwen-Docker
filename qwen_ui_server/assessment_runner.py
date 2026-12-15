"""Bounded, opt-in HTTP checks for explicitly scoped assessment URLs."""

from __future__ import annotations

from contextlib import contextmanager
import difflib
import hashlib
import http.client
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request

from qwen_common import parse_raw_http_head

from .constants import (
    ACCESS_KINDS,
    API_CHECKS,
    API_CHECK_LABELS,
    API_CHECK_RULES,
    API_MUTATING_CHECKS,
    DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    DEFAULT_REQUEST_DEADLINE_SECONDS,
    GET_ONLY_SCENARIOS,
    MAX_ACCESS_REQUESTS,
    MAX_API_REQUESTS,
    MAX_CUSTOM_HEADERS,
    MAX_HTTP_REQUESTS,
    MAX_OPENAPI_BYTES,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_URL_LENGTH,
    MUTATING_METHODS,
    MUTATING_METHOD_SET,
    PARAMETER_LOCATIONS,
    PARAMETER_SCENARIOS,
    PARAMETER_SCENARIO_ORDER,
    EXTRA_RULE_CLASSIFICATION,
    RULE_CLASSIFICATION,
    SCENARIOS,
    SCENARIO_CLASSIFICATION,
    SUPPORTED_METHODS,
)
from .http_client import (
    is_loopback_host,
    NoRedirectHandler,
    RequestCancelledError,
    SAFE_REPLAY_HEADERS,
    SSRFBlockedError,
    build_safe_opener,
    format_network_error,
    is_local_or_private_http_host,
    is_sensitive_header_name,
    scoped_cancel_event,
    validate_custom_headers,
)
from .probe_diagnostics import (
    VOLATILE_JSON_KEYS as _VOLATILE_JSON_KEYS,
    build_diagnostics,
    build_finding,
    decode_json_body,
    diff_json_nodes,
    is_meaningful_response,
    json_key_diff,
    mutate_query_param,
    responses_equivalent,
    safe_obs_url,
    strip_volatile_json,
)
from .scope_policy import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    CURRENT_IP_VALIDATOR as _CURRENT_IP_VALIDATOR,
    ResponseTooLarge,
    ScopePolicy,
    build_scope_ip_validator,
    emit_assessment_progress,
    get_current_ip_validator,
    is_safe_path,
    mutation_allowed,
    parse_private_ip_opt_ins,
    parse_scope_policy,
    query_matches_scope,
    scoped_ip_policy,
    target_in_scope,
    url_origin,
    validate_private_header,
    validate_target_ip_literal,
    validate_target_url,
)
from .setup_vars import (
    ANY_PLACEHOLDER_RE as _ANY_PLACEHOLDER_RE,
    PLACEHOLDER_RE as _PLACEHOLDER_RE,
    SETUP_SECRETS_COLLECTOR as _SETUP_SECRETS_COLLECTOR,
    SETUP_SECRET_NAME_RE as _SETUP_SECRET_NAME_RE,
    VAR_NAME_RE as _VAR_NAME_RE,
    apply_setup_vars,
    collect_setup_secrets,
    execute_setup_request,
    extract_json_dot_value,
    is_trackable_setup_secret,
    record_setup_secrets,
    scrub_setup_secrets_output,
    substitute_json_text,
    validate_setup_request,
)

_MAX_DETAIL_CHARS = 240
_NoRedirect = NoRedirectHandler

_SQL_ERROR_SIGNATURES = (
    "sql syntax",
    "mysql syntax",
    "check the manual that corresponds to your",
    "mariadb server version",
    "mysqli_sql_exception",
    "warning: mysql",
    "sqlite error",
    "sqlite3.operationalerror",
    "sqlite3::sqlexception",
    "sqlite_error",
    "unrecognized token:",
    "psycopg2.errors",
    "postgresql error",
    "pg_query()",
    "pg::syntaxerror",
    "syntax error at or near",
    "unterminated quoted string",
    "psqlexception",
    "ora-01756",
    "ora-00933",
    "ora-00921",
    "quoted string not properly terminated",
    "unclosed quotation mark",
    "incorrect syntax near",
    "odbc sql server driver",
    "microsoft ole db provider for sql server",
    "system.data.sqlclient.sqlexception",
    "sqlstate[",
    "pdoexception",
    "java.sql.sqlexception",
)


def _eval_cors_headers(
    headers,
    expected_origin: str,
    *,
    allow_uncredentialed: bool = False,
) -> tuple[str, str] | None:
    """Inspect CORS response headers for arbitrary reflection, null origin, or wildcard+credentials."""
    if not headers:
        return None
    acao = (headers.get("access-control-allow-origin") or "").strip()
    if not acao:
        return None
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
    if expected_origin != "null" and acao == expected_origin:
        if acac:
            return (
                "medium",
                "Access-Control-Allow-Origin отражает пробный Origin, Access-Control-Allow-Credentials: true.",
            )
        if allow_uncredentialed:
            return (
                "low",
                f"Access-Control-Allow-Origin отражает обходной Origin ({expected_origin}) из-за слабой проверки домена.",
            )
    if acao == "*" and acac:
        return (
            "medium",
            "Access-Control-Allow-Origin: * используется вместе с Access-Control-Allow-Credentials: true.",
        )
    if acao.lower() == "null":
        if acac:
            return (
                "medium",
                "Access-Control-Allow-Origin: null разрешён вместе с Access-Control-Allow-Credentials: true.",
            )
        return (
            "low",
            "Access-Control-Allow-Origin разрешает ненадёжный Origin: null.",
        )
    return None


def _is_meaningful_equivalent_access(resp_a, resp_b) -> bool:
    """Return True when both 2xx responses carry equivalent meaningful non-empty payloads."""
    st_a, h_a, b_a = resp_a
    st_b, h_b, b_b = resp_b
    if not (200 <= st_a < 300 and 200 <= st_b < 300):
        return False
    if st_a == 204 or st_b == 204:
        return False
    if not (_is_meaningful_response(h_a, b_a) and _is_meaningful_response(h_b, b_b)):
        return False
    return _responses_equivalent(
        st_a, h_a, b_a,
        st_b, h_b, b_b,
        allow_empty_2xx=False,
        allow_json_sniff=True,
    )


def _access_equivalent_severity(resp_a, resp_b) -> str | None:
    """Return 'medium' for meaningful matching 2xx bodies, 'info' for empty 2xx/204, or None."""
    st_a, h_a, b_a = resp_a
    st_b, h_b, b_b = resp_b
    if not (200 <= st_a < 300 and 200 <= st_b < 300):
        return None
    if _is_meaningful_equivalent_access(resp_a, resp_b):
        return "medium"
    if _responses_equivalent(
        st_a, h_a, b_a,
        st_b, h_b, b_b,
        allow_empty_2xx=True,
        allow_json_sniff=True,
    ):
        return "info"
    return None

# Backward-compatible private aliases preserved for existing tests and callers.
_url = validate_target_url
_private_header = validate_private_header
_origin = url_origin
_safe_path = is_safe_path
_query_matches_scope = query_matches_scope
_in_scope = target_in_scope
_mutation_allowed = mutation_allowed
_parse_private_ip_opt_ins = parse_private_ip_opt_ins
_build_scope_ip_validator = build_scope_ip_validator
_validate_target_ip_literal = validate_target_ip_literal
_scoped_ip_policy = scoped_ip_policy
_mutate_query = mutate_query_param
_strip_volatile_json = strip_volatile_json
_decode_json_body = decode_json_body
_is_meaningful_response = is_meaningful_response
_responses_equivalent = responses_equivalent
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
    """Build finding with primary RULE_CLASSIFICATION or passive EXTRA_RULE_CLASSIFICATION tags."""
    extra_owasp, extra_cwe = EXTRA_RULE_CLASSIFICATION.get(rule, ("", ""))
    return build_finding(
        rule,
        severity,
        title,
        evidence,
        recommendation,
        owasp_api=owasp_api if owasp_api is not None else (extra_owasp or None),
        cwe=cwe if cwe is not None else (extra_cwe or None),
    )


_WEAK_REFERRER_POLICIES = frozenset({"unsafe-url", "no-referrer-when-downgrade"})
_KNOWN_REFERRER_POLICIES = frozenset({
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
})
_CSP_SCRIPT_DIRECTIVES = frozenset({
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
})


def _header_values(headers, name: str) -> list[str]:
    """Return all non-empty header values for a case-insensitive header name."""
    if not headers:
        return []
    if hasattr(headers, "get_all"):
        raw = headers.get_all(name)
    elif isinstance(headers, dict):
        name_l = name.lower()
        raw = [v for k, v in headers.items() if str(k).lower() == name_l]
    else:
        val = headers.get(name)
        raw = [val] if val else []
    return [str(v).strip() for v in (raw or []) if str(v).strip()]


def _collect_passive_header_findings(parsed, path: str, status: int, headers) -> list[dict]:
    """Inspect a baseline HTTP response passively without spending extra request budget."""
    findings: list[dict] = []
    ct_header = headers.get("content-type", "") if headers else ""
    ct_lower = str(ct_header).lower()
    if status < 400 and "text/html" in ct_lower:
        csp_values = [v.lower() for v in _header_values(headers, "content-security-policy")]
        if not csp_values:
            findings.append(_finding(
                "active.csp", "medium", "HTML без Content Security Policy",
                f"GET {path}: HTTP {status}; заголовок Content-Security-Policy отсутствует.",
                "Настройте Content Security Policy для HTML-страниц.",
            ))
        else:
            unsafe_hits: list[str] = []
            for policy_raw in csp_values:
                for directive in policy_raw.split(";"):
                    tokens = directive.strip().split()
                    if not tokens or tokens[0] not in _CSP_SCRIPT_DIRECTIVES:
                        continue
                    d_name = tokens[0]
                    for tok in tokens[1:]:
                        if tok in ("'unsafe-inline'", "'unsafe-eval'", "*"):
                            label = f"{d_name} {tok}"
                            if label not in unsafe_hits:
                                unsafe_hits.append(label)
            if unsafe_hits:
                findings.append(_finding(
                    "active.csp", "medium", "Ослабленный Content-Security-Policy (unsafe/wildcard)",
                    f"GET {path}: HTTP {status}; небезопасные директивы CSP ({', '.join(unsafe_hits[:4])}).",
                    "Уберите 'unsafe-inline', 'unsafe-eval' и '*' из default-src/script-src; используйте nonce или hash.",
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
        effective_rp = ""
        for rp_raw in _header_values(headers, "referrer-policy"):
            for tok in rp_raw.split(","):
                cand = tok.strip().lower()
                if cand in _KNOWN_REFERRER_POLICIES:
                    effective_rp = cand
        if not effective_rp or effective_rp in _WEAK_REFERRER_POLICIES:
            rp_detail = (
                "заголовок Referrer-Policy отсутствует."
                if not effective_rp
                else f"задан небезопасный Referrer-Policy: {effective_rp}."
            )
            findings.append(_finding(
                "active.referrer-policy", "low", "Слабый или отсутствующий Referrer-Policy для HTML",
                f"GET {path}: HTTP {status}; {rp_detail}",
                "Установите Referrer-Policy: strict-origin-when-cross-origin или no-referrer.",
            ))
    if (
        status < 400
        and ct_header
        and str(headers.get("x-content-type-options", "")).lower() != "nosniff"
    ):
        findings.append(_finding(
            "active.nosniff", "low", "Не задан X-Content-Type-Options: nosniff",
            f"GET {path}: HTTP {status}; заголовок nosniff отсутствует.",
            "Установите X-Content-Type-Options: nosniff.",
        ))
    is_https = parsed.scheme == "https"
    if status < 400 and is_https and not is_loopback_host(parsed.hostname or ""):
        hsts_vals = _header_values(headers, "strict-transport-security")
        hsts_valid = False
        for hval in hsts_vals:
            for part in hval.split(";"):
                k, _, v = part.strip().partition("=")
                if k.strip().lower() == "max-age":
                    raw_age = v.strip().strip('"').strip("'")
                    if raw_age.isdigit() and int(raw_age) > 0:
                        hsts_valid = True
                        break
            if hsts_valid:
                break
        if not hsts_valid:
            hsts_detail = (
                "заголовок Strict-Transport-Security отсутствует."
                if not hsts_vals
                else "Strict-Transport-Security не задаёт положительный max-age."
            )
            findings.append(_finding(
                "active.hsts", "medium", "Отсутствует или отключён HSTS для HTTPS",
                f"GET {path}: HTTP {status}; {hsts_detail}",
                "Установите Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            ))
    set_cookies = _header_values(headers, "set-cookie")
    if set_cookies:
        cookie_issues: list[tuple[str, list[str]]] = []
        has_critical_missing = False
        for sc in set_cookies:
            parts = sc.split(";")
            nv = parts[0].strip()
            if not nv:
                continue
            # Never log cookie values: extract only the sanitized cookie name before '='.
            raw_name = nv.split("=", 1)[0].strip() if "=" in nv else "<invalid>"
            cookie_name = re.sub(r"[\x00-\x1f\x7f\r\n]+", "", raw_name)[:64] or "<unnamed>"
            has_httponly = False
            has_secure = False
            samesite_val = ""
            for attr in parts[1:]:
                a = attr.strip()
                if not a:
                    continue
                a_key, has_eq, a_val = a.partition("=")
                a_key_l = a_key.strip().lower()
                if a_key_l == "httponly":
                    has_httponly = True
                elif a_key_l == "secure":
                    has_secure = True
                elif a_key_l == "samesite" and has_eq:
                    samesite_val = a_val.strip().lower()
            missing: list[str] = []
            if not has_httponly:
                missing.append("HttpOnly")
                has_critical_missing = True
            if (is_https or samesite_val == "none") and not has_secure:
                missing.append("Secure")
                has_critical_missing = True
            if samesite_val not in ("lax", "strict", "none"):
                missing.append("SameSite")
            if missing:
                cookie_issues.append((cookie_name, missing))
        if cookie_issues:
            summary = "; ".join(f"{name} (без {', '.join(flags)})" for name, flags in cookie_issues[:5])
            extra = f" (+{len(cookie_issues) - 5})" if len(cookie_issues) > 5 else ""
            findings.append(_finding(
                "active.cookie-flags",
                "medium" if has_critical_missing else "low",
                "Cookie без защитных флагов",
                f"GET {path}: HTTP {status}; Set-Cookie без флагов: {summary}{extra}.",
                "Добавьте HttpOnly, Secure (для HTTPS) и SameSite=Lax/Strict для чувствительных cookie.",
            ))
    return findings
_diff_json_nodes = diff_json_nodes
_json_key_diff = json_key_diff
_build_diagnostics = build_diagnostics
_safe_obs_url = safe_obs_url
_collect_setup_secrets = collect_setup_secrets
_is_trackable_setup_secret = is_trackable_setup_secret
_record_setup_secrets = record_setup_secrets
_extract_json_dot_value = extract_json_dot_value
_substitute_json_text = substitute_json_text
_apply_setup_vars = apply_setup_vars
_scrub_setup_secrets_output = scrub_setup_secrets_output


@contextmanager
def _default_opener(ip_validator=None):
    # urllib adds HTTP(S) handlers automatically while build_safe_opener disables
    # environment proxy variables, blocks HTTP redirects, and pins validated IPs.
    validator = ip_validator if ip_validator is not None else get_current_ip_validator()
    yield build_safe_opener(
        raise_on_redirect=False,
        ip_validator=validator,
        enforce_ssrf=True,
    )


_opener = _default_opener


@contextmanager
def open_http_client(ip_validator=None):
    """Open an SSRF-pinned, redirect-blocking HTTP client (honoring test _opener patches)."""
    if ip_validator is not None and _opener is _default_opener:
        with _opener(ip_validator=ip_validator) as client:
            yield client
    else:
        with _opener() as client:
            yield client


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
        if idx_crlf == -1 and idx_lf == -1:
            raise AssessmentInputError("В скопированном запросе нужна пустая строка перед телом.")
        parsed_head = parse_raw_http_head(raw, allow_leading_empty_lines=False)
        if parsed_head is None:
            raise AssessmentInputError("Поддерживаются только GET, POST, PUT, PATCH и DELETE в формате HTTP/1.x.")
        request_line, _, _, header_pairs, body = parsed_head
        head_end = idx_crlf if (idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf)) else idx_lf
        head_lines = raw[:head_end].replace("\r\n", "\n").split("\n")
        first = re.fullmatch(r"(GET|POST|PUT|PATCH|DELETE) (\S+) HTTP/1\.[01]", request_line)
        if not first:
            raise AssessmentInputError("Поддерживаются только GET, POST, PUT, PATCH и DELETE в формате HTTP/1.x.")
        method, target = first.groups()
        expected = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
        if target != expected:
            raise AssessmentInputError("Путь и query скопированного запроса должны совпадать с URL цели.")
        if len(header_pairs) != len(head_lines) - 1:
            raise AssessmentInputError("Некорректный заголовок скопированного запроса.")
        fields = {}
        for raw_key, raw_val in header_pairs:
            if not re.fullmatch(r"[A-Za-z0-9-]+", raw_key):
                raise AssessmentInputError("Некорректный заголовок скопированного запроса.")
            key = raw_key.lower()
            value = raw_val.lstrip(" \t")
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
        if parsed.scheme != "https" and not is_local_or_private_http_host(parsed.hostname):
            raise AssessmentInputError(
                "Учётные данные можно отправлять только по HTTPS или на локальный/приватный адрес."
            )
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


validate_request_template = _request_template
mutate_body = _mutate_body
validate_delay_ms = _delay
sleep_bounded = _sleep_bounded
format_fetch_error = _format_fetch_error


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


def _fetch_impl(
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
    truncate_on_limit: bool = False,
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
    sock_timeout = max(0.05, remaining)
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
    wire_truncated = False
    with response:
        status_code = response.getcode()
        reason_text = str(
            getattr(response, "reason", None)
            or getattr(response, "msg", None)
            or http.client.responses.get(status_code, "")
        )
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
                    chunk_timeout = max(0.05, remaining_read)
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
                if len(chunks) + len(chunk) > byte_limit:
                    if truncate_on_limit:
                        take = max(0, byte_limit - len(chunks))
                        if take:
                            chunks.extend(chunk[:take])
                        wire_truncated = True
                        break
                    limit_kib = byte_limit // 1024
                    raise ResponseTooLarge(f"Ответ цели превышает {limit_kib} КиБ")
                chunks.extend(chunk)
        return status_code, response.headers, bytes(chunks), reason_text, wire_truncated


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
    status, headers_out, body_out, _, _ = _fetch_impl(
        client,
        url,
        method,
        headers,
        read_body=read_body,
        body=body,
        request_deadline=request_deadline,
        overall_deadline=overall_deadline,
        cancel_event=cancel_event,
        max_bytes=max_bytes,
        truncate_on_limit=False,
    )
    return status, headers_out, body_out


fetch_http = _fetch


_REPLAY_METHODS = frozenset(SUPPORTED_METHODS) | {"HEAD", "OPTIONS"}
_REPLAY_MAX_REDIRECT_HOPS = 3
_MAX_REPLAY_PREVIEW_CHARS = 32768
_MAX_DIFF_LINES = 200


def _prepare_replay_request(
    data: dict, parsed
) -> tuple[str, dict[str, str], bytes | None]:
    """Validate HTTP Repeater inputs against size, header smuggling, and HTTPS credential rules."""
    raw = data.get("raw_request", "")
    raw_body_arg = data.get("body")
    raw_json_arg = data.get("json_body")
    if raw is None:
        raw = ""
    if not isinstance(raw, str):
        raise AssessmentInputError("Поле raw_request должно быть строкой.")

    req_headers: dict[str, str] = {}
    body_text = ""
    content_type = ""
    authorization = data.get("authorization", "") or ""
    cookie = data.get("cookie", "") or ""

    if raw:
        if raw_body_arg or raw_json_arg not in (None, ""):
            raise AssessmentInputError("Передайте либо raw_request, либо body/json_body.")
        if len(raw.encode("utf-8")) > MAX_REQUEST_BYTES or "\x00" in raw:
            raise AssessmentInputError("Скопированный запрос должен быть текстом до 16 КиБ.")
        idx_crlf = raw.find("\r\n\r\n")
        idx_lf = raw.find("\n\n")
        if idx_crlf == -1 and idx_lf == -1:
            raise AssessmentInputError("В скопированном запросе нужна пустая строка перед телом.")
        parsed_head = parse_raw_http_head(raw, allow_leading_empty_lines=False)
        if parsed_head is None:
            raise AssessmentInputError(
                "Поддерживаются только GET, POST, PUT, PATCH, DELETE, HEAD и OPTIONS в формате HTTP/1.x."
            )
        request_line, _, _, header_pairs, body_text = parsed_head
        head_end = idx_crlf if (idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf)) else idx_lf
        head_lines = raw[:head_end].replace("\r\n", "\n").split("\n")
        first = re.fullmatch(
            r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/1\.[01]",
            request_line,
        )
        if not first:
            raise AssessmentInputError(
                "Поддерживаются только GET, POST, PUT, PATCH, DELETE, HEAD и OPTIONS в формате HTTP/1.x."
            )
        method, target = first.groups()
        expected = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
        if target != expected:
            raise AssessmentInputError("Путь и query скопированного запроса должны совпадать с URL цели.")
        if len(header_pairs) != len(head_lines) - 1:
            raise AssessmentInputError("Некорректный заголовок скопированного запроса.")
        fields: dict[str, str] = {}
        raw_extra_headers: dict[str, str] = {}
        for raw_key, raw_val in header_pairs:
            if not re.fullmatch(r"[A-Za-z0-9-]+", raw_key):
                raise AssessmentInputError("Некорректный заголовок скопированного запроса.")
            key = raw_key.lower()
            value = raw_val.lstrip(" \t")
            if key in fields or any(ord(char) < 32 for char in value):
                raise AssessmentInputError("Повторяющийся или некорректный HTTP-заголовок.")
            fields[key] = value
            if key not in ("host", "content-length", "content-type", "authorization", "cookie"):
                raw_extra_headers[raw_key] = value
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
            if length != len(body_text.encode("utf-8")):
                raise AssessmentInputError("Content-Length не совпадает с телом запроса.")
        content_type = fields.get("content-type", "")
        authorization = authorization or fields.get("authorization", "")
        cookie = cookie or fields.get("cookie", "")
        if raw_extra_headers:
            try:
                req_headers.update(validate_custom_headers(raw_extra_headers))
            except ValueError as exc:
                raise AssessmentInputError(str(exc)) from exc
    else:
        raw_method = data.get("method", data.get("request_method", "GET"))
        if raw_method is None or raw_method == "":
            method = "GET"
        elif isinstance(raw_method, str):
            method = raw_method.strip().upper()
        else:
            raise AssessmentInputError("Некорректный HTTP-метод запроса.")
        if method not in _REPLAY_METHODS:
            raise AssessmentInputError(
                "Поддерживаются только методы GET, POST, PUT, PATCH, DELETE, HEAD и OPTIONS."
            )
        if raw_json_arg not in (None, "") and raw_body_arg not in (None, ""):
            raise AssessmentInputError("Передайте либо body, либо json_body.")
        if raw_json_arg not in (None, ""):
            if isinstance(raw_json_arg, (dict, list)):
                body_text = json.dumps(raw_json_arg, ensure_ascii=False, separators=(",", ":"))
            elif isinstance(raw_json_arg, str):
                body_text = raw_json_arg
            else:
                raise AssessmentInputError("Поле json_body должно быть JSON-объектом, массивом или строкой.")
            content_type = "application/json"
        elif raw_body_arg is not None:
            if not isinstance(raw_body_arg, str):
                raise AssessmentInputError("Тело запроса должно быть текстом до 16 КиБ.")
            body_text = raw_body_arg

    try:
        custom_headers = validate_custom_headers(data.get("custom_headers"))
    except ValueError as exc:
        raise AssessmentInputError(str(exc)) from exc
    req_headers.update(custom_headers)

    if data.get("content_type"):
        content_type = str(data.get("content_type"))
    if content_type:
        req_headers["content-type"] = _private_header(content_type, "Content-Type")
    if authorization:
        req_headers["authorization"] = _private_header(authorization, "Authorization")
    if cookie:
        req_headers["cookie"] = _private_header(cookie, "Cookie")

    body_bytes = body_text.encode("utf-8") if body_text else None
    if body_bytes is not None and len(body_bytes) > MAX_REQUEST_BYTES:
        raise AssessmentInputError("Тело запроса должно быть текстом до 16 КиБ.")
    if method in ("GET", "HEAD") and body_bytes:
        raise AssessmentInputError(f"Метод {method} не может содержать тело запроса.")

    if any(
        k in ("authorization", "cookie") or is_sensitive_header_name(k)
        for k in req_headers
    ):
        if parsed.scheme != "https" and not is_local_or_private_http_host(parsed.hostname):
            raise AssessmentInputError(
                "Учётные данные можно отправлять только по HTTPS или на локальный/приватный адрес."
            )

    wire_headers: dict[str, str] = {}
    for k, v in req_headers.items():
        header_title = "-".join(part.capitalize() for part in k.split("-"))
        wire_headers[header_title] = v
    return method, wire_headers, body_bytes


def _headers_to_dict(headers) -> dict[str, str]:
    """Normalize HTTP response headers to a clean dict preserving all key casing."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    if isinstance(headers, dict):
        items = list(headers.items())
    elif isinstance(headers, list):
        items = [(k, v) for pair in headers if isinstance(pair, (list, tuple)) and len(pair) == 2 for k, v in (pair,)]
    elif hasattr(headers, "items"):
        items = list(headers.items())
    else:
        return {}
    buckets: dict[str, tuple[str, list[str]]] = {}
    for raw_k, raw_v in items:
        k = str(raw_k or "").strip()
        if not k:
            continue
        k_low = k.lower()
        val = str(raw_v or "").strip()
        if k_low not in buckets:
            buckets[k_low] = (k, [val])
        else:
            buckets[k_low][1].append(val)
    for k_low, (orig_k, vals) in buckets.items():
        sep = "\n" if k_low == "set-cookie" else ", "
        out[orig_k] = sep.join(vals)
    return out


def _build_replay_diff(
    baseline: object,
    cur_status: int,
    cur_headers: dict[str, str],
    cur_body_text: str,
) -> dict | None:
    """Compute structural header, status, text, and JSON diffs against an optional baseline."""
    if baseline is None:
        return None
    if not isinstance(baseline, dict):
        raise AssessmentInputError("Поле baseline должно быть JSON-объектом.")
    raw_b_status = baseline.get("status")
    if raw_b_status is not None and (isinstance(raw_b_status, bool) or not isinstance(raw_b_status, int)):
        raise AssessmentInputError("Поле baseline.status должно быть целым числом.")
    b_headers_raw = _headers_to_dict(baseline.get("headers") or {})
    b_body_raw = baseline.get("body_preview", "")
    if b_body_raw is None:
        b_body_raw = ""
    if not isinstance(b_body_raw, str):
        raise AssessmentInputError("Поле baseline.body_preview должно быть строкой.")
    if len(b_body_raw.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise AssessmentInputError("Поле baseline.body_preview превышает допустимый размер 128 КиБ.")

    b_norm = {k.lower(): (k, v) for k, v in b_headers_raw.items()}
    c_norm = {k.lower(): (k, v) for k, v in cur_headers.items()}
    header_changes: list[dict[str, str]] = []
    for k_low in sorted(set(b_norm) | set(c_norm)):
        if k_low not in b_norm:
            orig_k, after_v = c_norm[k_low]
            header_changes.append({"header": orig_k, "kind": "added", "before": "", "after": after_v})
        elif k_low not in c_norm:
            orig_k, before_v = b_norm[k_low]
            header_changes.append({"header": orig_k, "kind": "removed", "before": before_v, "after": ""})
        elif b_norm[k_low][1] != c_norm[k_low][1]:
            orig_k, after_v = c_norm[k_low]
            header_changes.append({
                "header": orig_k,
                "kind": "changed",
                "before": b_norm[k_low][1],
                "after": after_v,
            })

    b_lines = b_body_raw.splitlines()
    c_lines = cur_body_text.splitlines()
    body_diff = list(
        difflib.unified_diff(
            b_lines,
            c_lines,
            fromfile="baseline",
            tofile="current",
            lineterm="",
        )
    )[:_MAX_DIFF_LINES]

    json_diff: dict[str, list[str]] | None = None
    try:
        b_json = json.loads(b_body_raw)
        c_json = json.loads(cur_body_text)
    except (ValueError, TypeError):
        b_json = None
        c_json = None
    if isinstance(b_json, (dict, list)) and isinstance(c_json, (dict, list)):
        added: set[str] = set()
        removed: set[str] = set()
        changed: set[str] = set()
        diff_json_nodes(b_json, c_json, added=added, removed=removed, changed=changed)
        json_diff = {
            "added": sorted(k for k in added if k)[:50],
            "removed": sorted(k for k in removed if k)[:50],
            "changed": sorted(k for k in changed if k)[:50],
        }

    return {
        "status_changed": (raw_b_status != cur_status) if raw_b_status is not None else False,
        "header_changes": header_changes[:50],
        "body_diff": body_diff,
        "json_diff": json_diff,
    }


def run_http_replay(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Execute a bounded single or multi-hop redirect-inspected HTTP request for Replay/Diff."""
    if cancel_event is not None and cancel_event.is_set():
        raise AssessmentCancelled("Проверка отменена")
    if not isinstance(data, dict):
        raise AssessmentInputError("Тело запроса должно быть JSON-объектом.")
    inspect_redirects = data.get("inspect_redirects", False)
    if not isinstance(inspect_redirects, bool):
        raise AssessmentInputError("Поле inspect_redirects должно быть булевым.")

    policy = parse_scope_policy(scope_text)
    cur_url = data.get("url")
    cur_parsed = validate_target_url(cur_url)
    if not target_in_scope(cur_parsed, policy):
        raise AssessmentInputError(
            "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или исключён)."
        )
    validate_target_ip_literal(cur_parsed, policy)

    cur_method, cur_headers, cur_body = _prepare_replay_request(data, cur_parsed)
    cur_origin = url_origin(cur_parsed)
    auth_stripped = False
    started = time.monotonic()
    overall_deadline = started + max(0.5, float(deadline_seconds)) * (
        2.0 if inspect_redirects else 1.0
    )

    redirects: list[dict] = []
    with scoped_ip_policy(policy, cur_parsed) as ip_validator, open_http_client() as client:
        try:
            status, headers, body, reason, wire_truncated = _fetch_impl(
                client,
                cur_url,
                cur_method,
                cur_headers,
                read_body=(cur_method != "HEAD"),
                body=cur_body,
                request_deadline=deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
                max_bytes=MAX_RESPONSE_BYTES,
                truncate_on_limit=True,
            )
            for hop in range(1, _REPLAY_MAX_REDIRECT_HOPS + 1):
                if not inspect_redirects or status not in (301, 302, 303, 307, 308):
                    break
                loc_vals = _header_values(headers, "location")
                if not loc_vals:
                    break
                raw_loc = loc_vals[0]
                joined = urljoin(cur_url, raw_loc)
                try:
                    sp_next = urlsplit(joined)
                    clean_next = urlunsplit((sp_next.scheme, sp_next.netloc, sp_next.path, sp_next.query, ""))
                    next_parsed = validate_target_url(clean_next)
                    if not target_in_scope(next_parsed, policy):
                        raise AssessmentInputError(
                            "Целевой URL редиректа вне разрешённого scope (SCOPE.md)."
                        )
                    validate_target_ip_literal(next_parsed, policy)
                except (AssessmentInputError, SSRFBlockedError, ValueError) as exc:
                    redirects.append({
                        "hop": hop,
                        "url": safe_obs_url(joined) or raw_loc[:256],
                        "status": int(status),
                        "location": raw_loc[:512],
                        "blocked": str(exc)[:256],
                    })
                    break

                redirects.append({
                    "hop": hop,
                    "url": safe_obs_url(clean_next),
                    "status": int(status),
                    "location": raw_loc[:512],
                })
                next_origin = url_origin(next_parsed)
                if next_origin != cur_origin:
                    auth_stripped = True
                if auth_stripped:
                    cur_headers = {
                        k: v
                        for k, v in cur_headers.items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                        and not is_sensitive_header_name(k)
                    }
                if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                    cur_method = "GET"
                    cur_body = None
                    cur_headers = {
                        k: v
                        for k, v in cur_headers.items()
                        if k.lower() not in ("content-type", "content-length")
                    }
                cur_url = clean_next
                cur_parsed = next_parsed
                cur_origin = next_origin
                ip_validator.update(next_parsed)
                status, headers, body, reason, wire_truncated = _fetch_impl(
                    client,
                    cur_url,
                    cur_method,
                    cur_headers,
                    read_body=(cur_method != "HEAD"),
                    body=cur_body,
                    request_deadline=deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                    max_bytes=MAX_RESPONSE_BYTES,
                    truncate_on_limit=True,
                )
        except SSRFBlockedError as exc:
            raise AssessmentInputError(str(exc)) from exc
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if isinstance(exc, (AssessmentCancelled, AssessmentTimedOut, AssessmentInputError)):
                raise
            raise AssessmentInputError(_format_fetch_error(exc)) from exc

    elapsed_ms = int(round((time.monotonic() - started) * 1000))
    resp_headers = _headers_to_dict(headers)
    body_bytes = len(body)
    body_sha256 = hashlib.sha256(body).hexdigest()
    body_text = body.decode("utf-8", "replace")
    body_preview = body_text[:_MAX_REPLAY_PREVIEW_CHARS]
    truncated = bool(wire_truncated or len(body_text) > _MAX_REPLAY_PREVIEW_CHARS)
    diff = _build_replay_diff(data.get("baseline"), int(status), resp_headers, body_preview)

    return {
        "status": int(status),
        "reason": reason[:128],
        "elapsed_ms": elapsed_ms,
        "headers": resp_headers,
        "body_preview": body_preview,
        "body_bytes": body_bytes,
        "body_sha256": body_sha256,
        "truncated": truncated,
        "redirects": redirects,
        "diff": diff,
    }


def get_assessment_catalog() -> dict:
    """Return canonical catalog of supported active HTTP, access, and API checks and limits."""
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
    policy = parse_scope_policy(scope_text)
    url = data.get("url")
    parsed = validate_target_url(url)
    if not target_in_scope(parsed, policy):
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

    setup_spec = validate_setup_request(
        data, parsed, policy, request_template_fn=validate_request_template
    )
    has_url_placeholders = isinstance(url, str) and "{{" in url
    method, location, request_body_template, content_type, authorization, cookie, replay_headers = validate_request_template(
        data, parsed, defer_body_json=setup_spec is not None
    )
    delay = validate_delay_ms(data)
    if method in MUTATING_METHOD_SET and not has_url_placeholders and not mutation_allowed(parsed, policy):
        raise AssessmentInputError(
            "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
        )
    validate_target_ip_literal(parsed, policy)
    if method in MUTATING_METHOD_SET and any(item in GET_ONLY_SCENARIOS for item in scenarios):
        raise AssessmentInputError("Для методов изменения доступны проверки параметров; заголовки, CORS и TRACE выполняются с GET.")
    if method in MUTATING_METHOD_SET and location in ("json", "form") and not (setup_spec is not None and "{{" in request_body_template):
        mutate_body(request_body_template, location, parameter, "")

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results: list[dict] = []
    findings: list[dict] = []
    requests = 0
    probe_id = secrets.token_hex(8)
    aborted_detail = ""
    scope_targets = (parsed, setup_spec["parsed"]) if setup_spec is not None else (parsed,)
    setup_secrets: tuple[str, ...] = ()
    with scoped_ip_policy(policy, *scope_targets) as scope_ip_validator, open_http_client() as client:
        if setup_spec is not None:
            requests += 1
            try:
                text_vars, raw_vars = execute_setup_request(
                    client,
                    setup_spec,
                    fetch_fn=fetch_http,
                    request_deadline=request_deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                )
                setup_secrets = record_setup_secrets(data, setup_spec["extract"], text_vars)
                effective_data = apply_setup_vars(
                    data, text_vars, raw_vars, extract_map=setup_spec["extract"]
                )
                url = effective_data.get("url")
                parsed = validate_target_url(url)
                if not target_in_scope(parsed, policy):
                    raise AssessmentInputError("Подставленный URL отсутствует в разделе «Разрешённые цели» SCOPE.md.")
                validate_target_ip_literal(parsed, policy)
                scope_ip_validator.update(parsed, setup_spec["parsed"])
                method, location, request_body_template, content_type, authorization, cookie, replay_headers = validate_request_template(
                    effective_data, parsed
                )
                if method in MUTATING_METHOD_SET and not mutation_allowed(parsed, policy):
                    raise AssessmentInputError(
                        "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
                    )
                if method in MUTATING_METHOD_SET and location in ("json", "form"):
                    mutate_body(request_body_template, location, parameter, "")
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = format_fetch_error(exc)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                aborted_detail = str(exc)[:_MAX_DETAIL_CHARS] if isinstance(exc, AssessmentInputError) else format_fetch_error(exc)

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

        total_scenarios = len(scenarios)
        for sc_idx, scenario in enumerate(scenarios):
            sc_owasp, sc_cwe = _scenario_tags(scenario, [])
            sc_method = _scenario_method(scenario)
            skip_outcome: tuple[str, str, int] | None = None
            if aborted_detail:
                skip_outcome = ("error", aborted_detail, 0)
            elif cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                skip_outcome = ("error", aborted_detail, 0)
            elif time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                skip_outcome = ("error", aborted_detail, 0)
            elif scenario in baseline_scenarios and baseline is None:
                skip_outcome = ("error", baseline_error, baseline_duration_ms)
            elif scenario != "headers" and requests >= MAX_HTTP_REQUESTS:
                skip_outcome = (
                    "inconclusive",
                    f"Достигнут лимит {MAX_HTTP_REQUESTS} запросов за один запуск проверки.",
                    0,
                )
            if skip_outcome is not None:
                skip_status, skip_detail, skip_dur = skip_outcome
                results.append({
                    "scenario": scenario,
                    "status": skip_status,
                    "detail": skip_detail,
                    "diagnostics": _build_diagnostics(
                        method=sc_method,
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=skip_dur,
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
                if total_scenarios > 1:
                    emit_assessment_progress(
                        completed=sc_idx + 1,
                        total=total_scenarios,
                        check=scenario,
                        check_status=skip_status,
                        findings_count=len(findings),
                        requests=requests,
                    )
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
                    findings.extend(_collect_passive_header_findings(parsed, path, status, headers))
                elif scenario == "cors":
                    origin = f"https://audit-{probe_id}.invalid"
                    target_host = (parsed.hostname or "").strip().lower().rstrip(".")
                    remaining_after = sum(1 for item in scenarios[sc_idx + 1:] if item != "headers")
                    cors_attempts = [("OPTIONS", origin, {"Origin": origin, "Access-Control-Request-Method": "GET"})]
                    bypass_origins: set[str] = set()
                    spare_after = MAX_HTTP_REQUESTS - (requests + 1) - remaining_after
                    if spare_after > 0:
                        cors_attempts.append(("GET", origin, {"Origin": origin}))
                    if spare_after > 1:
                        cors_attempts.append(("GET", "null", {"Origin": "null"}))
                    if target_host:
                        prefix_origin = f"https://evil.{target_host}"
                        suffix_origin = f"https://{target_host}.invalid"
                        if spare_after > 2:
                            cors_attempts.append(("GET", prefix_origin, {"Origin": prefix_origin}))
                            bypass_origins.add(prefix_origin)
                        if spare_after > 3:
                            cors_attempts.append(("GET", suffix_origin, {"Origin": suffix_origin}))
                            bypass_origins.add(suffix_origin)
                    for probe_method, probe_origin, probe_headers in cors_attempts:
                        requests += 1
                        sc_method = probe_method
                        last_resp = fetch(url, probe_method, probe_headers, read_body=False)
                        status, headers, _ = last_resp
                        cors_hit = (
                            _eval_cors_headers(
                                headers,
                                probe_origin,
                                allow_uncredentialed=(probe_origin in bypass_origins),
                            )
                            if status < 400
                            else None
                        )
                        if cors_hit is not None:
                            sev, msg = cors_hit
                            findings.append(_finding(
                                "active.cors",
                                sev,
                                "Небезопасная политика CORS",
                                f"{probe_method} {path}: HTTP {status}; {msg}",
                                "Разрешайте только доверенные Origin, не возвращайте null и не сочетайте wildcard (*) с credentials.",
                            ))
                            break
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
                    baseline_lower = baseline[2].decode("utf-8", "replace").lower()
                    probe_lower = response_body.decode("utf-8", "replace").lower()
                    if any(
                        term in probe_lower and term not in baseline_lower
                        for term in _SQL_ERROR_SIGNATURES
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
                    probe = f"{marker}j{{{{7*13}}}}j-{marker}e${{7*13}}e-{marker}r<%= 7*13 %>r"
                    expected_tokens = (
                        f"{marker}j91j".encode(),
                        f"{marker}e91e".encode(),
                        f"{marker}r91r".encode(),
                    )
                    target = _mutate_query(url, parameter, probe) if location == "query" else url
                    payload = _mutate_body(request_body_template, location, parameter, probe) if location in ("json", "form") else None
                    last_resp = fetch(target, body=payload)
                    bvp_baseline = baseline
                    bvp_probe = last_resp
                    status, headers, response_body = last_resp
                    if (
                        status < 400
                        and any(tok in response_body and tok not in baseline[2] for tok in expected_tokens)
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
                        method=sc_method,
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
                        method=sc_method,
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
                        method=sc_method,
                        path=path,
                        status=None,
                        headers=None,
                        body=None,
                        duration_ms=int(round((time.monotonic() - sc_started) * 1000)),
                        owasp_api=sc_owasp,
                        cwe=sc_cwe,
                    ),
                })
            if total_scenarios > 1:
                emit_assessment_progress(
                    completed=sc_idx + 1,
                    total=total_scenarios,
                    check=scenario,
                    check_status=results[-1]["status"],
                    findings_count=len(findings),
                    requests=requests,
                )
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
    policy = parse_scope_policy(scope_text)
    url = data.get("url")
    parsed = validate_target_url(url)
    access_kind = data.get("access_kind", "object")
    if access_kind not in ACCESS_KINDS:
        raise AssessmentInputError("Выберите проверку объекта (BOLA) или функции (BFLA).")
    if not target_in_scope(parsed, policy):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    delay = validate_delay_ms(data)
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
        acct_parsed = validate_target_url(acct_url)
        if not target_in_scope(acct_parsed, policy):
            raise AssessmentInputError(f"URL для {label} отсутствует в разделе «Разрешённые цели» SCOPE.md.")
        if url_origin(acct_parsed) != url_origin(parsed):
            raise AssessmentInputError(f"URL для {label} должен быть на том же origin, что и основной URL.")
        validate_target_ip_literal(acct_parsed, policy)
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
        method, location, body_str, content_type, authorization, cookie, replay_headers = validate_request_template(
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

    # Enforce mutation_allowed on every mutating request target pair before network
    required_mutations: list[tuple[str, object]] = [(owner_tmpl["method"], owner_parsed)]
    if other_tmpl["method"] in MUTATING_METHOD_SET:
        required_mutations.append((other_tmpl["method"], owner_parsed))
    if has_cross_url:
        if other_tmpl["method"] in MUTATING_METHOD_SET:
            required_mutations.append((other_tmpl["method"], other_parsed))
        if owner_tmpl["method"] in MUTATING_METHOD_SET:
            required_mutations.append((owner_tmpl["method"], other_parsed))
    for req_method, req_parsed in required_mutations:
        if req_method in MUTATING_METHOD_SET and not mutation_allowed(req_parsed, policy):
            raise AssessmentInputError(
                "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
            )

    validate_target_ip_literal(parsed, policy)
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
        return build_diagnostics(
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
                sleep_bounded(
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
            status, resp_headers, resp_body = fetch_http(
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
            detail = f"Ошибка запроса {err_idx}: {format_fetch_error(exc)}."[:_MAX_DETAIL_CHARS]
            return None, detail

    expected_steps = 2 + (1 if include_unauth else 0) + (2 if has_cross_url else 0)

    def _emit_step_progress(step_role: str, step_status: str) -> None:
        done_steps = len(observations)
        emit_assessment_progress(
            completed=done_steps,
            total=max(done_steps, expected_steps),
            check=step_role,
            check_status=step_status,
            findings_count=len(findings),
            requests=requests_made,
        )

    with scoped_ip_policy(policy, *scope_targets), open_http_client() as client:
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
            if index == 0:
                _emit_step_progress(tmpl["label"], "clear")

        owner_resp = captured_responses[0]
        other_resp = captured_responses[1]
        same_sha256 = observations[0]["sha256"] == observations[1]["sha256"]
        same_raw = _responses_equivalent(
            owner_resp[0], owner_resp[1], owner_resp[2],
            other_resp[0], other_resp[1], other_resp[2],
            allow_empty_2xx=True, allow_json_sniff=True,
        )
        same_sev = _access_equivalent_severity(owner_resp, other_resp)
        same = same_sev is not None
        meaningful_same = same_sev == "medium"
        accessible = all(200 <= item["status"] < 300 for item in observations[:2])
        both_empty = observations[0]["bytes"] == 0 and observations[1]["bytes"] == 0

        if accessible and same_sev is not None:
            title = (
                "Обе роли получают одинаковый ответ защищённой функции"
                if access_kind == "function"
                else "Обе учётные записи получают одинаковый объект"
            )
            if both_empty:
                match_reason = f"одинаковый пустой HTTP {observations[0]['status']} (0 байт; без полезной нагрузки)"
            elif not meaningful_same:
                match_reason = f"одинаковый пустой JSON/ответ HTTP {observations[0]['status']} (без полезной нагрузки)"
            elif same_sha256:
                match_reason = "HTTP 2xx и одинаковый SHA-256 тела"
            else:
                match_reason = "HTTP 2xx и структурно эквивалентный JSON-ответ"
            findings.append(_finding(
                rule, same_sev, title,
                f"{method_label} {owner_parsed.path or '/'}: обе сессии получили {match_reason}. Проверьте, ограничен ли доступ к {'функции' if access_kind == 'function' else 'объекту'}.",
                "Проверьте авторизацию на уровне функции или объекта и подтвердите доступ с независимых учётных записей.",
            ))
        _emit_step_progress(other_tmpl["label"], "finding" if (accessible and same) else "clear")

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
            unauth_sev = _access_equivalent_severity(owner_resp, resp_unauth)
            if unauth_sev is not None:
                unauth_matched = True
                findings.append(_finding(
                    rule, unauth_sev,
                    "Ресурс доступен без аутентификации",
                    f"{owner_tmpl['method']} {owner_parsed.path or '/'}: запрос без учётных данных получил HTTP {u_status}, эквивалентный ответу владельца.",
                    "Требуйте аутентификацию и проверяйте права доступа перед выдачей ресурса.",
                    owasp_api="API2:2023",
                    cwe="CWE-287",
                ))
            _emit_step_progress("unauth", "finding" if unauth_matched else "clear")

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
            _emit_step_progress("other_own", "clear")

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
            cross_sev = _access_equivalent_severity(resp_other_own, resp_owner_on_other)
            if cross_sev is not None:
                cross_bola_matched = True
                findings.append(_finding(
                    rule, cross_sev,
                    "Перекрёстный доступ к чужому идентификатору (Cross-ID BOLA)",
                    f"{owner_tmpl['method']} {other_parsed.path or '/'}: первая запись получила HTTP {ow_o_st}, эквивалентный ответу владельца ресурса.",
                    "Привязывайте проверку владения объекта к текущей сессии для каждого идентификатора.",
                ))
            _emit_step_progress("owner_on_other", "finding" if cross_bola_matched else "clear")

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
            if alt_method == "HEAD":
                alt_sev = (
                    "medium"
                    if (200 <= a_st < 300 and a_st != 204 and _is_meaningful_response(owner_resp[1], owner_resp[2]))
                    else ("info" if 200 <= a_st < 300 else None)
                )
            else:
                alt_sev = _access_equivalent_severity(owner_resp, resp_alt)
            alt_matched = alt_sev is not None
            if alt_sev is not None:
                verb_tamper_matched = True
                verb_matched_resp = resp_alt
                findings.append(_finding(
                    "active.function-access", alt_sev,
                    "Обход проверки функции сменой HTTP-метода",
                    f"{alt_method} {owner_parsed.path or '/'}: вторая роль получила HTTP {a_st} вместо HTTP {other_resp[0]} на {other_tmpl['method']}.",
                    "Применяйте проверку прав ко всем HTTP-методам маршрута и отклоняйте неподдерживаемые глаголы.",
                ))
            _emit_step_progress("other_verb_alt", "finding" if alt_matched else "clear")
            if not alt_matched and other_tmpl["method"] != "POST" and mutation_allowed(owner_parsed, policy):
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
                ov_sev = _access_equivalent_severity(owner_resp, resp_ov)
                if ov_sev is not None:
                    verb_tamper_matched = True
                    verb_matched_resp = resp_ov
                    findings.append(_finding(
                        "active.function-access", ov_sev,
                        "Обход проверки функции через X-HTTP-Method-Override",
                        f"POST (X-HTTP-Method-Override: {owner_tmpl['method']}) {owner_parsed.path or '/'}: вторая роль получила HTTP {ov_st} вместо HTTP {other_resp[0]}.",
                        "Отключите небезопасное переопределение метода или выполняйте авторизацию после определения итогового метода.",
                    ))
                _emit_step_progress("other_method_override", "finding" if verb_tamper_matched else "clear")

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
        "пустые или без полезной нагрузки 2xx"
        if accessible and same_raw and not meaningful_same
        else (
            "SHA-256 совпали"
            if same and same_sha256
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
