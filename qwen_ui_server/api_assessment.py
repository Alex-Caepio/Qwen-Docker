"""Small, scoped API probes inspired by the API security testing chapters."""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .assessment_runner import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    DEFAULT_REQUEST_DEADLINE_SECONDS,
    MAX_API_REQUESTS,
    MAX_OPENAPI_BYTES,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    MUTATING_METHOD_SET,
    ResponseTooLarge,
    _apply_setup_vars,
    _build_diagnostics,
    _delay,
    _execute_setup_request,
    _fetch,
    _finding,
    _format_fetch_error,
    _in_scope,
    _is_meaningful_response,
    _mutation_allowed,
    _opener,
    _origin,
    _record_setup_secrets,
    _request_template,
    _responses_equivalent,
    _scoped_ip_policy,
    _scrub_setup_secrets_output,
    _sleep_bounded,
    _url,
    _validate_setup_request,
    _validate_target_ip_literal,
    get_assessment_catalog,
)
from .http_client import SSRFBlockedError
from .openapi_assessment import (
    compare_response_against_schema,
    match_openapi_operation,
    parse_openapi_spec,
)


API_CHECKS = (
    "json_exposure",
    "graphql_schema",
    "jwt_none",
    "nosql_operator",
    "mass_assignment",
    "rate_limit",
    "ssrf_probe",
    "openapi_inventory",
)
API_MUTATING_CHECKS = ("nosql_operator", "mass_assignment")
API_CHECK_LABELS = {
    "json_exposure": "Чувствительные поля JSON и ошибки",
    "graphql_schema": "GraphQL schema, suggestions и batching",
    "jwt_none": "JWT alg=none",
    "nosql_operator": "NoSQL-оператор",
    "mass_assignment": "Массовое назначение (BOPLA)",
    "rate_limit": "Ограничение частоты (Rate Limit)",
    "ssrf_probe": "Безопасная проверка SSRF-параметра",
    "openapi_inventory": "OpenAPI инвентаризация и схема",
}
API_CHECK_RULES = {
    "json_exposure": ("api.sensitive-fields", "api.debug-error"),
    "graphql_schema": (
        "api.graphql-introspection",
        "api.graphql-suggestions",
        "api.graphql-batching",
    ),
    "jwt_none": ("api.jwt-none",),
    "nosql_operator": ("api.nosql-operator",),
    "mass_assignment": ("api.mass-assignment",),
    "rate_limit": ("api.rate-limit-missing",),
    "ssrf_probe": ("api.ssrf-surface",),
    "openapi_inventory": (
        "api.openapi-exposed",
        "api.openapi-drift",
        "api.undocumented-fields",
    ),
}
API_CHECK_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "json_exposure": ("API3:2023", "CWE-200"),
    "graphql_schema": ("API8:2023", "CWE-200"),
    "jwt_none": ("API2:2023", "CWE-287"),
    "nosql_operator": ("API8:2023", "CWE-943"),
    "mass_assignment": ("API3:2023", "CWE-915"),
    "rate_limit": ("API4:2023", "CWE-770"),
    "ssrf_probe": ("API7:2023", "CWE-918"),
    "openapi_inventory": ("API9:2023", "CWE-1059"),
}
DEFAULT_SENSITIVE_KEYS = (
    "password",
    "password_hash",
    "passwd",
    "api_key",
    "private_key",
    "secret_key",
    "ssn",
)
_NORMALIZED_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwordhash",
        "passwd",
        "apikey",
        "privatekey",
        "secretkey",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "idtoken",
        "sessiontoken",
        "mfasecret",
        "totpsecret",
        "creditcard",
        "cardnumber",
        "dob",
        "salary",
        "ssn",
        "clientsecret",
        "secret",
    }
)
_DEBUG_JSON_KEYS = frozenset(
    {"traceback", "stacktrace", "stack_trace", "stack", "exception", "debug_info", "inner_exception"}
)
_DEBUG_TEXT_PATTERNS = (
    ("Python Traceback", re.compile(r"traceback \(most recent call last\):", re.I)),
    ("Python File/Line", re.compile(r'file "[^"]+", line \d+', re.I)),
    ("JVM StackTrace", re.compile(r"\bat [a-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)", re.I)),
    ("Node.js StackTrace", re.compile(r"\bat\s+\S+\s+\([^)]+\.(?:js|ts|mjs):\d+:\d+\)", re.I)),
    ("DotNet StackTrace", re.compile(r"system\.[a-z0-9_.]+exception|at system\.", re.I)),
    ("Go Panic", re.compile(r"goroutine \d+ \[running\]:", re.I)),
    ("PHP Fatal Error", re.compile(r"fatal error:.*\.php on line \d+", re.I)),
    ("Werkzeug/Django Debug", re.compile(r"werkzeug debugger|django\.core\.exceptions|sqlalchemy\.exc\.", re.I)),
)
_RATE_LIMIT_HEADERS = frozenset(
    {
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "x-rate-limit-limit",
        "x-rate-limit-remaining",
        "x-rate-limit-reset",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "ratelimit",
        "ratelimit-policy",
        "retry-after",
    }
)
_PAGINATION_PARAM_NAMES = frozenset(
    {"limit", "per_page", "page_size", "pagesize", "size", "count", "take", "max"}
)
_URL_PARAM_HINT_NAMES = frozenset(
    {
        "url",
        "uri",
        "callback",
        "callback_url",
        "webhook",
        "webhook_url",
        "redirect",
        "redirect_url",
        "target",
        "target_url",
        "endpoint",
        "fetch",
        "fetch_url",
        "feed",
        "src",
        "dest",
        "return_url",
        "image_url",
        "avatar_url",
    }
)
_SSRF_DIFF_SIGNATURES = (
    "unsupported scheme",
    "unsupported protocol",
    "invalid scheme",
    "only http",
    "https required",
    "connection refused",
    "failed to fetch",
    "name or service not known",
    "econnrefused",
)
_FIELD_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_ENVELOPE_KEYS = ("data", "item", "result", "user")
_OPENAPI_CANDIDATE_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
MARKER_FIELD = "qwen_audit_marker"
INCONCLUSIVE_STATUSES = frozenset({401, 403, 404, 405, 429})
_GRAPHQL_INTROSPECTION_QUERY = "query QwenAuditSchema { __schema { queryType { name } } }"
_GRAPHQL_TYPE_FALLBACK_QUERY = 'query QwenAuditType { __type(name: "Query") { name fields { name } } }'
_GRAPHQL_BATCH_ALIAS_QUERY = (
    "query QwenAuditBatch { "
    + " ".join(f"a{i}: __typename" for i in range(1, 13))
    + " }"
)
_SAFE_CANDIDATE_EXTRA_FIELDS = {"role": "admin", "is_admin": True, "isAdmin": True}


class _ApiBudgetExhausted(RuntimeError):
    pass


def _valid_field_path(path: object) -> bool:
    if not isinstance(path, str) or not _FIELD_PATH_RE.fullmatch(path):
        return False
    parts = path.split(".")
    return all(bool(part) for part in parts)


def _json_object(raw: str) -> dict:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise AssessmentInputError("JSON-запрос должен быть текстом до 16 КиБ.")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise AssessmentInputError("Укажите корректный JSON-объект запроса.") from exc
    if not isinstance(value, dict):
        raise AssessmentInputError("Тело запроса должно быть JSON-объектом.")
    return value


def _json_response(headers, body: bytes):
    if "json" not in headers.get("content-type", "").lower():
        return None
    try:
        return json.loads(body)
    except (UnicodeDecodeError, ValueError):
        return None


def _normalize_key_name(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_non_empty_sensitive_value(value, *, depth: int = 0) -> bool:
    """Return True only when value is non-null, non-bool, and non-empty."""
    if depth > 6:
        return False
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, list):
        return any(_is_non_empty_sensitive_value(item, depth=depth + 1) for item in value[:25])
    if isinstance(value, dict):
        return any(_is_non_empty_sensitive_value(child, depth=depth + 1) for child in value.values())
    return False


def _sensitive_key_matches(value, *, depth: int = 0) -> set[str]:
    """Collect sensitive field names (never values!) with deeper array/object traversal."""
    if depth > 12:
        return set()
    matches: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                continue
            if (
                _normalize_key_name(key) in _NORMALIZED_SENSITIVE_KEYS
                and _is_non_empty_sensitive_value(child)
            ):
                matches.add(key.lower())
            matches.update(_sensitive_key_matches(child, depth=depth + 1))
    elif isinstance(value, list):
        for child in value[:25]:
            matches.update(_sensitive_key_matches(child, depth=depth + 1))
    return matches


def _detect_debug_leak(headers, body: bytes, decoded) -> list[str]:
    """Detect debug/stack-trace indicators in 4xx/5xx responses without storing values."""
    signals: list[str] = []
    if isinstance(decoded, dict):
        stack = [decoded]
        seen = 0
        while stack and seen < 100:
            cur = stack.pop()
            seen += 1
            for k, v in cur.items():
                if isinstance(k, str) and k.lower() in _DEBUG_JSON_KEYS and _is_non_empty_sensitive_value(v):
                    label = f"поле {k}"
                    if label not in signals:
                        signals.append(label)
                if isinstance(v, dict):
                    stack.append(v)
                elif isinstance(v, list):
                    for item in v[:10]:
                        if isinstance(item, dict):
                            stack.append(item)
    text = body.decode("utf-8", "replace")
    for label, pattern in _DEBUG_TEXT_PATTERNS:
        if pattern.search(text) and label not in signals:
            signals.append(label)
    return signals[:6]


def _nested_string(root: dict, path: str) -> tuple[dict, str, str]:
    node = root
    parts = path.split(".")
    for key in parts[:-1]:
        if not isinstance(node, dict) or key not in node:
            raise AssessmentInputError("Путь к строковому полю JSON не найден.")
        node = node[key]
    key = parts[-1]
    if not isinstance(node, dict) or not isinstance(node.get(key), str):
        raise AssessmentInputError("Проверяемое поле JSON должно содержать строку.")
    return node, key, node[key]


def _nested_get(root, path: str):
    node = root
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return None, False
        node = node[key]
    return node, True


def _nested_set(root: dict, path: str, value) -> None:
    """Set a nested JSON key path via dot notation, creating intermediate dicts safely."""
    node = root
    parts = path.split(".")
    for key in parts[:-1]:
        existing = node.get(key)
        if existing is None:
            existing = {}
            node[key] = existing
        elif not isinstance(existing, dict):
            raise AssessmentInputError("Промежуточный узел для dot-path не является объектом.")
        node = existing
    node[parts[-1]] = value


def _extract_persisted_fields(decoded, target_path: str, marker: str, extra_injected: dict) -> list[str]:
    """Check root and wrapped envelopes for persisted mass-assignment fields (names only)."""
    if not isinstance(decoded, dict):
        return []
    containers = [decoded]
    for env in _ENVELOPE_KEYS:
        child = decoded.get(env)
        if isinstance(child, dict):
            containers.append(child)
    persisted: list[str] = []
    for container in containers:
        val, ok = _nested_get(container, target_path)
        if ok and val == marker and target_path not in persisted:
            persisted.append(target_path)
        for k, expected in extra_injected.items():
            e_val, e_ok = _nested_get(container, k)
            if e_ok and e_val == expected and k not in persisted:
                persisted.append(k)
    return persisted


def _validate_extra_fields(raw_extra) -> tuple[bool, dict]:
    """Validate optional extra_fields bool toggle or custom dict for mass_assignment."""
    if raw_extra is None or raw_extra is False or raw_extra == "":
        return False, {}
    if raw_extra is True:
        return True, dict(_SAFE_CANDIDATE_EXTRA_FIELDS)
    if not isinstance(raw_extra, dict) or len(raw_extra) > 6:
        raise AssessmentInputError("extra_fields должен быть boolean или словарём до 6 полей.")
    cleaned: dict = {}
    for k, v in raw_extra.items():
        if not _valid_field_path(k) or k == MARKER_FIELD:
            raise AssessmentInputError("Некорректное имя поля в extra_fields.")
        if isinstance(v, (str, int, float, bool)):
            if isinstance(v, str) and len(v) > 256:
                raise AssessmentInputError("Значение поля extra_fields слишком длинное.")
            cleaned[k] = v
        elif isinstance(v, list) and len(v) <= 5 and all(isinstance(x, (str, int, bool)) for x in v):
            cleaned[k] = v
        else:
            raise AssessmentInputError("Значения extra_fields должны быть простыми скалярами.")
    return True, cleaned


def _unsigned_jwt(authorization: str, *, alg_value: str = "none") -> str:
    match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)", authorization, re.I)
    if not match:
        raise AssessmentInputError("Для JWT-пробы нужен подписанный Bearer JWT из трёх частей.")
    header_part, payload_part, _ = match.groups()
    try:
        header = json.loads(base64.urlsafe_b64decode(header_part + "=" * (-len(header_part) % 4)))
        payload = json.loads(base64.urlsafe_b64decode(payload_part + "=" * (-len(payload_part) % 4)))
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise AssessmentInputError("Некорректный JWT.") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict) or str(header.get("alg", "")).lower() in ("", "none"):
        raise AssessmentInputError("Для JWT-пробы нужен токен с алгоритмом подписи.")
    unsigned_header = base64.urlsafe_b64encode(
        json.dumps({"alg": alg_value, "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode()
    return f"Bearer {unsigned_header}.{payload_part}."


def _graphql_get_url(url: str, query_text: str = _GRAPHQL_INTROSPECTION_QUERY) -> str:
    parts = urlsplit(url)
    pairs = [
        (key, val)
        for key, val in parse_qsl(parts.query, keep_blank_values=True)
        if key != "query"
    ]
    pairs.append(("query", query_text))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def _mutate_query_param(url: str, parameter: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [
        (key, val)
        for key, val in parse_qsl(parts.query, keep_blank_values=True)
        if key != parameter
    ]
    pairs.append((parameter, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def _resolve_ssrf_target(
    data: dict,
    parsed,
    location: str,
    method: str,
    json_body: dict | None,
    template_body: str,
) -> tuple[str, str]:
    """Resolve (mode, param_or_path) for ssrf_probe, or raise AssessmentInputError."""
    raw_param = data.get("parameter") or ""
    raw_field = data.get("field") or ""
    use_body = location in ("json", "form") or (
        method in MUTATING_METHOD_SET and json_body is not None and location != "query"
    )
    if use_body:
        if location == "form" and not json_body:
            candidate = raw_param or raw_field
            if not _valid_field_path(candidate):
                raise AssessmentInputError("Для ssrf_probe укажите параметр form (parameter).")
            pairs = dict(parse_qsl(template_body, keep_blank_values=True))
            if candidate not in pairs:
                raise AssessmentInputError("Указанный параметр не найден в теле form.")
            return "form", candidate
        if not isinstance(json_body, dict):
            raise AssessmentInputError("Для ssrf_probe с JSON укажите корректный json_body.")
        candidate = raw_field or raw_param
        if not candidate:
            for k, v in json_body.items():
                if isinstance(k, str) and isinstance(v, str) and (
                    k.lower() in _URL_PARAM_HINT_NAMES or v.startswith(("http://", "https://"))
                ):
                    candidate = k
                    break
        if not _valid_field_path(candidate):
            raise AssessmentInputError("Для ssrf_probe укажите URL-поле (field или parameter).")
        val, ok = _nested_get(json_body, candidate)
        if not ok or not isinstance(val, str):
            raise AssessmentInputError("Проверяемое SSRF-поле JSON должно существовать и быть строкой.")
        return "json", candidate

    candidate = raw_param
    if not candidate:
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in _URL_PARAM_HINT_NAMES or v.startswith(("http://", "https://")):
                candidate = k
                break
    if not candidate and raw_field:
        candidate = raw_field.rsplit(".", 1)[-1]
    if not _valid_field_path(candidate):
        raise AssessmentInputError("Для ssrf_probe укажите URL-параметр (parameter или field).")
    return "query", candidate


def _count_json_items(decoded) -> int:
    if isinstance(decoded, list):
        return len(decoded)
    if isinstance(decoded, dict):
        for key in ("items", "data", "results", "records"):
            if isinstance(decoded.get(key), list):
                return len(decoded[key])
    return 0


def _resolve_mass_assignment_path(json_body: dict, field: str, checks: list[str]) -> str:
    if not field:
        return MARKER_FIELD
    val, ok = _nested_get(json_body, field)
    if ok:
        if isinstance(val, dict):
            return f"{field}.{MARKER_FIELD}"
        return MARKER_FIELD
    return field


def run_api_assessment(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Run bounded checks against explicit API endpoints."""
    url = data.get("url")
    parsed = _url(url)
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    checks = data.get("checks")
    if (
        not isinstance(checks, list)
        or not checks
        or len(checks) > len(API_CHECKS)
        or any(not isinstance(item, str) or item not in API_CHECKS for item in checks)
        or len(set(checks)) != len(checks)
    ):
        raise AssessmentInputError("Выберите поддерживаемые API-проверки без повторов.")
    delay = _delay(data)
    setup_spec = _validate_setup_request(data, parsed, scope_text)
    defer_subst = setup_spec is not None

    def _prepare_request_state(cur_data: dict, cur_parsed, *, deferred: bool):
        tmpl_data = dict(cur_data)
        raw_method_val = tmpl_data.get("request_method")
        if (
            not tmpl_data.get("raw_request")
            and not tmpl_data.get("body")
            and isinstance(tmpl_data.get("json_body"), str)
            and tmpl_data["json_body"]
            and isinstance(raw_method_val, str)
            and raw_method_val.strip().upper() in MUTATING_METHOD_SET
            and str(tmpl_data.get("parameter_location") or "").strip().lower() != "query"
        ):
            tmpl_data["body"] = tmpl_data["json_body"]
            if not tmpl_data.get("parameter_location"):
                tmpl_data["parameter_location"] = "json"

        m, loc, t_body, ct, auth, ck, r_headers = _request_template(
            tmpl_data, cur_parsed, defer_body_json=deferred
        )
        explicit_get = m == "GET" and bool(
            (isinstance(cur_data.get("raw_request"), str) and cur_data.get("raw_request").strip())
            or (isinstance(cur_data.get("request_method"), str) and cur_data.get("request_method").strip().upper() == "GET")
        )
        gql_get = "graphql_schema" in checks and explicit_get
        ssrf_mut = "ssrf_probe" in checks and (
            loc in ("json", "form")
            or m in MUTATING_METHOD_SET
            or (
                bool(cur_data.get("json_body"))
                and str(cur_data.get("parameter_location") or "").strip().lower() != "query"
            )
        )
        needs_mut = (
            m in MUTATING_METHOD_SET
            or any(item in checks for item in API_MUTATING_CHECKS)
            or ("graphql_schema" in checks and not gql_get)
            or ssrf_mut
        )
        cur_url_str = str(cur_data.get("url") or "")
        if needs_mut and not (deferred and "{{" in cur_url_str) and not _mutation_allowed(cur_parsed, scope_text):
            raise AssessmentInputError(
                f"Для {m if m in MUTATING_METHOD_SET else 'POST'}-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md."
            )

        u_jwt = ""
        u_jwt_mixed = ""
        if "jwt_none" in checks:
            if ck:
                raise AssessmentInputError("Для JWT-пробы уберите Cookie, чтобы исключить авторизацию через сессию.")
            if not (deferred and "{{" in auth):
                u_jwt = _unsigned_jwt(auth, alg_value="none")
                u_jwt_mixed = _unsigned_jwt(auth, alg_value="None")

        raw_field = cur_data.get("field", "")
        if raw_field is None:
            raw_field = ""
        if not isinstance(raw_field, str):
            raise AssessmentInputError("Поле field должно быть строкой.")
        if raw_field and not _valid_field_path(raw_field):
            raise AssessmentInputError("Укажите корректный путь к полю JSON длиной до 64 символов.")

        j_body = None
        if any(item in checks for item in ("nosql_operator", "mass_assignment")) or (
            "ssrf_probe" in checks
            and (
                loc == "json"
                or (m in MUTATING_METHOD_SET and cur_data.get("json_body") and loc != "query")
            )
        ):
            raw_jb = cur_data.get("json_body")
            if raw_jb is None or raw_jb == "":
                raw_jb = t_body if loc == "json" else ""
            if not (deferred and isinstance(raw_jb, str) and "{{" in raw_jb):
                j_body = _json_object(raw_jb)

        if "nosql_operator" in checks:
            if not raw_field:
                raise AssessmentInputError("Укажите путь к строковому полю JSON до 64 символов.")
            if j_body is not None:
                _nested_string(j_body, raw_field)

        cleanup_flag = cur_data.get("cleanup", False)
        if not isinstance(cleanup_flag, bool):
            raise AssessmentInputError("Поле cleanup должно быть булевым.")
        has_extra, extra_map = _validate_extra_fields(cur_data.get("extra_fields"))

        rb_url = cur_data.get("readback_url", "")
        if rb_url is None:
            rb_url = ""
        if not isinstance(rb_url, str):
            raise AssessmentInputError("readback_url должен быть строкой.")
        rb_parsed = None
        ma_target_path = MARKER_FIELD
        if "mass_assignment" in checks:
            if j_body is not None:
                ma_target_path = _resolve_mass_assignment_path(j_body, raw_field, checks)
                existing_val, exists = _nested_get(j_body, ma_target_path)
                if ma_target_path == MARKER_FIELD and MARKER_FIELD in j_body:
                    raise AssessmentInputError(f"Тело запроса уже содержит поле {MARKER_FIELD}.")
                if exists and isinstance(existing_val, str) and existing_val.startswith("audit-"):
                    raise AssessmentInputError(f"Тело запроса уже содержит маркер в {ma_target_path}.")
            if rb_url:
                check_rb_url = _PLACEHOLDER_SAFE(rb_url) if (deferred and "{{" in rb_url) else rb_url
                rb_parsed = _url(check_rb_url)
                if not _in_scope(rb_parsed, scope_text) or _origin(rb_parsed) != _origin(cur_parsed):
                    raise AssessmentInputError("URL чтения должен быть в scope и на том же origin.")
                _validate_target_ip_literal(rb_parsed, scope_text)

        ssrf_target = None
        if "ssrf_probe" in checks and not (deferred and j_body is None and loc == "json"):
            ssrf_target = _resolve_ssrf_target(cur_data, cur_parsed, loc, m, j_body, t_body)
            if (
                ssrf_target[0] in ("json", "form")
                and not (deferred and "{{" in cur_url_str)
                and not _mutation_allowed(cur_parsed, scope_text)
            ):
                raise AssessmentInputError(
                    f"Для {m if m in MUTATING_METHOD_SET else 'POST'}-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md."
                )

        parsed_spec_obj = None
        spec_url_str = ""
        spec_url_parsed = None
        if "openapi_inventory" in checks:
            raw_spec_text = cur_data.get("openapi_spec")
            raw_spec_url = cur_data.get("openapi_url")
            if raw_spec_text is not None and raw_spec_text != "":
                parsed_spec_obj = parse_openapi_spec(raw_spec_text, base_url=cur_url_str)
            elif raw_spec_url is not None and raw_spec_url != "":
                if not isinstance(raw_spec_url, str):
                    raise AssessmentInputError("openapi_url должен быть строкой.")
                check_spec_url = (
                    _PLACEHOLDER_SAFE(raw_spec_url)
                    if (deferred and "{{" in raw_spec_url)
                    else raw_spec_url
                )
                spec_url_parsed = _url(check_spec_url)
                if not _in_scope(spec_url_parsed, scope_text) or _origin(spec_url_parsed) != _origin(cur_parsed):
                    raise AssessmentInputError("openapi_url должен быть в scope и на том же origin.")
                _validate_target_ip_literal(spec_url_parsed, scope_text)
                spec_url_str = raw_spec_url

        return {
            "url": cur_url_str,
            "parsed": cur_parsed,
            "method": m,
            "location": loc,
            "template_body": t_body,
            "content_type": ct,
            "authorization": auth,
            "cookie": ck,
            "replay_headers": r_headers,
            "graphql_is_get": gql_get,
            "unsigned_jwt": u_jwt,
            "unsigned_jwt_mixed": u_jwt_mixed,
            "field": raw_field,
            "json_body": j_body,
            "readback_url": rb_url,
            "readback": rb_parsed,
            "ma_target_path": ma_target_path,
            "has_extra": has_extra,
            "extra_fields": extra_map,
            "cleanup": cleanup_flag,
            "ssrf_target": ssrf_target,
            "parsed_spec": parsed_spec_obj,
            "openapi_url": spec_url_str,
            "openapi_parsed": spec_url_parsed,
        }

    def _PLACEHOLDER_SAFE(val: str) -> str:
        return re.sub(r"\{\{[A-Za-z_][A-Za-z0-9_]{0,31}\}\}", "x", val)

    state = _prepare_request_state(data, parsed, deferred=defer_subst)
    _validate_target_ip_literal(parsed, scope_text)

    scope_targets_list = [parsed]
    for extra_t in (
        state["readback"],
        state["openapi_parsed"],
        setup_spec["parsed"] if setup_spec is not None else None,
    ):
        if extra_t is not None and extra_t not in scope_targets_list:
            scope_targets_list.append(extra_t)

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results: list[dict] = []
    findings: list[dict] = []
    count = 0
    probe_id = secrets.token_hex(8)
    aborted_detail = ""
    budget_detail = ""
    setup_secrets: tuple[str, ...] = ()
    spec_summary = state["parsed_spec"]["spec_summary"] if state["parsed_spec"] else None

    with _scoped_ip_policy(scope_text, *scope_targets_list) as scope_policy, _opener() as client:
        if setup_spec is not None:
            count += 1
            try:
                text_vars, raw_vars = _execute_setup_request(
                    client,
                    setup_spec,
                    request_deadline=request_deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                )
                setup_secrets = _record_setup_secrets(
                    data, setup_spec["extract"], text_vars
                )
                eff_data = _apply_setup_vars(
                    data, text_vars, raw_vars, extract_map=setup_spec["extract"]
                )
                eff_url = eff_data.get("url")
                eff_parsed = _url(eff_url)
                if not _in_scope(eff_parsed, scope_text):
                    raise AssessmentInputError("Подставленный URL отсутствует в разделе «Разрешённые цели» SCOPE.md.")
                _validate_target_ip_literal(eff_parsed, scope_text)
                state = _prepare_request_state(eff_data, eff_parsed, deferred=False)
                post_targets = [
                    t
                    for t in (
                        eff_parsed,
                        state["readback"],
                        state["openapi_parsed"],
                        setup_spec["parsed"],
                    )
                    if t is not None
                ]
                scope_policy.update(*post_targets)
                if state["parsed_spec"] is not None:
                    spec_summary = state["parsed_spec"]["spec_summary"]
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = _format_fetch_error(exc)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                aborted_detail = str(exc)[:240] if isinstance(exc, AssessmentInputError) else _format_fetch_error(exc)

        headers = dict(state["replay_headers"])
        if state["authorization"]:
            headers["Authorization"] = state["authorization"]
        if state["cookie"]:
            headers["Cookie"] = state["cookie"]

        def fetch(
            target,
            req_method="GET",
            body=None,
            override_headers=None,
            req_content_type=None,
            *,
            no_delay: bool = False,
            read_body: bool = True,
            max_bytes: int = MAX_RESPONSE_BYTES,
        ):
            nonlocal count
            if count >= MAX_API_REQUESTS:
                raise _ApiBudgetExhausted(
                    f"Достигнут лимит {MAX_API_REQUESTS} запросов за один запуск API-проверки."
                )
            if count and not no_delay:
                _sleep_bounded(
                    delay,
                    cancel_event=cancel_event,
                    overall_deadline=overall_deadline,
                )
            elif cancel_event is not None and cancel_event.is_set():
                raise AssessmentCancelled("Проверка отменена")
            elif time.monotonic() > overall_deadline:
                raise AssessmentTimedOut("Превышен общий лимит времени проверки")
            count += 1
            request_headers = dict(headers) if override_headers is None else dict(override_headers)
            if body is not None:
                request_headers["Content-Type"] = req_content_type or "application/json"
            return _fetch(
                client,
                target,
                req_method,
                request_headers,
                read_body=read_body,
                body=body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
                max_bytes=max_bytes,
            )

        url = state["url"]
        parsed = state["parsed"]
        method = state["method"]
        location = state["location"]
        template_body = state["template_body"]
        content_type = state["content_type"]
        path = parsed.path or "/"

        def _api_check_method(chk: str) -> str:
            if chk == "graphql_schema":
                return "GET" if state["graphql_is_get"] else "POST"
            if chk in ("nosql_operator", "mass_assignment"):
                return method if method in ("POST", "PUT", "PATCH") else "POST"
            if chk == "rate_limit":
                return method
            if chk == "ssrf_probe":
                ssrf_t = state.get("ssrf_target")
                if ssrf_t and ssrf_t[0] in ("json", "form"):
                    return method if method in MUTATING_METHOD_SET else "POST"
                return method if method in MUTATING_METHOD_SET else "GET"
            return method

        def _api_finding(
            method_str: str,
            rule: str,
            severity: str,
            title: str,
            evidence: str,
            recommendation: str,
            **kw,
        ) -> dict:
            item = _finding(rule, severity, title, evidence, recommendation, **kw)
            item["method"] = method_str
            return item

        def _api_check_tags(chk: str, added_findings: list[dict]) -> tuple[str, str]:
            if added_findings:
                first_f = added_findings[0]
                return first_f.get("owasp_api", ""), first_f.get("cwe", "")
            return API_CHECK_CLASSIFICATION.get(chk, ("API8:2023", "CWE-200"))

        def _make_api_diag(
            chk: str,
            *,
            req_m: str,
            resp=None,
            duration_ms: int = 0,
            added_findings: list[dict] | None = None,
            bvp_b=None,
            bvp_p=None,
        ) -> dict:
            owasp_api, cwe = _api_check_tags(chk, added_findings or [])
            return _build_diagnostics(
                method=req_m,
                path=path,
                status=resp[0] if resp else None,
                headers=resp[1] if resp else None,
                body=resp[2] if resp else None,
                duration_ms=duration_ms,
                owasp_api=owasp_api,
                cwe=cwe,
                baseline_resp=bvp_b,
                probe_resp=bvp_p,
            )

        for check in checks:
            default_method = _api_check_method(check)
            if aborted_detail:
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _make_api_diag(check, req_m=default_method),
                })
                continue
            if budget_detail:
                results.append({
                    "scenario": check,
                    "status": "inconclusive",
                    "detail": budget_detail,
                    "diagnostics": _make_api_diag(check, req_m=default_method),
                })
                continue
            if cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _make_api_diag(check, req_m=default_method),
                })
                continue
            if time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _make_api_diag(check, req_m=default_method),
                })
                continue

            before = len(findings)
            check_started = time.monotonic()
            diag_method = default_method
            last_resp = None
            bvp_baseline = None
            bvp_probe = None
            try:
                detail = ""
                http_error = False
                inconclusive = False

                if check == "json_exposure":
                    req_method = method
                    diag_method = req_method
                    req_body = (
                        template_body.encode("utf-8")
                        if (req_method in MUTATING_METHOD_SET and location in ("json", "form"))
                        else None
                    )
                    req_ct = content_type if req_body is not None else None
                    last_resp = fetch(
                        url, req_method, req_body, req_content_type=req_ct
                    )
                    status, response_headers, response_body = last_resp
                    decoded = _json_response(response_headers, response_body)
                    detail = f"{req_method} HTTP {status}; JSON: {'да' if decoded is not None else 'нет'}"
                    if status < 300 and decoded is not None:
                        matches = sorted(_sensitive_key_matches(decoded))
                        detail += f"; подозрительных имён: {len(matches)}"
                        if matches:
                            findings.append(_api_finding(
                                req_method,
                                "api.sensitive-fields",
                                "info",
                                "Ответ JSON содержит потенциально чувствительные поля",
                                f"{req_method} {path}: HTTP {status}; имена полей: {', '.join(matches[:12])}. Значения не сохранены. Проверьте необходимость их выдачи.",
                                "Возвращайте только поля, нужные клиенту, и проверьте доступ к каждому объекту.",
                            ))
                    elif status >= 400:
                        debug_signals = _detect_debug_leak(response_headers, response_body, decoded)
                        if debug_signals:
                            detail += f"; отладочные признаки: {len(debug_signals)}"
                            findings.append(_api_finding(
                                req_method,
                                "api.debug-error",
                                "medium",
                                "Ответ об ошибке раскрывает отладочную информацию",
                                f"{req_method} {path}: HTTP {status}; признаки ({', '.join(debug_signals)}). Содержимое ответа не сохранено.",
                                "Отключите режим отладки и стек-трейсы в ответах клиенту.",
                            ))
                    http_error = status >= 500 and len(findings) == before
                    inconclusive = status in INCONCLUSIVE_STATUSES and len(findings) == before

                elif check == "graphql_schema":
                    def _run_gql(q_payload):
                        if state["graphql_is_get"] and isinstance(q_payload, dict) and "query" in q_payload:
                            return fetch(_graphql_get_url(url, q_payload["query"]), "GET")
                        return fetch(
                            url,
                            "POST",
                            json.dumps(q_payload, ensure_ascii=False).encode("utf-8"),
                            req_content_type="application/json",
                        )

                    req_method = "GET" if state["graphql_is_get"] else "POST"
                    diag_method = req_method
                    last_resp = _run_gql({"query": _GRAPHQL_INTROSPECTION_QUERY})
                    status, response_headers, response_body = last_resp
                    http_error = status >= 500
                    inconclusive = status in INCONCLUSIVE_STATUSES
                    decoded = _json_response(response_headers, response_body)
                    schema = (
                        decoded.get("data", {}).get("__schema")
                        if isinstance(decoded, dict) and isinstance(decoded.get("data"), dict)
                        else None
                    )
                    schema_ok = isinstance(schema, dict) and isinstance(schema.get("queryType"), dict)
                    if status < 300 and schema_ok:
                        findings.append(_api_finding(
                            req_method,
                            "api.graphql-introspection",
                            "info",
                            "GraphQL introspection доступна",
                            f"{req_method} {path}: HTTP {status}; сервер вернул __schema.queryType. Схема и данные не сохранены.",
                            "Решите, должна ли схема быть доступна этому клиенту; проверьте авторизацию полей.",
                        ))

                    is_gql_endpoint = isinstance(decoded, dict) and ("data" in decoded or "errors" in decoded)
                    type_checked = False
                    suggest_found = False
                    batch_found = False
                    if not http_error and not inconclusive and is_gql_endpoint:
                        # Fallback __type(name: "Query") if __schema was blocked
                        if not schema_ok:
                            type_checked = True
                            resp_t = _run_gql({"query": _GRAPHQL_TYPE_FALLBACK_QUERY})
                            last_resp = resp_t
                            st_t, rh_t, rb_t = resp_t
                            if st_t >= 500:
                                http_error = True
                            else:
                                dec_t = _json_response(rh_t, rb_t)
                                type_obj = (
                                    dec_t.get("data", {}).get("__type")
                                    if isinstance(dec_t, dict) and isinstance(dec_t.get("data"), dict)
                                    else None
                                )
                                if st_t < 300 and isinstance(type_obj, dict) and (
                                    isinstance(type_obj.get("name"), str) or isinstance(type_obj.get("fields"), list)
                                ):
                                    schema_ok = True
                                    findings.append(_api_finding(
                                        req_method,
                                        "api.graphql-introspection",
                                        "info",
                                        "GraphQL introspection доступна через __type",
                                        f"{req_method} {path}: HTTP {st_t}; __schema заблокирован, но __type(name: \"Query\") вернул метаданные схемы.",
                                        "Отключите __schema и __type introspection в production, если схема не должна быть публичной.",
                                    ))

                        # Field suggestion leak ("Did you mean") probe with common near-miss field names
                        if not http_error:
                            suggest_query = (
                                "query QwenAuditSuggest { "
                                f"user_ items_ account_ node_ viewer_ qwenAuditInvalidField_{probe_id[:6]} "
                                "}"
                            )
                            resp_s = _run_gql({"query": suggest_query})
                            last_resp = resp_s
                            st_s, rh_s, rb_s = resp_s
                            if st_s >= 500:
                                http_error = True
                            else:
                                dec_s = _json_response(rh_s, rb_s)
                                errs = dec_s.get("errors") if isinstance(dec_s, dict) else None
                                if isinstance(errs, list) and any(
                                    isinstance(e, dict)
                                    and isinstance(e.get("message"), str)
                                    and "did you mean" in e["message"].lower()
                                    for e in errs
                                ):
                                    suggest_found = True
                                    findings.append(_api_finding(
                                        req_method,
                                        "api.graphql-suggestions",
                                        "info",
                                        "GraphQL раскрывает подсказки имён полей",
                                        f"{req_method} {path}: HTTP {st_s}; на неизвестное поле сервер ответил подсказкой 'Did you mean'.",
                                        "Отключите field suggestions в GraphQL на production-окружении.",
                                    ))

                        # Bounded 12-alias / array batching probe
                        if not http_error:
                            resp_b = _run_gql({"query": _GRAPHQL_BATCH_ALIAS_QUERY})
                            last_resp = resp_b
                            st_b, rh_b, rb_b = resp_b
                            if st_b >= 500:
                                http_error = True
                            else:
                                dec_b = _json_response(rh_b, rb_b)
                                data_b = dec_b.get("data") if isinstance(dec_b, dict) else None
                                alias_ok = (
                                    st_b < 300
                                    and isinstance(data_b, dict)
                                    and all(f"a{i}" in data_b for i in range(1, 13))
                                )
                                if alias_ok:
                                    batch_found = True
                                    findings.append(_api_finding(
                                        req_method,
                                        "api.graphql-batching",
                                        "low",
                                        "GraphQL разрешает множественные алиасы в одном запросе",
                                        f"{req_method} {path}: HTTP {st_b}; запрос с 12 алиасами (__typename) выполнен без ограничения.",
                                        "Ограничьте число алиасов, глубину и сложность GraphQL-запросов и примените rate limit.",
                                    ))
                                elif not state["graphql_is_get"] and st_b not in INCONCLUSIVE_STATUSES:
                                    diag_method = "POST"
                                    arr_payload = [
                                        {"query": "query QwenAuditArr1 { __typename }"},
                                        {"query": "query QwenAuditArr2 { __typename }"},
                                    ]
                                    resp_arr = fetch(
                                        url,
                                        "POST",
                                        json.dumps(arr_payload).encode("utf-8"),
                                        req_content_type="application/json",
                                    )
                                    last_resp = resp_arr
                                    st_arr, rh_arr, rb_arr = resp_arr
                                    if st_arr >= 500:
                                        http_error = True
                                    else:
                                        dec_arr = _json_response(rh_arr, rb_arr)
                                        if (
                                            st_arr < 300
                                            and isinstance(dec_arr, list)
                                            and len(dec_arr) == 2
                                            and all(isinstance(x, dict) and "data" in x for x in dec_arr)
                                        ):
                                            batch_found = True
                                            findings.append(_api_finding(
                                                "POST",
                                                "api.graphql-batching",
                                                "low",
                                                "GraphQL разрешает пакетное выполнение (batching)",
                                                f"POST {path}: HTTP {st_arr}; массив из нескольких GraphQL-операций выполнен за один HTTP-запрос.",
                                                "Отключите batching или учитывайте стоимость каждой операции в rate limit.",
                                            ))

                    final_status = last_resp[0] if last_resp else status
                    detail = f"{diag_method} HTTP {final_status}; introspection: {'доступна' if schema_ok else 'не обнаружена'}"
                    if type_checked and schema_ok:
                        detail += " (__type)"
                    if suggest_found:
                        detail += "; suggestions: да"
                    if batch_found:
                        detail += "; batching: да"

                elif check == "jwt_none":
                    req_method = method
                    diag_method = req_method
                    req_body = (
                        template_body.encode("utf-8")
                        if (req_method in MUTATING_METHOD_SET and location in ("json", "form"))
                        else None
                    )
                    req_ct = content_type if req_body is not None else None
                    auth_headers = {**state["replay_headers"], "Authorization": state["authorization"]}
                    unauth_headers = dict(state["replay_headers"])
                    baseline_resp = fetch(
                        url, req_method, req_body, override_headers=auth_headers, req_content_type=req_ct
                    )
                    baseline_status, baseline_headers, baseline_body = baseline_resp
                    last_resp = baseline_resp
                    unauth_resp = fetch(
                        url, req_method, req_body, override_headers=unauth_headers, req_content_type=req_ct
                    )
                    unauth_status, unauth_headers_resp, unauth_body = unauth_resp
                    last_resp = unauth_resp
                    bvp_baseline = baseline_resp
                    bvp_probe = unauth_resp
                    http_error = baseline_status >= 500 or unauth_status >= 500
                    inconclusive = baseline_status in INCONCLUSIVE_STATUSES or unauth_status in (404, 405, 429)
                    unauth_failed = unauth_status >= 400 or not _responses_equivalent(
                        baseline_status,
                        baseline_headers,
                        baseline_body,
                        unauth_status,
                        unauth_headers_resp,
                        unauth_body,
                        allow_empty_2xx=True,
                        allow_json_sniff=True,
                    )
                    if 200 <= baseline_status < 300 and not unauth_failed:
                        inconclusive = True
                        detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; endpoint не потребовал Authorization"
                    elif (
                        200 <= baseline_status < 300
                        and unauth_failed
                        and not http_error
                        and unauth_status not in (404, 405, 429)
                    ):
                        matched = False
                        matched_variant = ""
                        probe_resp = fetch(
                            url,
                            req_method,
                            req_body,
                            override_headers={**state["replay_headers"], "Authorization": state["unsigned_jwt"]},
                            req_content_type=req_ct,
                        )
                        probe_status, probe_headers, probe_body = probe_resp
                        last_resp = probe_resp
                        bvp_probe = probe_resp
                        http_error = http_error or probe_status >= 500
                        last_probe_status = probe_status
                        if 200 <= probe_status < 300 and _responses_equivalent(
                            baseline_status,
                            baseline_headers,
                            baseline_body,
                            probe_status,
                            probe_headers,
                            probe_body,
                            allow_empty_2xx=True,
                            allow_json_sniff=True,
                        ):
                            matched = True
                            matched_variant = "none"
                        elif not http_error and probe_status not in (404, 405, 429):
                            probe2_resp = fetch(
                                url,
                                req_method,
                                req_body,
                                override_headers={**state["replay_headers"], "Authorization": state["unsigned_jwt_mixed"]},
                                req_content_type=req_ct,
                            )
                            probe2_status, probe2_headers, probe2_body = probe2_resp
                            last_resp = probe2_resp
                            bvp_probe = probe2_resp
                            http_error = http_error or probe2_status >= 500
                            last_probe_status = probe2_status
                            if 200 <= probe2_status < 300 and _responses_equivalent(
                                baseline_status,
                                baseline_headers,
                                baseline_body,
                                probe2_status,
                                probe2_headers,
                                probe2_body,
                                allow_empty_2xx=True,
                                allow_json_sniff=True,
                            ):
                                matched = True
                                matched_variant = "None"
                        if last_probe_status in (404, 405, 429):
                            inconclusive = True
                        detail = (
                            f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}/none:{last_probe_status}; "
                            f"{'совпали' if matched else 'различаются'}"
                        )
                        if matched and not http_error:
                            findings.append(_api_finding(
                                req_method,
                                "api.jwt-none",
                                "medium",
                                "Неподписанный JWT получил тот же приватный ответ",
                                f"{req_method} {path}: без токена HTTP {unauth_status}, исходный и alg={matched_variant} JWT дали эквивалентный HTTP {last_probe_status}. Токены и claims не сохранены; проверьте приватность endpoint.",
                                "Отклоняйте alg=none, проверяйте подпись и ожидаемый алгоритм на сервере.",
                            ))
                    elif not (200 <= baseline_status < 300):
                        detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; нет базового 2xx"
                    elif http_error:
                        detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; ошибка сервера"
                    else:
                        detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; проверка не завершена"

                elif check == "nosql_operator":
                    nosql_method = method if method in ("POST", "PUT", "PATCH") else "POST"
                    diag_method = nosql_method
                    j_body = state["json_body"]
                    field = state["field"]
                    baseline_payload = json.dumps(j_body, ensure_ascii=False).encode("utf-8")
                    baseline_resp = fetch(
                        url, nosql_method, baseline_payload, req_content_type="application/json"
                    )
                    baseline_status, baseline_headers, baseline_body = baseline_resp
                    last_resp = baseline_resp
                    http_error = baseline_status >= 500
                    inconclusive = baseline_status in INCONCLUSIVE_STATUSES
                    meaningful = (
                        200 <= baseline_status < 300
                        and _is_meaningful_response(baseline_headers, baseline_body)
                    )
                    if not meaningful:
                        detail = f"{nosql_method} HTTP {baseline_status}; базовый ответ пустой или не 2xx"
                    else:
                        changed_eq = json.loads(json.dumps(j_body))
                        node, key, original = _nested_string(changed_eq, field)
                        node[key] = {"$eq": original}
                        probe_resp = fetch(
                            url, nosql_method, json.dumps(changed_eq, ensure_ascii=False).encode("utf-8"), req_content_type="application/json"
                        )
                        probe_status, probe_headers, probe_body = probe_resp
                        last_resp = probe_resp
                        bvp_baseline = baseline_resp
                        bvp_probe = probe_resp
                        http_error = http_error or probe_status >= 500
                        inconclusive = inconclusive or probe_status in INCONCLUSIVE_STATUSES
                        eq_matches_baseline = (
                            200 <= probe_status < 300
                            and _responses_equivalent(
                                baseline_status,
                                baseline_headers,
                                baseline_body,
                                probe_status,
                                probe_headers,
                                probe_body,
                                allow_empty_2xx=False,
                                allow_json_sniff=True,
                            )
                        )
                        if not http_error and not inconclusive and eq_matches_baseline:
                            changed_ne = json.loads(json.dumps(j_body))
                            neg_node, neg_key, _ = _nested_string(changed_ne, field)
                            neg_node[neg_key] = {"$ne": original}
                            neg_resp = fetch(
                                url, nosql_method, json.dumps(changed_ne, ensure_ascii=False).encode("utf-8"), req_content_type="application/json"
                            )
                            neg_status, neg_headers, neg_body = neg_resp
                            last_resp = neg_resp
                            bvp_probe = neg_resp
                            http_error = http_error or neg_status >= 500
                            inconclusive = inconclusive or neg_status in INCONCLUSIVE_STATUSES
                            eq_differs_from_neg = not _responses_equivalent(
                                probe_status,
                                probe_headers,
                                probe_body,
                                neg_status,
                                neg_headers,
                                neg_body,
                                allow_empty_2xx=False,
                                allow_json_sniff=True,
                            )
                            detail = (
                                f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}/$ne:{neg_status}; "
                                f"{'совпало только $eq' if eq_differs_from_neg else 'совпало и с $ne'}"
                            )
                            if not http_error and not inconclusive and eq_differs_from_neg:
                                findings.append(_api_finding(
                                    nosql_method,
                                    "api.nosql-operator",
                                    "low",
                                    "Строковое поле приняло JSON-оператор с тем же результатом",
                                    f"{nosql_method} {path}, поле {field}: исходное значение и $eq дали эквивалентный HTTP {probe_status}, отличный от $ne (HTTP {neg_status}). Это диагностический сигнал, требующий ручной проверки.",
                                    "Ограничьте типы входных полей и не передавайте непроверенные операторы в запросы к БД.",
                                ))
                        else:
                            detail = f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}; ответы различаются"

                elif check == "mass_assignment":
                    write_method = method if method in ("POST", "PUT", "PATCH") else "POST"
                    diag_method = write_method
                    j_body = state["json_body"]
                    ma_target_path = state["ma_target_path"]
                    marker = f"audit-{secrets.token_hex(8)}"
                    changed = json.loads(json.dumps(j_body))
                    _nested_set(changed, ma_target_path, marker)

                    extra_injected: dict = {}
                    if state["has_extra"]:
                        explicit_extra_dict = isinstance(data.get("extra_fields"), dict)
                        for ek, ev in state["extra_fields"].items():
                            cur_val, exists = _nested_get(changed, ek)
                            if ek == ma_target_path:
                                continue
                            if not exists or (explicit_extra_dict and cur_val != ev):
                                _nested_set(changed, ek, ev)
                                extra_injected[ek] = ev

                    if state["cleanup"] and write_method in ("PUT", "PATCH") and count >= MAX_API_REQUESTS - 1:
                        raise _ApiBudgetExhausted(
                            f"Достигнут лимит {MAX_API_REQUESTS} запросов (нет резерва для cleanup)."
                        )

                    write_resp = fetch(
                        url, write_method, json.dumps(changed, ensure_ascii=False).encode("utf-8"), req_content_type="application/json"
                    )
                    write_status, write_headers, write_body = write_resp
                    last_resp = write_resp
                    http_error = write_status >= 500
                    inconclusive = write_status in INCONCLUSIVE_STATUSES
                    detail = f"{write_method} HTTP {write_status}; чтение не выполнено"
                    persisted_fields: list[str] = []

                    def _can_cleanup_created(c_parsed) -> bool:
                        if _mutation_allowed(c_parsed, scope_text):
                            return True
                        base_p = parsed.path or "/"
                        if not base_p.strip("/"):
                            return False
                        c_p = c_parsed.path or "/"
                        return (
                            _mutation_allowed(parsed, scope_text)
                            and _origin(c_parsed) == _origin(parsed)
                            and _in_scope(c_parsed, scope_text)
                            and c_p.startswith(base_p.rstrip("/") + "/")
                        )

                    if 200 <= write_status < 300:
                        write_decoded = _json_response(write_headers, write_body)
                        persisted_fields.extend(
                            _extract_persisted_fields(write_decoded, ma_target_path, marker, extra_injected)
                        )
                        loc_header = (write_headers.get("location") or "").strip() if write_headers else ""
                        resolved_loc = ""
                        if write_status == 201 and loc_header:
                            candidate_loc = urljoin(url, loc_header)
                            try:
                                loc_parsed = _url(candidate_loc)
                                if _in_scope(loc_parsed, scope_text) and _origin(loc_parsed) == _origin(parsed):
                                    resolved_loc = candidate_loc
                            except AssessmentInputError:
                                resolved_loc = ""

                        post_cleanup_target = ""
                        post_cleanup_skipped_scope = False
                        if state["cleanup"] and write_method == "POST" and resolved_loc and resolved_loc != url:
                            loc_c_parsed = _url(resolved_loc)
                            if _can_cleanup_created(loc_c_parsed):
                                post_cleanup_target = resolved_loc
                            else:
                                post_cleanup_skipped_scope = True

                        will_run_cleanup = state["cleanup"] and (
                            write_method in ("PUT", "PATCH") or bool(post_cleanup_target)
                        )
                        explicit_rb = state["readback_url"]
                        effective_rb = explicit_rb or resolved_loc or (url if (not persisted_fields and write_method in ("PUT", "PATCH")) else "")
                        if effective_rb and (not will_run_cleanup or count + 1 < MAX_API_REQUESTS):
                            read_resp = fetch(effective_rb)
                            read_status, response_headers, response_body = read_resp
                            last_resp = read_resp
                            http_error = read_status >= 500
                            inconclusive = read_status in INCONCLUSIVE_STATUSES
                            detail = f"{write_method} HTTP {write_status}; GET HTTP {read_status}"
                            decoded_rb = _json_response(response_headers, response_body)
                            if read_status < 300:
                                for f_name in _extract_persisted_fields(decoded_rb, ma_target_path, marker, extra_injected):
                                    if f_name not in persisted_fields:
                                        persisted_fields.append(f_name)
                        elif effective_rb:
                            detail = f"{write_method} HTTP {write_status}; чтение пропущено (резерв cleanup)"
                        else:
                            detail = f"{write_method} HTTP {write_status}; проверка ответа записи"

                        if persisted_fields:
                            rb_note = f", затем GET {urlsplit(effective_rb).path or '/'}" if (effective_rb and "GET HTTP" in detail) else " в ответе записи"
                            findings.append(_api_finding(
                                write_method,
                                "api.mass-assignment",
                                "low",
                                "Неожиданное поле сохранилось в объекте",
                                f"{write_method} {path}{rb_note}: поля {', '.join(persisted_fields)} сохранились в ответе. Значения не сохранены; проверьте разрешённые поля вручную.",
                                "Применяйте список разрешённых полей для записи и проверяйте права на изменение каждого поля.",
                            ))

                        if state["cleanup"]:
                            if write_method == "POST":
                                if post_cleanup_target and count < MAX_API_REQUESTS:
                                    c_st, _, _ = fetch(post_cleanup_target, "DELETE", read_body=False)
                                    detail += f"; cleanup DELETE HTTP {c_st}"
                                elif post_cleanup_skipped_scope:
                                    detail += "; cleanup пропущен (URL вне «Разрешённые изменения»)"
                            elif write_method in ("PUT", "PATCH") and count < MAX_API_REQUESTS:
                                c_st, _, _ = fetch(
                                    url,
                                    write_method,
                                    json.dumps(j_body, ensure_ascii=False).encode("utf-8"),
                                    req_content_type="application/json",
                                    read_body=False,
                                )
                                detail += f"; cleanup {write_method} HTTP {c_st}"

                elif check == "rate_limit":
                    req_method = method
                    diag_method = req_method
                    rl_body = (
                        template_body.encode("utf-8")
                        if (req_method in MUTATING_METHOD_SET and location in ("json", "form"))
                        else None
                    )
                    rl_ct = content_type if rl_body is not None else None
                    statuses: list[int] = []
                    saw_rl_headers = False
                    saw_429 = False
                    first_resp = None
                    first_body_decoded = None
                    for idx in range(4):
                        resp_rl = fetch(
                            url,
                            req_method,
                            rl_body,
                            req_content_type=rl_ct,
                            no_delay=True,
                        )
                        last_resp = resp_rl
                        st, rh, rb = resp_rl
                        statuses.append(st)
                        if st == 429:
                            saw_429 = True
                            break
                        if idx == 0:
                            first_resp = resp_rl
                            first_body_decoded = _json_response(rh, rb)
                            if st >= 500:
                                http_error = True
                                break
                            if st in INCONCLUSIVE_STATUSES:
                                inconclusive = True
                                break
                        elif st >= 500:
                            http_error = True
                            break
                        if rh and any(k.lower() in _RATE_LIMIT_HEADERS for k in rh.keys()):
                            saw_rl_headers = True

                    unbounded_pagination = False
                    pag_param = next(
                        (k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() in _PAGINATION_PARAM_NAMES),
                        "",
                    )
                    if not pag_param and data.get("parameter") and str(data["parameter"]).lower() in _PAGINATION_PARAM_NAMES:
                        pag_param = str(data["parameter"])
                    if (
                        not http_error
                        and not inconclusive
                        and not saw_429
                        and pag_param
                        and count < MAX_API_REQUESTS
                    ):
                        pag_url = _mutate_query_param(url, pag_param, "10000")
                        resp_p = fetch(
                            pag_url,
                            req_method,
                            rl_body,
                            req_content_type=rl_ct,
                            no_delay=True,
                        )
                        last_resp = resp_p
                        bvp_baseline = first_resp
                        bvp_probe = resp_p
                        p_st, p_rh, p_rb = resp_p
                        if p_st >= 500:
                            http_error = True
                        elif 200 <= p_st < 300:
                            p_dec = _json_response(p_rh, p_rb)
                            base_count = _count_json_items(first_body_decoded)
                            big_count = _count_json_items(p_dec)
                            if big_count > 100 and (
                                base_count == 0 or big_count >= max(base_count * 2, 101)
                            ):
                                unbounded_pagination = True

                    detail = f"{req_method} burst HTTP {'/'.join(str(s) for s in statuses)}; заголовки rate-limit: {'да' if saw_rl_headers else 'нет'}"
                    if unbounded_pagination:
                        detail += f"; {pag_param}=10000 принят без ограничения"
                    if not http_error and not inconclusive and not saw_429 and (not saw_rl_headers or unbounded_pagination):
                        reasons = []
                        if not saw_rl_headers:
                            reasons.append(f"отсутствуют заголовки X-RateLimit-*/RateLimit-*/Retry-After и 429 на серии из 4 {req_method}")
                        if unbounded_pagination:
                            reasons.append(f"параметр пагинации {pag_param}=10000 вернул увеличенный список без ограничения")
                        findings.append(_api_finding(
                            req_method,
                            "api.rate-limit-missing",
                            "info",
                            "Не обнаружены признаки ограничения частоты или объёма запросов",
                            f"{req_method} {path}: {'; '.join(reasons)}.",
                            "Настройте rate limiting (HTTP 429 / Retry-After) и жёсткий верхний предел пагинации.",
                        ))

                elif check == "ssrf_probe":
                    s_mode, s_param = state["ssrf_target"]
                    ssrf_exec_m = (
                        method
                        if (s_mode in ("json", "form") and method in MUTATING_METHOD_SET)
                        else ("POST" if s_mode in ("json", "form") else (method if method in MUTATING_METHOD_SET else "GET"))
                    )
                    diag_method = ssrf_exec_m
                    canary_url = _mutate_query_param(url, "qwen_ssrf", f"audit-{probe_id}")
                    disallowed_url = f"ftp://audit-{probe_id}.invalid/ssrf-probe"

                    def _send_ssrf(val: str):
                        if s_mode == "json":
                            payload = json.loads(json.dumps(state["json_body"]))
                            _nested_set(payload, s_param, val)
                            return fetch(
                                url,
                                ssrf_exec_m,
                                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                req_content_type="application/json",
                            )
                        if s_mode == "form":
                            pairs = parse_qsl(template_body, keep_blank_values=True)
                            new_body = urlencode([(k, val if k == s_param else v) for k, v in pairs]).encode("utf-8")
                            return fetch(url, ssrf_exec_m, new_body, req_content_type="application/x-www-form-urlencoded")
                        q_body = (
                            template_body.encode("utf-8")
                            if (ssrf_exec_m in MUTATING_METHOD_SET and location in ("json", "form") and template_body)
                            else None
                        )
                        q_ct = content_type if q_body is not None else None
                        return fetch(_mutate_query_param(url, s_param, val), ssrf_exec_m, q_body, req_content_type=q_ct)

                    resp_a = _send_ssrf(canary_url)
                    last_resp = resp_a
                    st_a, rh_a, rb_a = resp_a
                    http_error = st_a >= 500
                    inconclusive = st_a in INCONCLUSIVE_STATUSES
                    detail = f"SSRF canary HTTP {st_a}"
                    if not http_error and not inconclusive:
                        resp_b = _send_ssrf(disallowed_url)
                        last_resp = resp_b
                        bvp_baseline = resp_a
                        bvp_probe = resp_b
                        st_b, rh_b, rb_b = resp_b
                        inconclusive = st_b in INCONCLUSIVE_STATUSES
                        text_a = rb_a.decode("utf-8", "replace").lower()
                        text_b = rb_b.decode("utf-8", "replace").lower()
                        scheme_err_diff = any(sig in text_b and sig not in text_a for sig in _SSRF_DIFF_SIGNATURES)
                        if st_b >= 500 and not scheme_err_diff:
                            http_error = True
                        detail = f"in-scope HTTP {st_a} vs disallowed-scheme HTTP {st_b}"
                        differs = not _responses_equivalent(
                            st_a, rh_a, rb_a, st_b, rh_b, rb_b, allow_empty_2xx=True, allow_json_sniff=True
                        )
                        validation_surface = (
                            200 <= st_a < 300
                            and _is_meaningful_response(rh_a, rb_a)
                            and scheme_err_diff
                            and differs
                        )
                        canary_fetch_echo = (
                            200 <= st_a < 300
                            and f"audit-{probe_id}".encode() in rb_a
                            and st_b >= 400
                            and differs
                        )
                        if not http_error and not inconclusive and (validation_surface or canary_fetch_echo):
                            findings.append(_api_finding(
                                ssrf_exec_m,
                                "api.ssrf-surface",
                                "low",
                                "Параметр URL влияет на серверную обработку адресов (поверхность SSRF)",
                                f"{s_mode}:{s_param}: in-scope HTTP(S) URL дал HTTP {st_a}, тогда как запрещённая схема ({disallowed_url.split(':')[0]}://) дала HTTP {st_b}. Требуется ручная проверка изоляции исходящих запросов.",
                                "Проверяйте схему/домен по строгому allowlist, блокируйте приватные и metadata IP на уровне DNS/сокета и отключайте редиректы.",
                            ))

                elif check == "openapi_inventory":
                    parsed_spec = state["parsed_spec"]
                    spec_source_path = ""
                    fetched_url_directly = False
                    target_status = None
                    target_headers = None
                    target_body = b""

                    if parsed_spec is None:
                        candidates: list[str] = []
                        if state["openapi_url"]:
                            candidates.append(state["openapi_url"])
                        else:
                            if path.lower().endswith(("openapi.json", "swagger.json", "api-docs", "openapi.yaml", "swagger.yaml")):
                                candidates.append(url)
                            for cand_path in _OPENAPI_CANDIDATE_PATHS:
                                cand_url = urlunsplit((parsed.scheme, parsed.netloc, cand_path, "", ""))
                                if cand_url not in candidates and _in_scope(urlsplit(cand_url), scope_text):
                                    candidates.append(cand_url)
                        if not candidates:
                            inconclusive = True
                            detail = "Не указан openapi_spec, а стандартные пути OpenAPI вне SCOPE.md"
                        else:
                            last_spec_status = 0
                            for cand_url in candidates[:3]:
                                resp_spec = fetch(
                                    cand_url, "GET", max_bytes=MAX_OPENAPI_BYTES
                                )
                                last_resp = resp_spec
                                s_st, s_rh, s_rb = resp_spec
                                last_spec_status = s_st
                                if cand_url == url:
                                    fetched_url_directly = True
                                    target_status, target_headers, target_body = s_st, s_rh, s_rb
                                if s_st >= 500:
                                    http_error = True
                                    break
                                if 200 <= s_st < 300 and s_rb:
                                    try:
                                        parsed_spec = parse_openapi_spec(s_rb.decode("utf-8", "replace"), base_url=url)
                                        spec_source_path = urlsplit(cand_url).path or "/"
                                        break
                                    except AssessmentInputError:
                                        parsed_spec = None
                            if parsed_spec is not None:
                                spec_summary = parsed_spec["spec_summary"]
                                findings.append(_api_finding(
                                    "GET",
                                    "api.openapi-exposed",
                                    "info",
                                    "Обнаружена доступная спецификация OpenAPI/Swagger",
                                    f"GET {spec_source_path}: HTTP 200; формат {spec_summary['format']}, описано операций: {spec_summary['endpoint_count']}.",
                                    "Проверьте, должна ли спецификация API быть открыта, и поддерживайте её актуальность.",
                                ))
                            elif not http_error:
                                inconclusive = last_spec_status in INCONCLUSIVE_STATUSES or last_spec_status == 0
                                detail = f"OpenAPI-спецификация не обнаружена (HTTP {last_spec_status})"

                    if parsed_spec is not None and not http_error and not inconclusive:
                        spec_summary = parsed_spec["spec_summary"]
                        req_method = method
                        diag_method = req_method
                        if not fetched_url_directly:
                            req_body = (
                                template_body.encode("utf-8")
                                if (req_method in MUTATING_METHOD_SET and location in ("json", "form"))
                                else None
                            )
                            req_ct = content_type if req_body is not None else None
                            resp_t = fetch(
                                url, req_method, req_body, req_content_type=req_ct
                            )
                            last_resp = resp_t
                            target_status, target_headers, target_body = resp_t
                        http_error = target_status >= 500

                        if not http_error and not fetched_url_directly:
                            match_info = match_openapi_operation(parsed_spec, url, req_method)
                            drift_reasons = list(match_info["drift_reasons"])
                            resp_ver = (
                                target_headers.get("x-api-version") or target_headers.get("api-version") or ""
                            ).strip() if target_headers else ""
                            spec_api_ver = spec_summary.get("api_version") or ""
                            if resp_ver and spec_api_ver and resp_ver.lower() != spec_api_ver.lower():
                                drift_reasons.append(
                                    f"заголовок версии ответа ({resp_ver}) не совпадает со спецификацией ({spec_api_ver})"
                                )
                            if drift_reasons:
                                findings.append(_api_finding(
                                    req_method,
                                    "api.openapi-drift",
                                    "low",
                                    "Обнаружено расхождение API со спецификацией OpenAPI",
                                    f"{req_method} {path}: {'; '.join(drift_reasons)}.",
                                    "Синхронизируйте OpenAPI-документацию с фактическими маршрутами и версиями API и выведите устаревшие версии.",
                                ))

                            if 200 <= target_status < 300:
                                target_json = _json_response(target_headers, target_body)
                                if target_json is not None and match_info["operation"] is not None:
                                    diff = compare_response_against_schema(
                                        match_info["operation"],
                                        target_json,
                                        status_code=target_status,
                                    )
                                    undoc = diff.get("undocumented_fields") or []
                                    if undoc:
                                        findings.append(_api_finding(
                                            req_method,
                                            "api.undocumented-fields",
                                            "low",
                                            "Ответ API содержит поля, не описанные в схеме OpenAPI",
                                            f"{req_method} {path}: HTTP {target_status}; недокументированные поля: {', '.join(undoc[:12])}. Значения не сохранены.",
                                            "Приведите сериализацию ответа в соответствие со схемой OpenAPI и исключите лишние свойства (BOPLA).",
                                        ))
                        inconclusive = target_status in INCONCLUSIVE_STATUSES and len(findings) == before
                        detail = f"OpenAPI {spec_summary['format']} ({spec_summary['endpoint_count']} операций); {req_method} HTTP {target_status}"

                status_label = (
                    "error"
                    if http_error
                    else "finding"
                    if len(findings) > before
                    else "inconclusive"
                    if inconclusive
                    else "clear"
                )
                results.append({
                    "scenario": check,
                    "status": status_label,
                    "detail": detail,
                    "diagnostics": _make_api_diag(
                        check,
                        req_m=diag_method,
                        resp=last_resp,
                        duration_ms=int(round((time.monotonic() - check_started) * 1000)),
                        added_findings=findings[before:],
                        bvp_b=bvp_baseline,
                        bvp_p=bvp_probe,
                    ),
                })
            except _ApiBudgetExhausted as exc:
                budget_detail = str(exc)
                has_new_finding = len(findings) > before
                status_label = "finding" if has_new_finding else "inconclusive"
                err_detail = (
                    f"{detail}; {budget_detail}"
                    if (has_new_finding and detail)
                    else budget_detail
                )
                results.append({
                    "scenario": check,
                    "status": status_label,
                    "detail": err_detail,
                    "diagnostics": _make_api_diag(
                        check,
                        req_m=diag_method,
                        resp=last_resp,
                        duration_ms=int(round((time.monotonic() - check_started) * 1000)),
                        added_findings=findings[before:],
                        bvp_b=bvp_baseline,
                        bvp_p=bvp_probe,
                    ),
                })
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = _format_fetch_error(exc)
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _make_api_diag(
                        check,
                        req_m=diag_method,
                        duration_ms=int(round((time.monotonic() - check_started) * 1000)),
                        added_findings=findings[before:],
                    ),
                })
            except (OSError, ValueError, http.client.HTTPException) as exc:
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": _format_fetch_error(exc),
                    "diagnostics": _make_api_diag(
                        check,
                        req_m=diag_method,
                        duration_ms=int(round((time.monotonic() - check_started) * 1000)),
                        added_findings=findings[before:],
                    ),
                })

    executed_methods = list(
        dict.fromkeys(
            r["diagnostics"]["method"]
            for r in results
            if isinstance(r.get("diagnostics"), dict) and r["diagnostics"].get("method")
        )
    )
    if len(executed_methods) == 1:
        top_method = executed_methods[0]
    elif state["method"] in executed_methods:
        top_method = state["method"]
    elif executed_methods:
        top_method = executed_methods[0]
    else:
        top_method = state["method"]

    output = {
        "results": results,
        "findings": findings,
        "requests": count,
        "method": top_method,
    }
    if spec_summary is not None:
        output["spec_summary"] = spec_summary
    return _scrub_setup_secrets_output(output, setup_secrets)
