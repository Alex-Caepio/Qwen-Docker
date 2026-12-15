"""Focused per-check probe handlers and API payload analysis helpers."""

from __future__ import annotations

import base64
import binascii
import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import re
import secrets
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .constants import (
    JSON_ENVELOPE_KEYS,
    MAX_OPENAPI_BYTES,
    MAX_REQUEST_BYTES,
    MUTATING_METHOD_SET,
)
from .openapi_assessment import (
    compare_response_against_schema,
    match_openapi_operation,
    parse_openapi_spec,
)
from .probe_diagnostics import (
    build_finding,
    is_meaningful_response,
    is_valid_field_path,
    mutate_query_param,
    parse_json_response,
    responses_equivalent,
)
from .scope_policy import (
    AssessmentInputError,
    ScopePolicy,
    target_in_scope,
    url_origin,
    validate_target_url,
)


MARKER_FIELD = "qwen_audit_marker"
INCONCLUSIVE_STATUSES = frozenset({401, 403, 404, 405, 429})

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
_RATE_LIMIT_JSON_KEYS = frozenset(
    {
        "ratelimit",
        "rate_limit",
        "ratelimit_limit",
        "ratelimit_remaining",
        "rate_limit_limit",
        "rate_limit_remaining",
        "x_ratelimit_limit",
        "x_ratelimit_remaining",
        "x_rate_limit_limit",
        "x_rate_limit_remaining",
        "retry_after",
        "retryafter",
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
_SSRF_FETCH_ERROR_SIGNATURES = (
    "name or service not known",
    "nodename nor servname",
    "getaddrinfo",
    "could not resolve",
    "eai_again",
    "connection refused",
    "econnrefused",
    "failed to fetch",
    "network is unreachable",
    "timed out",
    "bad gateway",
)
_OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.yaml",
    "/v2/api-docs",
    "/swagger/v1/swagger.json",
)
_CREATED_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MAX_OPENAPI_PROBE_REQUESTS = 4
_GRAPHQL_INTROSPECTION_QUERY = "query QwenAuditSchema { __schema { queryType { name } } }"
_GRAPHQL_TYPE_FALLBACK_QUERY = 'query QwenAuditType { __type(name: "Query") { name fields { name } } }'
_GRAPHQL_BATCH_ALIAS_QUERY = (
    "query QwenAuditBatch { "
    + " ".join(f"a{i}: __typename" for i in range(1, 13))
    + " }"
)
_SAFE_CANDIDATE_EXTRA_FIELDS = {"role": "admin", "is_admin": True, "isAdmin": True}


class ApiBudgetExhausted(RuntimeError):
    """Raised when the per-run API HTTP request budget is reached."""


@dataclass
class CheckOutcome:
    """Mutable per-check state capturing diagnostic response attribution and findings."""

    primary_method: str
    last_url: str
    last_method: str
    detail: str = ""
    http_error: bool = False
    inconclusive: bool = False
    last_resp: tuple[int, object, bytes] | None = None
    bvp_baseline: tuple[int, object, bytes] | None = None
    bvp_probe: tuple[int, object, bytes] | None = None
    spec_summary: dict | None = None

    def record(self, resp: tuple[int, object, bytes], req_url: str, req_method: str) -> None:
        """Record the latest HTTP response alongside the actual request URL and method."""
        self.last_resp = resp
        self.last_url = req_url
        self.last_method = req_method


@dataclass
class ApiProbeContext:
    """Shared execution context passed to each per-check API probe handler."""

    data: dict
    policy: ScopePolicy
    state: dict
    probe_id: str
    max_requests: int
    fetch: Callable
    remaining_budget: Callable[[], int]
    findings: list[dict] = field(default_factory=list)


def json_object(raw: str) -> dict:
    """Parse and validate a JSON object body under MAX_REQUEST_BYTES."""
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise AssessmentInputError("JSON-запрос должен быть текстом до 16 КиБ.")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise AssessmentInputError("Укажите корректный JSON-объект запроса.") from exc
    if not isinstance(value, dict):
        raise AssessmentInputError("Тело запроса должно быть JSON-объектом.")
    return value


def _normalize_key_name(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_non_empty_sensitive_value(value, *, depth: int = 0) -> bool:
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


def sensitive_key_matches(value, *, depth: int = 0) -> set[str]:
    """Collect sensitive JSON field names (never values) recursively across objects and arrays."""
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
            matches.update(sensitive_key_matches(child, depth=depth + 1))
    elif isinstance(value, list):
        for child in value[:25]:
            matches.update(sensitive_key_matches(child, depth=depth + 1))
    return matches


def detect_debug_leak(headers, body: bytes, decoded) -> list[str]:
    """Detect debug or stack-trace indicators in error responses without storing response values."""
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


def nested_string(root: dict, path: str) -> tuple[dict, str, str]:
    """Resolve parent dict, key, and current string value for a dot-delimited JSON path."""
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


def nested_get(root, path: str) -> tuple[object, bool]:
    """Read a nested dict path using dot notation, returning (value, found)."""
    node = root
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return None, False
        node = node[key]
    return node, True


def nested_set(root: dict, path: str, value) -> None:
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


def extract_persisted_fields(decoded, target_path: str, marker: str, extra_injected: dict) -> list[str]:
    """Check root and common envelope objects for persisted mass-assignment field names."""
    if not isinstance(decoded, dict):
        return []
    containers = [decoded]
    for env in JSON_ENVELOPE_KEYS:
        child = decoded.get(env)
        if isinstance(child, dict):
            containers.append(child)
    persisted: list[str] = []
    for container in containers:
        val, ok = nested_get(container, target_path)
        if ok and val == marker and target_path not in persisted:
            persisted.append(target_path)
        for k, expected in extra_injected.items():
            e_val, e_ok = nested_get(container, k)
            if e_ok and e_val == expected and k not in persisted:
                persisted.append(k)
    return persisted


def validate_extra_fields(raw_extra) -> tuple[bool, dict]:
    """Validate optional extra_fields boolean toggle or safe scalar dictionary for BOPLA."""
    if raw_extra is None or raw_extra is False or raw_extra == "":
        return False, {}
    if raw_extra is True:
        return True, dict(_SAFE_CANDIDATE_EXTRA_FIELDS)
    if not isinstance(raw_extra, dict) or len(raw_extra) > 6:
        raise AssessmentInputError("extra_fields должен быть boolean или словарём до 6 полей.")
    cleaned: dict = {}
    for k, v in raw_extra.items():
        if not is_valid_field_path(k, allow_digit_start=False) or k == MARKER_FIELD:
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


def _unsigned_raw_jwt(token: str, *, alg_value: str = "none") -> str:
    """Build an alg=none/None raw JWT string preserving payload and removing signature."""
    match = re.fullmatch(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)", token)
    if not match:
        raise AssessmentInputError("Для JWT-пробы нужен подписанный JWT из трёх частей.")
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
    return f"{unsigned_header}.{payload_part}."


def unsigned_jwt(authorization: str, *, alg_value: str = "none") -> str:
    """Build an alg=none/None test token preserving payload without keeping credentials."""
    match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", authorization, re.I)
    if not match:
        raise AssessmentInputError("Для JWT-пробы нужен подписанный Bearer JWT из трёх частей.")
    return f"Bearer {_unsigned_raw_jwt(match.group(1), alg_value=alg_value)}"


def unsigned_raw_jwt(token: str, *, alg_value: str = "none") -> str:
    """Public wrapper building an unsigned three-part JWT string from a raw token."""
    return _unsigned_raw_jwt(token, alg_value=alg_value)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwt_header_injection_variants(raw_token: str) -> tuple[tuple[str, str], ...]:
    """Craft bounded kid path-traversal and embedded JWK probes preserving JWT claims."""
    match = re.fullmatch(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)", raw_token.strip())
    if not match:
        return ()
    header_part, payload_part, _ = match.groups()
    try:
        header = json.loads(base64.urlsafe_b64decode(header_part + "=" * (-len(header_part) % 4)))
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return ()
    if not isinstance(header, dict):
        return ()

    variants: list[tuple[str, str]] = []
    # 1. kid traversal to /dev/null (empty HMAC key)
    kid_header = {**header, "alg": "HS256", "typ": "JWT", "kid": "../../../../../../dev/null"}
    kid_input = f"{_b64u_encode(json.dumps(kid_header, separators=(',', ':')).encode('utf-8'))}.{payload_part}"
    kid_sig = _b64u_encode(hmac.new(b"", kid_input.encode("ascii"), hashlib.sha256).digest())
    variants.append(("kid-traversal", f"{kid_input}.{kid_sig}"))

    # 2. Embedded self-signed oct JWK header
    jwk_secret = b"qwen-audit-jwk-secret"
    jwk_header = {
        **header,
        "alg": "HS256",
        "typ": "JWT",
        "jwk": {"kty": "oct", "kid": "qwen-audit", "k": _b64u_encode(jwk_secret)},
    }
    jwk_header.pop("jku", None)
    jwk_input = f"{_b64u_encode(json.dumps(jwk_header, separators=(',', ':')).encode('utf-8'))}.{payload_part}"
    jwk_sig = _b64u_encode(hmac.new(jwk_secret, jwk_input.encode("ascii"), hashlib.sha256).digest())
    variants.append(("jwk-header", f"{jwk_input}.{jwk_sig}"))
    return tuple(variants)


def _split_cookie_pairs(cookie_header: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in str(cookie_header or "").split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        name, raw_val = chunk.split("=", 1)
        clean_name = name.strip()
        if clean_name:
            pairs.append((clean_name, raw_val.strip()))
    return pairs


def extract_cookie_jwt(cookie_header: str) -> tuple[str, str] | None:
    """Locate the first signed three-part JWT carried in a Cookie header."""
    for name, raw_val in _split_cookie_pairs(cookie_header):
        unquoted = raw_val[1:-1] if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"' else raw_val
        if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", unquoted):
            try:
                _unsigned_raw_jwt(unquoted, alg_value="none")
                return name, unquoted
            except AssessmentInputError:
                continue
    return None


def rewrite_cookie_header(cookie_header: str, target_name: str, replacement: str | None) -> str:
    """Replace or drop a specific cookie inside a Cookie header while preserving peers."""
    kept: list[str] = []
    replaced = False
    for name, raw_val in _split_cookie_pairs(cookie_header):
        if name == target_name and not replaced:
            replaced = True
            if replacement is not None:
                kept.append(f"{name}={replacement}")
            continue
        kept.append(f"{name}={raw_val}")
    return "; ".join(kept)


def resolve_ssrf_target(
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
            if not is_valid_field_path(candidate, allow_digit_start=False):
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
        if not is_valid_field_path(candidate, allow_digit_start=False):
            raise AssessmentInputError("Для ssrf_probe укажите URL-поле (field или parameter).")
        val, ok = nested_get(json_body, candidate)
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
    if not is_valid_field_path(candidate, allow_digit_start=False):
        raise AssessmentInputError("Для ssrf_probe укажите URL-параметр (parameter или field).")
    return "query", candidate


def count_json_items(decoded) -> int:
    """Count returned items when an endpoint returns a list or standard list envelope."""
    if isinstance(decoded, list):
        return len(decoded)
    if isinstance(decoded, dict):
        for key in ("items", "data", "results", "records"):
            if isinstance(decoded.get(key), list):
                return len(decoded[key])
    return 0


def resolve_mass_assignment_path(
    json_body: dict,
    field: str,
    *,
    allow_existing: bool = False,
) -> str:
    """Select root or nested audit marker field path, honoring optional existing-key testing."""
    if not field:
        return MARKER_FIELD
    val, ok = nested_get(json_body, field)
    if ok:
        if isinstance(val, dict):
            return f"{field}.{MARKER_FIELD}"
        if allow_existing and not isinstance(val, list):
            return field
        return MARKER_FIELD
    return field


def _extract_created_id_url(base_url: str, base_parsed, decoded_body, policy: ScopePolicy) -> str:
    """Derive a scoped child resource URL from a created JSON id when Location is absent."""
    if not isinstance(decoded_body, dict):
        return ""
    containers = [decoded_body]
    for env in JSON_ENVELOPE_KEYS:
        child = decoded_body.get(env)
        if isinstance(child, dict):
            containers.append(child)
    raw_id = None
    for container in containers:
        if "id" in container:
            raw_id = container.get("id")
            break
    if isinstance(raw_id, bool) or raw_id is None:
        return ""
    if isinstance(raw_id, int):
        if raw_id < 0:
            return ""
        cid = str(raw_id)
    elif isinstance(raw_id, str) and _CREATED_ID_RE.fullmatch(raw_id.strip()):
        cid = raw_id.strip()
    else:
        return ""
    base_p = (base_parsed.path or "/").rstrip("/")
    if not base_p.strip("/"):
        return ""
    path_segments = [seg for seg in base_p.split("/") if seg]
    if cid in path_segments:
        return ""
    cand_url = urlunsplit((base_parsed.scheme, base_parsed.netloc, f"{base_p}/{cid}", "", ""))
    try:
        cand_parsed = validate_target_url(cand_url)
    except AssessmentInputError:
        return ""
    if (
        url_origin(cand_parsed) != url_origin(base_parsed)
        or not target_in_scope(cand_parsed, policy)
        or not (cand_parsed.path or "/").startswith(base_p + "/")
    ):
        return ""
    return cand_url


def make_api_finding(
    method_str: str,
    rule: str,
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
    **kw,
) -> dict:
    """Build a structured API finding stamped with its executed HTTP method."""
    item = build_finding(rule, severity, title, evidence, recommendation, **kw)
    item["method"] = method_str
    return item


def _mutating_req_body(state: dict, req_method: str) -> tuple[bytes | None, str | None]:
    if req_method in MUTATING_METHOD_SET and state["location"] in ("json", "form"):
        return state["template_body"].encode("utf-8"), state["content_type"]
    return None, None


def run_json_exposure_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Check response JSON field names for sensitive fields and error responses for debug traces."""
    state = ctx.state
    url = state["url"]
    path = state["parsed"].path or "/"
    req_method = state["method"]
    out.primary_method = req_method
    req_body, req_ct = _mutating_req_body(state, req_method)

    before = len(ctx.findings)
    resp = ctx.fetch(url, req_method, req_body, req_content_type=req_ct)
    out.record(resp, url, req_method)
    status, response_headers, response_body = resp
    decoded = parse_json_response(response_headers, response_body)
    out.detail = f"{req_method} HTTP {status}; JSON: {'да' if decoded is not None else 'нет'}"
    if status < 300 and decoded is not None:
        matches = sorted(sensitive_key_matches(decoded))
        out.detail += f"; подозрительных имён: {len(matches)}"
        if matches:
            ctx.findings.append(make_api_finding(
                req_method,
                "api.sensitive-fields",
                "info",
                "Ответ JSON содержит потенциально чувствительные поля",
                f"{req_method} {path}: HTTP {status}; имена полей: {', '.join(matches[:12])}. Значения не сохранены. Проверьте необходимость их выдачи.",
                "Возвращайте только поля, нужные клиенту, и проверьте доступ к каждому объекту.",
            ))
    elif status >= 400:
        debug_signals = detect_debug_leak(response_headers, response_body, decoded)
        if debug_signals:
            out.detail += f"; отладочные признаки: {len(debug_signals)}"
            ctx.findings.append(make_api_finding(
                req_method,
                "api.debug-error",
                "medium",
                "Ответ об ошибке раскрывает отладочную информацию",
                f"{req_method} {path}: HTTP {status}; признаки ({', '.join(debug_signals)}). Содержимое ответа не сохранено.",
                "Отключите режим отладки и стек-трейсы в ответах клиенту.",
            ))
    out.http_error = status >= 500 and len(ctx.findings) == before
    out.inconclusive = status in INCONCLUSIVE_STATUSES and len(ctx.findings) == before


def run_graphql_schema_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Probe GraphQL endpoint for introspection, field suggestions, and alias/array batching."""
    state = ctx.state
    url = state["url"]
    path = state["parsed"].path or "/"
    is_get = state["graphql_is_get"]

    def _run_gql(q_payload: dict):
        if is_get and "query" in q_payload:
            target_u = mutate_query_param(url, "query", q_payload["query"])
            resp = ctx.fetch(target_u, "GET")
            out.record(resp, target_u, "GET")
            return resp
        resp = ctx.fetch(
            url,
            "POST",
            json.dumps(q_payload, ensure_ascii=False).encode("utf-8"),
            req_content_type="application/json",
        )
        out.record(resp, url, "POST")
        return resp

    req_method = "GET" if is_get else "POST"
    out.primary_method = req_method
    resp = _run_gql({"query": _GRAPHQL_INTROSPECTION_QUERY})
    status, response_headers, response_body = resp
    out.http_error = status >= 500
    out.inconclusive = status in INCONCLUSIVE_STATUSES
    decoded = parse_json_response(response_headers, response_body)
    schema = (
        decoded.get("data", {}).get("__schema")
        if isinstance(decoded, dict) and isinstance(decoded.get("data"), dict)
        else None
    )
    schema_ok = isinstance(schema, dict) and isinstance(schema.get("queryType"), dict)
    if status < 300 and schema_ok:
        ctx.findings.append(make_api_finding(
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
    can_probe_followups = (
        not out.http_error
        and (is_gql_endpoint or status == 403)
        and (status == 403 or not out.inconclusive)
    )
    if can_probe_followups:
        if not schema_ok:
            type_checked = True
            st_t, rh_t, rb_t = _run_gql({"query": _GRAPHQL_TYPE_FALLBACK_QUERY})
            if st_t >= 500:
                out.http_error = True
            else:
                dec_t = parse_json_response(rh_t, rb_t)
                type_obj = (
                    dec_t.get("data", {}).get("__type")
                    if isinstance(dec_t, dict) and isinstance(dec_t.get("data"), dict)
                    else None
                )
                if st_t < 300 and isinstance(type_obj, dict) and (
                    isinstance(type_obj.get("name"), str) or isinstance(type_obj.get("fields"), list)
                ):
                    schema_ok = True
                    ctx.findings.append(make_api_finding(
                        req_method,
                        "api.graphql-introspection",
                        "info",
                        "GraphQL introspection доступна через __type",
                        f"{req_method} {path}: HTTP {st_t}; __schema заблокирован, но __type(name: \"Query\") вернул метаданные схемы.",
                        "Отключите __schema и __type introspection в production, если схема не должна быть публичной.",
                    ))

        if not out.http_error:
            suggest_query = (
                "query QwenAuditSuggest { "
                f"user_ items_ account_ node_ viewer_ qwenAuditInvalidField_{ctx.probe_id[:6]} "
                "}"
            )
            st_s, rh_s, rb_s = _run_gql({"query": suggest_query})
            if st_s >= 500:
                out.http_error = True
            else:
                dec_s = parse_json_response(rh_s, rb_s)
                errs = dec_s.get("errors") if isinstance(dec_s, dict) else None
                if isinstance(errs, list) and any(
                    isinstance(e, dict)
                    and isinstance(e.get("message"), str)
                    and "did you mean" in e["message"].lower()
                    for e in errs
                ):
                    suggest_found = True
                    ctx.findings.append(make_api_finding(
                        req_method,
                        "api.graphql-suggestions",
                        "info",
                        "GraphQL раскрывает подсказки имён полей",
                        f"{req_method} {path}: HTTP {st_s}; на неизвестное поле сервер ответил подсказкой 'Did you mean'.",
                        "Отключите field suggestions в GraphQL на production-окружении.",
                    ))

        if not out.http_error:
            st_b, rh_b, rb_b = _run_gql({"query": _GRAPHQL_BATCH_ALIAS_QUERY})
            if st_b >= 500:
                out.http_error = True
            else:
                dec_b = parse_json_response(rh_b, rb_b)
                data_b = dec_b.get("data") if isinstance(dec_b, dict) else None
                alias_ok = (
                    st_b < 300
                    and isinstance(data_b, dict)
                    and all(f"a{i}" in data_b for i in range(1, 13))
                )
                if alias_ok:
                    batch_found = True
                    ctx.findings.append(make_api_finding(
                        req_method,
                        "api.graphql-batching",
                        "low",
                        "GraphQL разрешает множественные алиасы в одном запросе",
                        f"{req_method} {path}: HTTP {st_b}; запрос с 12 алиасами (__typename) выполнен без ограничения.",
                        "Ограничьте число алиасов, глубину и сложность GraphQL-запросов и примените rate limit.",
                    ))
                elif not is_get and (st_b == 403 or st_b not in INCONCLUSIVE_STATUSES):
                    out.primary_method = "POST"
                    arr_payload = [
                        {"query": "query QwenAuditArr1 { __typename }"},
                        {"query": "query QwenAuditArr2 { __typename }"},
                    ]
                    resp_arr = ctx.fetch(
                        url,
                        "POST",
                        json.dumps(arr_payload).encode("utf-8"),
                        req_content_type="application/json",
                    )
                    out.record(resp_arr, url, "POST")
                    st_arr, rh_arr, rb_arr = resp_arr
                    if st_arr >= 500:
                        out.http_error = True
                    else:
                        dec_arr = parse_json_response(rh_arr, rb_arr)
                        if (
                            st_arr < 300
                            and isinstance(dec_arr, list)
                            and len(dec_arr) == 2
                            and all(isinstance(x, dict) and "data" in x for x in dec_arr)
                        ):
                            batch_found = True
                            ctx.findings.append(make_api_finding(
                                "POST",
                                "api.graphql-batching",
                                "low",
                                "GraphQL разрешает пакетное выполнение (batching)",
                                f"POST {path}: HTTP {st_arr}; массив из нескольких GraphQL-операций выполнен за один HTTP-запрос.",
                                "Отключите batching или учитывайте стоимость каждой операции в rate limit.",
                            ))

    if schema_ok or suggest_found or batch_found:
        out.inconclusive = False
    final_status = out.last_resp[0] if out.last_resp else status
    out.detail = (
        f"{out.primary_method} HTTP {final_status}; introspection: {'доступна' if schema_ok else 'не обнаружена'}"
    )
    if type_checked and schema_ok:
        out.detail += " (__type)"
    if suggest_found:
        out.detail += "; suggestions: да"
    if batch_found:
        out.detail += "; batching: да"


def run_jwt_none_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Compare authorized baseline vs unauthenticated and alg=none/None/NONE JWT requests."""
    state = ctx.state
    url = state["url"]
    path = state["parsed"].path or "/"
    req_method = state["method"]
    out.primary_method = req_method
    req_body, req_ct = _mutating_req_body(state, req_method)

    cookie_carrier = state.get("jwt_carrier") == "cookie"
    if cookie_carrier:
        auth_headers = {**state["replay_headers"], "Cookie": state["cookie"]}
        unauth_headers = dict(state["replay_headers"])
        if state.get("jwt_unauth_cookie"):
            unauth_headers["Cookie"] = state["jwt_unauth_cookie"]
        probe_variants = (
            ("none", state.get("jwt_cookie_none", ""), True),
            ("None", state.get("jwt_cookie_mixed", ""), True),
            ("NONE", state.get("jwt_cookie_upper", ""), True),
        )
        missing_auth_msg = "endpoint не потребовал JWT-cookie"
    else:
        auth_headers = {**state["replay_headers"], "Authorization": state["authorization"]}
        unauth_headers = dict(state["replay_headers"])
        probe_variants = (
            ("none", state.get("unsigned_jwt", ""), False),
            ("None", state.get("unsigned_jwt_mixed", ""), False),
            ("NONE", state.get("unsigned_jwt_upper", ""), False),
        )
        missing_auth_msg = "endpoint не потребовал Authorization"

    baseline_resp = ctx.fetch(
        url, req_method, req_body, override_headers=auth_headers, req_content_type=req_ct
    )
    out.record(baseline_resp, url, req_method)
    baseline_status, baseline_headers, baseline_body = baseline_resp

    unauth_resp = ctx.fetch(
        url, req_method, req_body, override_headers=unauth_headers, req_content_type=req_ct
    )
    out.record(unauth_resp, url, req_method)
    out.bvp_baseline = baseline_resp
    out.bvp_probe = unauth_resp
    unauth_status, unauth_headers_resp, unauth_body = unauth_resp

    out.http_error = baseline_status >= 500 or unauth_status >= 500
    out.inconclusive = baseline_status in INCONCLUSIVE_STATUSES or unauth_status in (404, 405, 429)
    unauth_failed = unauth_status >= 400 or not responses_equivalent(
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
        out.inconclusive = True
        out.detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; {missing_auth_msg}"
        return
    if not (
        200 <= baseline_status < 300
        and unauth_failed
        and not out.http_error
        and unauth_status not in (404, 405, 429)
    ):
        if not (200 <= baseline_status < 300):
            out.detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; нет базового 2xx"
        elif out.http_error:
            out.detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; ошибка сервера"
        else:
            out.detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; проверка не завершена"
        return

    matched = False
    matched_variant = ""
    last_probe_status = unauth_status

    extra_variants: list[tuple[str, str, bool]] = []
    if cookie_carrier:
        extracted_ck = extract_cookie_jwt(state.get("cookie") or "")
        if extracted_ck is not None:
            ck_name, raw_ck_jwt = extracted_ck
            for v_label, v_tok in _jwt_header_injection_variants(raw_ck_jwt):
                extra_variants.append((
                    v_label,
                    rewrite_cookie_header(state["cookie"], ck_name, v_tok),
                    True,
                ))
    else:
        auth_val = str(state.get("authorization") or "")
        m_auth = re.fullmatch(r"Bearer\s+([^\s]+)", auth_val, re.I)
        if m_auth:
            for v_label, v_tok in _jwt_header_injection_variants(m_auth.group(1)):
                extra_variants.append((v_label, f"Bearer {v_tok}", False))

    all_variants = [*probe_variants, *extra_variants]
    for alg_label, header_val, use_cookie_hdr in all_variants:
        if not header_val or ctx.remaining_budget() <= 0:
            continue
        if use_cookie_hdr:
            probe_headers_req = {**unauth_headers, "Cookie": header_val}
        else:
            probe_headers_req = {**state["replay_headers"], "Authorization": header_val}
        probe_resp = ctx.fetch(
            url,
            req_method,
            req_body,
            override_headers=probe_headers_req,
            req_content_type=req_ct,
        )
        out.record(probe_resp, url, req_method)
        out.bvp_probe = probe_resp
        probe_status, probe_headers, probe_body = probe_resp
        out.http_error = out.http_error or probe_status >= 500
        last_probe_status = probe_status
        if 200 <= probe_status < 300 and responses_equivalent(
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
            matched_variant = alg_label
            break
        if out.http_error or probe_status in (404, 405, 429):
            break

    if last_probe_status in (404, 405, 429):
        out.inconclusive = True
    out.detail = (
        f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}/jwt:{last_probe_status}; "
        f"{'совпали' if matched else 'различаются'}"
    )
    if matched and not out.http_error:
        variant_desc = (
            f"подстановкой заголовка {matched_variant}"
            if matched_variant in ("kid-traversal", "jwk-header")
            else f"alg={matched_variant}"
        )
        ctx.findings.append(make_api_finding(
            req_method,
            "api.jwt-none",
            "medium",
            "Слабая проверка подписи или заголовка JWT",
            f"{req_method} {path}: без токена HTTP {unauth_status}, исходный и модифицированный JWT ({variant_desc}) дали эквивалентный HTTP {last_probe_status}. Токены и claims не сохранены; проверьте приватность endpoint.",
            "Отклоняйте alg=none, закрепляйте ожидаемый алгоритм и не доверяйте заголовкам kid/jwk без строгой проверки.",
        ))


def _mutate_bracket_query(url: str, param: str, operator: str, value: str) -> str:
    """Replace `param` in URL query string with bracket operator `param[$op]=value`."""
    parsed = urlsplit(url)
    prefix = f"{param}["
    pairs = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k != param and not k.startswith(prefix)
    ]
    pairs.append((f"{param}[{operator}]", value))
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs, doseq=True), ""))


def _mutate_bracket_form(template_body: str, param: str, operator: str, value: str) -> bytes:
    """Replace `param` in form-urlencoded body with bracket operator `param[$op]=value`."""
    pairs: list[tuple[str, str]] = []
    replaced = False
    for k, v in parse_qsl(template_body, keep_blank_values=True):
        if k == param and not replaced:
            pairs.append((f"{param}[{operator}]", value))
            replaced = True
        elif k != param and not k.startswith(f"{param}["):
            pairs.append((k, v))
    if not replaced:
        pairs.append((f"{param}[{operator}]", value))
    return urlencode(pairs, doseq=True).encode("utf-8")


def _nosql_fallback_matches(
    baseline_resp: tuple[int, dict, bytes],
    baseline_dec,
    probe_resp: tuple[int, dict, bytes],
) -> bool:
    """Return True when a fallback operator probe returns meaningful baseline-equivalent or superset data."""
    b_st, b_rh, b_rb = baseline_resp
    p_st, p_rh, p_rb = probe_resp
    if not (200 <= p_st < 300 and is_meaningful_response(p_rh, p_rb)):
        return False
    if responses_equivalent(
        b_st, b_rh, b_rb, p_st, p_rh, p_rb, allow_empty_2xx=False, allow_json_sniff=True
    ):
        return True
    base_items = count_json_items(baseline_dec)
    probe_items = count_json_items(parse_json_response(p_rh, p_rb))
    return base_items > 0 and probe_items >= base_items


def _has_json_rate_limit_signal(decoded, *, _depth: int = 0) -> bool:
    """Detect rate-limit or retry-after metadata keys in JSON response envelopes."""
    if _depth > 2 or not isinstance(decoded, dict):
        return False
    for raw_key, val in decoded.items():
        norm_key = str(raw_key).strip().lower().replace("-", "_")
        if norm_key in _RATE_LIMIT_JSON_KEYS:
            return True
        if isinstance(val, dict) and _has_json_rate_limit_signal(val, _depth=_depth + 1):
            return True
    return False


def run_nosql_operator_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Compare baseline vs $eq/$ne operator payloads (JSON objects and query/form brackets)."""
    state = ctx.state
    url = state["url"]
    path = state["parsed"].path or "/"
    method = state["method"]
    nosql_target = state.get("nosql_target")
    if not nosql_target:
        nosql_target = ("json", state["field"], "")
    n_mode, n_param, orig_val = nosql_target

    nosql_method = (
        method if n_mode == "query" else (method if method in ("POST", "PUT", "PATCH") else "POST")
    )
    out.primary_method = nosql_method

    j_body = state.get("json_body")
    template_body = state.get("template_body", "")
    req_ct = (
        "application/json"
        if n_mode == "json"
        else (
            "application/x-www-form-urlencoded"
            if n_mode == "form"
            else (state.get("content_type") if template_body and nosql_method in MUTATING_METHOD_SET else None)
        )
    )

    def _send_baseline():
        if n_mode == "json":
            payload = json.dumps(j_body, ensure_ascii=False).encode("utf-8")
            resp = ctx.fetch(url, nosql_method, payload, req_content_type="application/json")
            out.record(resp, url, nosql_method)
            return resp
        if n_mode == "form":
            resp = ctx.fetch(url, nosql_method, template_body.encode("utf-8"), req_content_type="application/x-www-form-urlencoded")
            out.record(resp, url, nosql_method)
            return resp
        b_body = template_body.encode("utf-8") if (template_body and nosql_method in MUTATING_METHOD_SET) else None
        resp = ctx.fetch(url, nosql_method, b_body, req_content_type=req_ct)
        out.record(resp, url, nosql_method)
        return resp

    def _send_operator(op: str, value):
        if n_mode == "json":
            changed = copy.deepcopy(j_body)
            node, key, _ = nested_string(changed, n_param)
            node[key] = {op: value}
            payload = json.dumps(changed, ensure_ascii=False).encode("utf-8")
            resp = ctx.fetch(url, nosql_method, payload, req_content_type="application/json")
            out.record(resp, url, nosql_method)
            return resp
        str_val = "" if value is None else str(value)
        if n_mode == "form":
            payload = _mutate_bracket_form(template_body, n_param, op, str_val)
            resp = ctx.fetch(url, nosql_method, payload, req_content_type="application/x-www-form-urlencoded")
            out.record(resp, url, nosql_method)
            return resp
        q_url = _mutate_bracket_query(url, n_param, op, str_val)
        q_body = template_body.encode("utf-8") if (template_body and nosql_method in MUTATING_METHOD_SET) else None
        resp = ctx.fetch(q_url, nosql_method, q_body, req_content_type=req_ct)
        out.record(resp, q_url, nosql_method)
        return resp

    baseline_resp = _send_baseline()
    baseline_status, baseline_headers, baseline_body = baseline_resp
    out.http_error = baseline_status >= 500
    out.inconclusive = baseline_status in INCONCLUSIVE_STATUSES

    if not (200 <= baseline_status < 300 and is_meaningful_response(baseline_headers, baseline_body)):
        out.detail = f"{nosql_method} HTTP {baseline_status}; базовый ответ пустой или не 2xx"
        return

    baseline_dec = parse_json_response(baseline_headers, baseline_body)
    if n_mode == "json" and not orig_val:
        _, _, orig_val = nested_string(j_body, n_param)

    probe_resp = _send_operator("$eq", orig_val)
    out.bvp_baseline = baseline_resp
    out.bvp_probe = probe_resp
    probe_status, probe_headers, probe_body = probe_resp
    out.http_error = out.http_error or probe_status >= 500
    out.inconclusive = out.inconclusive or probe_status in INCONCLUSIVE_STATUSES
    eq_matches_baseline = 200 <= probe_status < 300 and responses_equivalent(
        baseline_status,
        baseline_headers,
        baseline_body,
        probe_status,
        probe_headers,
        probe_body,
        allow_empty_2xx=False,
        allow_json_sniff=True,
    )

    if not out.http_error and not out.inconclusive and eq_matches_baseline:
        neg_resp = _send_operator("$ne", orig_val)
        out.bvp_probe = neg_resp
        neg_status, neg_headers, neg_body = neg_resp
        out.http_error = out.http_error or neg_status >= 500
        out.inconclusive = out.inconclusive or neg_status in INCONCLUSIVE_STATUSES
        eq_differs_from_neg = not responses_equivalent(
            probe_status,
            probe_headers,
            probe_body,
            neg_status,
            neg_headers,
            neg_body,
            allow_empty_2xx=False,
            allow_json_sniff=True,
        )
        out.detail = (
            f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}/$ne:{neg_status}; "
            f"{'совпало только $eq' if eq_differs_from_neg else 'совпало и с $ne'}"
        )
        if not out.http_error and not out.inconclusive and eq_differs_from_neg:
            ctx.findings.append(make_api_finding(
                nosql_method,
                "api.nosql-operator",
                "low",
                "Строковое поле приняло NoSQL-оператор с тем же результатом",
                f"{nosql_method} {path}, {n_mode}:{n_param}: исходное значение и $eq дали эквивалентный HTTP {probe_status}, отличный от $ne (HTTP {neg_status}). Это диагностический сигнал, требующий ручной проверки.",
                "Ограничьте типы входных полей (только строки) и отклоняйте объекты/вложенные bracket-операторы в query, form и JSON.",
            ))
        return

    out.detail = f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}; ответы различаются"
    if out.http_error or out.inconclusive or ctx.remaining_budget() <= 0:
        return

    def _check_status_abort(st: int) -> bool:
        if st >= 500:
            out.http_error = True
            return True
        if st in INCONCLUSIVE_STATUSES:
            out.inconclusive = True
            return True
        return False

    sentinel = f"qwen-nomatch-{ctx.probe_id}"
    fb_val = None if n_mode == "json" else (sentinel if orig_val else "")
    fb_label = "$ne:null" if n_mode == "json" else "$ne"
    fb_resp = _send_operator("$ne", fb_val)
    fb_st, fb_rh, fb_rb = fb_resp
    if _check_status_abort(fb_st):
        return
    if _nosql_fallback_matches(baseline_resp, baseline_dec, fb_resp):
        differs_from_ctrl = True
        ctrl_st = 0
        if ctx.remaining_budget() > 0:
            ctrl_op, ctrl_val = (
                ("$ne", orig_val) if (n_mode == "json" or orig_val) else ("$eq", sentinel)
            )
            ctrl_resp = _send_operator(ctrl_op, ctrl_val)
            ctrl_st, ctrl_rh, ctrl_rb = ctrl_resp
            out.bvp_probe = ctrl_resp
            if _check_status_abort(ctrl_st):
                return
            differs_from_ctrl = not responses_equivalent(
                fb_st, fb_rh, fb_rb, ctrl_st, ctrl_rh, ctrl_rb, allow_empty_2xx=False, allow_json_sniff=True
            )
        out.detail = (
            f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}/{fb_label}:{fb_st}"
            + (f"/ctrl:{ctrl_st}" if ctrl_st else "")
        )
        if differs_from_ctrl:
            ctx.findings.append(make_api_finding(
                nosql_method,
                "api.nosql-operator",
                "low",
                f"Строковое поле приняло NoSQL-оператор ({fb_label}) с эквивалентным результатом",
                f"{nosql_method} {path}, {n_mode}:{n_param}: при отличии $eq (HTTP {probe_status}) оператор {fb_label} вернул HTTP {fb_st}, совпавший с базовым ответом или расширивший выборку и отличный от контрольного запроса (HTTP {ctrl_st}).",
                "Ограничьте типы входных полей (только строки) и запретите операторные объекты/bracket-операторы в query, form и JSON.",
            ))
        return

    if ctx.remaining_budget() <= 0:
        return
    gt_resp = _send_operator("$gt", "")
    gt_st, _, _ = gt_resp
    out.bvp_probe = gt_resp
    if _check_status_abort(gt_st):
        return
    out.detail = f"{nosql_method} HTTP {baseline_status}/$eq:{probe_status}/{fb_label}:{fb_st}/$gt:{gt_st}"
    if _nosql_fallback_matches(baseline_resp, baseline_dec, gt_resp):
        ctx.findings.append(make_api_finding(
            nosql_method,
            "api.nosql-operator",
            "low",
            "Строковое поле приняло NoSQL-оператор ($gt) с эквивалентным результатом",
            f"{nosql_method} {path}, {n_mode}:{n_param}: при отличии $eq (HTTP {probe_status}) и {fb_label} (HTTP {fb_st}) оператор $gt вернул HTTP {gt_st}, совпавший с базовым ответом. Требуется ручная проверка.",
            "Ограничьте типы входных полей (только строки) и запретите операторные объекты/bracket-операторы в query, form и JSON.",
        ))
        return

    if ctx.remaining_budget() <= 0:
        return
    rx_resp = _send_operator("$regex", ".*")
    rx_st, rx_rh, rx_rb = rx_resp
    out.bvp_probe = rx_resp
    if _check_status_abort(rx_st):
        return
    out.detail += f"/$regex:{rx_st}"
    if _nosql_fallback_matches(baseline_resp, baseline_dec, rx_resp):
        differs_rx_ctrl = True
        ctrl_rx_st = 0
        if ctx.remaining_budget() > 0:
            ctrl_rx_resp = _send_operator("$regex", f"^qwen-nomatch-{ctx.probe_id}$")
            ctrl_rx_st, ctrl_rx_rh, ctrl_rx_rb = ctrl_rx_resp
            out.bvp_probe = ctrl_rx_resp
            if _check_status_abort(ctrl_rx_st):
                return
            differs_rx_ctrl = not responses_equivalent(
                rx_st, rx_rh, rx_rb, ctrl_rx_st, ctrl_rx_rh, ctrl_rx_rb,
                allow_empty_2xx=False, allow_json_sniff=True,
            )
            out.detail += f"/rx-ctrl:{ctrl_rx_st}"
        if differs_rx_ctrl:
            ctx.findings.append(make_api_finding(
                nosql_method,
                "api.nosql-operator",
                "low",
                "Строковое поле приняло NoSQL-оператор ($regex) с эквивалентным результатом",
                f"{nosql_method} {path}, {n_mode}:{n_param}: оператор $regex='.*' вернул HTTP {rx_st}, совпавший с базовым ответом или расширивший выборку и отличный от контрольного шаблона (HTTP {ctrl_rx_st}).",
                "Ограничьте типы входных полей (только строки) и запретите операторные объекты/bracket-операторы в query, form и JSON.",
            ))


def run_mass_assignment_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Test BOPLA / mass assignment with audit marker injection, scoped readback, and cleanup."""
    state = ctx.state
    url = state["url"]
    parsed = state["parsed"]
    path = parsed.path or "/"
    method = state["method"]
    write_method = method if method in ("POST", "PUT", "PATCH") else "POST"
    out.primary_method = write_method

    j_body = state["json_body"]
    ma_target_path = state["ma_target_path"]
    marker = f"audit-{secrets.token_hex(8)}"
    changed = copy.deepcopy(j_body)
    nested_set(changed, ma_target_path, marker)

    extra_injected: dict = {}
    if state["has_extra"]:
        explicit_extra_dict = isinstance(ctx.data.get("extra_fields"), dict)
        for ek, ev in state["extra_fields"].items():
            cur_val, exists = nested_get(changed, ek)
            if ek == ma_target_path:
                continue
            if not exists or (explicit_extra_dict and cur_val != ev):
                nested_set(changed, ek, ev)
                extra_injected[ek] = ev

    if state["cleanup"] and write_method in ("PUT", "PATCH") and ctx.remaining_budget() <= 1:
        raise ApiBudgetExhausted(
            f"Достигнут лимит {ctx.max_requests} запросов (нет резерва для cleanup)."
        )

    write_resp = ctx.fetch(
        url, write_method, json.dumps(changed, ensure_ascii=False).encode("utf-8"), req_content_type="application/json"
    )
    out.record(write_resp, url, write_method)
    write_status, write_headers, write_body = write_resp
    out.http_error = write_status >= 500
    out.inconclusive = write_status in INCONCLUSIVE_STATUSES
    out.detail = f"{write_method} HTTP {write_status}; чтение не выполнено"
    if not (200 <= write_status < 300):
        return

    decoded_write = parse_json_response(write_headers, write_body)
    persisted_fields = extract_persisted_fields(
        decoded_write, ma_target_path, marker, extra_injected
    )
    loc_header = (write_headers.get("location") or "").strip() if write_headers else ""
    resolved_loc = ""
    if write_status in (200, 201) and loc_header:
        candidate_loc = urljoin(url, loc_header)
        try:
            loc_parsed = validate_target_url(candidate_loc)
            if target_in_scope(loc_parsed, ctx.policy) and url_origin(loc_parsed) == url_origin(parsed):
                resolved_loc = candidate_loc
        except AssessmentInputError:
            resolved_loc = ""

    created_id_url = ""
    if write_method == "POST" and not resolved_loc and write_status in (200, 201):
        created_id_url = _extract_created_id_url(url, parsed, decoded_write, ctx.policy)

    def _can_cleanup_created(c_parsed) -> bool:
        base_p = parsed.path or "/"
        if not base_p.strip("/"):
            return False
        c_p = c_parsed.path or "/"
        return (
            url_origin(c_parsed) == url_origin(parsed)
            and target_in_scope(c_parsed, ctx.policy)
            and c_p.startswith(base_p.rstrip("/") + "/")
        )

    post_cleanup_target = ""
    post_cleanup_skipped_scope = False
    if state["cleanup"] and write_method == "POST":
        if resolved_loc and resolved_loc != url:
            if _can_cleanup_created(validate_target_url(resolved_loc)):
                post_cleanup_target = resolved_loc
            else:
                post_cleanup_skipped_scope = True
        elif created_id_url and created_id_url != url:
            if _can_cleanup_created(validate_target_url(created_id_url)):
                post_cleanup_target = created_id_url
            else:
                post_cleanup_skipped_scope = True

    will_run_cleanup = state["cleanup"] and (
        write_method in ("PUT", "PATCH") or bool(post_cleanup_target)
    )
    explicit_rb = state["readback_url"]
    effective_rb = explicit_rb or resolved_loc or (
        created_id_url
        if (not persisted_fields and write_method == "POST" and created_id_url)
        else (url if (not persisted_fields and write_method in ("PUT", "PATCH")) else "")
    )
    if effective_rb and (not will_run_cleanup or ctx.remaining_budget() > 1):
        read_resp = ctx.fetch(effective_rb, "GET")
        out.record(read_resp, effective_rb, "GET")
        read_status, response_headers, response_body = read_resp
        out.http_error = read_status >= 500
        out.inconclusive = read_status in INCONCLUSIVE_STATUSES
        out.detail = f"{write_method} HTTP {write_status}; GET HTTP {read_status}"
        decoded_rb = parse_json_response(response_headers, response_body)
        if read_status < 300:
            for f_name in extract_persisted_fields(decoded_rb, ma_target_path, marker, extra_injected):
                if f_name not in persisted_fields:
                    persisted_fields.append(f_name)
    elif effective_rb:
        out.detail = f"{write_method} HTTP {write_status}; чтение пропущено (резерв cleanup)"
    else:
        out.detail = f"{write_method} HTTP {write_status}; проверка ответа записи"

    if persisted_fields:
        rb_note = (
            f", затем GET {urlsplit(effective_rb).path or '/'}"
            if (effective_rb and "GET HTTP" in out.detail)
            else " в ответе записи"
        )
        ctx.findings.append(make_api_finding(
            write_method,
            "api.mass-assignment",
            "low",
            "Неожиданное поле сохранилось в объекте",
            f"{write_method} {path}{rb_note}: поля {', '.join(persisted_fields)} сохранились в ответе. Значения не сохранены; проверьте разрешённые поля вручную.",
            "Применяйте список разрешённых полей для записи и проверяйте права на изменение каждого поля.",
        ))

    if state["cleanup"]:
        if write_method == "POST":
            if post_cleanup_target and ctx.remaining_budget() > 0:
                c_st, _, _ = ctx.fetch(post_cleanup_target, "DELETE", read_body=False)
                out.detail += f"; cleanup DELETE HTTP {c_st}"
            elif post_cleanup_skipped_scope:
                out.detail += "; cleanup пропущен (Location вне дочернего пути или scope)"
        elif write_method in ("PUT", "PATCH") and ctx.remaining_budget() > 0:
            c_st, _, _ = ctx.fetch(
                url,
                write_method,
                json.dumps(j_body, ensure_ascii=False).encode("utf-8"),
                req_content_type="application/json",
                read_body=False,
            )
            out.detail += f"; cleanup {write_method} HTTP {c_st}"


def run_rate_limit_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Issue a bounded burst and optional large-page probe to observe rate-limit signals."""
    state = ctx.state
    url = state["url"]
    parsed = state["parsed"]
    path = parsed.path or "/"
    req_method = state["method"]
    out.primary_method = req_method
    rl_body, rl_ct = _mutating_req_body(state, req_method)

    statuses: list[int] = []
    saw_rl_headers = False
    saw_429 = False
    first_resp = None
    first_body_decoded = None
    for idx in range(4):
        resp_rl = ctx.fetch(url, req_method, rl_body, req_content_type=rl_ct, no_delay=True)
        out.record(resp_rl, url, req_method)
        st, rh, rb = resp_rl
        statuses.append(st)
        if st == 429:
            saw_429 = True
            break
        dec = parse_json_response(rh, rb)
        if idx == 0:
            first_resp = resp_rl
            first_body_decoded = dec
            if st >= 500:
                out.http_error = True
                break
            if st in INCONCLUSIVE_STATUSES:
                out.inconclusive = True
                break
        elif st >= 500:
            out.http_error = True
            break
        if (rh and any(k.lower() in _RATE_LIMIT_HEADERS for k in rh.keys())) or _has_json_rate_limit_signal(dec):
            saw_rl_headers = True

    unbounded_pagination = False
    pag_param = next(
        (k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() in _PAGINATION_PARAM_NAMES),
        "",
    )
    if not pag_param and ctx.data.get("parameter") and str(ctx.data["parameter"]).lower() in _PAGINATION_PARAM_NAMES:
        pag_param = str(ctx.data["parameter"])
    if (
        not out.http_error
        and not out.inconclusive
        and not saw_429
        and pag_param
        and ctx.remaining_budget() > 0
    ):
        pag_url = mutate_query_param(url, pag_param, "10000")
        resp_p = ctx.fetch(pag_url, req_method, rl_body, req_content_type=rl_ct, no_delay=True)
        out.record(resp_p, pag_url, req_method)
        out.bvp_baseline = first_resp
        out.bvp_probe = resp_p
        p_st, p_rh, p_rb = resp_p
        if p_st >= 500:
            out.http_error = True
        elif 200 <= p_st < 300:
            p_dec = parse_json_response(p_rh, p_rb)
            base_count = count_json_items(first_body_decoded)
            big_count = count_json_items(p_dec)
            if big_count >= max(base_count * 5, 25):
                unbounded_pagination = True

    out.detail = (
        f"{req_method} burst HTTP {'/'.join(str(s) for s in statuses)}; "
        f"заголовки rate-limit: {'да' if saw_rl_headers else 'нет'}"
    )
    if unbounded_pagination:
        out.detail += f"; {pag_param}=10000 принят без ограничения"
    if not out.http_error and not out.inconclusive and not saw_429 and (not saw_rl_headers or unbounded_pagination):
        reasons = []
        if not saw_rl_headers:
            reasons.append(f"отсутствуют заголовки X-RateLimit-*/RateLimit-*/Retry-After и 429 на серии из 4 {req_method}")
        if unbounded_pagination:
            reasons.append(f"параметр пагинации {pag_param}=10000 вернул увеличенный список без ограничения")
        ctx.findings.append(make_api_finding(
            req_method,
            "api.rate-limit-missing",
            "info",
            "Не обнаружены признаки ограничения частоты или объёма запросов",
            f"{req_method} {path}: {'; '.join(reasons)}.",
            "Настройте rate limiting (HTTP 429 / Retry-After) и жёсткий верхний предел пагинации.",
        ))


def run_ssrf_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Safely compare in-scope HTTPS canary URL vs non-HTTP ftp://.invalid URL parameter handling."""
    state = ctx.state
    url = state["url"]
    method = state["method"]
    location = state["location"]
    template_body = state["template_body"]
    content_type = state["content_type"]
    s_mode, s_param = state["ssrf_target"]
    ssrf_exec_m = (
        method
        if (s_mode in ("json", "form") and method in MUTATING_METHOD_SET)
        else ("POST" if s_mode in ("json", "form") else (method if method in MUTATING_METHOD_SET else "GET"))
    )
    out.primary_method = ssrf_exec_m
    canary_url = mutate_query_param(url, "qwen_ssrf", f"audit-{ctx.probe_id}")
    disallowed_url = f"ftp://audit-{ctx.probe_id}.invalid/ssrf-probe"

    def _send_ssrf(val: str):
        if s_mode == "json":
            payload = copy.deepcopy(state["json_body"])
            nested_set(payload, s_param, val)
            resp = ctx.fetch(
                url,
                ssrf_exec_m,
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                req_content_type="application/json",
            )
            out.record(resp, url, ssrf_exec_m)
            return resp
        if s_mode == "form":
            pairs = parse_qsl(template_body, keep_blank_values=True)
            new_body = urlencode([(k, val if k == s_param else v) for k, v in pairs]).encode("utf-8")
            resp = ctx.fetch(
                url, ssrf_exec_m, new_body, req_content_type="application/x-www-form-urlencoded"
            )
            out.record(resp, url, ssrf_exec_m)
            return resp
        q_body = (
            template_body.encode("utf-8")
            if (ssrf_exec_m in MUTATING_METHOD_SET and location in ("json", "form") and template_body)
            else None
        )
        q_ct = content_type if q_body is not None else None
        target_u = mutate_query_param(url, s_param, val)
        resp = ctx.fetch(target_u, ssrf_exec_m, q_body, req_content_type=q_ct)
        out.record(resp, target_u, ssrf_exec_m)
        return resp

    resp_a = _send_ssrf(canary_url)
    st_a, rh_a, rb_a = resp_a
    out.http_error = st_a >= 500
    out.inconclusive = st_a in INCONCLUSIVE_STATUSES
    out.detail = f"SSRF canary HTTP {st_a}"
    if out.http_error or out.inconclusive:
        return

    resp_b = _send_ssrf(disallowed_url)
    out.bvp_baseline = resp_a
    out.bvp_probe = resp_b
    st_b, rh_b, rb_b = resp_b
    out.inconclusive = st_b in INCONCLUSIVE_STATUSES
    text_a = rb_a.decode("utf-8", "replace").lower()
    text_b = rb_b.decode("utf-8", "replace").lower()
    scheme_err_diff = any(sig in text_b and sig not in text_a for sig in _SSRF_DIFF_SIGNATURES)
    if st_b >= 500 and not scheme_err_diff:
        out.http_error = True
    differs_b = not responses_equivalent(
        st_a, rh_a, rb_a, st_b, rh_b, rb_b, allow_empty_2xx=True, allow_json_sniff=True
    )
    validation_surface = (
        200 <= st_a < 300
        and is_meaningful_response(rh_a, rb_a)
        and scheme_err_diff
        and differs_b
    )
    canary_fetch_echo = (
        200 <= st_a < 300
        and f"audit-{ctx.probe_id}".encode() in rb_a
        and st_b >= 400
        and differs_b
    )

    unresolvable_https = f"https://audit-{ctx.probe_id}.invalid/ssrf-probe"
    resp_c = None
    st_c = 0
    differs_c = True
    fetch_err_c = False
    if not out.http_error and not out.inconclusive and ctx.remaining_budget() > 0:
        resp_c = _send_ssrf(unresolvable_https)
        st_c, rh_c, rb_c = resp_c
        if st_c == 429:
            out.inconclusive = True
        text_c = rb_c.decode("utf-8", "replace").lower()
        differs_c = not responses_equivalent(
            st_a, rh_a, rb_a, st_c, rh_c, rb_c, allow_empty_2xx=True, allow_json_sniff=True
        )
        fetch_err_c = st_c >= 500 or any(
            sig in text_c and sig not in text_a for sig in _SSRF_FETCH_ERROR_SIGNATURES
        )
        if fetch_err_c and differs_c and not validation_surface and not canary_fetch_echo:
            out.bvp_probe = resp_c

    scheme_only_validation = resp_c is not None and not differs_c and not canary_fetch_echo
    if resp_c is not None:
        out.detail = (
            f"in-scope HTTP {st_a} vs disallowed-scheme HTTP {st_b} "
            f"vs unresolvable-https HTTP {st_c}"
        )
        if scheme_only_validation:
            out.detail += "; только проверка схемы URL (исходящий запрос не подтверждён)"
    else:
        out.detail = f"in-scope HTTP {st_a} vs disallowed-scheme HTTP {st_b}"

    has_ssrf_surface = (
        (validation_surface and (resp_c is None or differs_c))
        or (200 <= st_a < 300 and fetch_err_c and differs_c)
        or canary_fetch_echo
    )
    if not out.http_error and not out.inconclusive and has_ssrf_surface:
        probe_cmp = (
            f"запрещённая схема ({disallowed_url.split(':')[0]}://) дала HTTP {st_b}"
            + (f", недоступный домен HTTPS дал HTTP {st_c}" if resp_c is not None else "")
        )
        ctx.findings.append(make_api_finding(
            ssrf_exec_m,
            "api.ssrf-surface",
            "low",
            "Параметр URL влияет на серверную обработку адресов (поверхность SSRF)",
            f"{s_mode}:{s_param}: in-scope HTTP(S) URL дал HTTP {st_a}, тогда как {probe_cmp}. Требуется ручная проверка изоляции исходящих запросов.",
            "Проверяйте схему/домен по строгому allowlist, блокируйте приватные и metadata IP на уровне DNS/сокета и отключайте редиректы.",
        ))


def run_openapi_inventory_probe(ctx: ApiProbeContext, out: CheckOutcome) -> None:
    """Discover or parse OpenAPI specs and report spec exposure, route/version drift, and BOPLA."""
    state = ctx.state
    url = state["url"]
    parsed = state["parsed"]
    path = parsed.path or "/"
    method = state["method"]

    parsed_spec = state["parsed_spec"]
    findings_before = len(ctx.findings)
    spec_source_path = ""
    fetched_url_directly = False
    target_status = None
    target_headers = None
    target_body = b""

    probe_requests = 0
    if parsed_spec is None:
        out.primary_method = "GET"
        candidates: list[str] = []
        if state["openapi_url"]:
            candidates.append(state["openapi_url"])
        else:
            if path.lower().endswith((
                "openapi.json",
                "swagger.json",
                "api-docs",
                "openapi.yaml",
                "openapi.yml",
                "swagger.yaml",
            )):
                candidates.append(url)
            for cand_path in _OPENAPI_CANDIDATE_PATHS:
                cand_url = urlunsplit((parsed.scheme, parsed.netloc, cand_path, "", ""))
                if cand_url not in candidates and target_in_scope(urlsplit(cand_url), ctx.policy):
                    candidates.append(cand_url)
            # Also try parent path prefixes (e.g. /api/openapi.json) when root paths are out of SCOPE.md.
            segments = [seg for seg in (parsed.path or "").split("/") if seg]
            if len(segments) >= 2:
                for depth in range(1, len(segments)):
                    prefix = "/" + "/".join(segments[:depth])
                    for leaf in ("/openapi.json", "/openapi.yaml", "/swagger.json"):
                        cand_url = urlunsplit((parsed.scheme, parsed.netloc, prefix + leaf, "", ""))
                        if cand_url not in candidates and target_in_scope(urlsplit(cand_url), ctx.policy):
                            candidates.append(cand_url)
        if not candidates:
            out.inconclusive = True
            out.detail = "Не указан openapi_spec, а стандартные пути OpenAPI вне SCOPE.md"
            return

        last_spec_status = 0
        for cand_url in candidates[:MAX_OPENAPI_PROBE_REQUESTS]:
            if probe_requests >= MAX_OPENAPI_PROBE_REQUESTS or ctx.remaining_budget() <= 0:
                break
            probe_requests += 1
            resp_spec = ctx.fetch(cand_url, "GET", max_bytes=MAX_OPENAPI_BYTES)
            out.record(resp_spec, cand_url, "GET")
            s_st, s_rh, s_rb = resp_spec
            last_spec_status = s_st
            if cand_url == url:
                fetched_url_directly = True
                target_status, target_headers, target_body = s_st, s_rh, s_rb
            if s_st >= 500:
                out.http_error = True
                break
            if 200 <= s_st < 300 and s_rb:
                try:
                    parsed_spec = parse_openapi_spec(s_rb.decode("utf-8", "replace"), base_url=url)
                    spec_source_path = urlsplit(cand_url).path or "/"
                    break
                except AssessmentInputError:
                    parsed_spec = None
        if parsed_spec is not None:
            out.spec_summary = parsed_spec["spec_summary"]
            ctx.findings.append(make_api_finding(
                "GET",
                "api.openapi-exposed",
                "info",
                "Обнаружена доступная спецификация OpenAPI/Swagger",
                f"GET {spec_source_path}: HTTP 200; формат {out.spec_summary['format']}, описано операций: {out.spec_summary['endpoint_count']}.",
                "Проверьте, должна ли спецификация API быть открыта, и поддерживайте её актуальность.",
            ))
        elif not out.http_error:
            out.inconclusive = last_spec_status in INCONCLUSIVE_STATUSES or last_spec_status == 0
            out.detail = f"OpenAPI-спецификация не обнаружена (HTTP {last_spec_status})"
            return

    if parsed_spec is None or out.http_error or out.inconclusive:
        return

    spec_summary = parsed_spec["spec_summary"]
    out.spec_summary = spec_summary
    req_method = "GET" if fetched_url_directly else method
    out.primary_method = req_method
    if not fetched_url_directly:
        if probe_requests >= MAX_OPENAPI_PROBE_REQUESTS or ctx.remaining_budget() <= 0:
            out.detail = (
                f"OpenAPI {spec_summary['format']} ({spec_summary['endpoint_count']} операций); "
                f"лимит проб проверки ({MAX_OPENAPI_PROBE_REQUESTS} запроса)"
            )
            return
        probe_requests += 1
        req_body, req_ct = _mutating_req_body(state, req_method)
        resp_t = ctx.fetch(url, req_method, req_body, req_content_type=req_ct)
        out.record(resp_t, url, req_method)
        target_status, target_headers, target_body = resp_t
    out.http_error = target_status >= 500

    if not out.http_error and not fetched_url_directly:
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
            ctx.findings.append(make_api_finding(
                req_method,
                "api.openapi-drift",
                "low",
                "Обнаружено расхождение API со спецификацией OpenAPI",
                f"{req_method} {path}: {'; '.join(drift_reasons)}.",
                "Синхронизируйте OpenAPI-документацию с фактическими маршрутами и версиями API и выведите устаревшие версии.",
            ))

        if 200 <= target_status < 300:
            target_json = parse_json_response(target_headers, target_body)
            if target_json is not None and match_info["operation"] is not None:
                diff = compare_response_against_schema(
                    match_info["operation"],
                    target_json,
                    status_code=target_status,
                )
                undoc = diff.get("undocumented_fields") or []
                if undoc:
                    ctx.findings.append(make_api_finding(
                        req_method,
                        "api.undocumented-fields",
                        "low",
                        "Ответ API содержит поля, не описанные в схеме OpenAPI",
                        f"{req_method} {path}: HTTP {target_status}; недокументированные поля: {', '.join(undoc[:12])}. Значения не сохранены.",
                        "Приведите сериализацию ответа в соответствие со схемой OpenAPI и исключите лишние свойства (BOPLA).",
                    ))

    out.inconclusive = target_status in INCONCLUSIVE_STATUSES and len(ctx.findings) == findings_before
    out.detail = f"OpenAPI {spec_summary['format']} ({spec_summary['endpoint_count']} операций); {req_method} HTTP {target_status}"


API_CHECK_HANDLERS: dict[str, Callable[[ApiProbeContext, CheckOutcome], None]] = {
    "json_exposure": run_json_exposure_probe,
    "graphql_schema": run_graphql_schema_probe,
    "jwt_none": run_jwt_none_probe,
    "nosql_operator": run_nosql_operator_probe,
    "mass_assignment": run_mass_assignment_probe,
    "rate_limit": run_rate_limit_probe,
    "ssrf_probe": run_ssrf_probe,
    "openapi_inventory": run_openapi_inventory_probe,
}
