"""Small, scoped API probes inspired by the API security testing chapters."""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from .assessment_runner import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    DEFAULT_REQUEST_DEADLINE_SECONDS,
    ResponseTooLarge,
    _delay,
    _fetch,
    _finding,
    _format_fetch_error,
    _in_scope,
    _opener,
    _origin,
    _request_template,
    _sleep_bounded,
    _url,
    MAX_REQUEST_BYTES,
)


API_CHECKS = ("json_exposure", "graphql_schema", "jwt_none", "nosql_operator", "mass_assignment")
DEFAULT_SENSITIVE_KEYS = (
    "password", "password_hash", "passwd", "api_key", "private_key", "secret_key", "ssn",
)
MARKER_FIELD = "qwen_audit_marker"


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


def _field_keys(value, *, depth=0, prefix="") -> set[str]:
    """Collect key paths only; never retain values in assessment evidence."""
    if depth > 8:
        return set()
    keys = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                continue
            path = f"{prefix}.{key}" if prefix else key
            keys.add(path)
            keys.update(_field_keys(child, depth=depth + 1, prefix=path))
    elif isinstance(value, list):
        for child in value[:10]:
            keys.update(_field_keys(child, depth=depth + 1, prefix=prefix))
    return keys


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


def _unsigned_jwt(authorization: str) -> str:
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
    unsigned_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    return f"Bearer {unsigned_header}.{payload_part}."


def _mutation_allowed(parsed, scope_text: str) -> bool:
    """State-changing probes require an exact extra grant in SCOPE.md."""
    in_section = False
    for line in scope_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            in_section = stripped.lower() in ("## разрешённые изменения", "## allowed mutations")
            continue
        if not in_section or not stripped.startswith("- "):
            continue
        try:
            entry = _url(stripped[2:].strip())
        except AssessmentInputError:
            continue
        if _origin(entry) == _origin(parsed) and (entry.path or "/") == (parsed.path or "/") and entry.query == parsed.query:
            return True
    return False


def run_api_assessment(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Run up to eight requests against explicit API endpoints."""
    url = data.get("url")
    parsed = _url(url)
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    checks = data.get("checks")
    if (not isinstance(checks, list) or not checks or len(checks) > len(API_CHECKS)
            or any(not isinstance(item, str) or item not in API_CHECKS for item in checks)
            or len(set(checks)) != len(checks)):
        raise AssessmentInputError("Выберите поддерживаемые API-проверки без повторов.")
    delay = _delay(data)
    _, _, _, _, authorization, cookie, _ = _request_template(data, parsed)
    headers = {}
    if authorization:
        headers["Authorization"] = authorization
    if cookie:
        headers["Cookie"] = cookie
    unsigned_jwt = ""
    if "jwt_none" in checks:
        if cookie:
            raise AssessmentInputError("Для JWT-пробы уберите Cookie, чтобы исключить авторизацию через сессию.")
        unsigned_jwt = _unsigned_jwt(authorization)
    json_body = None
    field = data.get("field", "")
    if any(item in checks for item in ("nosql_operator", "mass_assignment")):
        if not _mutation_allowed(parsed, scope_text):
            raise AssessmentInputError("Для POST-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md.")
        json_body = _json_object(data.get("json_body", ""))
    if "nosql_operator" in checks:
        if not isinstance(field, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", field):
            raise AssessmentInputError("Укажите путь к строковому полю JSON до 64 символов.")
        _nested_string(json_body, field)
    readback_url = data.get("readback_url", "")
    if "mass_assignment" in checks:
        if MARKER_FIELD in json_body:
            raise AssessmentInputError(f"Тело запроса уже содержит поле {MARKER_FIELD}.")
        readback = _url(readback_url)
        if not _in_scope(readback, scope_text) or _origin(readback) != _origin(parsed):
            raise AssessmentInputError("URL чтения должен быть в scope и на том же origin.")

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results = []
    findings = []
    count = 0
    path = parsed.path or "/"
    with _opener() as client:
        def fetch(target, method="GET", body=None, override_headers=None):
            nonlocal count
            if count:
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
                request_headers["Content-Type"] = "application/json"
            return _fetch(
                client,
                target,
                method,
                request_headers,
                body=body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
            )

        for check in checks:
            before = len(findings)
            try:
                detail = ""
                http_error = False
                if check == "json_exposure":
                    status, response_headers, response_body = fetch(url)
                    http_error = status >= 500
                    decoded = _json_response(response_headers, response_body)
                    detail = f"GET HTTP {status}; JSON: {'да' if decoded is not None else 'нет'}"
                    if status < 300 and decoded is not None:
                        matches = sorted({key for path in _field_keys(decoded)
                                          if (key := path.rsplit(".", 1)[-1].lower()) in DEFAULT_SENSITIVE_KEYS})
                        detail += f"; подозрительных имён: {len(matches)}"
                        if matches:
                            findings.append(_finding(
                                "api.sensitive-fields", "info", "Ответ JSON содержит потенциально чувствительные поля",
                                f"GET {path}: HTTP {status}; имена полей: {', '.join(matches[:12])}. Значения не сохранены. Проверьте необходимость их выдачи.",
                                "Возвращайте только поля, нужные клиенту, и проверьте доступ к каждому объекту.",
                            ))
                elif check == "graphql_schema":
                    query = {"query": "query QwenAuditSchema { __schema { queryType { name } } }"}
                    status, response_headers, response_body = fetch(
                        url, "POST", json.dumps(query).encode()
                    )
                    http_error = status >= 500
                    decoded = _json_response(response_headers, response_body)
                    schema = decoded.get("data", {}).get("__schema") if isinstance(decoded, dict) and isinstance(decoded.get("data"), dict) else None
                    schema_ok = isinstance(schema, dict) and isinstance(schema.get("queryType"), dict)
                    detail = f"POST HTTP {status}; introspection: {'доступна' if schema_ok else 'не обнаружена'}"
                    if status < 300 and schema_ok:
                        findings.append(_finding(
                            "api.graphql-introspection", "info", "GraphQL introspection доступна",
                            f"POST {path}: HTTP {status}; сервер вернул __schema.queryType. Схема и данные не сохранены.",
                            "Решите, должна ли схема быть доступна этому клиенту; проверьте авторизацию полей.",
                        ))
                elif check == "jwt_none":
                    baseline_status, _, baseline_body = fetch(url, override_headers={"Authorization": authorization})
                    probe_status, _, probe_body = fetch(url, override_headers={"Authorization": unsigned_jwt})
                    http_error = baseline_status >= 500 or probe_status >= 500
                    same = bool(baseline_body) and baseline_body == probe_body
                    detail = f"GET HTTP {baseline_status}/{probe_status}; ответы {'совпали' if same else 'различаются'}"
                    if 200 <= baseline_status < 300 and probe_status == baseline_status and same:
                        findings.append(_finding(
                            "api.jwt-none", "medium", "Неподписанный JWT получил тот же приватный ответ",
                            f"GET {path}: исходный и unsigned JWT дали одинаковый HTTP {probe_status} и тело. Токены и claims не сохранены; проверьте приватность endpoint.",
                            "Отклоняйте alg=none, проверяйте подпись и ожидаемый алгоритм на сервере.",
                        ))
                elif check == "nosql_operator":
                    baseline_payload = json.dumps(json_body, ensure_ascii=False).encode()
                    baseline_status, _, baseline_body = fetch(url, "POST", baseline_payload)
                    changed = json.loads(json.dumps(json_body))
                    node, key, original = _nested_string(changed, field)
                    node[key] = {"$eq": original}
                    probe_status, _, probe_body = fetch(url, "POST", json.dumps(changed, ensure_ascii=False).encode())
                    http_error = baseline_status >= 500 or probe_status >= 500
                    detail = f"POST HTTP {baseline_status}/{probe_status}; ответы {'совпали' if baseline_body == probe_body else 'различаются'}"
                    if 200 <= baseline_status < 300 and probe_status == baseline_status and baseline_body and baseline_body == probe_body:
                        findings.append(_finding(
                            "api.nosql-operator", "low", "Строковое поле приняло JSON-оператор с тем же результатом",
                            f"POST {path}, поле {field}: исходное значение и объект $eq дали одинаковый HTTP {probe_status} и ответ. Это диагностический сигнал, требующий ручной проверки.",
                            "Ограничьте типы входных полей и не передавайте непроверенные операторы в запросы к БД.",
                        ))
                elif check == "mass_assignment":
                    marker = f"audit-{secrets.token_hex(8)}"
                    changed = dict(json_body)
                    changed[MARKER_FIELD] = marker
                    write_status, _, _ = fetch(url, "POST", json.dumps(changed, ensure_ascii=False).encode())
                    http_error = write_status >= 500
                    detail = f"POST HTTP {write_status}; чтение не выполнено"
                    if 200 <= write_status < 300:
                        read_status, response_headers, response_body = fetch(readback_url)
                        http_error = read_status >= 500
                        detail = f"POST HTTP {write_status}; GET HTTP {read_status}"
                        decoded = _json_response(response_headers, response_body)
                        if read_status < 300 and isinstance(decoded, dict) and decoded.get(MARKER_FIELD) == marker:
                            findings.append(_finding(
                                "api.mass-assignment", "low", "Неожиданное поле сохранилось в объекте",
                                f"POST {path}, затем GET {urlsplit(readback_url).path or '/'}: поле {MARKER_FIELD} появилось в ответе. Значение маркера не сохранено; проверьте разрешённые поля вручную.",
                                "Применяйте список разрешённых полей для записи и проверяйте права на изменение каждого поля.",
                            ))
                results.append({"scenario": check, "status": "error" if http_error else "finding" if len(findings) > before else "clear",
                                "detail": detail})
            except (OSError, ValueError, AssessmentCancelled, AssessmentTimedOut) as exc:
                results.append({"scenario": check, "status": "error", "detail": _format_fetch_error(exc)})
    return {"results": results, "findings": findings, "requests": count}
