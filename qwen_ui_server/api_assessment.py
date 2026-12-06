"""Small, scoped API probes inspired by the API security testing chapters."""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .assessment_runner import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    DEFAULT_REQUEST_DEADLINE_SECONDS,
    MAX_REQUEST_BYTES,
    ResponseTooLarge,
    _delay,
    _fetch,
    _finding,
    _format_fetch_error,
    _in_scope,
    _is_meaningful_response,
    _mutation_allowed,
    _opener,
    _origin,
    _request_template,
    _responses_equivalent,
    _scoped_ip_policy,
    _sleep_bounded,
    _url,
    _validate_target_ip_literal,
)
from .http_client import SSRFBlockedError


API_CHECKS = ("json_exposure", "graphql_schema", "jwt_none", "nosql_operator", "mass_assignment")
DEFAULT_SENSITIVE_KEYS = (
    "password", "password_hash", "passwd", "api_key", "private_key", "secret_key", "ssn",
)
MARKER_FIELD = "qwen_audit_marker"
INCONCLUSIVE_STATUSES = frozenset({401, 403, 404, 405, 429})
_GRAPHQL_INTROSPECTION_QUERY = "query QwenAuditSchema { __schema { queryType { name } } }"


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


def _graphql_get_url(url: str) -> str:
    parts = urlsplit(url)
    pairs = [
        (key, val)
        for key, val in parse_qsl(parts.query, keep_blank_values=True)
        if key != "query"
    ]
    pairs.append(("query", _GRAPHQL_INTROSPECTION_QUERY))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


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
    if (not isinstance(checks, list) or not checks or len(checks) > len(API_CHECKS)
            or any(not isinstance(item, str) or item not in API_CHECKS for item in checks)
            or len(set(checks)) != len(checks)):
        raise AssessmentInputError("Выберите поддерживаемые API-проверки без повторов.")
    delay = _delay(data)
    method, location, template_body, content_type, authorization, cookie, replay_headers = _request_template(data, parsed)
    explicit_get = method == "GET" and bool(
        (isinstance(data.get("raw_request"), str) and data.get("raw_request").strip())
        or data.get("request_method") == "GET"
    )
    graphql_is_get = "graphql_schema" in checks and explicit_get
    needs_mutation_grant = (
        method == "POST"
        or any(item in checks for item in ("nosql_operator", "mass_assignment"))
        or ("graphql_schema" in checks and not graphql_is_get)
    )
    if needs_mutation_grant and not _mutation_allowed(parsed, scope_text):
        raise AssessmentInputError("Для POST-проб добавьте точный URL в раздел «Разрешённые изменения» SCOPE.md.")

    headers = dict(replay_headers)
    if authorization:
        headers["Authorization"] = authorization
    if cookie:
        headers["Cookie"] = cookie

    unsigned_jwt = ""
    unsigned_jwt_mixed = ""
    if "jwt_none" in checks:
        if cookie:
            raise AssessmentInputError("Для JWT-пробы уберите Cookie, чтобы исключить авторизацию через сессию.")
        unsigned_jwt = _unsigned_jwt(authorization, alg_value="none")
        unsigned_jwt_mixed = _unsigned_jwt(authorization, alg_value="None")

    json_body = None
    field = data.get("field", "")
    if any(item in checks for item in ("nosql_operator", "mass_assignment")):
        raw_json_body = data.get("json_body")
        if raw_json_body is None or raw_json_body == "":
            raw_json_body = template_body if location == "json" else ""
        json_body = _json_object(raw_json_body)
    if "nosql_operator" in checks:
        if not isinstance(field, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", field):
            raise AssessmentInputError("Укажите путь к строковому полю JSON до 64 символов.")
        _nested_string(json_body, field)

    readback_url = data.get("readback_url", "")
    readback = None
    if "mass_assignment" in checks:
        if MARKER_FIELD in json_body:
            raise AssessmentInputError(f"Тело запроса уже содержит поле {MARKER_FIELD}.")
        readback = _url(readback_url)
        if not _in_scope(readback, scope_text) or _origin(readback) != _origin(parsed):
            raise AssessmentInputError("URL чтения должен быть в scope и на том же origin.")

    scope_targets = (parsed, readback) if readback is not None else (parsed,)
    _validate_target_ip_literal(parsed, scope_text)
    if readback is not None:
        _validate_target_ip_literal(readback, scope_text)

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results = []
    findings = []
    count = 0
    path = parsed.path or "/"
    aborted_detail = ""
    with _scoped_ip_policy(scope_text, *scope_targets), _opener() as client:
        def fetch(target, req_method="GET", body=None, override_headers=None, req_content_type=None):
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
                request_headers["Content-Type"] = req_content_type or "application/json"
            return _fetch(
                client,
                target,
                req_method,
                request_headers,
                body=body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
            )

        for check in checks:
            if aborted_detail:
                results.append({"scenario": check, "status": "error", "detail": aborted_detail})
                continue
            if cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                results.append({"scenario": check, "status": "error", "detail": aborted_detail})
                continue
            if time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                results.append({"scenario": check, "status": "error", "detail": aborted_detail})
                continue
            before = len(findings)
            try:
                detail = ""
                http_error = False
                inconclusive = False
                if check == "json_exposure":
                    req_method = method if method == "POST" else "GET"
                    req_body = template_body.encode("utf-8") if req_method == "POST" else None
                    req_ct = content_type if req_method == "POST" else None
                    status, response_headers, response_body = fetch(
                        url, req_method, req_body, req_content_type=req_ct
                    )
                    http_error = status >= 500
                    inconclusive = status in INCONCLUSIVE_STATUSES
                    decoded = _json_response(response_headers, response_body)
                    detail = f"{req_method} HTTP {status}; JSON: {'да' if decoded is not None else 'нет'}"
                    if status < 300 and decoded is not None:
                        matches = sorted({key for fpath in _field_keys(decoded)
                                          if (key := fpath.rsplit(".", 1)[-1].lower()) in DEFAULT_SENSITIVE_KEYS})
                        detail += f"; подозрительных имён: {len(matches)}"
                        if matches:
                            findings.append(_finding(
                                "api.sensitive-fields", "info", "Ответ JSON содержит потенциально чувствительные поля",
                                f"{req_method} {path}: HTTP {status}; имена полей: {', '.join(matches[:12])}. Значения не сохранены. Проверьте необходимость их выдачи.",
                                "Возвращайте только поля, нужные клиенту, и проверьте доступ к каждому объекту.",
                            ))
                elif check == "graphql_schema":
                    if graphql_is_get:
                        status, response_headers, response_body = fetch(_graphql_get_url(url), "GET")
                        req_method = "GET"
                    else:
                        query = {"query": _GRAPHQL_INTROSPECTION_QUERY}
                        status, response_headers, response_body = fetch(
                            url, "POST", json.dumps(query).encode(), req_content_type="application/json"
                        )
                        req_method = "POST"
                    http_error = status >= 500
                    inconclusive = status in INCONCLUSIVE_STATUSES
                    decoded = _json_response(response_headers, response_body)
                    schema = decoded.get("data", {}).get("__schema") if isinstance(decoded, dict) and isinstance(decoded.get("data"), dict) else None
                    schema_ok = isinstance(schema, dict) and isinstance(schema.get("queryType"), dict)
                    detail = f"{req_method} HTTP {status}; introspection: {'доступна' if schema_ok else 'не обнаружена'}"
                    if status < 300 and schema_ok:
                        findings.append(_finding(
                            "api.graphql-introspection", "info", "GraphQL introspection доступна",
                            f"{req_method} {path}: HTTP {status}; сервер вернул __schema.queryType. Схема и данные не сохранены.",
                            "Решите, должна ли схема быть доступна этому клиенту; проверьте авторизацию полей.",
                        ))
                elif check == "jwt_none":
                    req_method = method if method == "POST" else "GET"
                    req_body = template_body.encode("utf-8") if req_method == "POST" else None
                    req_ct = content_type if req_method == "POST" else None
                    auth_headers = {**replay_headers, "Authorization": authorization}
                    unauth_headers = dict(replay_headers)
                    baseline_status, baseline_headers, baseline_body = fetch(
                        url, req_method, req_body, override_headers=auth_headers, req_content_type=req_ct
                    )
                    unauth_status, unauth_headers_resp, unauth_body = fetch(
                        url, req_method, req_body, override_headers=unauth_headers, req_content_type=req_ct
                    )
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
                        probe_status, probe_headers, probe_body = fetch(
                            url,
                            req_method,
                            req_body,
                            override_headers={**replay_headers, "Authorization": unsigned_jwt},
                            req_content_type=req_ct,
                        )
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
                            probe2_status, probe2_headers, probe2_body = fetch(
                                url,
                                req_method,
                                req_body,
                                override_headers={**replay_headers, "Authorization": unsigned_jwt_mixed},
                                req_content_type=req_ct,
                            )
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
                            findings.append(_finding(
                                "api.jwt-none", "medium", "Неподписанный JWT получил тот же приватный ответ",
                                f"{req_method} {path}: без токена HTTP {unauth_status}, исходный и alg={matched_variant} JWT дали эквивалентный HTTP {last_probe_status}. Токены и claims не сохранены; проверьте приватность endpoint.",
                                "Отклоняйте alg=none, проверяйте подпись и ожидаемый алгоритм на сервере.",
                            ))
                    else:
                        detail = f"{req_method} HTTP {baseline_status}/unauth:{unauth_status}; нет базового 2xx"
                elif check == "nosql_operator":
                    baseline_payload = json.dumps(json_body, ensure_ascii=False).encode()
                    baseline_status, baseline_headers, baseline_body = fetch(
                        url, "POST", baseline_payload, req_content_type="application/json"
                    )
                    http_error = baseline_status >= 500
                    inconclusive = baseline_status in INCONCLUSIVE_STATUSES
                    meaningful = (
                        200 <= baseline_status < 300
                        and _is_meaningful_response(baseline_headers, baseline_body)
                    )
                    if not meaningful:
                        detail = f"POST HTTP {baseline_status}; базовый ответ пустой или не 2xx"
                    else:
                        changed_eq = json.loads(json.dumps(json_body))
                        node, key, original = _nested_string(changed_eq, field)
                        node[key] = {"$eq": original}
                        probe_status, probe_headers, probe_body = fetch(
                            url, "POST", json.dumps(changed_eq, ensure_ascii=False).encode(), req_content_type="application/json"
                        )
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
                            changed_ne = json.loads(json.dumps(json_body))
                            neg_node, neg_key, _ = _nested_string(changed_ne, field)
                            neg_node[neg_key] = {"$ne": original}
                            neg_status, neg_headers, neg_body = fetch(
                                url, "POST", json.dumps(changed_ne, ensure_ascii=False).encode(), req_content_type="application/json"
                            )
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
                                f"POST HTTP {baseline_status}/$eq:{probe_status}/$ne:{neg_status}; "
                                f"{'совпало только $eq' if eq_differs_from_neg else 'совпало и с $ne'}"
                            )
                            if not http_error and not inconclusive and eq_differs_from_neg:
                                findings.append(_finding(
                                    "api.nosql-operator", "low", "Строковое поле приняло JSON-оператор с тем же результатом",
                                    f"POST {path}, поле {field}: исходное значение и $eq дали эквивалентный HTTP {probe_status}, отличный от $ne (HTTP {neg_status}). Это диагностический сигнал, требующий ручной проверки.",
                                    "Ограничьте типы входных полей и не передавайте непроверенные операторы в запросы к БД.",
                                ))
                        else:
                            detail = f"POST HTTP {baseline_status}/$eq:{probe_status}; ответы различаются"
                elif check == "mass_assignment":
                    marker = f"audit-{secrets.token_hex(8)}"
                    changed = dict(json_body)
                    changed[MARKER_FIELD] = marker
                    write_status, _, _ = fetch(
                        url, "POST", json.dumps(changed, ensure_ascii=False).encode(), req_content_type="application/json"
                    )
                    http_error = write_status >= 500
                    inconclusive = write_status in INCONCLUSIVE_STATUSES
                    detail = f"POST HTTP {write_status}; чтение не выполнено"
                    if 200 <= write_status < 300:
                        read_status, response_headers, response_body = fetch(readback_url)
                        http_error = read_status >= 500
                        inconclusive = read_status in INCONCLUSIVE_STATUSES
                        detail = f"POST HTTP {write_status}; GET HTTP {read_status}"
                        decoded = _json_response(response_headers, response_body)
                        if read_status < 300 and isinstance(decoded, dict) and decoded.get(MARKER_FIELD) == marker:
                            findings.append(_finding(
                                "api.mass-assignment", "low", "Неожиданное поле сохранилось в объекте",
                                f"POST {path}, затем GET {urlsplit(readback_url).path or '/'}: поле {MARKER_FIELD} появилось в ответе. Значение маркера не сохранено; проверьте разрешённые поля вручную.",
                                "Применяйте список разрешённых полей для записи и проверяйте права на изменение каждого поля.",
                            ))
                status_label = (
                    "error"
                    if http_error
                    else "finding"
                    if len(findings) > before
                    else "inconclusive"
                    if inconclusive
                    else "clear"
                )
                results.append({"scenario": check, "status": status_label, "detail": detail})
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = _format_fetch_error(exc)
                results.append({"scenario": check, "status": "error", "detail": aborted_detail})
            except (OSError, ValueError) as exc:
                results.append({"scenario": check, "status": "error", "detail": _format_fetch_error(exc)})
    return {"results": results, "findings": findings, "requests": count}
