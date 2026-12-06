"""Bounded, opt-in HTTP checks for explicitly scoped assessment URLs."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from urllib.error import HTTPError
from urllib.request import Request

from qwen_common import is_loopback_host

from .http_client import NoRedirectHandler, build_safe_opener


SCENARIOS = ("headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace")
PARAMETER_SCENARIOS = {"reflection", "redirect", "sql_error", "header_injection", "template"}
MAX_RESPONSE_BYTES = 128 * 1024
MAX_URL_LENGTH = 2048
MAX_REQUEST_BYTES = 16 * 1024
DEFAULT_REQUEST_DEADLINE_SECONDS = 10.0
DEFAULT_ASSESSMENT_DEADLINE_SECONDS = 30.0
_MAX_DETAIL_CHARS = 240


class AssessmentInputError(ValueError):
    pass


class ResponseTooLarge(ValueError):
    pass


class AssessmentCancelled(RuntimeError):
    pass


class AssessmentTimedOut(TimeoutError):
    pass


_NoRedirect = NoRedirectHandler


@contextmanager
def _opener():
    # urllib adds HTTP(S) handlers automatically while build_safe_opener disables
    # environment proxy variables and prevents HTTP redirects from being followed.
    yield build_safe_opener(raise_on_redirect=False)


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
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or any(ord(char) < 32 or ord(char) > 126 for char in value)
    ):
        raise AssessmentInputError(f"Некорректное значение {name}.")
    return value


def _origin(parsed) -> tuple[str, str, int]:
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, (parsed.hostname or "").lower().rstrip("."), port


def _safe_path(path: str) -> bool:
    # Reject traversal (including matrix `;` path parameters) after repeated URL decoding;
    # downstream proxies and frameworks may normalize or decode paths again before routing.
    decoded = path
    for _ in range(4):
        if "\\" in decoded or any(
            part.split(";", 1)[0] in (".", "..") for part in decoded.split("/")
        ):
            return False
        next_path = unquote(decoded)
        if next_path == decoded:
            return True
        decoded = next_path
    return (
        "%" not in decoded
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
            in_targets = stripped.lower() in ("## разрешённые цели", "## allowed targets")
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


def _request_template(data: dict, parsed) -> tuple[str, str, str, str, str, str, dict]:
    """Validate a copied request or a typed GET/POST request template."""
    method = data.get("request_method", "GET")
    location = data.get("parameter_location", "query")
    body = data.get("body", "")
    content_type = data.get("content_type", "")
    authorization = data.get("authorization", "")
    cookie = data.get("cookie", "")
    replay_headers = {}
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
        first = re.fullmatch(r"(GET|POST) (\S+) HTTP/1\.[01]", lines[0])
        if not first:
            raise AssessmentInputError("Поддерживаются только GET и POST в формате HTTP/1.x.")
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
        for key in ("accept", "accept-language", "x-requested-with", "x-csrf-token"):
            if key in fields:
                replay_headers[key] = _private_header(fields[key], key)
        location = "query" if method == "GET" else (
            "json" if content_type.split(";")[0].strip().lower() == "application/json" else "form"
        )
    if method not in ("GET", "POST") or location not in ("query", "form", "json"):
        raise AssessmentInputError("Поддерживаются GET/query и POST/form или POST/JSON.")
    if method == "GET" and (location != "query" or body):
        raise AssessmentInputError("GET не может содержать тело проверки.")
    if method == "POST" and location == "query":
        raise AssessmentInputError("Для POST выберите поле form или JSON.")
    if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_REQUEST_BYTES:
        raise AssessmentInputError("Тело запроса должно быть текстом до 16 КиБ.")
    if not isinstance(content_type, str):
        raise AssessmentInputError("Некорректный Content-Type.")
    if method == "POST":
        expected_type = "application/json" if location == "json" else "application/x-www-form-urlencoded"
        if content_type and content_type.split(";")[0].strip().lower() != expected_type:
            raise AssessmentInputError("Content-Type не соответствует формату тела.")
        content_type = expected_type
        if location == "json":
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
    if authorization or cookie or "x-csrf-token" in replay_headers:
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
    if isinstance(exc, (ResponseTooLarge, AssessmentCancelled, AssessmentTimedOut)):
        return str(exc)[:_MAX_DETAIL_CHARS]
    return f"Ошибка запроса: {type(exc).__name__}"[:_MAX_DETAIL_CHARS]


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
    request = Request(url, data=body, headers=headers or {}, method=method)
    try:
        response = client.open(request, timeout=sock_timeout)
    except HTTPError as exc:
        # A redirect or 4xx/5xx response is still evidence for a scenario.
        response = exc
    with response:
        chunks = bytearray()
        if read_body:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise AssessmentCancelled("Проверка отменена")
                if time.monotonic() > effective_deadline:
                    raise AssessmentTimedOut("Превышен лимит времени ответа цели")
                chunk = response.read(8192)
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > MAX_RESPONSE_BYTES:
                    raise ResponseTooLarge("Ответ цели превышает 128 КиБ")
        return response.getcode(), response.headers, bytes(chunks)


def _finding(
    rule: str, severity: str, title: str, evidence: str, recommendation: str
) -> dict:
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "evidence": evidence[:1400],
        "recommendation": recommendation,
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

    method, location, request_body_template, content_type, authorization, cookie, replay_headers = _request_template(data, parsed)
    delay = _delay(data)
    if method == "POST" and any(item in ("headers", "cors", "trace") for item in scenarios):
        raise AssessmentInputError("Для POST доступны проверки параметров; заголовки, CORS и TRACE выполняются с GET.")
    if method == "POST":
        _mutate_body(request_body_template, location, parameter, "")

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results: list[dict] = []
    findings: list[dict] = []
    requests = 0
    probe_id = secrets.token_hex(8)
    path = parsed.path or "/"
    aborted_detail = ""
    with _opener() as client:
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
            if request_method == "POST":
                request_headers["Content-Type"] = content_type
                body = request_body_template.encode() if body is None else body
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
        baseline_scenarios = {"headers", "reflection", "sql_error", "template"}
        if any(item in baseline_scenarios for item in scenarios):
            requests += 1
            try:
                needs_body = any(
                    item in scenarios for item in ("reflection", "sql_error", "template")
                )
                baseline = fetch(url, read_body=needs_body)
            except (AssessmentCancelled, AssessmentTimedOut) as exc:
                aborted_detail = _format_fetch_error(exc)
                baseline_error = aborted_detail
            except (OSError, ValueError) as exc:
                baseline_error = _format_fetch_error(exc)

        for scenario in scenarios:
            if aborted_detail:
                results.append({"scenario": scenario, "status": "error", "detail": aborted_detail})
                continue
            if cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                results.append({"scenario": scenario, "status": "error", "detail": aborted_detail})
                continue
            if time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                results.append({"scenario": scenario, "status": "error", "detail": aborted_detail})
                continue
            if scenario in baseline_scenarios and baseline is None:
                results.append({"scenario": scenario, "status": "error", "detail": baseline_error})
                continue
            try:
                before = len(findings)
                if scenario == "headers":
                    status, headers, _ = baseline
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
                    status, headers, _ = fetch(
                        url, "OPTIONS",
                        {"Origin": origin, "Access-Control-Request-Method": "GET"},
                        read_body=False,
                    )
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
                    target = _mutate_query(url, parameter, marker) if method == "GET" else url
                    payload = _mutate_body(request_body_template, location, parameter, marker) if method == "POST" else None
                    status, headers, response_body = fetch(target, body=payload)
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
                    target = _mutate_query(url, parameter, destination) if method == "GET" else url
                    payload = _mutate_body(request_body_template, location, parameter, destination) if method == "POST" else None
                    status, headers, _ = fetch(
                        target, read_body=False, body=payload
                    )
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
                    target = _mutate_query(url, parameter, existing + "'") if method == "GET" else url
                    payload = _mutate_body(request_body_template, location, parameter, "'", append=True) if method == "POST" else None
                    status, _, response_body = fetch(target, body=payload)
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
                    target = _mutate_query(url, parameter, injected) if method == "GET" else url
                    payload = _mutate_body(request_body_template, location, parameter, injected) if method == "POST" else None
                    status, headers, _ = fetch(
                        target, read_body=False, body=payload
                    )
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
                    target = _mutate_query(url, parameter, probe) if method == "GET" else url
                    payload = _mutate_body(request_body_template, location, parameter, probe) if method == "POST" else None
                    status, headers, response_body = fetch(target, body=payload)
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
                    status, _, body = fetch(
                        url, "TRACE", {"X-Qwen-Audit": marker}
                    )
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
                results.append({
                    "scenario": scenario,
                    "status": "finding" if len(findings) > before else "clear",
                    "detail": f"Находок: {len(findings) - before}",
                })
            except (AssessmentCancelled, AssessmentTimedOut) as exc:
                aborted_detail = _format_fetch_error(exc)
                results.append({"scenario": scenario, "status": "error", "detail": aborted_detail})
            except (OSError, ValueError) as exc:
                results.append({"scenario": scenario, "status": "error", "detail": _format_fetch_error(exc)})
    return {"results": results, "findings": findings, "requests": requests}


def run_access_comparison(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Compare a resource as its owner and an independent account."""
    url = data.get("url")
    parsed = _url(url)
    access_kind = data.get("access_kind", "object")
    if access_kind not in ("object", "function"):
        raise AssessmentInputError("Выберите проверку объекта (BOLA) или функции (BFLA).")
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    delay = _delay(data)
    templates: list[dict] = []
    for label in ("owner", "other"):
        account = data.get(label)
        if not isinstance(account, dict):
            raise AssessmentInputError("Укажите две учётные записи.")
        merged_account = dict(account)
        if not merged_account.get("raw_request") and "request_method" not in merged_account:
            for shared_key in ("request_method", "parameter_location", "body", "content_type"):
                if shared_key in data and shared_key not in merged_account:
                    merged_account[shared_key] = data[shared_key]
        method, location, body_str, content_type, authorization, cookie, replay_headers = _request_template(
            merged_account, parsed
        )
        if not authorization and not cookie:
            raise AssessmentInputError(f"Для {label} укажите Authorization или Cookie.")
        templates.append(
            {
                "method": method,
                "location": location,
                "body": body_str,
                "content_type": content_type,
                "authorization": authorization,
                "cookie": cookie,
                "replay_headers": replay_headers,
            }
        )
    if (templates[0]["authorization"], templates[0]["cookie"]) == (
        templates[1]["authorization"],
        templates[1]["cookie"],
    ):
        raise AssessmentInputError("Для сравнения нужны разные учётные данные.")

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    observations = []
    requests_made = 0
    with _opener() as client:
        for index, tmpl in enumerate(templates):
            try:
                if index:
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
                detail = f"Ошибка запроса {index + 1}: {str(exc)}"[:_MAX_DETAIL_CHARS]
                return {
                    "results": [{"scenario": "access", "status": "error", "detail": detail}],
                    "findings": [],
                    "requests": requests_made,
                    "comparison": observations,
                }

            headers = dict(tmpl["replay_headers"])
            if tmpl["authorization"]:
                headers["Authorization"] = tmpl["authorization"]
            if tmpl["cookie"]:
                headers["Cookie"] = tmpl["cookie"]
            req_body: bytes | None = None
            if tmpl["method"] == "POST":
                headers["Content-Type"] = tmpl["content_type"]
                req_body = tmpl["body"].encode("utf-8")

            requests_made += 1
            try:
                status, _, resp_body = _fetch(
                    client,
                    url,
                    method=tmpl["method"],
                    headers=headers,
                    body=req_body,
                    request_deadline=request_deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                )
            except (OSError, ValueError, AssessmentCancelled, AssessmentTimedOut) as exc:
                reason = (
                    str(exc)
                    if isinstance(exc, (ResponseTooLarge, AssessmentCancelled, AssessmentTimedOut))
                    else type(exc).__name__
                )
                detail = f"Ошибка запроса {index + 1}: {reason}."[:_MAX_DETAIL_CHARS]
                return {
                    "results": [{"scenario": "access", "status": "error", "detail": detail}],
                    "findings": [],
                    "requests": requests_made,
                    "comparison": observations,
                }
            observations.append(
                {
                    "status": status,
                    "bytes": len(resp_body),
                    "sha256": hashlib.sha256(resp_body).hexdigest(),
                }
            )
    same = observations[0]["sha256"] == observations[1]["sha256"]
    accessible = all(200 <= item["status"] < 300 for item in observations)
    findings = []
    if accessible and same and observations[0]["bytes"]:
        method_label = (
            templates[0]["method"]
            if templates[0]["method"] == templates[1]["method"]
            else f"{templates[0]['method']}/{templates[1]['method']}"
        )
        rule = "active.function-access" if access_kind == "function" else "active.access-comparison"
        title = (
            "Обе роли получают одинаковый ответ защищённой функции"
            if access_kind == "function"
            else "Обе учётные записи получают одинаковый объект"
        )
        findings.append(_finding(
            rule, "medium", title,
            f"{method_label} {parsed.path or '/'}: обе сессии получили HTTP 2xx и одинаковый SHA-256 тела. Проверьте, ограничен ли доступ к {'функции' if access_kind == 'function' else 'объекту'}.",
            "Проверьте авторизацию на уровне функции или объекта и подтвердите доступ с независимых учётных записей.",
        ))
    return {
        "results": [{"scenario": "access", "status": "finding" if findings else "clear",
                     "detail": f"Владелец: HTTP {observations[0]['status']}, {observations[0]['bytes']} байт; "
                               f"вторая запись: HTTP {observations[1]['status']}, {observations[1]['bytes']} байт; "
                               f"SHA-256 {'совпали' if same else 'различаются'}"[:_MAX_DETAIL_CHARS]}],
        "findings": findings, "requests": requests_made, "comparison": observations,
    }
