"""Bounded, opt-in HTTP checks for explicitly scoped assessment URLs."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import ipaddress
import json
import re
import secrets
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


SCENARIOS = ("headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace")
PARAMETER_SCENARIOS = {"reflection", "redirect", "sql_error", "header_injection", "template"}
MAX_RESPONSE_BYTES = 128 * 1024
MAX_URL_LENGTH = 2048
MAX_REQUEST_BYTES = 16 * 1024


class AssessmentInputError(ValueError):
    pass


class ResponseTooLarge(ValueError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


@contextmanager
def _opener():
    # urllib adds HTTP(S) handlers automatically. An empty ProxyHandler also
    # prevents environment proxy variables from changing the destination.
    yield build_opener(ProxyHandler({}), _NoRedirect())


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
    return parsed.scheme, parsed.hostname.lower(), port


def _safe_path(path: str) -> bool:
    # Reject traversal after repeated URL decoding; downstream proxies and
    # frameworks may normalize or decode paths again before routing.
    decoded = path
    for _ in range(4):
        if "\\" in decoded or any(part in (".", "..") for part in decoded.split("/")):
            return False
        next_path = unquote(decoded)
        if next_path == decoded:
            return True
        decoded = next_path
    return "%" not in decoded and "\\" not in decoded and not any(
        part in (".", "..") for part in decoded.split("/")
    )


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
        if _origin(target) == _origin(entry) and (
            path == base or base == "/" or path.startswith(base.rstrip("/") + "/")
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
        head, separator, body = raw.replace("\r\n", "\n").partition("\n\n")
        if not separator:
            raise AssessmentInputError("В скопированном запросе нужна пустая строка перед телом.")
        lines = head.split("\n")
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
        if fields.get("host", "").lower() != parsed.netloc.lower():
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
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = parsed.hostname.lower() == "localhost"
        if parsed.scheme != "https" and not loopback:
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


def _fetch(
    client,
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    *,
    read_body: bool = True,
    body: bytes | None = None,
):
    request = Request(url, data=body, headers=headers or {}, method=method)
    try:
        response = client.open(request, timeout=5.0)
    except HTTPError as exc:
        # A redirect or 4xx/5xx response is still evidence for a scenario.
        response = exc
    with response:
        chunks = bytearray()
        if read_body:
            while True:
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


def run_assessment(data: dict, scope_text: str) -> dict:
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

    results: list[dict] = []
    findings: list[dict] = []
    requests = 0
    probe_id = secrets.token_hex(8)
    path = parsed.path or "/"
    with _opener() as client:
        def fetch(target, request_method=None, headers=None, *, read_body=True, body=None):
            if requests > 1:
                time.sleep(delay / 1000)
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
                client, target, request_method, request_headers, read_body=read_body, body=body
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
            except (OSError, ValueError) as exc:
                baseline_error = (
                    str(exc)
                    if isinstance(exc, ResponseTooLarge)
                    else f"Ошибка запроса: {type(exc).__name__}"
                )

        for scenario in scenarios:
            if scenario in baseline_scenarios and baseline is None:
                results.append({"scenario": scenario, "status": "error", "detail": baseline_error})
                continue
            try:
                before = len(findings)
                if scenario == "headers":
                    status, headers, _ = baseline
                    if status < 400 and "text/html" in headers.get("content-type", "").lower():
                        if not headers.get("content-security-policy"):
                            findings.append(_finding(
                                "active.csp", "medium", "HTML без Content Security Policy",
                                f"GET {path}: HTTP {status}; заголовок Content-Security-Policy отсутствует.",
                                "Настройте Content Security Policy для HTML-страниц.",
                            ))
                        if (
                            not headers.get("x-frame-options")
                            and "frame-ancestors" not in headers.get("content-security-policy", "")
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
                    if status in (301, 302, 303, 307, 308) and headers.get("location", "").startswith(destination):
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
                    if status >= 400 and any(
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
            except (OSError, ValueError) as exc:
                detail = (
                    str(exc)
                    if isinstance(exc, ResponseTooLarge)
                    else f"Ошибка запроса: {type(exc).__name__}"
                )
                results.append({"scenario": scenario, "status": "error", "detail": detail})
    return {"results": results, "findings": findings, "requests": requests}


def run_access_comparison(data: dict, scope_text: str) -> dict:
    """Compare a resource as its owner and an independent account."""
    url = data.get("url")
    parsed = _url(url)
    access_kind = data.get("access_kind", "object")
    if access_kind not in ("object", "function"):
        raise AssessmentInputError("Выберите проверку объекта (BOLA) или функции (BFLA).")
    if not _in_scope(parsed, scope_text):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    delay = _delay(data)
    credentials = []
    for label in ("owner", "other"):
        account = data.get(label)
        if not isinstance(account, dict):
            raise AssessmentInputError("Укажите две учётные записи.")
        _, _, _, _, authorization, cookie, _ = _request_template(account, parsed)
        if not authorization and not cookie:
            raise AssessmentInputError(f"Для {label} укажите Authorization или Cookie.")
        credentials.append((authorization, cookie))
    if credentials[0] == credentials[1]:
        raise AssessmentInputError("Для сравнения нужны разные учётные данные.")
    observations = []
    with _opener() as client:
        for index, (authorization, cookie) in enumerate(credentials):
            if index and delay:
                time.sleep(delay / 1000)
            headers = {}
            if authorization:
                headers["Authorization"] = authorization
            if cookie:
                headers["Cookie"] = cookie
            try:
                status, _, body = _fetch(client, url, headers=headers)
            except (OSError, ValueError) as exc:
                raise AssessmentInputError(f"Ошибка запроса {index + 1}: {type(exc).__name__}.") from exc
            observations.append({"status": status, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})
    same = observations[0]["sha256"] == observations[1]["sha256"]
    accessible = all(200 <= item["status"] < 300 for item in observations)
    findings = []
    if accessible and same and observations[0]["bytes"]:
        rule = "active.function-access" if access_kind == "function" else "active.access-comparison"
        title = "Обе роли получают одинаковый ответ защищённой функции" if access_kind == "function" else "Обе учётные записи получают одинаковый объект"
        findings.append(_finding(
            rule, "medium", title,
            f"GET {parsed.path or '/'}: обе сессии получили HTTP 2xx и одинаковый SHA-256 тела. Проверьте, ограничен ли доступ к {'функции' if access_kind == 'function' else 'объекту'}.",
            "Проверьте авторизацию на уровне функции или объекта и подтвердите доступ с независимых учётных записей.",
        ))
    return {
        "results": [{"scenario": "access", "status": "finding" if findings else "clear",
                     "detail": f"Владелец: HTTP {observations[0]['status']}, {observations[0]['bytes']} байт; "
                               f"вторая запись: HTTP {observations[1]['status']}, {observations[1]['bytes']} байт; "
                               f"SHA-256 {'совпали' if same else 'различаются'}"}],
        "findings": findings, "requests": 2, "comparison": observations,
    }
