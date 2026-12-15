"""Setup request validation, variable extraction, safe template substitution, and secret tracking."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import json
import re
import threading
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

from qwen_common import is_sensitive_query_key, redact_secret

from .constants import MUTATING_METHOD_SET
from .probe_diagnostics import is_valid_field_path
from .scope_policy import (
    AssessmentInputError,
    ScopePolicy,
    mutation_allowed,
    target_in_scope,
    url_origin,
    validate_target_ip_literal,
    validate_target_url,
)


VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,31})\}\}")
ANY_PLACEHOLDER_RE = re.compile(r"\{\{([^{}]+)\}\}")
SETUP_SECRET_NAME_RE = re.compile(
    r"(?:token|auth|secret|pass(?:word|wd)?|api[_-]?key|jwt|session|cookie|csrf|xsrf|bearer|cred)",
    re.IGNORECASE,
)

SETUP_SECRETS_COLLECTOR: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "qwen_assessment_setup_secrets", default=None
)


@contextmanager
def collect_setup_secrets():
    """Collect dynamically extracted setup secrets into a per-call context list."""
    bucket: list[str] = []
    token = SETUP_SECRETS_COLLECTOR.set(bucket)
    try:
        yield bucket
    finally:
        SETUP_SECRETS_COLLECTOR.reset(token)


def is_trackable_setup_secret(val: str) -> bool:
    """Return True if a setup variable looks specific enough to scrub without noise."""
    s = str(val or "").strip()
    if len(s) < 6:
        return False
    low = s.lower()
    if low in ("true", "false", "null", "none", "undefined"):
        return False
    if s.isalpha() and len(s) < 10:
        return False
    return True


def record_setup_secrets(
    data: dict,
    extract_map: dict[str, str],
    text_vars: dict[str, str],
) -> tuple[str, ...]:
    """Identify setup variables carrying credentials/tokens and register them in the collector."""
    if not text_vars:
        return ()
    secret_vars: set[str] = set()
    for var_name in text_vars:
        dot_path = str(extract_map.get(var_name) or "")
        if SETUP_SECRET_NAME_RE.search(var_name) or SETUP_SECRET_NAME_RE.search(dot_path):
            secret_vars.add(var_name)
    for hdr_key in ("authorization", "cookie"):
        raw_hdr = data.get(hdr_key)
        if isinstance(raw_hdr, str) and "{{" in raw_hdr:
            for match in PLACEHOLDER_RE.finditer(raw_hdr):
                secret_vars.add(match.group(1))
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        raw_u = data.get(url_key)
        if isinstance(raw_u, str) and "{{" in raw_u and "?" in raw_u:
            try:
                q = urlsplit(raw_u).query
            except ValueError:
                q = ""
            for qk, qv in parse_qsl(q, keep_blank_values=True):
                if is_sensitive_query_key(qk) and "{{" in qv:
                    for match in PLACEHOLDER_RE.finditer(qv):
                        secret_vars.add(match.group(1))

    collected: list[str] = []
    for var_name in secret_vars:
        val = text_vars.get(var_name)
        if isinstance(val, str) and is_trackable_setup_secret(val):
            s = val.strip()
            if s not in collected:
                collected.append(s)
            parts = s.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token"):
                bare = parts[1].strip()
                if is_trackable_setup_secret(bare) and bare not in collected:
                    collected.append(bare)

    collector = SETUP_SECRETS_COLLECTOR.get()
    if collector is not None:
        for item in collected:
            if item not in collector:
                collector.append(item)
    return tuple(collected)


def extract_json_dot_value(root, dot_path: str) -> tuple[str, object]:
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
    text = ("true" if cur else "false") if isinstance(cur, bool) else str(cur)
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in text) or len(text) > 512:
        raise AssessmentInputError(f"Извлечённое значение {dot_path} содержит недопустимые символы.")
    return text, cur


def validate_setup_request(
    data: dict,
    target_parsed,
    scope: ScopePolicy | str,
    *,
    request_template_fn,
) -> dict | None:
    """Validate optional setup_request specification against SCOPE.md before any network calls."""
    raw_setup = data.get("setup_request")
    if raw_setup is None or raw_setup == "":
        return None
    if not isinstance(raw_setup, dict):
        raise AssessmentInputError("setup_request должен быть объектом.")
    setup_url = raw_setup.get("url")
    setup_parsed = validate_target_url(setup_url)
    if not target_in_scope(setup_parsed, scope):
        raise AssessmentInputError("URL setup_request отсутствует в разделе «Разрешённые цели» SCOPE.md.")
    if url_origin(setup_parsed) != url_origin(target_parsed):
        raise AssessmentInputError("URL setup_request должен быть на том же origin, что и цель.")
    validate_target_ip_literal(setup_parsed, scope)

    tmpl_input = dict(raw_setup)
    if "request_method" not in tmpl_input and "method" in tmpl_input:
        tmpl_input["request_method"] = tmpl_input["method"]
    for inherited_hdr in ("authorization", "cookie"):
        if inherited_hdr not in tmpl_input and isinstance(data.get(inherited_hdr), str):
            top_val = data[inherited_hdr]
            if top_val and not ANY_PLACEHOLDER_RE.search(top_val):
                tmpl_input[inherited_hdr] = top_val
    if "custom_headers" not in tmpl_input and isinstance(data.get("custom_headers"), dict):
        tmpl_input["custom_headers"] = data["custom_headers"]

    s_method, s_loc, s_body, s_ct, s_auth, s_cookie, s_replay = request_template_fn(
        tmpl_input, setup_parsed
    )
    if s_method in MUTATING_METHOD_SET and not mutation_allowed(setup_parsed, scope):
        raise AssessmentInputError(
            "URL setup_request вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
        )

    raw_extract = raw_setup.get("extract") or {}
    if not isinstance(raw_extract, dict) or len(raw_extract) > 8:
        raise AssessmentInputError("extract в setup_request должен быть словарём до 8 переменных.")
    extract_map: dict[str, str] = {}
    for var_name, dot_path in raw_extract.items():
        if not isinstance(var_name, str) or not VAR_NAME_RE.fullmatch(var_name):
            raise AssessmentInputError("Некорректное имя переменной в setup_request.extract.")
        if not is_valid_field_path(dot_path, allow_digit_start=True):
            raise AssessmentInputError("Некорректный JSON-путь в setup_request.extract.")
        extract_map[var_name] = dot_path

    declared = set(extract_map.keys())
    for key in ("url", "readback_url", "other_url", "openapi_url", "body", "json_body", "authorization", "cookie"):
        val = data.get(key)
        if isinstance(val, str) and "{{" in val:
            for match in ANY_PLACEHOLDER_RE.finditer(val):
                name = match.group(1).strip()
                if name not in declared:
                    raise AssessmentInputError(
                        f"Неизвестный шаблон {{{{{name}}}}} (не указан в setup_request.extract)."
                    )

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


def execute_setup_request(
    client,
    setup_spec: dict,
    *,
    fetch_fn,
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
    status, resp_headers, resp_body = fetch_fn(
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
            text_val, raw_val = extract_json_dot_value(decoded, dot_path)
            extracted_text[var_name] = text_val
            extracted_raw[var_name] = raw_val
    record_setup_secrets({}, setup_spec["extract"], extracted_text)
    return extracted_text, extracted_raw


def substitute_json_text(raw_json: str, text_vars: dict[str, str], raw_vars: dict[str, object]) -> str:
    """Substitute {{var}} placeholders inside raw JSON text, escaping string-quoted vs unquoted tokens."""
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

    return PLACEHOLDER_RE.sub(_repl, raw_json)


def apply_setup_vars(
    data: dict,
    text_vars: dict[str, str],
    raw_vars: dict[str, object],
    *,
    extract_map: dict[str, str] | None = None,
) -> dict:
    """Substitute extracted {{var}} placeholders into URLs, auth headers, and request bodies."""
    if not text_vars:
        return dict(data)
    record_setup_secrets(data, extract_map or {}, text_vars)
    updated = dict(data)
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        val = updated.get(url_key)
        if isinstance(val, str) and "{{" in val:
            updated[url_key] = PLACEHOLDER_RE.sub(
                lambda m: quote(text_vars[m.group(1)], safe="") if m.group(1) in text_vars else m.group(0),
                val,
            )
    for hdr_key in ("authorization", "cookie"):
        val = updated.get(hdr_key)
        if isinstance(val, str) and "{{" in val:
            updated[hdr_key] = PLACEHOLDER_RE.sub(
                lambda m: text_vars[m.group(1)] if m.group(1) in text_vars else m.group(0),
                val,
            )
    for body_key in ("json_body", "body"):
        val = updated.get(body_key)
        if isinstance(val, str) and "{{" in val:
            if body_key == "json_body" or updated.get("parameter_location") == "json" or val.lstrip().startswith("{"):
                updated[body_key] = substitute_json_text(val, text_vars, raw_vars)
            else:
                updated[body_key] = PLACEHOLDER_RE.sub(
                    lambda m: quote_plus(text_vars[m.group(1)]) if m.group(1) in text_vars else m.group(0),
                    val,
                )
    return updated


def scrub_setup_secrets_output(output: dict, extra_secrets: tuple[str, ...]) -> dict:
    """Redact registered dynamic setup secrets from assessment results and findings."""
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
