"""Narrow HTTP/RPC bridge from the Qwen conversation to the scoped assessment runner."""

from __future__ import annotations

import asyncio
import json
import os
import re
import urllib.parse
import uuid

import httpx

from qwen_common import redact_secret, redact_url_credentials
from qwen_client.config import TOOL_OUTPUT_MAX_CHARS
from qwen_client.redaction import (
    extract_assessment_secrets,
    is_secret_header_name,
    is_secret_query_param,
    redact_payload_strings,
)
from qwen_client.rpc_protocol import (
    _rpc_emit,
    get_assessment_dispatcher,
    get_assessment_secrets,
)

ASSESSMENT_RPC_TIMEOUT = 90.0
ASSESSMENT_CATALOG_RPC_TIMEOUT = 5.0

SCENARIOS = (
    "headers",
    "cors",
    "reflection",
    "redirect",
    "sql_error",
    "header_injection",
    "template",
    "trace",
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
REQUEST_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

CATALOG = {
    "version": 2,
    "http": {
        "scenarios": list(SCENARIOS),
        "parameter_scenarios": [
            "reflection",
            "redirect",
            "sql_error",
            "header_injection",
            "template",
        ],
        "get_only_scenarios": ["headers", "cors", "trace"],
        "request_methods": list(REQUEST_METHODS),
        "mutating_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "parameter_locations": ["query", "json", "form"],
        "max_requests": 8,
    },
    "access": {
        "access_kinds": ["object", "function"],
        "request_methods": list(REQUEST_METHODS),
        "mutating_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "supports_include_unauth": True,
        "supports_other_url": True,
        "supports_verb_tampering": True,
        "max_requests": 7,
    },
    "api": {
        "checks": list(API_CHECKS),
        "request_methods": list(REQUEST_METHODS),
        "mutating_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "mutating_checks": ["nosql_operator", "mass_assignment"],
        "post_unless_get_checks": ["graphql_schema"],
        "max_requests": 16,
        "labels": {
            "json_exposure": "Чувствительные поля JSON и ошибки",
            "graphql_schema": "GraphQL schema, suggestions и batching",
            "jwt_none": "JWT alg=none",
            "nosql_operator": "NoSQL-оператор",
            "mass_assignment": "Массовое назначение (BOPLA)",
            "rate_limit": "Ограничение частоты (Rate Limit)",
            "ssrf_probe": "Безопасная проверка SSRF-параметра",
            "openapi_inventory": "OpenAPI инвентаризация и схема",
        },
        "rules": {
            "json_exposure": ["api.sensitive-fields", "api.debug-error"],
            "graphql_schema": [
                "api.graphql-introspection",
                "api.graphql-suggestions",
                "api.graphql-batching",
            ],
            "jwt_none": ["api.jwt-none"],
            "nosql_operator": ["api.nosql-operator"],
            "mass_assignment": ["api.mass-assignment"],
            "rate_limit": ["api.rate-limit-missing"],
            "ssrf_probe": ["api.ssrf-surface"],
            "openapi_inventory": [
                "api.openapi-exposed",
                "api.openapi-drift",
                "api.undocumented-fields",
            ],
        },
    },
    "limits": {
        "max_http_requests": 8,
        "max_access_requests": 7,
        "max_api_requests": 16,
        "max_request_bytes": 16384,
        "max_response_bytes": 131072,
        "max_url_length": 2048,
        "max_delay_ms": 2000,
        "max_custom_headers": 16,
        "max_openapi_bytes": 524288,
        "request_deadline_seconds": 10.0,
        "assessment_deadline_seconds": 30.0,
        "summary": "HTTP до 8 запросов, доступ до 7 запросов, API до 16 запросов; проверка SCOPE.md на сервере.",
    },
}

_BASE_REQUEST_PROPERTIES = {
    "url": {"type": "string"},
    "request_method": {"type": "string", "enum": list(REQUEST_METHODS)},
    "parameter_location": {"type": "string", "enum": ["query", "json", "form"]},
    "body": {"type": "string"},
    "content_type": {"type": "string"},
    "raw_request": {"type": "string"},
    "custom_headers": {
        "type": "object",
        "additionalProperties": {"type": "string"},
    },
    "authorization": {"type": "string"},
    "cookie": {"type": "string"},
}

_ACCOUNT_SCHEMA = {
    "type": "object",
    "properties": dict(_BASE_REQUEST_PROPERTIES),
    "additionalProperties": False,
}

_SETUP_REQUEST_SCHEMA = {
    "type": "object",
    "properties": {
        **_BASE_REQUEST_PROPERTIES,
        "method": {"type": "string", "enum": list(REQUEST_METHODS)},
        "headers": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
        "json_body": {"type": "string"},
        "extract": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
    },
    "additionalProperties": False,
}

TOOL_DEFINITIONS = {
    "assessment_catalog": {
        "type": "function",
        "function": {
            "name": "assessment_catalog",
            "description": "Показать доступные сценарии активных HTTP/API проверок и их режимы. Вызови перед планированием проверки.",
            "parameters": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    },
    "assessment_run": {
        "type": "function",
        "function": {
            "name": "assessment_run",
            "description": (
                "Запустить выбранные активные проверки указанного пользователем URL. "
                "Сервер проверяет SCOPE.md и лимиты. Режим http: scenarios и при проверке параметров parameter; "
                "поддерживаются GET/POST/PUT/PATCH/DELETE, body/content_type и parameter_location json/form, custom_headers, "
                "raw_request для копии запроса Caido, setup_request для предзапроса с извлечением переменных. "
                "Режим access: access_kind (object/function), учётные записи owner/other (с отдельными url/method/body/raw_request), "
                "other_url, include_unauth, verb_tampering. "
                "Режим api: checks (включая rate_limit, ssrf_probe, openapi_inventory), json_body/field, readback_url, "
                "extra_fields/cleanup для mass_assignment, openapi_spec/openapi_url. "
                "Для авторизованных проверок можно передать authorization/cookie/custom_headers. "
                "Не повторяй запрос без просьбы пользователя."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["http", "assessment", "access", "api"]},
                    "url": {"type": "string"},
                    "scenarios": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(SCENARIOS)},
                    },
                    "checks": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(API_CHECKS)},
                    },
                    "parameter": {"type": "string"},
                    "request_method": {"type": "string", "enum": list(REQUEST_METHODS)},
                    "parameter_location": {
                        "type": "string",
                        "enum": ["query", "json", "form"],
                    },
                    "body": {"type": "string"},
                    "content_type": {"type": "string"},
                    "raw_request": {"type": "string"},
                    "authorization": {"type": "string"},
                    "cookie": {"type": "string"},
                    "custom_headers": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    },
                    "access_kind": {"type": "string", "enum": ["object", "function"]},
                    "include_unauth": {"type": "boolean"},
                    "other_url": {"type": "string"},
                    "verb_tampering": {"type": "boolean"},
                    "owner": _ACCOUNT_SCHEMA,
                    "other": _ACCOUNT_SCHEMA,
                    "json_body": {"type": "string"},
                    "field": {"type": "string"},
                    "readback_url": {"type": "string"},
                    "extra_fields": {
                        "anyOf": [
                            {"type": "boolean"},
                            {"type": "object", "additionalProperties": True},
                        ]
                    },
                    "cleanup": {"type": "boolean"},
                    "openapi_spec": {"type": "string"},
                    "openapi_url": {"type": "string"},
                    "setup_request": _SETUP_REQUEST_SCHEMA,
                    "delay_ms": {"type": "integer", "minimum": 0, "maximum": 2000},
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
    },
}

_STANDARD_RAW_HEADERS = frozenset(
    {
        "host",
        "content-type",
        "content-length",
        "connection",
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "authorization",
        "proxy-authorization",
        "cookie",
    }
)


def load_assessment_runtime() -> tuple[str, int] | None:
    """Consume the RPC flag or capability from the environment for a Web UI session."""
    rpc_flag = os.environ.pop("QWEN_ASSESSMENT_RPC", "").strip()
    token = os.environ.pop("QWEN_ASSESSMENT_TOKEN", "")
    port_text = os.environ.pop("QWEN_ASSESSMENT_PORT", "")
    if rpc_flag == "1":
        return ("rpc", 0)
    try:
        port = int(port_text)
    except ValueError:
        return None
    return (token, port) if token and 1 <= port <= 65535 else None


def _is_secret_query_param(raw_key: str) -> bool:
    return is_secret_query_param(raw_key)


def _sanitize_assessment_query(query: str) -> str:
    if not query:
        return ""
    pairs: list[str] = []
    for item in query.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            if _is_secret_query_param(k) and v:
                pairs.append(f"{k}=***")
                continue
        pairs.append(item)
    return "&".join(pairs)


def _sanitize_assessment_url(raw_url: object) -> str | None:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname or (port is not None and port < 1):
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = host + (f":{port}" if port else "")
    safe_query = _sanitize_assessment_query(parsed.query)
    rebuilt = urllib.parse.urlunsplit((scheme, netloc, parsed.path, safe_query, ""))
    return redact_url_credentials(rebuilt)


def _extract_json_dict_keys(raw_value: object) -> list[str]:
    if isinstance(raw_value, dict):
        return [str(k) for k in raw_value.keys()][:50]
    if not isinstance(raw_value, str) or not raw_value.strip():
        return []
    try:
        parsed = json.loads(raw_value)
    except ValueError:
        return []
    if isinstance(parsed, dict):
        return [str(k) for k in parsed.keys()][:50]
    return []


_BASE64_PADDED_RE = re.compile(r"[A-Za-z0-9+/_-]+={1,2}")


def _extract_body_keys(raw_value: object) -> list[str]:
    json_keys = _extract_json_dict_keys(raw_value)
    if json_keys:
        return json_keys
    if not isinstance(raw_value, str) or not raw_value.strip():
        return []
    if "\n" in raw_value or "\r" in raw_value or "=" not in raw_value:
        return []
    cleaned = raw_value.strip()
    if cleaned.startswith(("<", "{", "[")):
        return []
    segments = cleaned.split("&")
    if (
        len(segments) == 1
        and _BASE64_PADDED_RE.fullmatch(cleaned)
        and (cleaned.endswith("==") or (len(cleaned) >= 8 and len(cleaned) % 4 == 0))
    ):
        return []
    keys: list[str] = []
    for segment in segments:
        if "=" not in segment:
            continue
        k_raw, v_raw = segment.split("=", 1)
        if len(segments) == 1 and v_raw.startswith("="):
            continue
        if any(ch.isspace() for ch in k_raw):
            continue
        k_dec = urllib.parse.unquote_plus(k_raw).strip()
        if k_dec and len(k_dec) <= 128 and not any(ch.isspace() for ch in k_dec):
            keys.append(k_dec)
    return list(dict.fromkeys(keys))[:50]


def _extract_raw_request_body(raw_http: object) -> str:
    if not isinstance(raw_http, str) or not raw_http:
        return ""
    idx_crlf = raw_http.find("\r\n\r\n")
    idx_lf = raw_http.find("\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
        _, _, body = raw_http.partition("\r\n\r\n")
        return body
    if idx_lf != -1:
        _, _, body = raw_http.partition("\n\n")
        return body
    return ""


def _summarize_raw_http(raw_http: object) -> str:
    if not isinstance(raw_http, str) or not raw_http.strip():
        return ""
    lines = raw_http.lstrip("\r\n").splitlines()
    if not lines:
        return ""
    parts = lines[0].strip().split()
    if len(parts) < 2:
        return ""
    method = parts[0].upper()
    if not re.fullmatch(r"[A-Z]{2,16}", method):
        return ""
    target = parts[1]
    if "://" in target:
        try:
            path = urllib.parse.urlsplit(target).path or "/"
        except ValueError:
            return ""
    else:
        path = target.split("?", 1)[0].split("#", 1)[0] or "/"
    clean_path = "".join(c for c in path if 32 <= ord(c) != 127)[:200]
    return f"{method} {clean_path}"


def _summarize_setup_request(setup: object) -> str:
    if not isinstance(setup, dict) or not setup:
        return ""
    raw_summary = _summarize_raw_http(setup.get("raw_request"))
    if raw_summary:
        return raw_summary
    raw_method = setup.get("request_method") or setup.get("method")
    if isinstance(raw_method, str) and re.fullmatch(r"[A-Za-z]{2,16}", raw_method.strip()):
        method = raw_method.strip().upper()
    elif setup.get("body") or setup.get("json_body"):
        method = "POST"
    else:
        method = "GET"
    url_val = setup.get("url")
    path = ""
    if isinstance(url_val, str) and url_val.strip():
        cleaned_url = url_val.strip()
        if "://" in cleaned_url:
            try:
                path = urllib.parse.urlsplit(cleaned_url).path or "/"
            except ValueError:
                path = ""
        elif cleaned_url.startswith("/"):
            path = cleaned_url.split("?", 1)[0].split("#", 1)[0]
    if path:
        clean_path = "".join(c for c in path if 32 <= ord(c) != 127)[:200]
        return f"{method} {clean_path}"
    return method if (raw_method or setup.get("body") or setup.get("json_body")) else ""


def _raw_http_header_names(raw_http: object) -> set[str]:
    if not isinstance(raw_http, str) or not raw_http:
        return set()
    names: set[str] = set()
    lines = raw_http.lstrip("\r\n").splitlines()
    for line in lines[1:]:
        if line == "":
            break
        if ":" not in line:
            continue
        hdr_name, hdr_val = line.split(":", 1)
        if hdr_name.strip() and hdr_val.strip():
            names.add(hdr_name.strip().lower())
    return names


def _account_has_creds(acct: object) -> bool:
    if not isinstance(acct, dict):
        return False
    if isinstance(acct.get("authorization"), str) and acct["authorization"].strip():
        return True
    if isinstance(acct.get("cookie"), str) and acct["cookie"].strip():
        return True
    for hdrs in (acct.get("custom_headers"), acct.get("headers")):
        if isinstance(hdrs, dict) and any(
            isinstance(k, str)
            and k.strip()
            and isinstance(v, str)
            and v.strip()
            and is_secret_header_name(k)
            for k, v in hdrs.items()
        ):
            return True
    raw_hdrs = _raw_http_header_names(acct.get("raw_request"))
    if any(is_secret_header_name(h) for h in raw_hdrs):
        return True
    non_secret_keys = {
        "url",
        "request_method",
        "parameter_location",
        "content_type",
        "body",
        "raw_request",
        "custom_headers",
        "headers",
        "authorization",
        "cookie",
    }
    for key, val in acct.items():
        if key not in non_secret_keys and isinstance(val, str) and val.strip():
            return True
    return False


def public_assessment_args(raw_args) -> dict:
    """Keep target, checks, sanitized queries, structural summaries, and credential flags visible without leaking secrets."""
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    except ValueError:
        return {}
    if not isinstance(args, dict):
        return {}
    public: dict = {}
    for key in (
        "mode",
        "parameter",
        "request_method",
        "parameter_location",
        "access_kind",
        "field",
    ):
        value = args.get(key)
        if isinstance(value, str):
            public[key] = value
    ct_val = args.get("content_type")
    if isinstance(ct_val, str) and ct_val.strip():
        public["content_type"] = ct_val.strip()
    for key in ("scenarios", "checks"):
        value = args.get(key)
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            public[key] = list(value)
    delay_val = args.get("delay_ms")
    if isinstance(delay_val, int) and not isinstance(delay_val, bool) and 0 <= delay_val <= 2000:
        public["delay_ms"] = delay_val
    for bool_key in ("include_unauth", "verb_tampering", "cleanup"):
        bval = args.get(bool_key)
        if isinstance(bval, bool):
            public[bool_key] = bval

    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        sanitized = _sanitize_assessment_url(args.get(url_key))
        if sanitized:
            public[url_key] = sanitized

    owner = args.get("owner")
    other = args.get("other")
    if "other_url" not in public and isinstance(other, dict):
        other_acct_url = _sanitize_assessment_url(other.get("url"))
        if other_acct_url:
            public["other_url"] = other_acct_url
    if isinstance(owner, dict):
        owner_acct_url = _sanitize_assessment_url(owner.get("url"))
        if owner_acct_url:
            public["owner_url"] = owner_acct_url

    json_body_keys = _extract_json_dict_keys(args.get("json_body"))
    if json_body_keys:
        public["json_body_keys"] = json_body_keys

    body_keys = _extract_body_keys(args.get("body"))
    if not body_keys:
        body_keys = _extract_body_keys(_extract_raw_request_body(args.get("raw_request")))
    if not body_keys:
        merged_acct_keys: list[str] = []
        for acct in (owner, other):
            if isinstance(acct, dict):
                acct_keys = _extract_body_keys(acct.get("body")) or _extract_body_keys(
                    _extract_raw_request_body(acct.get("raw_request"))
                )
                merged_acct_keys.extend(acct_keys)
        if merged_acct_keys:
            body_keys = list(dict.fromkeys(merged_acct_keys))[:50]
    if body_keys:
        public["body_keys"] = body_keys

    raw_summary = _summarize_raw_http(args.get("raw_request"))
    if not raw_summary:
        acct_summaries = []
        for lbl, acct in (("owner", owner), ("other", other)):
            if isinstance(acct, dict):
                s = _summarize_raw_http(acct.get("raw_request"))
                if s:
                    acct_summaries.append(f"{lbl}: {s}")
        if acct_summaries:
            raw_summary = "; ".join(acct_summaries)
    if raw_summary:
        public["raw_request_summary"] = raw_summary

    setup = args.get("setup_request")
    setup_summary = _summarize_setup_request(setup)
    if setup_summary:
        public["setup_summary"] = setup_summary

    top_raw_headers = _raw_http_header_names(args.get("raw_request"))
    all_raw_headers = set(top_raw_headers)
    for nested_obj in (owner, other, setup):
        if isinstance(nested_obj, dict):
            all_raw_headers.update(_raw_http_header_names(nested_obj.get("raw_request")))
    public["has_authorization"] = bool(
        (isinstance(args.get("authorization"), str) and args["authorization"].strip())
        or bool(top_raw_headers & {"authorization", "proxy-authorization"})
    )
    public["has_cookie"] = bool(
        (isinstance(args.get("cookie"), str) and args["cookie"].strip())
        or ("cookie" in top_raw_headers)
    )
    has_custom = any(
        isinstance(hdrs, dict)
        and any(isinstance(k, str) and k.strip() for k in hdrs)
        for hdrs in (
            args.get("custom_headers"),
            owner.get("custom_headers") if isinstance(owner, dict) else None,
            other.get("custom_headers") if isinstance(other, dict) else None,
            setup.get("custom_headers") if isinstance(setup, dict) else None,
            setup.get("headers") if isinstance(setup, dict) else None,
        )
    ) or bool(all_raw_headers - _STANDARD_RAW_HEADERS)
    public["has_custom_headers"] = bool(has_custom)
    public["has_owner_creds"] = _account_has_creds(owner)
    public["has_other_creds"] = _account_has_creds(other)
    return public


def public_assessment_tool_calls(
    tool_calls: list,
    *,
    preserve_dict_args: bool = True,
) -> list:
    """Return a copy of tool_calls with assessment_run arguments scrubbed of credentials."""
    sanitized = []
    for call in tool_calls:
        if not isinstance(call, dict):
            sanitized.append(call)
            continue
        fn = call.get("function")
        if not isinstance(fn, dict) or fn.get("name") != "assessment_run":
            sanitized.append(call)
            continue
        raw_fn_args = fn.get("arguments")
        pub_args = public_assessment_args(raw_fn_args)
        use_dict = preserve_dict_args and isinstance(raw_fn_args, dict)
        clean = dict(call)
        clean["function"] = {
            **fn,
            "arguments": (
                pub_args if use_dict else json.dumps(pub_args, ensure_ascii=False)
            ),
        }
        sanitized.append(clean)
    return sanitized


def _clip_str(val: object, max_len: int) -> str:
    text = str(val or "")
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return text[: max_len - 1] + "…"


def _compact_diagnostics(
    raw_diag: object,
    *,
    path_len: int,
    key_limit: int,
    key_str_len: int,
    keep_content_type: bool,
    keep_empty_lists: bool,
) -> dict | None:
    if not isinstance(raw_diag, dict):
        return None
    out: dict = {}
    if isinstance(raw_diag.get("method"), str):
        out["method"] = _clip_str(raw_diag["method"], 32)
    if isinstance(raw_diag.get("path"), str):
        out["path"] = _clip_str(raw_diag["path"], path_len)
    if "status" in raw_diag:
        st = raw_diag["status"]
        if st is None or (isinstance(st, int) and not isinstance(st, bool)):
            out["status"] = st
    if (
        keep_content_type
        and isinstance(raw_diag.get("content_type"), str)
        and raw_diag["content_type"]
    ):
        out["content_type"] = _clip_str(raw_diag["content_type"], 64)
    for int_key in ("bytes", "duration_ms"):
        val = raw_diag.get(int_key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            out[int_key] = val
    for tag_key in ("owasp_api", "cwe"):
        val = raw_diag.get(tag_key)
        if isinstance(val, str) and val.strip():
            out[tag_key] = _clip_str(val.strip(), 32)
    raw_bvp = raw_diag.get("baseline_vs_probe")
    if isinstance(raw_bvp, dict):
        bvp_out: dict = {}
        for st_key in ("baseline_status", "probe_status"):
            if st_key in raw_bvp:
                val = raw_bvp[st_key]
                if val is None or (isinstance(val, int) and not isinstance(val, bool)):
                    bvp_out[st_key] = val
        for b_key in ("baseline_bytes", "probe_bytes"):
            val = raw_bvp.get(b_key)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                bvp_out[b_key] = val
        for list_key, count_key in (
            ("added_keys", "added_count"),
            ("removed_keys", "removed_count"),
            ("changed_keys", "changed_count"),
        ):
            raw_list = raw_bvp.get(list_key)
            if not isinstance(raw_list, list):
                continue
            clean_keys = [
                _clip_str(k.strip(), key_str_len)
                for k in raw_list
                if isinstance(k, str) and k.strip()
            ]
            if key_limit > 0:
                if clean_keys:
                    bvp_out[list_key] = clean_keys[:key_limit]
                    if len(clean_keys) > key_limit:
                        bvp_out[count_key] = len(clean_keys)
                elif keep_empty_lists:
                    bvp_out[list_key] = []
            elif clean_keys:
                bvp_out[count_key] = len(clean_keys)
        if bvp_out:
            out["baseline_vs_probe"] = bvp_out
    return out or None


def _compact_assessment_items(
    payload: dict,
    *,
    detail_len: int,
    evidence_len: int,
    rec_len: int,
    title_len: int,
    drop_extras: bool,
    diag_path_len: int = 140,
    diag_key_limit: int = 8,
    diag_key_str_len: int = 40,
    diag_keep_ct: bool = True,
    diag_keep_empty_lists: bool = True,
) -> dict:
    out: dict = {}
    for key in ("requests", "method", "version", "status", "error", "truncated"):
        if key in payload:
            out[key] = payload[key]
    if "error" in out and isinstance(out["error"], str):
        out["error"] = _clip_str(out["error"], max(120, evidence_len))
    if not drop_extras:
        for extra_key in ("spec_summary", "comparison"):
            if extra_key in payload:
                val = payload[extra_key]
                if isinstance(val, dict):
                    trimmed = dict(val)
                    for lk in ("server_urls", "version_prefixes"):
                        if isinstance(trimmed.get(lk), list):
                            trimmed[lk] = trimmed[lk][:5]
                    out[extra_key] = trimmed
                elif isinstance(val, list):
                    out[extra_key] = val[:6]
                else:
                    out[extra_key] = val
    if isinstance(payload.get("results"), list):
        compact_results = []
        for item in payload["results"]:
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            if "detail" in entry:
                entry["detail"] = _clip_str(entry["detail"], detail_len)
            if "diagnostics" in entry:
                compact_diag = _compact_diagnostics(
                    entry["diagnostics"],
                    path_len=diag_path_len,
                    key_limit=diag_key_limit,
                    key_str_len=diag_key_str_len,
                    keep_content_type=diag_keep_ct,
                    keep_empty_lists=diag_keep_empty_lists,
                )
                if compact_diag is not None:
                    entry["diagnostics"] = compact_diag
                else:
                    entry.pop("diagnostics", None)
            compact_results.append(entry)
        out["results"] = compact_results
    if isinstance(payload.get("findings"), list):
        compact_findings = []
        for item in payload["findings"]:
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            if "title" in entry:
                entry["title"] = _clip_str(entry["title"], title_len)
            if "evidence" in entry:
                entry["evidence"] = _clip_str(entry["evidence"], evidence_len)
            if "recommendation" in entry:
                if rec_len <= 0:
                    entry.pop("recommendation", None)
                else:
                    entry["recommendation"] = _clip_str(entry["recommendation"], rec_len)
            for tag_key in ("owasp_api", "cwe"):
                if tag_key in entry:
                    tag_val = entry[tag_key]
                    if isinstance(tag_val, str) and tag_val.strip():
                        entry[tag_key] = _clip_str(tag_val.strip(), 32)
                    else:
                        entry.pop(tag_key, None)
            compact_findings.append(entry)
        out["findings"] = compact_findings
    for key, val in payload.items():
        if key not in out and key not in ("spec_summary", "comparison", "results", "findings"):
            if isinstance(val, str):
                out[key] = _clip_str(val, evidence_len)
            elif isinstance(val, (int, float, bool)) or val is None:
                out[key] = val
            elif not drop_extras and isinstance(val, (dict, list)):
                out[key] = val
    return out


def _bounded_assessment_json(
    payload: dict,
    *,
    max_chars: int = TOOL_OUTPUT_MAX_CHARS,
    extra_secrets=(),
) -> str:
    """Redact secrets and serialize payload cleanly at JSON boundaries within max_chars."""
    secret_tuple = tuple(
        dict.fromkeys(s for s in (extra_secrets or ()) if isinstance(s, str) and s)
    )
    payload = redact_payload_strings(payload, extra_secrets=secret_tuple)
    limit = max(64, int(max_chars))
    default_json = json.dumps(payload, ensure_ascii=False)
    if len(default_json) <= limit:
        return default_json

    compact_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(compact_json) <= limit:
        return compact_json

    def _dump(obj: dict) -> str:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    orig_results_total = (
        len(payload["results"]) if isinstance(payload.get("results"), list) else 0
    )
    orig_findings_total = (
        len(payload["findings"]) if isinstance(payload.get("findings"), list) else 0
    )

    tiers = (
        dict(
            detail_len=180,
            evidence_len=280,
            rec_len=160,
            title_len=120,
            drop_extras=False,
            diag_path_len=140,
            diag_key_limit=8,
            diag_key_str_len=40,
            diag_keep_ct=True,
            diag_keep_empty_lists=True,
        ),
        dict(
            detail_len=100,
            evidence_len=140,
            rec_len=90,
            title_len=90,
            drop_extras=True,
            diag_path_len=96,
            diag_key_limit=4,
            diag_key_str_len=32,
            diag_keep_ct=False,
            diag_keep_empty_lists=False,
        ),
        dict(
            detail_len=60,
            evidence_len=80,
            rec_len=0,
            title_len=60,
            drop_extras=True,
            diag_path_len=64,
            diag_key_limit=2,
            diag_key_str_len=24,
            diag_keep_ct=False,
            diag_keep_empty_lists=False,
        ),
        dict(
            detail_len=40,
            evidence_len=60,
            rec_len=0,
            title_len=50,
            drop_extras=True,
            diag_path_len=48,
            diag_key_limit=0,
            diag_key_str_len=20,
            diag_keep_ct=False,
            diag_keep_empty_lists=False,
        ),
    )

    for params in tiers:
        cand = _compact_assessment_items(payload, **params)
        cand_str = _dump(cand)
        if len(cand_str) <= limit:
            return cand_str

    # Progressively shrink findings then results at JSON array boundaries.
    cand = _compact_assessment_items(payload, **tiers[-1])
    cand["truncated"] = True
    if orig_findings_total:
        cand["findings_total"] = orig_findings_total
    if orig_results_total:
        cand["results_total"] = orig_results_total

    while isinstance(cand.get("findings"), list) and cand["findings"]:
        cand["findings"].pop()
        s = _dump(cand)
        if len(s) <= limit:
            return s

    while isinstance(cand.get("results"), list) and cand["results"]:
        cand["results"].pop()
        s = _dump(cand)
        if len(s) <= limit:
            return s

    minimal: dict = {"truncated": True}
    if "requests" in payload and isinstance(payload["requests"], int):
        minimal["requests"] = payload["requests"]
    if orig_results_total or isinstance(payload.get("results"), list):
        minimal["results"] = []
        minimal["results_total"] = orig_results_total
    if orig_findings_total or isinstance(payload.get("findings"), list):
        minimal["findings"] = []
        minimal["findings_total"] = orig_findings_total
    if isinstance(payload.get("error"), str) and payload["error"]:
        err_text = payload["error"]
        lo, hi = 0, len(err_text)
        best_err = ""
        while lo <= hi:
            mid = (lo + hi) // 2
            cand_err = _clip_str(err_text, mid)
            cand_obj = {**minimal, "error": cand_err}
            if len(_dump(cand_obj)) <= limit:
                best_err = cand_err
                lo = mid + 1
            else:
                hi = mid - 1
        minimal["error"] = best_err
    out = _dump(minimal)
    if len(out) <= limit:
        return out
    return _dump({"truncated": True})[:limit]


async def call_assessment_tool(
    name: str,
    args: dict,
    runtime: tuple[str, int],
    *,
    dispatcher=None,
    timeout: float | None = None,
    extra_secrets=(),
) -> tuple[str, bool]:
    """Execute assessment_catalog (via live RPC with local fallback) or dispatch assessment_run."""
    token, port = runtime
    bound_secrets = get_assessment_secrets()
    arg_secrets = extract_assessment_secrets(args) if name == "assessment_run" else ()
    all_secrets = tuple(
        dict.fromkeys((*tuple(extra_secrets or ()), *bound_secrets, *arg_secrets))
    )
    if name == "assessment_catalog":
        if token == "rpc" and port == 0:
            active_dispatcher = (
                dispatcher if dispatcher is not None else get_assessment_dispatcher()
            )
            if active_dispatcher is not None and (
                hasattr(active_dispatcher, "register_catalog")
                or hasattr(active_dispatcher, "register_assessment")
            ):
                cat_timeout = (
                    ASSESSMENT_CATALOG_RPC_TIMEOUT if timeout is None else timeout
                )
                req_id = uuid.uuid4().hex
                use_catalog_reg = hasattr(active_dispatcher, "register_catalog")
                fut = (
                    active_dispatcher.register_catalog(req_id)
                    if use_catalog_reg
                    else active_dispatcher.register_assessment(req_id)
                )
                try:
                    if fut.cancelled():
                        raise asyncio.CancelledError()
                    _rpc_emit(
                        {
                            "event": "assessment_catalog_request",
                            "request_id": req_id,
                        }
                    )
                    status, payload = await asyncio.wait_for(fut, timeout=cat_timeout)
                    if status == 200 and isinstance(payload, dict) and payload:
                        return (
                            _bounded_assessment_json(
                                payload, extra_secrets=all_secrets
                            ),
                            False,
                        )
                except asyncio.TimeoutError:
                    pass
                finally:
                    if use_catalog_reg and hasattr(
                        active_dispatcher, "discard_catalog"
                    ):
                        active_dispatcher.discard_catalog(req_id, fut)
                    elif hasattr(active_dispatcher, "discard_assessment"):
                        active_dispatcher.discard_assessment(req_id, fut)
        return _bounded_assessment_json(CATALOG, extra_secrets=all_secrets), False

    if name != "assessment_run":
        return "Неизвестный инструмент проверки", True

    eff_timeout = ASSESSMENT_RPC_TIMEOUT if timeout is None else timeout
    if token == "rpc" and port == 0:
        if not isinstance(args, dict):
            return "Ошибка: некорректные аргументы assessment_run", True
        active_dispatcher = (
            dispatcher if dispatcher is not None else get_assessment_dispatcher()
        )
        if active_dispatcher is None or not hasattr(
            active_dispatcher, "register_assessment"
        ):
            return "Сервер проверок недоступен: RPC-диспетчер не запущен", True
        req_id = uuid.uuid4().hex
        fut = active_dispatcher.register_assessment(req_id)
        try:
            if fut.cancelled():
                raise asyncio.CancelledError()
            _rpc_emit(
                {"event": "assessment_request", "request_id": req_id, "args": args}
            )
            status, payload = await asyncio.wait_for(fut, timeout=eff_timeout)
        except asyncio.TimeoutError:
            _rpc_emit({"event": "assessment_cancel", "request_id": req_id})
            return "Сервер проверок недоступен: TimeoutError", True
        finally:
            if hasattr(active_dispatcher, "discard_assessment"):
                active_dispatcher.discard_assessment(req_id, fut)
        if not isinstance(payload, dict):
            if status != 200:
                return f"Сервер проверок вернул HTTP {status}", True
            return "Сервер проверок вернул некорректный ответ", True
        return _bounded_assessment_json(payload, extra_secrets=all_secrets), status != 200

    try:
        async with httpx.AsyncClient(trust_env=False, timeout=eff_timeout) as client:
            response = await client.post(
                f"http://127.0.0.1:{port}/api/assessment/tool-run",
                headers={"X-Qwen-Assessment-Token": token},
                json=args,
            )
    except httpx.HTTPError as exc:
        return f"Сервер проверок недоступен: {type(exc).__name__}", True

    status_code = int(getattr(response, "status_code", 0) or 0)
    try:
        payload = response.json()
    except ValueError:
        raw_text = redact_secret(
            " ".join(str(getattr(response, "text", "") or "").split()),
            extra_secrets=all_secrets,
        )
        snippet = raw_text[:200]
        if status_code and status_code != 200:
            msg = f"Сервер проверок вернул HTTP {status_code}"
            return (f"{msg}: {snippet}" if snippet else msg), True
        return "Сервер проверок вернул некорректный ответ: не JSON", True

    if not isinstance(payload, dict):
        if status_code and status_code != 200:
            return f"Сервер проверок вернул HTTP {status_code}", True
        return "Сервер проверок вернул некорректный ответ", True
    return (
        _bounded_assessment_json(payload, extra_secrets=all_secrets),
        status_code != 200,
    )


__all__ = [
    "API_CHECKS",
    "ASSESSMENT_CATALOG_RPC_TIMEOUT",
    "ASSESSMENT_RPC_TIMEOUT",
    "CATALOG",
    "REQUEST_METHODS",
    "SCENARIOS",
    "TOOL_DEFINITIONS",
    "_bounded_assessment_json",
    "call_assessment_tool",
    "load_assessment_runtime",
    "public_assessment_args",
    "public_assessment_tool_calls",
]
