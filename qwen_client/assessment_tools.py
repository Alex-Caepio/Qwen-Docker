"""Narrow HTTP/RPC bridge from the Qwen conversation to the scoped assessment runner."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
import os
from typing import Any
import uuid

import httpx

from qwen_common import redact_secret
from qwen_client.assessment_bounds import bounded_assessment_json as _bounded_assessment_json
from qwen_client.assessment_public import (
    account_has_creds as _account_has_creds,
    extract_body_keys as _extract_body_keys,
    public_assessment_args,
    public_assessment_tool_calls,
)
from qwen_client.config import (
    DEFAULT_ASSESSMENT_RPC_TIMEOUT,
    resolve_positive_float_env,
)
from qwen_client.redaction import extract_assessment_secrets
from qwen_client.rpc_protocol import (
    _rpc_emit,
    get_assessment_dispatcher,
    get_assessment_secrets,
)

ASSESSMENT_RPC_TIMEOUT = resolve_positive_float_env(
    "QWEN_ASSESSMENT_RPC_TIMEOUT", DEFAULT_ASSESSMENT_RPC_TIMEOUT
)
_INITIAL_ASSESSMENT_RPC_TIMEOUT = ASSESSMENT_RPC_TIMEOUT
ASSESSMENT_CATALOG_RPC_TIMEOUT = 5.0


def _resolve_assessment_rpc_timeout() -> float:
    if ASSESSMENT_RPC_TIMEOUT != _INITIAL_ASSESSMENT_RPC_TIMEOUT:
        return float(ASSESSMENT_RPC_TIMEOUT)
    return resolve_positive_float_env(
        "QWEN_ASSESSMENT_RPC_TIMEOUT", ASSESSMENT_RPC_TIMEOUT
    )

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
        "assessment_deadline_seconds": 60.0,
        "summary": "HTTP до 8 запросов, доступ до 7 запросов, API до 16 запросов; проверка SCOPE.md на сервере.",
    },
}

_BASE_REQUEST_PROPERTIES = {
    "url": {"type": "string", "description": "Target HTTP(S) URL inside authorized SCOPE.md."},
    "request_method": {
        "type": "string",
        "enum": list(REQUEST_METHODS),
        "description": "HTTP method to send for this request.",
    },
    "parameter_location": {
        "type": "string",
        "enum": ["query", "json", "form"],
        "description": "Where tested parameter values are injected.",
    },
    "body": {"type": "string", "description": "Raw request body text or form payload."},
    "content_type": {"type": "string", "description": "Explicit Content-Type request header."},
    "raw_request": {"type": "string", "description": "Raw HTTP request head/body overriding structured fields."},
    "custom_headers": {
        "type": "object",
        "additionalProperties": {"type": "string"},
        "description": "Additional HTTP header name/value pairs.",
    },
    "authorization": {"type": "string", "description": "Authorization header value (automatically redacted from logs)."},
    "cookie": {"type": "string", "description": "Cookie header string (automatically redacted from logs)."},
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
        "method": {
            "type": "string",
            "enum": list(REQUEST_METHODS),
            "description": "Alias for request_method on setup_request.",
        },
        "headers": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Alias for custom_headers on setup_request.",
        },
        "json_body": {"type": "string", "description": "JSON request body string for setup_request."},
        "extract": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Mapping of variable names to extraction rules from setup response.",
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
                "Сервер проверяет SCOPE.md и лимиты. Режим http (устар. алиас assessment): scenarios и parameter; "
                "режим access: access_kind (object/function), owner/other, other_url, include_unauth, verb_tampering; "
                "режим api: checks, json_body/field, readback_url, extra_fields/cleanup, openapi_spec/openapi_url. "
                "Не повторяй запрос без просьбы пользователя."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["http", "assessment", "access", "api"],
                        "description": "Assessment mode: 'http' (legacy alias 'assessment'), 'access', or 'api'.",
                    },
                    "url": {
                        "type": "string",
                        "description": "Primary in-scope HTTP(S) target URL.",
                    },
                    "scenarios": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(SCENARIOS)},
                        "description": "HTTP scenarios to execute when mode='http'.",
                    },
                    "checks": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(API_CHECKS)},
                        "description": "API security checks to execute when mode='api'.",
                    },
                    "parameter": {
                        "type": "string",
                        "description": "Parameter name for parameterized http scenarios.",
                    },
                    "request_method": {
                        "type": "string",
                        "enum": list(REQUEST_METHODS),
                        "description": "HTTP method for primary target probes.",
                    },
                    "parameter_location": {
                        "type": "string",
                        "enum": ["query", "json", "form"],
                        "description": "Location of tested parameter ('query', 'json', or 'form').",
                    },
                    "body": {
                        "type": "string",
                        "description": "Raw or form-encoded request body.",
                    },
                    "content_type": {
                        "type": "string",
                        "description": "Request Content-Type header override.",
                    },
                    "raw_request": {
                        "type": "string",
                        "description": "Raw HTTP request message overriding structured HTTP fields.",
                    },
                    "authorization": {
                        "type": "string",
                        "description": "Authorization header value for authenticated probes.",
                    },
                    "cookie": {
                        "type": "string",
                        "description": "Cookie header string for authenticated probes.",
                    },
                    "custom_headers": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Additional custom HTTP headers.",
                    },
                    "access_kind": {
                        "type": "string",
                        "enum": ["object", "function"],
                        "description": "Access control check focus for mode='access'.",
                    },
                    "include_unauth": {
                        "type": "boolean",
                        "description": "Include an unauthenticated baseline probe in access mode.",
                    },
                    "other_url": {
                        "type": "string",
                        "description": "Cross-tenant or secondary object URL for access mode.",
                    },
                    "verb_tampering": {
                        "type": "boolean",
                        "description": "Test alternative HTTP methods in access mode.",
                    },
                    "owner": {
                        **_ACCOUNT_SCHEMA,
                        "description": "Owner/privileged account request context for access mode.",
                    },
                    "other": {
                        **_ACCOUNT_SCHEMA,
                        "description": "Secondary/unprivileged account request context for access mode.",
                    },
                    "json_body": {
                        "type": "string",
                        "description": "Baseline JSON payload string for API checks.",
                    },
                    "field": {
                        "type": "string",
                        "description": "Target JSON/query field name for API checks (e.g. ssrf_probe, nosql_operator).",
                    },
                    "readback_url": {
                        "type": "string",
                        "description": "Follow-up GET URL to verify persistence (e.g. mass_assignment).",
                    },
                    "extra_fields": {
                        "type": ["boolean", "object"],
                        "additionalProperties": True,
                        "description": "For mass_assignment: True to test default privilege fields, or object mapping fields to inject.",
                    },
                    "cleanup": {
                        "type": "boolean",
                        "description": "Attempt best-effort revert after mutating mass_assignment probe.",
                    },
                    "openapi_spec": {
                        "type": "string",
                        "description": "Inline OpenAPI JSON/YAML spec text for openapi_inventory.",
                    },
                    "openapi_url": {
                        "type": "string",
                        "description": "In-scope URL serving the OpenAPI document for openapi_inventory.",
                    },
                    "setup_request": {
                        **_SETUP_REQUEST_SCHEMA,
                        "description": "Pre-request executed before probes to extract fresh tokens or state.",
                    },
                    "delay_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 2000,
                        "description": "Optional inter-request pacing delay in milliseconds (0-2000).",
                    },
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
    },
}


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


def _collect_call_secrets(
    name: str,
    args: object,
    extra_secrets: Iterable[str] | None,
) -> tuple[str, ...]:
    """Gather extra, ContextVar-bound, and assessment-arg secrets without duplicates."""
    bound_secrets = get_assessment_secrets()
    arg_secrets = extract_assessment_secrets(args) if name == "assessment_run" else ()
    return tuple(dict.fromkeys((*tuple(extra_secrets or ()), *bound_secrets, *arg_secrets)))


def _emit_assessment_cancel(dispatcher: Any, req_id: str) -> None:
    if hasattr(dispatcher, "emit_assessment_cancel"):
        dispatcher.emit_assessment_cancel(req_id)
    else:
        _rpc_emit({"event": "assessment_cancel", "request_id": req_id})


async def _call_rpc_catalog(
    dispatcher: Any,
    timeout: float | None,
    all_secrets: tuple[str, ...],
) -> tuple[tuple[str, bool] | None, str, str]:
    """Fetch live assessment catalog over RPC, returning (result_or_none, fallback_reason, detail)."""
    active_dispatcher = dispatcher if dispatcher is not None else get_assessment_dispatcher()
    if active_dispatcher is None:
        return None, "rpc_unavailable", ""
    use_catalog_reg = hasattr(active_dispatcher, "register_catalog")
    if not use_catalog_reg and not hasattr(active_dispatcher, "register_assessment"):
        return None, "rpc_unavailable", ""

    cat_timeout = ASSESSMENT_CATALOG_RPC_TIMEOUT if timeout is None else timeout
    req_id = uuid.uuid4().hex
    fut = (
        active_dispatcher.register_catalog(req_id)
        if use_catalog_reg
        else active_dispatcher.register_assessment(req_id)
    )
    try:
        if fut.cancelled():
            raise asyncio.CancelledError()
        _rpc_emit({"event": "assessment_catalog_request", "request_id": req_id})
        status, payload = await asyncio.wait_for(fut, timeout=cat_timeout)
        if status == 200 and isinstance(payload, dict) and payload:
            return (_bounded_assessment_json(payload, extra_secrets=all_secrets), False), "", ""
        if status != 200:
            err_detail = ""
            if isinstance(payload, dict) and isinstance(payload.get("error"), str):
                err_detail = redact_secret(payload["error"], extra_secrets=all_secrets)[:160]
            return None, f"http_{status}", err_detail
        return None, "empty_payload", ""
    except asyncio.TimeoutError:
        return None, "timeout", ""
    except asyncio.CancelledError:
        raise
    finally:
        if use_catalog_reg and hasattr(active_dispatcher, "discard_catalog"):
            active_dispatcher.discard_catalog(req_id, fut)
        elif hasattr(active_dispatcher, "discard_assessment"):
            active_dispatcher.discard_assessment(req_id, fut)


async def _call_rpc_run(
    args: object,
    dispatcher: Any,
    timeout: float,
    all_secrets: tuple[str, ...],
) -> tuple[str, bool]:
    """Dispatch assessment_run over stdin/stdout RPC and bound/redact the JSON response."""
    if not isinstance(args, dict):
        return "Ошибка: некорректные аргументы assessment_run", True
    active_dispatcher = dispatcher if dispatcher is not None else get_assessment_dispatcher()
    if active_dispatcher is None or not hasattr(active_dispatcher, "register_assessment"):
        return "Сервер проверок недоступен: RPC-диспетчер не запущен", True

    req_id = uuid.uuid4().hex
    fut = active_dispatcher.register_assessment(req_id)
    try:
        if fut.cancelled():
            raise asyncio.CancelledError()
        _rpc_emit({"event": "assessment_request", "request_id": req_id, "args": args})
        status, payload = await asyncio.wait_for(fut, timeout=timeout)
    except asyncio.CancelledError:
        _emit_assessment_cancel(active_dispatcher, req_id)
        raise
    except asyncio.TimeoutError:
        _emit_assessment_cancel(active_dispatcher, req_id)
        return "Сервер проверок недоступен: TimeoutError", True
    finally:
        if hasattr(active_dispatcher, "discard_assessment"):
            active_dispatcher.discard_assessment(req_id, fut)

    if not isinstance(payload, dict):
        if status != 200:
            return f"Сервер проверок вернул HTTP {status}", True
        return "Сервер проверок вернул некорректный ответ", True
    return _bounded_assessment_json(payload, extra_secrets=all_secrets), status != 200


async def _call_http_run(
    args: object,
    token: str,
    port: int,
    timeout: float,
    all_secrets: tuple[str, ...],
) -> tuple[str, bool]:
    """Dispatch assessment_run over the loopback HTTP capability endpoint."""
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=timeout) as client:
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
    return _bounded_assessment_json(payload, extra_secrets=all_secrets), status_code != 200


async def call_assessment_tool(
    name: str,
    args: dict,
    runtime: tuple[str, int],
    *,
    dispatcher: Any = None,
    timeout: float | None = None,
    extra_secrets: Iterable[str] | None = (),
) -> tuple[str, bool]:
    """Execute assessment_catalog (via live RPC with local fallback) or dispatch assessment_run."""
    token, port = runtime
    all_secrets = _collect_call_secrets(name, args, extra_secrets)
    if name == "assessment_catalog":
        if token == "rpc" and port == 0:
            live, fallback_reason, fallback_detail = await _call_rpc_catalog(
                dispatcher, timeout, all_secrets
            )
            if live is not None:
                return live
            fallback_payload: dict[str, Any] = {
                **CATALOG,
                "catalog_source": "local_fallback",
                "fallback_reason": fallback_reason,
            }
            if fallback_detail:
                fallback_payload["fallback_detail"] = fallback_detail
            return _bounded_assessment_json(
                fallback_payload, extra_secrets=all_secrets
            ), False
        return _bounded_assessment_json(CATALOG, extra_secrets=all_secrets), False

    if name != "assessment_run":
        return "Неизвестный инструмент проверки", True

    eff_timeout = (
        _resolve_assessment_rpc_timeout() if timeout is None else float(timeout)
    )
    if token == "rpc" and port == 0:
        return await _call_rpc_run(args, dispatcher, eff_timeout, all_secrets)
    return await _call_http_run(args, token, port, eff_timeout, all_secrets)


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
