"""Narrow HTTP bridge from the Qwen conversation to the scoped assessment runner."""

from __future__ import annotations

import asyncio
import json
import os
import urllib.parse
import uuid

import httpx

from qwen_client.rpc_protocol import _rpc_emit, get_assessment_dispatcher

ASSESSMENT_RPC_TIMEOUT = 90.0


SCENARIOS = ("headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace")
API_CHECKS = ("json_exposure", "graphql_schema", "jwt_none", "nosql_operator", "mass_assignment")

CATALOG = {
    "http": {
        "scenarios": SCENARIOS,
        "parameter_scenarios": ("reflection", "redirect", "sql_error", "header_injection", "template"),
        "request_methods": ("GET", "POST"),
        "parameter_locations": ("query", "json", "form"),
    },
    "access": {"access_kinds": ("object", "function")},
    "api": {"checks": API_CHECKS},
    "limits": "Каждый запуск ограничен одним URL, максимум восемью запросами и проверками SCOPE.md на сервере.",
}

TOOL_DEFINITIONS = {
    "assessment_catalog": {
        "type": "function",
        "function": {
            "name": "assessment_catalog",
            "description": "Показать доступные сценарии активных HTTP/API проверок и их режимы. Вызови перед планированием проверки.",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    "assessment_run": {
        "type": "function",
        "function": {
            "name": "assessment_run",
            "description": (
                "Запустить выбранные активные проверки указанного пользователем URL. "
                "Сервер проверяет SCOPE.md и лимиты. Режим http: scenarios и при проверке параметров parameter; "
                "POST поддерживает body и parameter_location json/form, raw_request для копии запроса Caido. "
                "Режим access: access_kind и учётные записи owner/other. "
                "Режим api: checks, для POST json_body/field и при mass_assignment readback_url. "
                "Для авторизованных проверок можно передать authorization/cookie. "
                "Не повторяй запрос без просьбы пользователя."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["http", "access", "api"]},
                    "url": {"type": "string"},
                    "scenarios": {"type": "array", "items": {"type": "string", "enum": list(SCENARIOS)}},
                    "checks": {"type": "array", "items": {"type": "string", "enum": list(API_CHECKS)}},
                    "parameter": {"type": "string"},
                    "request_method": {"type": "string", "enum": ["GET", "POST"]},
                    "parameter_location": {"type": "string", "enum": ["query", "json", "form"]},
                    "body": {"type": "string"},
                    "raw_request": {"type": "string"},
                    "authorization": {"type": "string"},
                    "cookie": {"type": "string"},
                    "access_kind": {"type": "string", "enum": ["object", "function"]},
                    "owner": {"type": "object", "properties": {"authorization": {"type": "string"}, "cookie": {"type": "string"}}},
                    "other": {"type": "object", "properties": {"authorization": {"type": "string"}, "cookie": {"type": "string"}}},
                    "json_body": {"type": "string"},
                    "field": {"type": "string"},
                    "readback_url": {"type": "string"},
                    "delay_ms": {"type": "integer"},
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


def public_assessment_args(raw_args) -> dict:
    """Keep the target and chosen checks visible, but omit credentials and request data."""
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    except ValueError:
        return {}
    if not isinstance(args, dict):
        return {}
    public = {}
    for key in ("mode", "scenarios", "checks", "parameter", "request_method", "parameter_location",
                "access_kind", "field", "delay_ms"):
        value = args.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, (str, int)) or (isinstance(value, list) and all(isinstance(item, str) for item in value)):
            public[key] = value
    for key in ("url", "readback_url"):
        value = args.get(key)
        if isinstance(value, str):
            try:
                parsed = urllib.parse.urlsplit(value)
                if parsed.scheme in ("http", "https") and parsed.hostname:
                    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
                    public[key] = urllib.parse.urlunsplit((parsed.scheme, host + (f":{parsed.port}" if parsed.port else ""), parsed.path, "", ""))
            except ValueError:
                pass
    return public


def public_assessment_tool_calls(tool_calls: list) -> list:
    sanitized = []
    for call in tool_calls:
        if not isinstance(call, dict):
            sanitized.append(call)
            continue
        fn = call.get("function")
        if not isinstance(fn, dict) or fn.get("name") != "assessment_run":
            sanitized.append(call)
            continue
        clean = dict(call)
        clean["function"] = {**fn, "arguments": json.dumps(public_assessment_args(fn.get("arguments")), ensure_ascii=False)}
        sanitized.append(clean)
    return sanitized


async def call_assessment_tool(
    name: str,
    args: dict,
    runtime: tuple[str, int],
    *,
    dispatcher=None,
    timeout: float | None = None,
) -> tuple[str, bool]:
    """Execute assessment_catalog locally or dispatch assessment_run over RPC pipe / HTTP."""
    if name == "assessment_catalog":
        return json.dumps(CATALOG, ensure_ascii=False), False
    if name != "assessment_run":
        return "Неизвестный инструмент проверки", True
    token, port = runtime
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
            return "Сервер проверок недоступен: TimeoutError", True
        finally:
            if hasattr(active_dispatcher, "discard_assessment"):
                active_dispatcher.discard_assessment(req_id, fut)
        if not isinstance(payload, dict):
            return "Сервер проверок вернул некорректный ответ", True
        return json.dumps(payload, ensure_ascii=False), status != 200
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=eff_timeout) as client:
            response = await client.post(
                f"http://127.0.0.1:{port}/api/assessment/tool-run",
                headers={"X-Qwen-Assessment-Token": token},
                json=args,
            )
        payload = response.json()
        if not isinstance(payload, dict):
            return "Сервер проверок вернул некорректный ответ", True
        return json.dumps(payload, ensure_ascii=False), response.status_code != 200
    except (httpx.HTTPError, ValueError) as exc:
        return f"Сервер проверок недоступен: {type(exc).__name__}", True


__all__ = [
    "ASSESSMENT_RPC_TIMEOUT",
    "CATALOG",
    "TOOL_DEFINITIONS",
    "load_assessment_runtime",
    "call_assessment_tool",
    "public_assessment_args",
    "public_assessment_tool_calls",
]
