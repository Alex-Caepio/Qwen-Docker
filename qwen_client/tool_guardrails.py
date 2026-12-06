"""Tool argument validation, SSRF/URL guardrails, secret redaction, and approval dispatch."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import urllib.parse

from qwen_common import redact_secret
from qwen_client.assessment_tools import public_assessment_args
from qwen_client.config import (
    HISTORY_LIMIT,
    _read_scope as _default_read_scope,
    _sanitize_text,
    default_auth_home,
    get_client_override,
    show as _default_show,
)
from qwen_client.rpc_protocol import _rpc_emit, _wait_for_approval as _default_wait_for_approval

_ORIG_READ_SCOPE = _default_read_scope

_BLOCKED_URL_SCHEMES = frozenset(
    {"file", "javascript", "data", "chrome", "view-source"}
)
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {"169.254.169.254", "169.254.170.2", "metadata.google.internal"}
)
_URL_GUARDED_TOOLS = frozenset({"browser_navigate", "caido_send_request"})


def _show_output(text) -> None:
    rpc_mod = sys.modules.get("qwen_client.rpc")
    fn = getattr(rpc_mod, "show", _default_show) if rpc_mod is not None else _default_show
    fn(text)


def _get_read_scope_fn():
    """Return effective scope reader, honoring client._read_scope or rpc._read_scope patches."""
    client_fn = get_client_override("_read_scope", None, _ORIG_READ_SCOPE)
    if callable(client_fn):
        return client_fn
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        rpc_fn = getattr(rpc_mod, "_read_scope", _ORIG_READ_SCOPE)
        if callable(rpc_fn) and rpc_fn is not _ORIG_READ_SCOPE:
            return rpc_fn
    return _ORIG_READ_SCOPE


def _resolve_wait_for_approval():
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        fn = getattr(rpc_mod, "_wait_for_approval", _default_wait_for_approval)
        if callable(fn):
            return fn
    return _default_wait_for_approval


def _validate_tool_args(tool_name: str, raw_args) -> tuple[dict | None, str | None]:
    """Validate and normalize tool arguments, rejecting _raw/malformed JSON."""
    if raw_args is None:
        return {}, None
    if isinstance(raw_args, dict):
        if "_raw" in raw_args:
            snippet = _sanitize_text(str(raw_args.get("_raw") or ""))[:200]
            return None, (
                f"Ошибка: некорректные JSON-аргументы для инструмента {tool_name}: {snippet}"
            )
        return raw_args, None
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}, None
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return None, (
                f"Ошибка: некорректные JSON-аргументы для инструмента {tool_name}: "
                f"{_sanitize_text(raw_args)[:200]}"
            )
        if not isinstance(parsed, dict):
            return None, (
                f"Ошибка: аргументы инструмента {tool_name} должны быть JSON-объектом."
            )
        return parsed, None
    return None, f"Ошибка: некорректный тип аргументов для инструмента {tool_name}."


async def _invoke_call_fn(call_fn, name: str, args: dict) -> tuple[str, bool]:
    """Invoke call_fn supporting both str and (str, is_error) return values."""
    res = await call_fn(name, args)
    if isinstance(res, tuple) and len(res) == 2:
        return str(res[0]), bool(res[1])
    return str(res), False


def _canonical_host_candidates(raw_host: str) -> set[str]:
    """Return normalized hostname and canonical IPv4 forms (catching hex/dec/IPv4-mapped)."""
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return set()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    candidates = {host}
    try:
        ip_obj = ipaddress.ip_address(host)
        candidates.add(str(ip_obj))
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            candidates.add(str(ip_obj.ipv4_mapped))
    except ValueError:
        try:
            packed = socket.inet_aton(host)
            candidates.add(str(ipaddress.IPv4Address(packed)))
        except OSError:
            pass
    return candidates


def _scope_allows_host(scope_text: str, host: str) -> bool:
    if not scope_text:
        return False
    pattern = rf"(?<![0-9a-zA-Z._-]){re.escape(host)}(?![0-9a-zA-Z._-])"
    return re.search(pattern, scope_text, re.IGNORECASE) is not None


def _strip_host_port(raw_host: str) -> str:
    host_only = raw_host.strip()
    if host_only.startswith("[") and "]" in host_only:
        return host_only[1 : host_only.index("]")]
    if host_only.count(":") == 1:
        return host_only.split(":", 1)[0]
    return host_only


def _check_metadata_host(
    tool_name: str, raw_host: str, *, scope_text: str
) -> str | None:
    for candidate in _canonical_host_candidates(raw_host):
        if candidate in _BLOCKED_METADATA_HOSTS and not _scope_allows_host(
            scope_text, candidate
        ):
            return (
                f"Ошибка безопасности: обращение к metadata-хосту {candidate} "
                f"заблокировано для {tool_name} (не указан в SCOPE.md)."
            )
    return None


def _check_single_url_value(
    tool_name: str, raw_url: str, *, scope_text: str, allow_about_blank: bool
) -> str | None:
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if allow_about_blank and cleaned.lower() == "about:blank":
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return f"Ошибка безопасности: недопустимый URL в {tool_name}."
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return f"Ошибка безопасности: некорректный URL в {tool_name}."
    scheme = (parsed.scheme or "").lower()
    if scheme in _BLOCKED_URL_SCHEMES or scheme not in _ALLOWED_URL_SCHEMES:
        return (
            f"Ошибка безопасности: запрещённая схема URL {scheme!r} для инструмента {tool_name} "
            "(разрешены только http:// и https://)."
        )
    return _check_metadata_host(
        tool_name, parsed.hostname or "", scope_text=scope_text
    )


def _validate_tool_target_url(
    tool_name: str, args: dict, *, scope_text: str = ""
) -> str | None:
    """Reject dangerous schemes and cloud metadata hosts in browser_navigate / caido_send_request."""
    if tool_name not in _URL_GUARDED_TOOLS or not isinstance(args, dict):
        return None

    allow_blank = tool_name == "browser_navigate"
    for key in ("url", "uri", "target", "endpoint"):
        val = args.get(key)
        if isinstance(val, str):
            err = _check_single_url_value(
                tool_name, val, scope_text=scope_text, allow_about_blank=allow_blank
            )
            if err is not None:
                return err

    if tool_name == "caido_send_request":
        for hkey in ("host", "hostname"):
            hval = args.get(hkey)
            if isinstance(hval, str) and hval.strip():
                err = _check_metadata_host(
                    tool_name, _strip_host_port(hval), scope_text=scope_text
                )
                if err is not None:
                    return err
        for rkey in ("raw", "raw_request", "rawRequest"):
            raw_http = args.get(rkey)
            if isinstance(raw_http, str) and raw_http:
                for line in raw_http.splitlines()[:40]:
                    if line.lower().startswith("host:"):
                        hdr_host = _strip_host_port(line.split(":", 1)[1])
                        err = _check_metadata_host(
                            tool_name, hdr_host, scope_text=scope_text
                        )
                        if err is not None:
                            return err
    return None


def _read_caido_access_token() -> str:
    """Best-effort read of Caido accessToken from known auth directories for redaction."""
    candidates: list[Path] = []
    mod_home = get_client_override("home", None)
    if mod_home:
        candidates.append(Path(str(mod_home)))
    env_home = (os.getenv("CAIDO_AUTH_HOME") or "").strip()
    if env_home:
        candidates.append(Path(env_home))
    candidates.append(Path("/state/auth"))
    candidates.append(Path(default_auth_home()))

    seen: set[Path] = set()
    for base in candidates:
        if base in seen:
            continue
        seen.add(base)
        token_path = base / ".caido-mcp" / "token.json"
        try:
            if not token_path.is_file():
                continue
            obj = json.loads(token_path.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                tok = obj.get("accessToken")
                if isinstance(tok, str) and tok.strip():
                    return tok.strip()
        except (OSError, ValueError):
            continue
    return ""


def _build_redaction_secrets(extra_secrets=()) -> tuple[str, ...]:
    items: list[str] = []
    for item in extra_secrets or ():
        if isinstance(item, str) and item.strip():
            items.append(item.strip())
    caido_tok = _read_caido_access_token()
    if caido_tok:
        items.append(caido_tok)
    return tuple(dict.fromkeys(items))


def _sanitize_raw_dict(data: dict, secrets: tuple[str, ...]) -> dict:
    if "_raw" not in data:
        return data
    sanitized = dict(data)
    raw_val = redact_secret(str(data.get("_raw") or ""), extra_secrets=secrets)
    sanitized["_raw"] = _sanitize_text(raw_val)[:200]
    return sanitized


def _tool_start_args(raw_args, *, redact_secrets=()) -> dict:
    """Return a JSON-safe dict representation of raw_args for tool_start events."""
    secrets = _build_redaction_secrets(redact_secrets)
    if isinstance(raw_args, dict):
        return _sanitize_raw_dict(raw_args, secrets)
    if raw_args is None:
        return {}
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped:
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return _sanitize_raw_dict(parsed, secrets)
            except ValueError:
                pass
    safe_raw = redact_secret(str(raw_args), extra_secrets=secrets)
    return {"_raw": _sanitize_text(safe_raw)[:200]}


def _emit_tool_start(
    call_id: str,
    name: str,
    arguments: dict,
    *,
    auto_approved: bool,
) -> None:
    _rpc_emit(
        {
            "event": "tool_start",
            "id": call_id,
            "name": name,
            "arguments": arguments,
            "auto_approved": auto_approved,
        }
    )


async def _handle_tool_call(
    c,
    step: int,
    idx: int,
    registry: dict,
    call_fn,
    *,
    is_rpc: bool,
    reader,
    history_bytes: int,
    bypass_state: dict | None = None,
    history_limit: int = HISTORY_LIMIT,
    scope_text: str | None = None,
    redact_secrets=(),
):
    """Approve and execute a single tool call, returning (tool_message, should_quit)."""
    if bypass_state is None:
        bypass_state = {"enabled": False}
    if not isinstance(c, dict):
        c = {}
    fn = c.get("function") if isinstance(c.get("function"), dict) else {}
    n = str(fn.get("name") or "")
    raw_args = fn.get("arguments")
    call_id = c.get("id") or f"call_{step}_{idx}"
    c["id"] = call_id
    c.setdefault("type", "function")
    if not is_rpc:
        shown_fn = {**fn, "arguments": public_assessment_args(raw_args)} if n == "assessment_run" else fn
        _show_output(json.dumps(shown_fn, ensure_ascii=False))

    approved = False
    auto_approved = False
    is_error = False
    secrets = _build_redaction_secrets(redact_secrets)

    if n not in registry:
        if is_rpc:
            _emit_tool_start(
                call_id,
                n,
                public_assessment_args(raw_args) if n == "assessment_run" else _tool_start_args(raw_args, redact_secrets=secrets),
                auto_approved=False,
            )
        out = redact_secret(
            f"Ошибка: неизвестный инструмент {n!r}", extra_secrets=secrets
        )
        is_error = True
    else:
        args, args_error = _validate_tool_args(n, raw_args)
        if args_error is not None:
            if is_rpc:
                _emit_tool_start(
                    call_id,
                    n,
                    public_assessment_args(raw_args) if n == "assessment_run" else _tool_start_args(raw_args, redact_secrets=secrets),
                    auto_approved=False,
                )
            out = ("Ошибка: некорректные аргументы assessment_run" if n == "assessment_run"
                   else redact_secret(args_error, extra_secrets=secrets))
            is_error = True
        else:
            public_args = public_assessment_args(args) if n == "assessment_run" else args
            active_scope = (
                _get_read_scope_fn()() if scope_text is None else scope_text
            )
            url_error = _validate_tool_target_url(n, args, scope_text=active_scope)
            if url_error is not None:
                if is_rpc:
                    _emit_tool_start(call_id, n, public_args, auto_approved=False)
                out = redact_secret(url_error, extra_secrets=secrets)
                is_error = True
            else:
                # Re-check bypass_state immediately before executing every tool call.
                if bypass_state.get("enabled"):
                    allow = True
                    auto_approved = True
                    if is_rpc:
                        _emit_tool_start(call_id, n, public_args, auto_approved=True)
                    else:
                        _show_output("[Bypass] Авто-разрешение: " + n)
                elif is_rpc:
                    wait_fn = _resolve_wait_for_approval()
                    allow = await wait_fn(
                        reader,
                        history_bytes,
                        call_id,
                        n,
                        public_args,
                        bypass_state=bypass_state,
                        history_limit=history_limit,
                    )
                    if allow is None:
                        return None, True
                else:
                    try:
                        reply = await asyncio.to_thread(input, "Разрешить? [y/N] ")
                        allow = reply.strip().lower() == "y"
                    except (EOFError, KeyboardInterrupt):
                        return None, True

                if allow:
                    approved = True
                    if is_rpc:
                        _rpc_emit({"event": "status", "state": "running_tool"})
                    try:
                        out, is_error = await _invoke_call_fn(call_fn, n, args)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        out = str(exc) or type(exc).__name__
                        is_error = True
                else:
                    out = "Отказано"
                out = redact_secret(out, extra_secrets=secrets)

    if is_rpc:
        _rpc_emit(
            {
                "event": "tool_result",
                "id": call_id,
                "name": n,
                "approved": approved,
                "auto_approved": auto_approved,
                "is_error": bool(is_error),
                "output": out,
            }
        )
    else:
        _show_output(out)
    return dict(role="tool", tool_name=n, tool_call_id=call_id, content=out), False


__all__ = [
    "_build_redaction_secrets",
    "_canonical_host_candidates",
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_invoke_call_fn",
    "_read_caido_access_token",
    "_scope_allows_host",
    "_tool_start_args",
    "_validate_tool_args",
    "_validate_tool_target_url",
]
