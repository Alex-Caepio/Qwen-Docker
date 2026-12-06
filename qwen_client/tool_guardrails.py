"""Tool argument validation, SSRF/URL guardrails, secret redaction, and approval dispatch."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import threading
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
    {
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "169.254.169.250",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
    }
)
_URL_GUARDED_TOOLS = frozenset({"browser_navigate", "caido_send_request"})
_CAIDO_TOKEN_MAX_BYTES = 65536
_CAIDO_TOKEN_CACHE_LOCK = threading.Lock()
_CAIDO_TOKEN_CACHE: dict[Path, tuple[int, int, tuple[str, ...]]] = {}

_HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")
_NEG_SECTION_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing|es)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bden(?:y|ied)\b"
    r"|\brestrict(?:ed|ions)?\b"
    r"|\bblock(?:ed)?\b"
    r"|\bdo\s+not\s+(?:test|access|touch|scan|hit)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_NEG_CLAUSE_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bdeny\b"
    r"|\bdo\s+not\b"
    r"|\bdon't\b"
    r"|\bnever\s+(?:access|test|touch|scan|hit|request)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|нельзя"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_FORWARDED_HOST_RE = re.compile(
    r'(?:^|[;,\s])host=(?:"([^"]+)"|([^;,\s]+))',
    re.IGNORECASE,
)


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


def _parse_ip_candidates(raw_host: str) -> tuple[set[str], bool]:
    """Return (canonical_candidates, is_ip_literal) stripping brackets and IPv6 zone IDs."""
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return set(), False
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host_no_zone = host.split("%", 1)[0]
    else:
        host_no_zone = host
    candidates = {host}
    if host_no_zone:
        candidates.add(host_no_zone)
    for candidate in (host_no_zone, host):
        if not candidate:
            continue
        try:
            ip_obj = ipaddress.ip_address(candidate)
            candidates.add(str(ip_obj))
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                candidates.add(str(ip_obj.ipv4_mapped))
            return candidates, True
        except ValueError:
            pass
    try:
        packed = socket.inet_aton(host)
        candidates.add(str(ipaddress.IPv4Address(packed)))
        return candidates, True
    except OSError:
        return candidates, False


def _canonical_host_candidates(raw_host: str) -> set[str]:
    """Return normalized hostname and canonical IPv4/IPv6 forms (catching hex/dec/IPv4-mapped)."""
    candidates, _ = _parse_ip_candidates(raw_host)
    return candidates


def _resolve_host_ips(host: str) -> set[str]:
    """Best-effort DNS resolution for hostnames; returns canonical resolved IP strings."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return set()
    try:
        infos = socket.getaddrinfo(cleaned, None)
    except (socket.gaierror, OSError, ValueError):
        return set()
    resolved: set[str] = set()
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else None
        if isinstance(sockaddr, tuple) and sockaddr:
            ip_raw = str(sockaddr[0])
            cands, _ = _parse_ip_candidates(ip_raw)
            resolved.update(cands)
    return resolved


def _is_blocked_metadata_candidate(candidate: str) -> bool:
    """Return True if candidate is a blocked metadata host or link-local/metadata IP."""
    if not candidate:
        return False
    if candidate in _BLOCKED_METADATA_HOSTS:
        return True
    if candidate.endswith(".metadata.google.internal") or candidate.endswith(".metadata.goog"):
        return True
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if ip_obj.is_link_local or str(ip_obj) in _BLOCKED_METADATA_HOSTS:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if mapped.is_link_local or str(mapped) in _BLOCKED_METADATA_HOSTS:
            return True
    return False


def _extract_allowed_scope_text(scope_text: str) -> str:
    """Extract only allowed/in-scope lines from SCOPE.md, dropping negative/excluded blocks."""
    if not scope_text:
        return ""
    kept: list[str] = []
    excluded_heading_level: int | None = None
    in_neg_list = False

    for line in scope_text.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            lvl = len(heading_match.group(1))
            title = heading_match.group(2)
            in_neg_list = False
            if _NEG_SECTION_RE.search(title):
                if excluded_heading_level is None or lvl <= excluded_heading_level:
                    excluded_heading_level = lvl
                continue
            if excluded_heading_level is not None and lvl <= excluded_heading_level:
                excluded_heading_level = None
            kept.append(line)
            continue

        if excluded_heading_level is not None:
            continue

        stripped = line.strip()
        if not stripped:
            in_neg_list = False
            continue

        if in_neg_list:
            if stripped.startswith(("-", "*", "+")) or re.match(r"^\d+[.)]\s", stripped):
                continue
            in_neg_list = False

        if stripped.endswith(":") and _NEG_SECTION_RE.search(stripped):
            in_neg_list = True
            continue

        neg_match = _NEG_CLAUSE_RE.search(line)
        if neg_match:
            prefix = line[: neg_match.start()].strip()
            if prefix:
                kept.append(prefix)
            continue

        kept.append(line)

    return "\n".join(kept)


def _scope_allows_host(scope_text: str, host: str) -> bool:
    allowed_text = _extract_allowed_scope_text(scope_text)
    if not allowed_text or not host:
        return False
    pattern = rf"(?<![0-9a-zA-Z._-]){re.escape(host)}(?![0-9a-zA-Z._-])"
    return re.search(pattern, allowed_text, re.IGNORECASE) is not None


def _strip_host_port(raw_host: str) -> str:
    cleaned = raw_host.strip()
    if not cleaned:
        return ""
    try:
        parsed = urllib.parse.urlsplit(f"//{cleaned}")
        if parsed.hostname:
            return parsed.hostname
    except ValueError:
        pass
    host_only = cleaned.rsplit("@", 1)[-1].strip()
    if host_only.startswith("[") and "]" in host_only:
        return host_only[1 : host_only.index("]")]
    if host_only.count(":") == 1:
        return host_only.split(":", 1)[0]
    return host_only


def _check_metadata_host(
    tool_name: str, raw_host: str, *, scope_text: str
) -> str | None:
    candidates, is_ip = _parse_ip_candidates(raw_host)
    for candidate in candidates:
        if _is_blocked_metadata_candidate(candidate) and not _scope_allows_host(
            scope_text, candidate
        ):
            return (
                f"Ошибка безопасности: обращение к metadata/link-local хосту {candidate} "
                f"заблокировано для {tool_name} (не указан в SCOPE.md)."
            )
    if not is_ip and raw_host.strip():
        host = raw_host.strip().lower().rstrip(".")
        for resolved_ip in _resolve_host_ips(host):
            if _is_blocked_metadata_candidate(resolved_ip) and not _scope_allows_host(
                scope_text, resolved_ip
            ):
                return (
                    f"Ошибка безопасности: хост {host} разрешается в заблокированный адрес "
                    f"{resolved_ip} для {tool_name} (не указан в SCOPE.md)."
                )
    return None


def _check_single_url_value(
    tool_name: str, raw_url: str, *, scope_text: str, allow_about_blank: bool
) -> str | None:
    cleaned = raw_url.strip()
    if not cleaned:
        return f"Ошибка безопасности: пустой URL в {tool_name}."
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
    if not parsed.hostname:
        return f"Ошибка безопасности: некорректный URL в {tool_name}."
    return _check_metadata_host(
        tool_name, parsed.hostname, scope_text=scope_text
    )


def _validate_raw_http_request(
    tool_name: str, raw_http: str, *, scope_text: str
) -> str | None:
    """Inspect HTTP request-line target and all headers up to the header/body boundary."""
    lines = raw_http.lstrip("\r\n").splitlines()
    if not lines:
        return None

    req_parts = lines[0].split()
    if len(req_parts) >= 2:
        method = req_parts[0].upper()
        req_target = req_parts[1]
        if method == "CONNECT":
            err = _check_metadata_host(
                tool_name, _strip_host_port(req_target), scope_text=scope_text
            )
            if err is not None:
                return err
        elif "://" in req_target or (
            ":" in req_target and req_target.split(":", 1)[0].lower() in _BLOCKED_URL_SCHEMES
        ):
            err = _check_single_url_value(
                tool_name, req_target, scope_text=scope_text, allow_about_blank=False
            )
            if err is not None:
                return err

    for line in lines[1:]:
        if line == "":
            break
        if ":" not in line:
            continue
        hdr_name, hdr_val = line.split(":", 1)
        hdr_lower = hdr_name.strip().lower()
        if hdr_lower in ("host", "x-forwarded-host"):
            err = _check_metadata_host(
                tool_name, _strip_host_port(hdr_val), scope_text=scope_text
            )
            if err is not None:
                return err
        elif hdr_lower == "forwarded":
            for match in _FORWARDED_HOST_RE.finditer(hdr_val):
                fwd_host = match.group(1) or match.group(2) or ""
                if fwd_host:
                    err = _check_metadata_host(
                        tool_name, _strip_host_port(fwd_host), scope_text=scope_text
                    )
                    if err is not None:
                        return err
    return None


def _validate_tool_target_url(
    tool_name: str, args: dict, *, scope_text: str = ""
) -> str | None:
    """Reject dangerous schemes and cloud metadata hosts in browser_navigate / caido_send_request."""
    if tool_name not in _URL_GUARDED_TOOLS or not isinstance(args, dict):
        return None

    allow_blank = tool_name == "browser_navigate"
    for key in ("url", "uri", "target", "endpoint"):
        if key not in args:
            continue
        val = args.get(key)
        if val is None or isinstance(val, str):
            err = _check_single_url_value(
                tool_name,
                val or "",
                scope_text=scope_text,
                allow_about_blank=allow_blank,
            )
            if err is not None:
                return err

    if tool_name == "caido_send_request":
        for hkey in ("host", "hostname", "address"):
            hval = args.get(hkey)
            if isinstance(hval, str):
                if not hval.strip():
                    return f"Ошибка безопасности: пустой {hkey} в {tool_name}."
                if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in hval.strip()):
                    return f"Ошибка безопасности: недопустимый {hkey} в {tool_name}."
                err = _check_metadata_host(
                    tool_name, _strip_host_port(hval), scope_text=scope_text
                )
                if err is not None:
                    return err
        for rkey in ("raw", "raw_request", "rawRequest"):
            raw_http = args.get(rkey)
            if isinstance(raw_http, str) and raw_http:
                err = _validate_raw_http_request(
                    tool_name, raw_http, scope_text=scope_text
                )
                if err is not None:
                    return err
    return None


def _read_caido_tokens() -> tuple[str, ...]:
    """Best-effort bounded, cached read of Caido accessToken and refreshToken for redaction."""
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
            st = token_path.stat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > _CAIDO_TOKEN_MAX_BYTES:
            continue

        with _CAIDO_TOKEN_CACHE_LOCK:
            cached = _CAIDO_TOKEN_CACHE.get(token_path)
            if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                if cached[2]:
                    return cached[2]
                continue

        try:
            with token_path.open("rb") as fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > _CAIDO_TOKEN_MAX_BYTES:
                    continue
                raw_bytes = fh.read(_CAIDO_TOKEN_MAX_BYTES + 1)
            if len(raw_bytes) > _CAIDO_TOKEN_MAX_BYTES:
                continue
            obj = json.loads(raw_bytes.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue

        tokens: list[str] = []
        if isinstance(obj, dict):
            for field in ("accessToken", "refreshToken"):
                tok = obj.get(field)
                if isinstance(tok, str) and tok.strip():
                    tokens.append(tok.strip())
        tok_tuple = tuple(dict.fromkeys(tokens))
        with _CAIDO_TOKEN_CACHE_LOCK:
            _CAIDO_TOKEN_CACHE[token_path] = (fst.st_mtime_ns, fst.st_size, tok_tuple)
        if tok_tuple:
            return tok_tuple
    return ()


def _read_caido_access_token() -> str:
    """Best-effort read of Caido accessToken from known auth directories for redaction."""
    tokens = _read_caido_tokens()
    return tokens[0] if tokens else ""


def _build_redaction_secrets(extra_secrets=()) -> tuple[str, ...]:
    items: list[str] = []
    for item in extra_secrets or ():
        if isinstance(item, str) and item.strip():
            items.append(item.strip())
    items.extend(_read_caido_tokens())
    return tuple(dict.fromkeys(items))


def _redact_arg_value(val, secrets: tuple[str, ...]):
    """Recursively redact secrets and URL credentials in tool argument payloads for logs/RPC."""
    if isinstance(val, str):
        return redact_secret(val, extra_secrets=secrets)
    if isinstance(val, dict):
        out: dict = {}
        for k, v in val.items():
            if k == "_raw":
                raw_val = redact_secret(str(v or ""), extra_secrets=secrets)
                out[k] = _sanitize_text(raw_val)[:200]
            else:
                out[k] = _redact_arg_value(v, secrets)
        return out
    if isinstance(val, list):
        return [_redact_arg_value(item, secrets) for item in val]
    if isinstance(val, tuple):
        return [_redact_arg_value(item, secrets) for item in val]
    return val


def _sanitize_raw_dict(data: dict, secrets: tuple[str, ...]) -> dict:
    return _redact_arg_value(data, secrets)


def _tool_start_args(
    raw_args,
    *,
    redact_secrets=(),
    precomputed_secrets: tuple[str, ...] | None = None,
) -> dict:
    """Return a JSON-safe, secret-redacted dict representation of raw_args for tool_start events."""
    secrets = (
        precomputed_secrets
        if precomputed_secrets is not None
        else _build_redaction_secrets(redact_secrets)
    )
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
    secrets = _build_redaction_secrets(redact_secrets)
    if not is_rpc:
        shown_fn = (
            {**fn, "arguments": public_assessment_args(raw_args)}
            if n == "assessment_run"
            else _redact_arg_value(fn, secrets)
        )
        _show_output(json.dumps(shown_fn, ensure_ascii=False))

    approved = False
    auto_approved = False
    is_error = False

    if n not in registry:
        if is_rpc:
            _emit_tool_start(
                call_id,
                n,
                (
                    public_assessment_args(raw_args)
                    if n == "assessment_run"
                    else _tool_start_args(raw_args, precomputed_secrets=secrets)
                ),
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
                    (
                        public_assessment_args(raw_args)
                        if n == "assessment_run"
                        else _tool_start_args(raw_args, precomputed_secrets=secrets)
                    ),
                    auto_approved=False,
                )
            out = (
                "Ошибка: некорректные аргументы assessment_run"
                if n == "assessment_run"
                else redact_secret(args_error, extra_secrets=secrets)
            )
            is_error = True
        else:
            safe_args = (
                public_assessment_args(args)
                if n == "assessment_run"
                else _redact_arg_value(args, secrets)
            )
            active_scope = (
                _get_read_scope_fn()() if scope_text is None else scope_text
            )
            url_error = _validate_tool_target_url(n, args, scope_text=active_scope)
            if url_error is not None:
                if is_rpc:
                    _emit_tool_start(call_id, n, safe_args, auto_approved=False)
                out = redact_secret(url_error, extra_secrets=secrets)
                is_error = True
            else:
                # Re-check bypass_state immediately before executing every tool call.
                if bypass_state.get("enabled"):
                    allow = True
                    auto_approved = True
                    if is_rpc:
                        _emit_tool_start(call_id, n, safe_args, auto_approved=True)
                    else:
                        _show_output("[Bypass] Авто-разрешение: " + n)
                elif is_rpc:
                    wait_fn = _resolve_wait_for_approval()
                    allow = await wait_fn(
                        reader,
                        history_bytes,
                        call_id,
                        n,
                        safe_args,
                        bypass_state=bypass_state,
                        history_limit=history_limit,
                    )
                    if allow is None:
                        return None, True
                    auto_approved = bool(bypass_state.get("enabled"))
                    _emit_tool_start(
                        call_id,
                        n,
                        safe_args,
                        auto_approved=auto_approved,
                    )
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
    "_extract_allowed_scope_text",
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_invoke_call_fn",
    "_read_caido_access_token",
    "_read_caido_tokens",
    "_redact_arg_value",
    "_resolve_host_ips",
    "_scope_allows_host",
    "_tool_start_args",
    "_validate_tool_args",
    "_validate_tool_target_url",
]
