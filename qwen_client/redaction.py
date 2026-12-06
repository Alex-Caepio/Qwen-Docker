"""HTTP error sanitization, secret redaction, and retry-backoff helpers."""

from __future__ import annotations

from datetime import datetime, timezone
import email.utils
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import threading
import urllib.parse
import httpx

from qwen_common import (
    _SENSITIVE_HEADER_NAMES,
    _SENSITIVE_QUERY_KEYS,
    SECRET_HEADER_WORDS as _SECRET_HEADER_WORDS,
    SECRET_QUERY_WORDS as _SECRET_QUERY_WORDS,
    is_sensitive_header_name,
    is_sensitive_query_key,
    parse_raw_http_head,
    redact_secret,
    redact_url_credentials,
    sanitize_headers,
)
from qwen_client.config import _sanitize_text, default_auth_home, get_client_override

_SENSITIVE_HEADER_LOWER = _SENSITIVE_HEADER_NAMES
_ASSESSMENT_NON_SECRET_ACCOUNT_KEYS = frozenset(
    {"url", "request_method", "parameter_location", "content_type", "body", "raw_request"}
)
_CUSTOM_HEADER_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_SECRET_COOKIE_WORDS = frozenset(
    _SECRET_HEADER_WORDS | {"sid", "sess", "sessid", "jsessionid", "phpsessid"}
)
_TRIVIAL_NON_SECRET_WORDS = frozenset({"true", "false", "null", "none"})
_GENERIC_USERNAMES = frozenset({"user", "root", "test", "demo", "guest"})
_CAIDO_TOKEN_MAX_BYTES = 65536
_CAIDO_TOKEN_CACHE_LOCK = threading.Lock()
_CAIDO_TOKEN_CACHE: dict[Path, tuple[int, int, tuple[str, ...]]] = {}


def _redact_secret(text, secret=None) -> str:
    """Redact Bearer tokens, URL credentials/query secrets, and explicit keys."""
    return redact_secret(text, secret)


def _has_sensitive_headers(headers) -> bool:
    if not headers:
        return False
    for k in headers:
        if str(k).lower() in _SENSITIVE_HEADER_LOWER:
            return True
    return False


def _sanitize_request(req):
    """Return a copy of req with Authorization headers and URL credentials redacted."""
    if req is None:
        return None
    headers = getattr(req, "headers", None)
    raw_url = str(getattr(req, "url", "") or "")
    safe_url = redact_url_credentials(raw_url)
    has_sensitive_hdr = _has_sensitive_headers(headers)
    if not has_sensitive_hdr and safe_url == raw_url:
        return req
    try:
        safe_headers = sanitize_headers(headers) if headers else {}
        return httpx.Request(req.method, safe_url, headers=safe_headers)
    except Exception:
        return None


def _safe_request_for_error(r):
    """Return a sanitized copy of r.request, or None if unavailable."""
    try:
        req = r.request
    except Exception:
        return None
    return _sanitize_request(req)


def _request_still_sensitive(req) -> bool:
    """Return True if req appears to retain unsanitized auth headers or URL secrets."""
    if req is None:
        return False
    headers = getattr(req, "headers", None)
    if headers:
        for k, v in (headers.items() if hasattr(headers, "items") else []):
            kl = str(k).lower()
            if kl in _SENSITIVE_HEADER_LOWER:
                sv = str(v).strip().lower()
                if sv and sv not in ("***", "bearer ***", "basic ***", "token ***"):
                    return True
    raw_url = str(getattr(req, "url", "") or "")
    if raw_url and redact_url_credentials(raw_url) != raw_url:
        return True
    return False


def _sanitize_response_request(resp, safe_req=None):
    """Strip raw Authorization/URL secrets from resp._request before attaching to errors."""
    if resp is None:
        return None
    sanitized_req = safe_req if safe_req is not None else _safe_request_for_error(resp)
    try:
        if hasattr(resp, "_request"):
            resp._request = sanitized_req
    except Exception:
        pass
    try:
        if "request" in getattr(resp, "__dict__", {}):
            resp.request = sanitized_req
    except Exception:
        pass
    try:
        current_req = resp.request
    except Exception:
        current_req = None
    if _request_still_sensitive(current_req):
        return None
    return resp


def _extract_error_detail_from_text(text: str, r=None) -> str:
    """Extract JSON 'error' field from text or fall back to bounded text / reason_phrase."""
    cleaned = text.strip()
    if cleaned:
        try:
            data = json.loads(cleaned)
            if isinstance(data, dict) and data.get("error"):
                err = data["error"]
                return err if isinstance(err, str) else json.dumps(err, ensure_ascii=False)
        except ValueError:
            pass
        return cleaned[:2000]
    return getattr(r, "reason_phrase", "") or "Unknown error"


def _extract_error_detail(r, *, raw_bytes: bytes | None = None) -> str:
    """Extract JSON 'error' field or fall back to bounded response body text safely."""
    if raw_bytes is not None:
        return _extract_error_detail_from_text(
            raw_bytes.decode("utf-8", errors="replace"), r
        )
    try:
        data = r.json()
        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            return err if isinstance(err, str) else json.dumps(err, ensure_ascii=False)
    except Exception:
        pass
    try:
        text = str(getattr(r, "text", "") or "")
    except Exception:
        text = ""
    return _extract_error_detail_from_text(text, r)


def _raise_redacted_http_error(exc, api_key: str = ""):
    """Re-raise httpx error with secrets, Authorization headers, and URL creds stripped."""
    msg = _redact_secret(str(exc), api_key)
    try:
        req = exc.request
    except Exception:
        req = None
    if isinstance(exc, httpx.HTTPStatusError):
        resp = getattr(exc, "response", None)
        safe_req = (
            _safe_request_for_error(resp)
            if resp is not None
            else _sanitize_request(req)
        )
        safe_resp = _sanitize_response_request(resp, safe_req)
        raise httpx.HTTPStatusError(
            msg, request=safe_req, response=safe_resp
        ) from None
    safe_req = _sanitize_request(req)
    if isinstance(exc, httpx.RequestError):
        try:
            raise type(exc)(msg, request=safe_req) from None
        except TypeError:
            raise httpx.HTTPError(msg) from None
    if msg != str(exc) or _request_still_sensitive(req):
        raise httpx.HTTPError(msg) from None
    raise exc


def _raise_provider_error(r, detail, label: str = "LLM", api_key: str = ""):
    """Raise HTTPStatusError with provider label, redacted detail, and scrubbed request."""
    safe_detail = _redact_secret(detail, api_key)
    safe_req = _safe_request_for_error(r)
    safe_resp = _sanitize_response_request(r, safe_req)
    raise httpx.HTTPStatusError(
        f"{label} HTTP {getattr(r, 'status_code', '?')}: {safe_detail}",
        request=safe_req,
        response=safe_resp,
    )


def _retry_delay_seconds(resp, default_delay: float) -> float:
    """Return Retry-After seconds (numeric or HTTP-date) capped at 30s, or jittered default."""
    headers = getattr(resp, "headers", None) if resp is not None else None
    raw = None
    if headers is not None and hasattr(headers, "get"):
        raw = headers.get("retry-after")
        if raw is None:
            raw = headers.get("Retry-After")
        if raw is None and isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).lower() == "retry-after":
                    raw = v
                    break
    if raw is not None:
        raw_str = str(raw).strip()
        try:
            val = float(raw_str)
            if math.isfinite(val) and val >= 0:
                return min(val, 30.0)
        except (TypeError, ValueError):
            try:
                dt = email.utils.parsedate_to_datetime(raw_str)
                if dt is not None:
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    delta = (dt - datetime.now(timezone.utc)).total_seconds()
                    if math.isfinite(delta):
                        return max(0.0, min(delta, 30.0))
            except (TypeError, ValueError, OverflowError):
                pass
    base = max(0.0, float(default_delay))
    if base <= 0:
        return 0.0
    return min(30.0, base * random.uniform(0.8, 1.2))


def is_secret_query_param(raw_key: str) -> bool:
    """Return True if a query parameter name appears to carry credentials or tokens."""
    return is_sensitive_query_key(raw_key)


def is_secret_header_name(raw_name: str) -> bool:
    """Return True if an HTTP header name is sensitive or contains secret keywords."""
    return is_sensitive_header_name(raw_name)


def _should_extract_bare_secret(val: str, *, min_len: int = 6, allow_alpha_word: bool = False) -> bool:
    cleaned = val.strip()
    if len(cleaned) < min_len:
        return False
    if cleaned.lower() in _TRIVIAL_NON_SECRET_WORDS:
        return False
    if not allow_alpha_word and len(cleaned) < 8 and cleaned.isalpha():
        return False
    return True


def collect_auth_value_secrets(out: list[str], value: object) -> None:
    """Collect authorization header value and credential payload without trivial literals."""
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if not cleaned:
        return
    out.append(cleaned)
    parts = cleaned.split(None, 1)
    if len(parts) == 2 and parts[1].strip():
        token = parts[1].strip()
        if token.lower() not in _TRIVIAL_NON_SECRET_WORDS:
            out.append(token)


def collect_cookie_value_secrets(out: list[str], value: object) -> None:
    """Collect cookie header, name=value pairs, and sufficiently strong/credential cookie values."""
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if not cleaned:
        return
    out.append(cleaned)
    for segment in cleaned.split(";"):
        part = segment.strip()
        if not part:
            continue
        out.append(part)
        if "=" in part:
            cname, cval = part.split("=", 1)
            cval_clean = cval.strip()
            if not cval_clean or cval_clean.lower() in _TRIVIAL_NON_SECRET_WORDS:
                continue
            cname_words = _CUSTOM_HEADER_WORD_RE.findall(cname.strip().lower())
            is_cred_cookie = is_secret_query_param(cname) or any(
                w in _SECRET_COOKIE_WORDS for w in cname_words
            )
            if len(cval_clean) >= 8 or (
                is_cred_cookie and _should_extract_bare_secret(cval_clean, min_len=4, allow_alpha_word=len(cval_clean) >= 6)
            ):
                out.append(cval_clean)


def collect_query_secrets(out: list[str], query: str) -> None:
    """Collect raw and decoded values of sensitive query parameters."""
    if not query:
        return
    for item in query.split("&"):
        if "=" not in item:
            continue
        k_raw, v_raw = item.split("=", 1)
        if not is_secret_query_param(k_raw):
            continue
        for candidate in (v_raw.strip(), urllib.parse.unquote_plus(v_raw).strip()):
            if _should_extract_bare_secret(candidate, min_len=4, allow_alpha_word=len(candidate) >= 6):
                out.append(candidate)


def collect_url_secrets(out: list[str], url_val: object) -> None:
    """Collect userinfo (username/password) and sensitive query values from a URL string."""
    if not isinstance(url_val, str) or not url_val.strip():
        return
    try:
        parsed = urllib.parse.urlsplit(url_val.strip())
    except ValueError:
        return
    if parsed.password:
        out.append(parsed.password)
        unq_pw = urllib.parse.unquote(parsed.password)
        if unq_pw:
            out.append(unq_pw)
    if parsed.username:
        for cand_user in (parsed.username, urllib.parse.unquote(parsed.username)):
            cleaned_u = cand_user.strip()
            if not cleaned_u:
                continue
            if (
                not parsed.password
                or (
                    len(cleaned_u) >= 6
                    and cleaned_u.lower() not in _GENERIC_USERNAMES
                    and cleaned_u.lower() not in _TRIVIAL_NON_SECRET_WORDS
                )
            ):
                out.append(cleaned_u)
    if parsed.query:
        collect_query_secrets(out, parsed.query)


def collect_raw_request_secrets(out: list[str], raw_http: object) -> None:
    """Collect sensitive headers and request-line query secrets from a raw HTTP request."""
    parsed_raw = parse_raw_http_head(raw_http, allow_leading_empty_lines=True)
    if parsed_raw is None:
        return
    _req_line, _method, target, headers, _body = parsed_raw
    if target:
        try:
            q_str = urllib.parse.urlsplit(target).query
        except ValueError:
            q_str = target.split("?", 1)[1].split("#", 1)[0] if "?" in target else ""
        if q_str:
            collect_query_secrets(out, q_str)
    for hdr_name, hdr_val in headers:
        hdr_lower = hdr_name.strip().lower()
        if not is_secret_header_name(hdr_lower):
            continue
        if hdr_lower == "cookie":
            collect_cookie_value_secrets(out, hdr_val)
        else:
            collect_auth_value_secrets(out, hdr_val)


def collect_custom_header_secrets(out: list[str], hdrs: object) -> None:
    """Collect secrets from a custom_headers mapping."""
    if not isinstance(hdrs, dict):
        return
    for key, val in hdrs.items():
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        kl = key.strip().lower()
        if kl == "cookie":
            collect_cookie_value_secrets(out, val)
        elif is_secret_header_name(kl):
            collect_auth_value_secrets(out, val)


def extract_assessment_secrets(raw_args) -> tuple[str, ...]:
    """Extract target credentials from assessment_run args so echoed tokens are masked."""
    args = raw_args
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return ()
        try:
            args = json.loads(stripped)
        except ValueError:
            return ()
    if not isinstance(args, dict):
        return ()
    found: list[str] = []
    collect_auth_value_secrets(found, args.get("authorization"))
    collect_cookie_value_secrets(found, args.get("cookie"))
    collect_raw_request_secrets(found, args.get("raw_request"))
    collect_custom_header_secrets(found, args.get("custom_headers"))
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if not isinstance(acct, dict):
            continue
        for key, val in acct.items():
            if key == "authorization":
                collect_auth_value_secrets(found, val)
            elif key == "cookie":
                collect_cookie_value_secrets(found, val)
            elif key == "raw_request":
                collect_raw_request_secrets(found, val)
            elif key == "custom_headers":
                collect_custom_header_secrets(found, val)
            elif key == "url":
                collect_url_secrets(found, val)
            elif key not in _ASSESSMENT_NON_SECRET_ACCOUNT_KEYS and isinstance(val, str):
                cleaned = val.strip()
                if cleaned and cleaned.lower() not in _TRIVIAL_NON_SECRET_WORDS:
                    found.append(cleaned)
    setup = args.get("setup_request")
    if isinstance(setup, dict):
        collect_auth_value_secrets(found, setup.get("authorization"))
        collect_cookie_value_secrets(found, setup.get("cookie"))
        collect_raw_request_secrets(found, setup.get("raw_request"))
        collect_custom_header_secrets(found, setup.get("custom_headers"))
        collect_custom_header_secrets(found, setup.get("headers"))
        collect_url_secrets(found, setup.get("url"))
    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        collect_url_secrets(found, args.get(url_key))
    return tuple(dict.fromkeys(found))


def redact_payload_strings(val, *, extra_secrets=()):
    """Recursively redact secrets in nested dict/list/tuple payloads without mutating inputs."""
    if isinstance(val, str):
        return redact_secret(val, extra_secrets=extra_secrets)
    if isinstance(val, dict):
        return {
            k: redact_payload_strings(v, extra_secrets=extra_secrets)
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [redact_payload_strings(item, extra_secrets=extra_secrets) for item in val]
    if isinstance(val, tuple):
        return [redact_payload_strings(item, extra_secrets=extra_secrets) for item in val]
    return val


def read_caido_tokens() -> tuple[str, ...]:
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
            if (
                cached is not None
                and cached[0] == st.st_mtime_ns
                and cached[1] == st.st_size
            ):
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


def read_caido_access_token() -> str:
    """Best-effort read of Caido accessToken from known auth directories for redaction."""
    tokens = read_caido_tokens()
    return tokens[0] if tokens else ""


def build_redaction_secrets(extra_secrets=()) -> tuple[str, ...]:
    """Deduplicate non-empty extra_secrets combined with cached Caido tokens."""
    items: list[str] = []
    for item in extra_secrets or ():
        if isinstance(item, str) and item.strip():
            items.append(item.strip())
    items.extend(read_caido_tokens())
    return tuple(dict.fromkeys(items))


def redact_arg_value(val, secrets: tuple[str, ...]):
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
                out[k] = redact_arg_value(v, secrets)
        return out
    if isinstance(val, list):
        return [redact_arg_value(item, secrets) for item in val]
    if isinstance(val, tuple):
        return [redact_arg_value(item, secrets) for item in val]
    return val


def tool_start_args(
    raw_args,
    *,
    redact_secrets=(),
    precomputed_secrets: tuple[str, ...] | None = None,
) -> dict:
    """Return a JSON-safe, secret-redacted dict representation of raw_args for tool_start events."""
    secrets = (
        precomputed_secrets
        if precomputed_secrets is not None
        else build_redaction_secrets(redact_secrets)
    )
    if isinstance(raw_args, dict):
        return redact_arg_value(raw_args, secrets)
    if raw_args is None:
        return {}
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped:
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return redact_arg_value(parsed, secrets)
            except ValueError:
                pass
    safe_raw = redact_secret(str(raw_args), extra_secrets=secrets)
    return {"_raw": _sanitize_text(safe_raw)[:200]}


_build_redaction_secrets = build_redaction_secrets
_read_caido_access_token = read_caido_access_token
_read_caido_tokens = read_caido_tokens
_redact_arg_value = redact_arg_value
_tool_start_args = tool_start_args


__all__ = [
    "_build_redaction_secrets",
    "_extract_error_detail",
    "_raise_provider_error",
    "_raise_redacted_http_error",
    "_read_caido_access_token",
    "_read_caido_tokens",
    "_redact_arg_value",
    "_redact_secret",
    "_retry_delay_seconds",
    "_safe_request_for_error",
    "_sanitize_request",
    "_sanitize_response_request",
    "_tool_start_args",
    "build_redaction_secrets",
    "collect_auth_value_secrets",
    "collect_cookie_value_secrets",
    "collect_custom_header_secrets",
    "collect_query_secrets",
    "collect_raw_request_secrets",
    "collect_url_secrets",
    "extract_assessment_secrets",
    "is_secret_header_name",
    "is_secret_query_param",
    "read_caido_access_token",
    "read_caido_tokens",
    "redact_arg_value",
    "redact_payload_strings",
    "tool_start_args",
]
