"""HTTP error sanitization, secret redaction, and retry-backoff helpers."""

from __future__ import annotations

import json
import math
import httpx

from qwen_common import (
    redact_secret,
    redact_url_credentials,
    sanitize_headers,
)

_SENSITIVE_HEADER_LOWER = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "api-key"}
)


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
                sv = str(v).strip()
                if sv and sv not in ("***", "Bearer ***"):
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


def _extract_error_detail(r) -> str:
    """Extract JSON 'error' field or fall back to bounded response body text."""
    try:
        data = r.json()
        if isinstance(data, dict) and data.get("error"):
            err = data["error"]
            return err if isinstance(err, str) else json.dumps(err, ensure_ascii=False)
    except Exception:
        pass
    text = (getattr(r, "text", "") or "").strip()
    if text:
        return text[:2000]
    return getattr(r, "reason_phrase", "") or "Unknown error"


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


def _raise_provider_error(r, detail, label: str = "Ollama", api_key: str = ""):
    """Raise HTTPStatusError with provider label, redacted detail, and scrubbed request."""
    safe_detail = _redact_secret(detail, api_key)
    safe_req = _safe_request_for_error(r)
    safe_resp = _sanitize_response_request(r, safe_req)
    raise httpx.HTTPStatusError(
        f"{label} HTTP {getattr(r, 'status_code', '?')}: {safe_detail}",
        request=safe_req,
        response=safe_resp,
    )


def _raise_ollama_error(r, detail, label: str = "Ollama", api_key: str = ""):
    """Backward-compatible wrapper around _raise_provider_error."""
    _raise_provider_error(r, detail, label=label, api_key=api_key)


def _retry_delay_seconds(resp, default_delay: float) -> float:
    """Return numeric Retry-After seconds capped at 30s, or default_delay."""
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
        try:
            val = float(str(raw).strip())
            if math.isfinite(val) and val >= 0:
                return min(val, 30.0)
        except (TypeError, ValueError):
            pass
    return default_delay


__all__ = [
    "_extract_error_detail",
    "_raise_ollama_error",
    "_raise_provider_error",
    "_raise_redacted_http_error",
    "_redact_secret",
    "_retry_delay_seconds",
    "_safe_request_for_error",
    "_sanitize_request",
    "_sanitize_response_request",
]
