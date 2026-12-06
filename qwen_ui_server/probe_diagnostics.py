"""Response equivalence, sanitized JSON diffs, URL query mutation, and finding/diagnostics builders."""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from qwen_common import redact_url_credentials, split_http_url

from .constants import RULE_CLASSIFICATION


FIELD_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")

VOLATILE_JSON_KEYS = frozenset(
    {
        "timestamp",
        "ts",
        "time",
        "date",
        "datetime",
        "server_time",
        "request_id",
        "requestid",
        "req_id",
        "trace_id",
        "traceid",
        "span_id",
        "spanid",
        "correlation_id",
        "correlationid",
        "nonce",
        "csrf_token",
        "csrftoken",
        "etag",
        "duration_ms",
        "latency_ms",
        "elapsed_ms",
    }
)


def is_valid_field_path(path: object, *, allow_digit_start: bool = True) -> bool:
    """Validate a dot-delimited JSON field or extraction path."""
    if not isinstance(path, str) or not FIELD_PATH_RE.fullmatch(path):
        return False
    if not allow_digit_start and path[0].isdigit():
        return False
    return all(bool(part) for part in path.split("."))


def mutate_query_param(url: str, parameter: str, value: str) -> str:
    """Replace or append a single query parameter cleanly without fragments."""
    parts = urlsplit(url)
    pairs = [
        (key, val)
        for key, val in parse_qsl(parts.query, keep_blank_values=True)
        if key != parameter
    ]
    pairs.append((parameter, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def strip_volatile_json(value, *, depth: int = 0):
    """Strip volatile per-request keys (timestamps, trace/request IDs, nonces) recursively."""
    if depth > 32:
        return value
    if isinstance(value, dict):
        return {
            key: strip_volatile_json(child, depth=depth + 1)
            for key, child in value.items()
            if not isinstance(key, str)
            or key.strip().lower().replace("-", "_") not in VOLATILE_JSON_KEYS
        }
    if isinstance(value, list):
        return [strip_volatile_json(item, depth=depth + 1) for item in value]
    return value


def decode_json_body(headers, body: bytes, *, allow_sniff: bool = False) -> tuple[bool, object]:
    """Decode response body as JSON when Content-Type indicates JSON (or optionally sniffed)."""
    ct = (headers.get("content-type", "") if headers else "").lower()
    is_json_ct = "json" in ct
    if not is_json_ct:
        if not (allow_sniff and not ct and body.strip().startswith((b"{", b"["))):
            return False, None
    try:
        return True, json.loads(body)
    except (UnicodeDecodeError, ValueError):
        return False, None


def parse_json_response(headers, body: bytes):
    """Decode JSON body when Content-Type declares JSON, otherwise return None."""
    ok, decoded = decode_json_body(headers, body, allow_sniff=False)
    return decoded if ok else None


def has_meaningful_json_value(value, *, depth: int = 0) -> bool:
    """Return True if JSON value contains at least one non-empty scalar or true/non-zero value."""
    if depth > 32:
        return True
    if isinstance(value, dict):
        return bool(value) and any(
            has_meaningful_json_value(child, depth=depth + 1) for child in value.values()
        )
    if isinstance(value, list):
        return bool(value) and any(
            has_meaningful_json_value(child, depth=depth + 1) for child in value
        )
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, bool):
        return value is True
    if isinstance(value, (int, float)):
        return value != 0
    return False


def is_meaningful_response(headers, body: bytes) -> bool:
    """Reject empty or structurally empty/zero-match baseline responses."""
    if not body or not body.strip():
        return False
    is_json, decoded = decode_json_body(headers, body, allow_sniff=True)
    if is_json:
        return has_meaningful_json_value(strip_volatile_json(decoded))
    return True


def responses_equivalent(
    status_a: int,
    headers_a,
    body_a: bytes,
    status_b: int,
    headers_b,
    body_b: bytes,
    *,
    allow_empty_2xx: bool = True,
    allow_json_sniff: bool = True,
) -> bool:
    """Compare HTTP status and body, using structural JSON comparison ignoring volatile keys."""
    if status_a != status_b:
        return False
    if not body_a and not body_b:
        return allow_empty_2xx and 200 <= status_a < 300
    if body_a == body_b:
        return True
    is_json_a, json_a = decode_json_body(headers_a, body_a, allow_sniff=allow_json_sniff)
    is_json_b, json_b = decode_json_body(headers_b, body_b, allow_sniff=allow_json_sniff)
    if is_json_a and is_json_b:
        return strip_volatile_json(json_a) == strip_volatile_json(json_b)
    return False


def build_finding(
    rule: str,
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
    *,
    owasp_api: str | None = None,
    cwe: str | None = None,
) -> dict:
    """Construct a structured finding with OWASP API / CWE classification tags."""
    default_owasp, default_cwe = RULE_CLASSIFICATION.get(rule, ("", ""))
    eff_owasp = (owasp_api if owasp_api is not None else default_owasp) or ""
    eff_cwe = (cwe if cwe is not None else default_cwe) or ""
    finding = {
        "rule": rule,
        "severity": severity,
        "title": title,
        "evidence": evidence[:1400],
        "recommendation": recommendation,
    }
    if eff_owasp:
        finding["owasp_api"] = eff_owasp
    if eff_cwe:
        finding["cwe"] = eff_cwe
    return finding


def clean_content_type(headers) -> str:
    """Return normalized lowercase media type without parameters or control chars."""
    raw = (headers.get("content-type", "") if headers else "") or ""
    media = str(raw).split(";", 1)[0].strip().lower()
    return re.sub(r"[\x00-\x1f\x7f]+", " ", media)[:128]


def safe_diag_path(raw_path: str) -> str:
    """Sanitize a URL path for diagnostic output."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_path or "/"))
    return (cleaned or "/")[:256]


def sanitize_key_name(key: str) -> str:
    """Strip control characters and cap diagnostic key/path lengths."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(key)).strip()[:64]


def diff_json_nodes(
    a,
    b,
    *,
    prefix: str = "",
    depth: int = 0,
    added: set[str],
    removed: set[str],
    changed: set[str],
) -> None:
    """Recursively diff two JSON structures (dicts and list elements) recording only key paths."""
    if depth > 4:
        if a != b and prefix:
            changed.add(sanitize_key_name(prefix))
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for k in b:
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            if k not in a:
                added.add(sanitize_key_name(path))
        for k in a:
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            if k not in b:
                removed.add(sanitize_key_name(path))
            else:
                diff_json_nodes(
                    a[k],
                    b[k],
                    prefix=path,
                    depth=depth + 1,
                    added=added,
                    removed=removed,
                    changed=changed,
                )
        return
    if isinstance(a, list) and isinstance(b, list):
        common = min(len(a), len(b), 25)
        for idx in range(common):
            elem_prefix = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            diff_json_nodes(
                a[idx],
                b[idx],
                prefix=elem_prefix,
                depth=depth + 1,
                added=added,
                removed=removed,
                changed=changed,
            )
        if len(a) != len(b):
            if common == 0:
                changed.add(sanitize_key_name(prefix or "$root"))
            else:
                for idx in range(common, min(len(b), 25)):
                    elem_prefix = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
                    added.add(sanitize_key_name(elem_prefix))
                for idx in range(common, min(len(a), 25)):
                    elem_prefix = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
                    removed.add(sanitize_key_name(elem_prefix))
                if len(a) > 25 or len(b) > 25:
                    changed.add(sanitize_key_name(prefix or "$root"))
        return
    if a != b:
        changed.add(sanitize_key_name(prefix or "$root"))


def json_key_diff(
    headers_a, body_a: bytes, headers_b, body_b: bytes
) -> tuple[list[str], list[str], list[str]]:
    """Compute sorted key-only (added, removed, changed) lists between two JSON responses."""
    is_json_a, json_a = decode_json_body(headers_a, body_a, allow_sniff=True)
    is_json_b, json_b = decode_json_body(headers_b, body_b, allow_sniff=True)
    if not (is_json_a and is_json_b):
        return [], [], []
    clean_a = strip_volatile_json(json_a)
    clean_b = strip_volatile_json(json_b)
    added: set[str] = set()
    removed: set[str] = set()
    changed: set[str] = set()
    diff_json_nodes(clean_a, clean_b, added=added, removed=removed, changed=changed)
    return (
        sorted(k for k in added if k)[:20],
        sorted(k for k in removed if k)[:20],
        sorted(k for k in changed if k)[:20],
    )


def build_diagnostics(
    *,
    method: str,
    path: str,
    status: int | None,
    headers,
    body: bytes | None,
    duration_ms: int,
    owasp_api: str,
    cwe: str,
    baseline_resp: tuple[int, object, bytes] | None = None,
    probe_resp: tuple[int, object, bytes] | None = None,
) -> dict:
    """Build sanitized, credential-free per-result diagnostics and optional baseline-vs-probe diff."""
    diag: dict = {
        "method": re.sub(r"[\x00-\x1f\x7f]+", "", str(method or "")).strip().upper()[:32],
        "path": safe_diag_path(path),
        "status": int(status) if isinstance(status, int) and not isinstance(status, bool) else None,
        "content_type": clean_content_type(headers),
        "bytes": max(0, len(body)) if body is not None else 0,
        "duration_ms": max(0, int(duration_ms)),
        "owasp_api": str(owasp_api or "")[:32],
        "cwe": str(cwe or "")[:32],
    }
    if baseline_resp is not None and probe_resp is not None:
        b_st, b_hdrs, b_body = baseline_resp
        p_st, p_hdrs, p_body = probe_resp
        added_keys, removed_keys, changed_keys = json_key_diff(
            b_hdrs, b_body or b"", p_hdrs, p_body or b""
        )
        diag["baseline_vs_probe"] = {
            "baseline_status": int(b_st),
            "baseline_bytes": max(0, len(b_body)) if b_body is not None else 0,
            "probe_status": int(p_st),
            "probe_bytes": max(0, len(p_body)) if p_body is not None else 0,
            "added_keys": added_keys,
            "removed_keys": removed_keys,
            "changed_keys": changed_keys,
        }
    return diag


def safe_obs_url(raw_url: str) -> str:
    """Return URL sanitized for comparison observations (no userinfo/fragment, secret query masked)."""
    redacted = redact_url_credentials(str(raw_url or "").strip())
    sp, err_code, _ = split_http_url(
        redacted,
        allow_about_blank=False,
        allow_userinfo=False,
        allow_fragment=False,
        require_safe_path=False,
    )
    if err_code is not None or sp is None or not sp.hostname:
        return ""
    host = f"[{sp.hostname}]" if ":" in sp.hostname else sp.hostname
    netloc = host + (f":{sp.port}" if sp.port else "")
    return urlunsplit((sp.scheme, netloc, sp.path or "/", sp.query, ""))
