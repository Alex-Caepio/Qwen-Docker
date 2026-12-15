"""Sanitized public projection of assessment_run arguments for logs, RPC events, and history."""

from __future__ import annotations

import json
import re
import urllib.parse

from qwen_common import _redact_kv_params, parse_raw_http_head, redact_url_credentials
from qwen_client.redaction import is_secret_header_name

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
_BASE64_PADDED_RE = re.compile(r"[A-Za-z0-9+/_-]+={1,2}")


def sanitize_assessment_query(query: str) -> str:
    """Mask values of sensitive query parameters while leaving benign flags visible."""
    return _redact_kv_params(query)


def sanitize_assessment_url(raw_url: object) -> str | None:
    """Strip userinfo/fragments and mask sensitive query params on an HTTP(S) URL."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname or (
        port is not None and port < 1
    ):
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = host + (f":{port}" if port else "")
    safe_query = sanitize_assessment_query(parsed.query)
    rebuilt = urllib.parse.urlunsplit((scheme, netloc, parsed.path, safe_query, ""))
    return redact_url_credentials(rebuilt)


def extract_json_dict_keys(raw_value: object) -> list[str]:
    """Return top-level dict keys from a JSON object/string without leaking values."""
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


def extract_body_keys(raw_value: object) -> list[str]:
    """Extract form or JSON object key names without treating padded base64 as keys."""
    json_keys = extract_json_dict_keys(raw_value)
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


def _summarize_parsed_raw_http(parsed_raw: tuple[str, str, str, list[tuple[str, str]], str] | None) -> str:
    if parsed_raw is None:
        return ""
    _req_line, method, target, _hdrs, _body = parsed_raw
    if not target or not re.fullmatch(r"[A-Z]{2,16}", method):
        return ""
    if "://" in target:
        try:
            path = urllib.parse.urlsplit(target).path or "/"
        except ValueError:
            return ""
    else:
        path = target.split("?", 1)[0].split("#", 1)[0] or "/"
    clean_path = "".join(c for c in path if 32 <= ord(c) != 127)[:200]
    return f"{method} {clean_path}"


def _parse_raw_http_fields(raw_http: object) -> tuple[str, set[str], str]:
    """Parse raw_request once into (summary, lower_header_names, body)."""
    parsed_raw = parse_raw_http_head(raw_http, allow_leading_empty_lines=True)
    if parsed_raw is None:
        return "", set(), ""
    hdr_names = {
        hdr_name.strip().lower()
        for hdr_name, hdr_val in parsed_raw[3]
        if hdr_name.strip() and hdr_val.strip()
    }
    return _summarize_parsed_raw_http(parsed_raw), hdr_names, parsed_raw[4]


def _extract_raw_request_body(raw_http: object) -> str:
    return _parse_raw_http_fields(raw_http)[2]


def _raw_http_header_names(raw_http: object) -> set[str]:
    return _parse_raw_http_fields(raw_http)[1]


def summarize_raw_http(raw_http: object) -> str:
    """Summarize raw HTTP request as sanitized 'METHOD /path'."""
    return _parse_raw_http_fields(raw_http)[0]


def summarize_setup_request(setup: object) -> str:
    """Summarize setup_request as sanitized 'METHOD /path' or method label."""
    if not isinstance(setup, dict) or not setup:
        return ""
    raw_summary = summarize_raw_http(setup.get("raw_request"))
    if raw_summary:
        return raw_summary
    raw_method = setup.get("request_method") or setup.get("method")
    if isinstance(raw_method, str) and re.fullmatch(
        r"[A-Za-z]{2,16}", raw_method.strip()
    ):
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


def account_has_creds(acct: object) -> bool:
    """Return True if an owner/other account profile specifies secret credentials."""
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
    if any(is_secret_header_name(h) for h in _raw_http_header_names(acct.get("raw_request"))):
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
    return any(
        key not in non_secret_keys and isinstance(val, str) and val.strip()
        for key, val in acct.items()
    )


def _custom_header_names_lower(hdrs: object) -> set[str]:
    if not isinstance(hdrs, dict):
        return set()
    return {
        k.strip().lower()
        for k, v in hdrs.items()
        if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
    }


def _collect_body_keys(
    args: dict,
    owner: object,
    other: object,
    *,
    top_raw_body: str,
    owner_raw_body: str,
    other_raw_body: str,
) -> list[str]:
    body_keys = extract_body_keys(args.get("body")) or extract_body_keys(top_raw_body)
    if not body_keys:
        merged_acct_keys: list[str] = []
        for acct, acct_raw_body in ((owner, owner_raw_body), (other, other_raw_body)):
            if isinstance(acct, dict):
                acct_keys = extract_body_keys(acct.get("body")) or extract_body_keys(
                    acct_raw_body
                )
                merged_acct_keys.extend(acct_keys)
        if merged_acct_keys:
            body_keys = list(dict.fromkeys(merged_acct_keys))[:50]
    return body_keys


def _collect_raw_request_summary(
    top_summary: str, owner_summary: str, other_summary: str
) -> str:
    if top_summary:
        return top_summary
    acct_summaries = [
        f"{lbl}: {summary}"
        for lbl, summary in (("owner", owner_summary), ("other", other_summary))
        if summary
    ]
    return "; ".join(acct_summaries)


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
    if (
        isinstance(delay_val, int)
        and not isinstance(delay_val, bool)
        and 0 <= delay_val <= 2000
    ):
        public["delay_ms"] = delay_val
    for bool_key in ("include_unauth", "verb_tampering", "cleanup"):
        bval = args.get(bool_key)
        if isinstance(bval, bool):
            public[bool_key] = bval

    for url_key in ("url", "readback_url", "other_url", "openapi_url"):
        sanitized = sanitize_assessment_url(args.get(url_key))
        if sanitized:
            public[url_key] = sanitized

    owner = args.get("owner")
    other = args.get("other")
    if "other_url" not in public and isinstance(other, dict):
        other_acct_url = sanitize_assessment_url(other.get("url"))
        if other_acct_url:
            public["other_url"] = other_acct_url
    if isinstance(owner, dict):
        owner_acct_url = sanitize_assessment_url(owner.get("url"))
        if owner_acct_url:
            public["owner_url"] = owner_acct_url

    json_body_keys = extract_json_dict_keys(args.get("json_body"))
    if json_body_keys:
        public["json_body_keys"] = json_body_keys

    top_summary, top_raw_headers, top_raw_body = _parse_raw_http_fields(
        args.get("raw_request")
    )
    owner_summary, owner_raw_headers, owner_raw_body = _parse_raw_http_fields(
        owner.get("raw_request") if isinstance(owner, dict) else None
    )
    other_summary, other_raw_headers, other_raw_body = _parse_raw_http_fields(
        other.get("raw_request") if isinstance(other, dict) else None
    )
    setup = args.get("setup_request")
    _setup_raw_summary, setup_raw_headers, _setup_raw_body = _parse_raw_http_fields(
        setup.get("raw_request") if isinstance(setup, dict) else None
    )

    body_keys = _collect_body_keys(
        args,
        owner,
        other,
        top_raw_body=top_raw_body,
        owner_raw_body=owner_raw_body,
        other_raw_body=other_raw_body,
    )
    if body_keys:
        public["body_keys"] = body_keys

    raw_summary = _collect_raw_request_summary(top_summary, owner_summary, other_summary)
    if raw_summary:
        public["raw_request_summary"] = raw_summary

    setup_summary = summarize_setup_request(setup)
    if setup_summary:
        public["setup_summary"] = setup_summary

    top_custom_headers = _custom_header_names_lower(args.get("custom_headers"))
    all_raw_headers = set(top_raw_headers) | owner_raw_headers | other_raw_headers | setup_raw_headers
    public["has_authorization"] = bool(
        (isinstance(args.get("authorization"), str) and args["authorization"].strip())
        or bool((top_raw_headers | top_custom_headers) & {"authorization", "proxy-authorization"})
    )
    public["has_cookie"] = bool(
        (isinstance(args.get("cookie"), str) and args["cookie"].strip())
        or ("cookie" in top_raw_headers)
        or ("cookie" in top_custom_headers)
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
    public["has_owner_creds"] = account_has_creds(owner)
    public["has_other_creds"] = account_has_creds(other)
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


__all__ = [
    "account_has_creds",
    "extract_body_keys",
    "extract_json_dict_keys",
    "public_assessment_args",
    "public_assessment_tool_calls",
    "sanitize_assessment_query",
    "sanitize_assessment_url",
    "summarize_raw_http",
    "summarize_setup_request",
]
