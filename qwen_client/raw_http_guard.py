"""Validation for HTTP authority headers, raw HTTP requests, and assessment_run targets."""

from __future__ import annotations

import re
import urllib.parse

from qwen_common import parse_raw_http_head, safe_url_path, strip_host_port
from qwen_client.scope_policy import (
    assessment_url_in_scope_targets,
    scope_has_targets_section,
)
from qwen_client.ssrf_guard import (
    build_assessment_ip_validator,
    check_metadata_host,
    check_single_url_value,
    hosts_match,
    parse_valid_http_url,
)

_URL_GUARDED_TOOLS = frozenset(
    {"browser_navigate", "caido_send_request", "assessment_run"}
)
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READ_ONLY_RAW_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MUTATING_ASSESSMENT_CHECKS = frozenset({"nosql_operator", "mass_assignment"})
_FORWARDED_HOST_RE = re.compile(
    r'(?:^|[;,\s])host=(?:"([^"]+)"|([^;,\s]+))',
    re.IGNORECASE,
)


def validate_single_authority_token(
    tool_name: str,
    raw_token: str,
    *,
    header_name: str,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
    source_label: str = "raw_request",
) -> str | None:
    """Validate a single Host / X-Forwarded-Host / Forwarded authority token."""
    token = raw_token.strip()
    if (
        not token
        or "://" in token
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token)
        or any(ch in token for ch in ("/", "?", "#", "@", ","))
    ):
        return (
            f"Ошибка безопасности: некорректный заголовок {header_name} в "
            f"{source_label} для {tool_name}."
        )
    try:
        parsed_auth = urllib.parse.urlsplit(f"//{token}")
        _ = parsed_auth.port
    except ValueError:
        return (
            f"Ошибка безопасности: некорректный порт в {header_name} для {tool_name}."
        )
    hdr_host = strip_host_port(token)
    err = check_metadata_host(
        tool_name,
        hdr_host,
        scope_text=scope_text,
        assessment_policy=assessment_policy,
    )
    if err is not None:
        return err
    if expected_host and hdr_host and not hosts_match(hdr_host, expected_host):
        return (
            f"Ошибка безопасности: Host в {source_label} не совпадает с URL цели в {tool_name}."
        )
    return None


def validate_host_header_field(
    tool_name: str,
    hdr_lower: str,
    hdr_val: str,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
    source_label: str = "raw_request",
) -> str | None:
    """Validate Host, comma-separated X-Forwarded-Host, or Forwarded host overrides."""
    if hdr_lower == "host":
        return validate_single_authority_token(
            tool_name,
            hdr_val,
            header_name="Host",
            scope_text=scope_text,
            assessment_policy=assessment_policy,
            expected_host=expected_host,
            source_label=source_label,
        )
    if hdr_lower == "x-forwarded-host":
        for part in hdr_val.split(","):
            err = validate_single_authority_token(
                tool_name,
                part,
                header_name="X-Forwarded-Host",
                scope_text=scope_text,
                assessment_policy=assessment_policy,
                expected_host=None,
                source_label=source_label,
            )
            if err is not None:
                return err
        return None
    if hdr_lower == "forwarded":
        for match in _FORWARDED_HOST_RE.finditer(hdr_val):
            fwd_host = match.group(1) or match.group(2) or ""
            if fwd_host:
                err = validate_single_authority_token(
                    tool_name,
                    fwd_host,
                    header_name="Forwarded",
                    scope_text=scope_text,
                    assessment_policy=assessment_policy,
                    expected_host=None,
                    source_label=source_label,
                )
                if err is not None:
                    return err
    return None


def validate_custom_headers(
    tool_name: str,
    raw_headers: object,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
) -> str | None:
    """Validate optional custom_headers dict against CRLF smuggling and SSRF host overrides."""
    if raw_headers is None:
        return None
    if not isinstance(raw_headers, dict):
        return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k.strip():
            return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in k) or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in v
        ):
            return f"Ошибка безопасности: недопустимые управляющие символы в custom_headers для {tool_name}."
        hdr_lower = k.strip().lower()
        if hdr_lower in ("transfer-encoding", "content-length"):
            return f"Ошибка безопасности: заголовок {k.strip()} запрещён в custom_headers для {tool_name}."
        err = validate_host_header_field(
            tool_name,
            hdr_lower,
            v,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
            expected_host=expected_host,
            source_label="custom_headers",
        )
        if err is not None:
            return err
    return None


def validate_raw_http_request(
    tool_name: str,
    raw_http: str,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
) -> str | None:
    """Inspect HTTP request-line target and headers up to the header/body boundary."""
    if not raw_http:
        return None
    if raw_http[0] in (" ", "\t"):
        return f"Ошибка безопасности: недопустимые пробельные символы в начале raw_request для {tool_name}."
    parsed_raw = parse_raw_http_head(raw_http, allow_leading_empty_lines=False)
    if parsed_raw is None:
        return f"Ошибка безопасности: некорректная строка запроса raw_request в {tool_name}."
    req_line, method, req_target, headers, _body = parsed_raw
    if req_line[0] in (" ", "\t") or not req_target:
        return f"Ошибка безопасности: некорректная строка запроса raw_request в {tool_name}."

    if method == "CONNECT":
        if "://" in req_target or any(
            ch in req_target for ch in ("/", "?", "#", "@", "\\", "\x00")
        ):
            return f"Ошибка безопасности: некорректная цель CONNECT в {tool_name}."
        target_host = strip_host_port(req_target)
        err = check_metadata_host(
            tool_name,
            target_host,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
        )
        if err is not None:
            return err
        if expected_host and not hosts_match(target_host, expected_host):
            return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
    elif req_target.startswith("//") or "\\" in req_target or "\x00" in req_target:
        return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."
    elif "://" in req_target or (
        ":" in req_target and not req_target.startswith("/")
    ):
        err = check_single_url_value(
            tool_name,
            req_target,
            scope_text=scope_text,
            allow_about_blank=False,
            assessment_policy=assessment_policy,
        )
        if err is not None:
            return err
        if expected_host:
            try:
                req_host = urllib.parse.urlsplit(req_target.strip()).hostname or ""
            except ValueError:
                req_host = ""
            if not req_host or not hosts_match(req_host, expected_host):
                return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
    elif assessment_policy is not None:
        path_part = req_target.split("?", 1)[0]
        if not safe_url_path(path_part):
            return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."

    for hdr_name, hdr_val in headers:
        err = validate_host_header_field(
            tool_name,
            hdr_name.strip().lower(),
            hdr_val,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
            expected_host=expected_host,
            source_label="raw_request",
        )
        if err is not None:
            return err
    return None


def _iter_assessment_raw_requests(
    args: dict,
    *,
    default_host: str = "",
    owner_host: str = "",
    other_host: str = "",
    setup_host: str = "",
):
    """Yield (raw_request, expected_host) tuples from top-level, accounts, and setup_request."""
    top_raw = args.get("raw_request")
    if isinstance(top_raw, str) and top_raw:
        yield top_raw, default_host
    acct_hosts = {
        "owner": owner_host or default_host,
        "other": other_host or default_host,
    }
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if isinstance(acct, dict):
            acct_raw = acct.get("raw_request")
            if isinstance(acct_raw, str) and acct_raw:
                yield acct_raw, acct_hosts[acct_key]
    setup = args.get("setup_request")
    if isinstance(setup, dict):
        setup_raw = setup.get("raw_request")
        if isinstance(setup_raw, str) and setup_raw:
            yield setup_raw, (setup_host or default_host)


def _raw_http_method(raw_http: object) -> str:
    """Extract uppercase HTTP method token from the first line of raw_request, or ''."""
    parsed_raw = parse_raw_http_head(raw_http, allow_leading_empty_lines=True)
    return parsed_raw[1] if parsed_raw is not None else ""


def is_mutating_assessment(args: dict) -> bool:
    """Return True if assessment_run performs mutating requests or checks requiring manual confirmation."""
    if not isinstance(args, dict):
        return False
    checks = args.get("checks")
    if isinstance(checks, list) and any(
        isinstance(chk, str) and chk in _MUTATING_ASSESSMENT_CHECKS for chk in checks
    ):
        return True
    req_method = args.get("request_method")
    norm_req_method = req_method.strip().upper() if isinstance(req_method, str) else ""
    if norm_req_method in _MUTATING_HTTP_METHODS:
        return True
    raw_method = _raw_http_method(args.get("raw_request"))
    if raw_method and raw_method not in _READ_ONLY_RAW_METHODS:
        return True
    if isinstance(checks, list) and "graphql_schema" in checks:
        explicit_get = (
            (raw_method == "GET") if raw_method else (norm_req_method == "GET")
        )
        if not explicit_get:
            return True
    if isinstance(checks, list) and "ssrf_probe" in checks:
        param_loc = str(args.get("parameter_location") or "").strip().lower()
        if (
            param_loc in ("json", "form")
            or bool(args.get("json_body"))
            or bool(args.get("body"))
        ):
            return True
    if (
        str(args.get("mode") or "").strip().lower() == "access"
        and str(args.get("access_kind") or "").strip().lower() == "function"
        and args.get("verb_tampering", True) is not False
    ):
        return True
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if not isinstance(acct, dict):
            continue
        acct_method = acct.get("request_method")
        if (
            isinstance(acct_method, str)
            and acct_method.strip().upper() in _MUTATING_HTTP_METHODS
        ):
            return True
        acct_raw_method = _raw_http_method(acct.get("raw_request"))
        if acct_raw_method and acct_raw_method not in _READ_ONLY_RAW_METHODS:
            return True
    setup = args.get("setup_request")
    if isinstance(setup, dict) and setup:
        setup_raw_method = _raw_http_method(setup.get("raw_request"))
        if setup_raw_method and setup_raw_method not in _READ_ONLY_RAW_METHODS:
            return True
        setup_method = setup.get("method") or setup.get("request_method")
        if (
            isinstance(setup_method, str)
            and setup_method.strip().upper() in _MUTATING_HTTP_METHODS
        ):
            return True
        if (
            not setup_method
            and not setup_raw_method
            and (setup.get("body") or setup.get("json_body"))
        ):
            return True
    elif setup is not None and setup != {} and setup != "":
        return True
    return False


def _validate_scoped_optional_url(
    tool_name: str,
    raw_val: object,
    label: str,
    *,
    scope_text: str,
    has_targets_section: bool,
) -> tuple[urllib.parse.SplitResult | None, str | None]:
    """Validate an optional HTTP(S) URL field against format and SCOPE.md targets."""
    if raw_val is None or raw_val == "":
        return None, None
    if not isinstance(raw_val, str):
        return None, f"Ошибка безопасности: некорректен {label} в {tool_name}."
    parsed, err = parse_valid_http_url(tool_name, raw_val)
    if err is not None or parsed is None:
        return None, err
    if has_targets_section and not assessment_url_in_scope_targets(parsed, scope_text):
        return (
            None,
            f"Ошибка безопасности: {label} отсутствует в разделе «Разрешённые цели» файла SCOPE.md.",
        )
    return parsed, None


def validate_assessment_target_urls(
    tool_name: str,
    args: dict,
    *,
    scope_text: str,
) -> str | None:
    """Validate url, optional target URLs, setup_request, custom_headers, raw_request, and SCOPE.md."""
    url_val = args.get("url")
    if not isinstance(url_val, str):
        return f"Ошибка безопасности: отсутствует или некорректен URL в {tool_name}."
    parsed_url, parse_err = parse_valid_http_url(tool_name, url_val)
    if parse_err is not None or parsed_url is None:
        return parse_err

    has_targets_section = scope_has_targets_section(scope_text)
    if has_targets_section and not assessment_url_in_scope_targets(
        parsed_url, scope_text
    ):
        return (
            "Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
        )

    owner_dict = args.get("owner") if isinstance(args.get("owner"), dict) else {}
    other_dict = args.get("other") if isinstance(args.get("other"), dict) else {}
    setup_dict = (
        args.get("setup_request")
        if isinstance(args.get("setup_request"), dict)
        else {}
    )
    optional_sources = (
        ("readback_url", args.get("readback_url"), "readback_url"),
        ("other_url", args.get("other_url"), "other_url"),
        ("openapi_url", args.get("openapi_url"), "openapi_url"),
        ("owner.url", owner_dict.get("url"), "owner.url"),
        ("other.url", other_dict.get("url"), "other.url"),
        ("setup_request.url", setup_dict.get("url"), "setup_request.url"),
    )
    parsed_extras: dict[str, urllib.parse.SplitResult | None] = {}
    for key, raw_val, label in optional_sources:
        parsed_opt, opt_err = _validate_scoped_optional_url(
            tool_name,
            raw_val,
            label,
            scope_text=scope_text,
            has_targets_section=has_targets_section,
        )
        if opt_err is not None:
            return opt_err
        parsed_extras[key] = parsed_opt

    all_parsed = (parsed_url, *parsed_extras.values())
    scoped_targets = (
        tuple(p for p in all_parsed if p is not None) if has_targets_section else ()
    )
    ip_validator, optin_hosts = build_assessment_ip_validator(
        scope_text, *scoped_targets
    )
    explicit_localhost = any(
        (p.hostname or "").lower().rstrip(".") == "localhost" for p in scoped_targets
    )
    policy = (ip_validator, optin_hosts, explicit_localhost)

    for parsed_target in all_parsed:
        if parsed_target is None:
            continue
        err = check_metadata_host(
            tool_name,
            parsed_target.hostname or "",
            scope_text=scope_text,
            assessment_policy=policy,
        )
        if err is not None:
            return err

    expected_host = (parsed_url.hostname or "").lower().rstrip(".")
    parsed_owner = parsed_extras["owner.url"]
    parsed_other = parsed_extras["other_url"]
    parsed_other_acct = parsed_extras["other.url"]
    parsed_setup = parsed_extras["setup_request.url"]
    owner_host = ((parsed_owner or parsed_url).hostname or "").lower().rstrip(".")
    other_host = (
        ((parsed_other_acct or parsed_other or parsed_url).hostname or "")
        .lower()
        .rstrip(".")
    )
    setup_host = ((parsed_setup or parsed_url).hostname or "").lower().rstrip(".")

    for raw_http, exp_host in _iter_assessment_raw_requests(
        args,
        default_host=expected_host,
        owner_host=owner_host,
        other_host=other_host,
        setup_host=setup_host,
    ):
        err = validate_raw_http_request(
            tool_name,
            raw_http,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=exp_host,
        )
        if err is not None:
            return err

    for hdr_obj, hdr_host in (
        (args.get("custom_headers"), expected_host),
        (owner_dict.get("custom_headers"), owner_host),
        (other_dict.get("custom_headers"), other_host),
        (setup_dict.get("custom_headers"), setup_host),
        (setup_dict.get("headers"), setup_host),
    ):
        err = validate_custom_headers(
            tool_name,
            hdr_obj,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=hdr_host,
        )
        if err is not None:
            return err
    return None


def validate_tool_target_url(
    tool_name: str, args: dict, *, scope_text: str = ""
) -> str | None:
    """Reject dangerous schemes, SSRF/private hosts, and disallowed targets before approval."""
    if tool_name not in _URL_GUARDED_TOOLS or not isinstance(args, dict):
        return None
    if tool_name == "assessment_run":
        return validate_assessment_target_urls(tool_name, args, scope_text=scope_text)

    allow_blank = tool_name == "browser_navigate"
    for key in ("url", "uri", "target", "endpoint"):
        if key not in args:
            continue
        val = args.get(key)
        if val is None or isinstance(val, str):
            err = check_single_url_value(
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
                cleaned = hval.strip()
                if not cleaned:
                    return f"Ошибка безопасности: пустой {hkey} в {tool_name}."
                if any(
                    ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned
                ):
                    return f"Ошибка безопасности: недопустимый {hkey} в {tool_name}."
                err = check_metadata_host(
                    tool_name, strip_host_port(hval), scope_text=scope_text
                )
                if err is not None:
                    return err
        for rkey in ("raw", "raw_request", "rawRequest"):
            raw_http = args.get(rkey)
            if isinstance(raw_http, str) and raw_http:
                err = validate_raw_http_request(
                    tool_name, raw_http, scope_text=scope_text
                )
                if err is not None:
                    return err
    return None


__all__ = [
    "is_mutating_assessment",
    "validate_assessment_target_urls",
    "validate_custom_headers",
    "validate_host_header_field",
    "validate_raw_http_request",
    "validate_single_authority_token",
    "validate_tool_target_url",
]
