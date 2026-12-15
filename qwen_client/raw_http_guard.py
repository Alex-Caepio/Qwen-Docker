"""Validation for HTTP authority headers, raw HTTP requests, and assessment_run targets."""

from __future__ import annotations

import re
import urllib.parse

from qwen_common import (
    DISALLOWED_TRANSPORT_HEADER_NAMES,
    HOP_BY_HOP_HEADER_NAMES,
    connect_excluded_by_scope,
    is_disallowed_transport_header,
    normalized_url_origin,
    parse_raw_http_head,
    parse_scope_excluded_entries,
    parse_scope_target_entries,
    safe_url_path,
    split_http_url,
    strip_host_port,
    url_excluded_by_scope,
    url_in_scope_targets,
    validate_custom_headers_core,
)
from qwen_client.scope_policy import (
    assessment_url_excluded_by_scope,
    assessment_url_in_scope_targets,
    scope_has_active_exclusions,
    scope_has_active_targets,
)
from qwen_client.ssrf_guard import (
    build_assessment_ip_validator,
    check_metadata_host,
    check_single_url_value,
    hosts_match,
    parse_valid_http_url,
)

_URL_GUARDED_TOOLS = frozenset({"browser_navigate", "browser_tabs", "assessment_run"})
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READ_ONLY_RAW_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MUTATING_ASSESSMENT_CHECKS = frozenset({"nosql_operator", "mass_assignment"})
_HOP_BY_HOP_HEADERS = HOP_BY_HOP_HEADER_NAMES
_DISALLOWED_TRANSPORT_HEADERS = DISALLOWED_TRANSPORT_HEADER_NAMES
_FORWARDED_HOST_RE = re.compile(
    r'(?:^|[;,\s])host=(?:"([^"]+)"|([^;,\s]+))',
    re.IGNORECASE,
)


def _is_disallowed_raw_or_custom_header(hdr_lower: str) -> bool:
    """Return True for hop-by-hop smuggling headers, content-length, proxy-*, and x-qwen-* internal headers."""
    return is_disallowed_transport_header(hdr_lower)


def validate_single_authority_token(
    tool_name: str,
    raw_token: str,
    *,
    header_name: str,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
    expected_origin: tuple[str, str, int] | None = None,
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
    if not hdr_host:
        return (
            f"Ошибка безопасности: некорректный заголовок {header_name} в "
            f"{source_label} для {tool_name}."
        )
    err = check_metadata_host(
        tool_name,
        hdr_host,
        scope_text=scope_text,
        assessment_policy=assessment_policy,
    )
    if err is not None:
        return err
    if expected_origin is not None:
        if not hosts_match(hdr_host, expected_origin[1]):
            return (
                f"Ошибка безопасности: Host в {source_label} не совпадает с URL цели в {tool_name}."
            )
        if parsed_auth.port is not None and parsed_auth.port != expected_origin[2]:
            return (
                f"Ошибка безопасности: порт Host в {source_label} не совпадает с URL цели в {tool_name}."
            )
    elif expected_host and hdr_host and not hosts_match(hdr_host, expected_host):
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
    expected_origin: tuple[str, str, int] | None = None,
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
            expected_origin=expected_origin,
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
    expected_origin: tuple[str, str, int] | None = None,
) -> str | None:
    """Validate optional custom_headers dict against bounds, CRLF smuggling, and SSRF host overrides."""
    cleaned, err_code, detail = validate_custom_headers_core(raw_headers)
    if err_code is not None:
        if err_code in ("not_dict", "invalid_type"):
            return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."
        if err_code == "too_many":
            return f"Ошибка безопасности: слишком много заголовков в custom_headers для {tool_name} (максимум {detail})."
        if err_code == "invalid_name":
            return f"Ошибка безопасности: некорректное имя заголовка в custom_headers для {tool_name}."
        if err_code == "invalid_value":
            return f"Ошибка безопасности: недопустимые управляющие символы или длина в custom_headers для {tool_name}."
        if err_code == "duplicate":
            return f"Ошибка безопасности: дублирующийся заголовок {detail} в custom_headers для {tool_name}."
        if err_code == "disallowed":
            return f"Ошибка безопасности: заголовок {detail} запрещён в custom_headers для {tool_name}."
        if err_code == "too_large":
            return f"Ошибка безопасности: суммарный размер custom_headers превышает лимит ({detail} байт) в {tool_name}."
        return f"Ошибка безопасности: некорректный custom_headers в {tool_name}."

    for hdr_lower, val in (cleaned or {}).items():
        err = validate_host_header_field(
            tool_name,
            hdr_lower,
            val,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
            expected_host=expected_host,
            expected_origin=expected_origin,
            source_label="custom_headers",
        )
        if err is not None:
            return err
    return None


def _build_resolved_origin_url(
    origin: tuple[str, str, int], req_target: str
) -> urllib.parse.SplitResult | None:
    """Resolve an origin-form request-target against a canonical (scheme, host, port) origin."""
    scheme, host, port = origin
    if not scheme or not host or not req_target.startswith("/"):
        return None
    netloc_host = f"[{host}]" if ":" in host else host
    path_part, _, query_part = req_target.partition("?")
    return urllib.parse.SplitResult(
        scheme, f"{netloc_host}:{port}", path_part, query_part, ""
    )


def _canonical_host_for_compare(raw_host: str) -> str:
    """Canonicalize a bare hostname or IP literal (including mapped IPv6) for equality checks."""
    host = raw_host.strip().lower().rstrip(".")
    netloc_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return normalized_url_origin(
        urllib.parse.SplitResult("https", netloc_host, "/", "", "")
    )[1]


def _host_header_matches_entry(
    host_token: str, entry: urllib.parse.SplitResult
) -> bool:
    """Return True if a parsed Host authority matches a SCOPE.md entry host and optional port."""
    try:
        parsed_hdr = urllib.parse.urlsplit(f"//{host_token.strip()}")
        hdr_port = parsed_hdr.port
    except ValueError:
        return False
    hdr_host = strip_host_port(host_token.strip())
    if not hdr_host:
        return False
    entry_origin = normalized_url_origin(entry)
    canon_hdr = _canonical_host_for_compare(hdr_host)
    if canon_hdr != entry_origin[1] and not hosts_match(hdr_host, entry_origin[1]):
        return False
    return hdr_port is None or hdr_port == entry_origin[2]


def _validate_raw_request_target(
    tool_name: str,
    method: str,
    req_target: str,
    headers: list[tuple[str, str]],
    *,
    scope_text: str,
    assessment_policy: tuple | None,
    expected_host: str | None,
    expected_origin: tuple[str, str, int] | None,
) -> str | None:
    """Validate CONNECT, absolute-form, `*`, or origin-form raw_request targets."""
    has_active_targets = scope_has_active_targets(scope_text)
    scope_entries = (
        parse_scope_target_entries(scope_text) if has_active_targets else []
    )
    has_active_exclusions = scope_has_active_exclusions(scope_text)
    excluded_entries = (
        parse_scope_excluded_entries(scope_text) if has_active_exclusions else []
    )
    if method == "CONNECT":
        if (
            "://" in req_target
            or any(ch in req_target for ch in ("/", "?", "#", "@", "\\", "\x00"))
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in req_target)
        ):
            return f"Ошибка безопасности: некорректная цель CONNECT в {tool_name}."
        try:
            parsed_conn = urllib.parse.urlsplit(f"//{req_target}")
            conn_port = parsed_conn.port
        except ValueError:
            return f"Ошибка безопасности: некорректный порт CONNECT в {tool_name}."
        target_host = strip_host_port(req_target)
        if not target_host:
            return f"Ошибка безопасности: некорректная цель CONNECT в {tool_name}."
        err = check_metadata_host(
            tool_name,
            target_host,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
        )
        if err is not None:
            return err
        if expected_origin is not None:
            if not hosts_match(target_host, expected_origin[1]) or (
                conn_port is not None and conn_port != expected_origin[2]
            ):
                return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
        elif expected_host and not hosts_match(target_host, expected_host):
            return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
        if has_active_targets:
            canon_target = _canonical_host_for_compare(target_host)
            allowed = any(
                (
                    canon_target == normalized_url_origin(entry)[1]
                    or hosts_match(target_host, normalized_url_origin(entry)[1])
                )
                and (conn_port is None or conn_port == normalized_url_origin(entry)[2])
                for entry in scope_entries
            )
            if not allowed:
                return (
                    "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
                )
        if has_active_exclusions and connect_excluded_by_scope(
            target_host, conn_port, excluded_entries, active_section=True
        ):
            return (
                "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
            )
        return None

    if req_target.startswith("//") or "\\" in req_target or "\x00" in req_target or "#" in req_target:
        return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."

    if "://" in req_target or (":" in req_target and not req_target.startswith("/")):
        err = check_single_url_value(
            tool_name,
            req_target,
            scope_text=scope_text,
            allow_about_blank=False,
            assessment_policy=assessment_policy,
        )
        if err is not None:
            return err
        parsed_req, parse_err = parse_valid_http_url(tool_name, req_target)
        if parse_err is not None or parsed_req is None:
            return parse_err
        if has_active_targets and not url_in_scope_targets(
            parsed_req, scope_entries, check_query=True
        ):
            return (
                "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
            )
        if has_active_exclusions and url_excluded_by_scope(
            parsed_req, excluded_entries, active_section=True
        ):
            return (
                "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
            )
        req_origin = normalized_url_origin(parsed_req)
        if expected_origin is not None:
            if (
                not hosts_match(req_origin[1], expected_origin[1])
                or req_origin[0] != expected_origin[0]
                or req_origin[2] != expected_origin[2]
            ):
                return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
        elif expected_host and (
            not req_origin[1] or not hosts_match(req_origin[1], expected_host)
        ):
            return f"Ошибка безопасности: цель raw_request не совпадает с URL цели в {tool_name}."
        return None

    if req_target == "*":
        if method != "OPTIONS":
            return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."
        if has_active_targets and not scope_entries:
            return (
                "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
            )
        if has_active_exclusions and not excluded_entries:
            return (
                "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
            )
        return None

    if not req_target.startswith("/") or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in req_target
    ):
        return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."
    path_part = req_target.split("?", 1)[0]
    if (assessment_policy is not None or has_active_targets or has_active_exclusions) and not safe_url_path(path_part):
        return f"Ошибка безопасности: недопустимый путь raw_request в {tool_name}."
    if has_active_targets:
        if not scope_entries:
            return (
                "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
            )
        if expected_origin is not None:
            resolved = _build_resolved_origin_url(expected_origin, req_target)
            if resolved is None or not url_in_scope_targets(
                resolved, scope_entries, check_query=True
            ):
                return (
                    "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
                )
        else:
            host_tokens = [
                hdr_val.strip()
                for hdr_name, hdr_val in headers
                if hdr_name.strip().lower() == "host"
            ]
            candidate_entries = (
                [
                    entry
                    for entry in scope_entries
                    if all(_host_header_matches_entry(tok, entry) for tok in host_tokens)
                ]
                if host_tokens
                else scope_entries
            )
            allowed = any(
                (resolved := _build_resolved_origin_url(normalized_url_origin(entry), req_target))
                is not None
                and url_in_scope_targets(resolved, [entry], check_query=True)
                for entry in candidate_entries
            )
            if not allowed:
                return (
                    "Ошибка безопасности: цель raw_request отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
                )
    if has_active_exclusions:
        if not excluded_entries:
            return (
                "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
            )
        if expected_origin is not None:
            resolved = _build_resolved_origin_url(expected_origin, req_target)
            if resolved is None or url_excluded_by_scope(
                resolved, excluded_entries, active_section=True
            ):
                return (
                    "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
                )
        else:
            host_tokens = [
                hdr_val.strip()
                for hdr_name, hdr_val in headers
                if hdr_name.strip().lower() == "host"
            ]
            matching_exclusions = (
                [
                    entry
                    for entry in excluded_entries
                    if all(_host_header_matches_entry(tok, entry) for tok in host_tokens)
                ]
                if host_tokens
                else excluded_entries
            )
            if any(
                (resolved := _build_resolved_origin_url(normalized_url_origin(entry), req_target))
                is not None
                and url_excluded_by_scope(resolved, [entry], active_section=True)
                for entry in matching_exclusions
            ):
                return (
                    "Ошибка безопасности: цель raw_request исключена разделом «Исключённые цели» файла SCOPE.md."
                )
    return None


def validate_raw_http_request(
    tool_name: str,
    raw_http: str,
    *,
    scope_text: str,
    assessment_policy: tuple | None = None,
    expected_host: str | None = None,
    expected_origin: tuple[str, str, int] | None = None,
) -> str | None:
    """Inspect HTTP request-line target and headers up to the header/body boundary."""
    if not raw_http:
        return None
    if raw_http[0] in (" ", "\t"):
        return f"Ошибка безопасности: недопустимые пробельные символы в начале raw_request для {tool_name}."
    parsed_raw = parse_raw_http_head(
        raw_http, allow_leading_empty_lines=False, strict=True
    )
    if parsed_raw is None:
        return f"Ошибка безопасности: некорректная строка запроса raw_request в {tool_name}."
    req_line, method, req_target, headers, _body = parsed_raw
    if req_line[0] in (" ", "\t") or not req_target:
        return f"Ошибка безопасности: некорректная строка запроса raw_request в {tool_name}."

    target_err = _validate_raw_request_target(
        tool_name,
        method,
        req_target,
        headers,
        scope_text=scope_text,
        assessment_policy=assessment_policy,
        expected_host=expected_host,
        expected_origin=expected_origin,
    )
    if target_err is not None:
        return target_err

    seen_host = False
    for hdr_name, hdr_val in headers:
        hdr_lower = hdr_name.strip().lower()
        if _is_disallowed_raw_or_custom_header(hdr_lower):
            return f"Ошибка безопасности: заголовок {hdr_name.strip()} запрещён в raw_request для {tool_name}."
        if hdr_lower == "host":
            if seen_host:
                return f"Ошибка безопасности: дублирующийся заголовок Host в raw_request для {tool_name}."
            seen_host = True
        err = validate_host_header_field(
            tool_name,
            hdr_lower,
            hdr_val,
            scope_text=scope_text,
            assessment_policy=assessment_policy,
            expected_host=expected_host,
            expected_origin=expected_origin,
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
    default_origin: tuple[str, str, int] | None = None,
    owner_origin: tuple[str, str, int] | None = None,
    other_origin: tuple[str, str, int] | None = None,
    setup_origin: tuple[str, str, int] | None = None,
):
    """Yield (raw_request, expected_host, expected_origin) tuples from top-level, accounts, and setup_request."""
    top_raw = args.get("raw_request")
    if isinstance(top_raw, str) and top_raw:
        yield top_raw, default_host, default_origin
    acct_hosts = {
        "owner": (owner_host or default_host, owner_origin or default_origin),
        "other": (other_host or default_host, other_origin or default_origin),
    }
    for acct_key in ("owner", "other"):
        acct = args.get(acct_key)
        if isinstance(acct, dict):
            acct_raw = acct.get("raw_request")
            if isinstance(acct_raw, str) and acct_raw:
                yield acct_raw, acct_hosts[acct_key][0], acct_hosts[acct_key][1]
    setup = args.get("setup_request")
    if isinstance(setup, dict):
        setup_raw = setup.get("raw_request")
        if isinstance(setup_raw, str) and setup_raw:
            yield setup_raw, (setup_host or default_host), (setup_origin or default_origin)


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
    if assessment_url_excluded_by_scope(parsed, scope_text):
        return (
            None,
            f"Ошибка безопасности: {label} исключён разделом «Исключённые цели» файла SCOPE.md.",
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

    has_active_targets = scope_has_active_targets(scope_text)
    if has_active_targets and not assessment_url_in_scope_targets(
        parsed_url, scope_text
    ):
        return (
            "Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
        )
    if assessment_url_excluded_by_scope(parsed_url, scope_text):
        return (
            "Ошибка безопасности: URL исключён разделом «Исключённые цели» файла SCOPE.md."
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
            has_targets_section=has_active_targets,
        )
        if opt_err is not None:
            return opt_err
        parsed_extras[key] = parsed_opt

    all_parsed = (parsed_url, *parsed_extras.values())
    ip_validator, optin_hosts = build_assessment_ip_validator(scope_text, *all_parsed)
    policy = (ip_validator, optin_hosts, True)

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
    expected_origin = normalized_url_origin(parsed_url)
    parsed_owner = parsed_extras["owner.url"]
    parsed_other = parsed_extras["other_url"]
    parsed_other_acct = parsed_extras["other.url"]
    parsed_setup = parsed_extras["setup_request.url"]
    owner_parsed = parsed_owner or parsed_url
    other_parsed = parsed_other_acct or parsed_other or parsed_url
    setup_parsed = parsed_setup or parsed_url
    owner_host = (owner_parsed.hostname or "").lower().rstrip(".")
    other_host = (other_parsed.hostname or "").lower().rstrip(".")
    setup_host = (setup_parsed.hostname or "").lower().rstrip(".")
    owner_origin = normalized_url_origin(owner_parsed)
    other_origin = normalized_url_origin(other_parsed)
    setup_origin = normalized_url_origin(setup_parsed)

    for raw_http, exp_host, exp_origin in _iter_assessment_raw_requests(
        args,
        default_host=expected_host,
        owner_host=owner_host,
        other_host=other_host,
        setup_host=setup_host,
        default_origin=expected_origin,
        owner_origin=owner_origin,
        other_origin=other_origin,
        setup_origin=setup_origin,
    ):
        err = validate_raw_http_request(
            tool_name,
            raw_http,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=exp_host,
            expected_origin=exp_origin,
        )
        if err is not None:
            return err

    for hdr_obj, hdr_host, hdr_origin in (
        (args.get("custom_headers"), expected_host, expected_origin),
        (owner_dict.get("custom_headers"), owner_host, owner_origin),
        (other_dict.get("custom_headers"), other_host, other_origin),
        (setup_dict.get("custom_headers"), setup_host, setup_origin),
        (setup_dict.get("headers"), setup_host, setup_origin),
    ):
        err = validate_custom_headers(
            tool_name,
            hdr_obj,
            scope_text=scope_text,
            assessment_policy=policy,
            expected_host=hdr_host,
            expected_origin=hdr_origin,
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

    allow_blank = tool_name in ("browser_navigate", "browser_tabs")
    has_active_targets = scope_has_active_targets(scope_text)
    has_active_exclusions = scope_has_active_exclusions(scope_text)
    for key in ("url", "uri", "target", "endpoint"):
        if key not in args:
            continue
        val = args.get(key)
        if tool_name == "browser_tabs" and (
            val is None or (isinstance(val, str) and not val.strip())
        ):
            continue
        if val is None or isinstance(val, str):
            raw_val = val or ""
            err = check_single_url_value(
                tool_name,
                raw_val,
                scope_text=scope_text,
                allow_about_blank=allow_blank,
            )
            if err is not None:
                return err
            if has_active_targets or has_active_exclusions:
                parsed, _parse_err, _detail = split_http_url(
                    raw_val,
                    allow_about_blank=allow_blank,
                    allow_userinfo=False,
                    allow_fragment=False,
                    require_safe_path=False,
                )
                is_blank = _parse_err == "about_blank"
                if (
                    not is_blank
                    and parsed is not None
                    and has_active_targets
                    and not assessment_url_in_scope_targets(parsed, scope_text)
                ):
                    return (
                        "Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."
                    )
                if (
                    not is_blank
                    and parsed is not None
                    and has_active_exclusions
                    and assessment_url_excluded_by_scope(parsed, scope_text)
                ):
                    return (
                        "Ошибка безопасности: URL исключён разделом «Исключённые цели» файла SCOPE.md."
                    )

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
