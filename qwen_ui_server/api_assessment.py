"""Small, scoped API probes inspired by the API security testing chapters."""

from __future__ import annotations

import http.client
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl, urlsplit

from .api_probes import (
    API_CHECK_HANDLERS,
    ApiBudgetExhausted,
    ApiProbeContext,
    CheckOutcome,
    INCONCLUSIVE_STATUSES,
    MARKER_FIELD,
    extract_cookie_jwt,
    json_object,
    nested_get,
    nested_string,
    resolve_mass_assignment_path,
    resolve_ssrf_target,
    rewrite_cookie_header,
    unsigned_jwt,
    unsigned_raw_jwt,
    validate_extra_fields,
)
from .assessment_runner import (
    fetch_http,
    format_fetch_error,
    get_assessment_catalog,  # noqa: F401 - public re-export preserved cleanly without circular import
    open_http_client,
    sleep_bounded,
    validate_delay_ms,
    validate_request_template,
)
from .constants import (
    API_CHECKS,
    API_CHECK_CLASSIFICATION,
    API_CHECK_LABELS,
    API_CHECK_RULES,
    API_MUTATING_CHECKS,
    DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    DEFAULT_REQUEST_DEADLINE_SECONDS,
    MAX_API_REQUESTS,
    MAX_OPENAPI_BYTES,
    MAX_RESPONSE_BYTES,
    MUTATING_METHOD_SET,
)
from .http_client import SSRFBlockedError
from .openapi_assessment import parse_openapi_spec
from .probe_diagnostics import build_diagnostics, is_valid_field_path
from .scope_policy import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    ScopePolicy,
    emit_assessment_progress,
    mutation_allowed,
    parse_scope_policy,
    scoped_ip_policy,
    target_in_scope,
    url_origin,
    validate_target_ip_literal,
    validate_target_url,
)
from .setup_vars import (
    apply_setup_vars,
    execute_setup_request,
    record_setup_secrets,
    scrub_setup_secrets_output,
    validate_setup_request,
)


_opener = open_http_client


def _placeholder_safe(val: str) -> str:
    return re.sub(r"\{\{[A-Za-z_][A-Za-z0-9_]{0,31}\}\}", "x", val)


def _prepare_request_state(
    cur_data: dict,
    cur_parsed,
    checks: list[str],
    policy: ScopePolicy,
    *,
    deferred: bool,
) -> dict:
    """Validate per-run API check inputs and precompute probe targets before network traffic."""
    tmpl_data = dict(cur_data)
    raw_method_val = tmpl_data.get("request_method")
    if (
        not tmpl_data.get("raw_request")
        and not tmpl_data.get("body")
        and isinstance(tmpl_data.get("json_body"), str)
        and tmpl_data["json_body"]
        and isinstance(raw_method_val, str)
        and raw_method_val.strip().upper() in MUTATING_METHOD_SET
        and str(tmpl_data.get("parameter_location") or "").strip().lower() != "query"
    ):
        tmpl_data["body"] = tmpl_data["json_body"]
        if not tmpl_data.get("parameter_location"):
            tmpl_data["parameter_location"] = "json"

    m, loc, t_body, ct, auth, ck, r_headers = validate_request_template(
        tmpl_data, cur_parsed, defer_body_json=deferred
    )
    explicit_get = m == "GET" and bool(
        (isinstance(cur_data.get("raw_request"), str) and cur_data.get("raw_request").strip())
        or (isinstance(cur_data.get("request_method"), str) and cur_data.get("request_method").strip().upper() == "GET")
    )
    gql_get = "graphql_schema" in checks and explicit_get
    ssrf_mut = "ssrf_probe" in checks and (
        loc in ("json", "form")
        or m in MUTATING_METHOD_SET
        or (
            bool(cur_data.get("json_body"))
            and str(cur_data.get("parameter_location") or "").strip().lower() != "query"
        )
    )
    needs_mut = (
        m in MUTATING_METHOD_SET
        or any(item in checks for item in API_MUTATING_CHECKS)
        or ("graphql_schema" in checks and not gql_get)
        or ssrf_mut
    )
    cur_url_str = str(cur_data.get("url") or "")
    if needs_mut and not (deferred and "{{" in cur_url_str) and not mutation_allowed(cur_parsed, policy):
        raise AssessmentInputError(
            "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
        )

    u_jwt = ""
    u_jwt_mixed = ""
    u_jwt_upper = ""
    jwt_carrier = "authorization"
    jwt_cookie_name = ""
    jwt_unauth_cookie = ""
    jwt_cookie_none = ""
    jwt_cookie_mixed = ""
    jwt_cookie_upper = ""
    if "jwt_none" in checks:
        if auth and ck:
            raise AssessmentInputError("Для JWT-пробы уберите Cookie, чтобы исключить авторизацию через сессию.")
        if not auth and ck:
            if not (deferred and "{{" in ck):
                extracted_jwt = extract_cookie_jwt(ck)
                if extracted_jwt is None:
                    raise AssessmentInputError(
                        "Для JWT-пробы нужен подписанный Bearer JWT или JWT в Cookie из трёх частей."
                    )
                jwt_carrier = "cookie"
                jwt_cookie_name, raw_cookie_jwt = extracted_jwt
                tok_none = unsigned_raw_jwt(raw_cookie_jwt, alg_value="none")
                tok_mixed = unsigned_raw_jwt(raw_cookie_jwt, alg_value="None")
                tok_upper = unsigned_raw_jwt(raw_cookie_jwt, alg_value="NONE")
                jwt_unauth_cookie = rewrite_cookie_header(ck, jwt_cookie_name, None)
                jwt_cookie_none = rewrite_cookie_header(ck, jwt_cookie_name, tok_none)
                jwt_cookie_mixed = rewrite_cookie_header(ck, jwt_cookie_name, tok_mixed)
                jwt_cookie_upper = rewrite_cookie_header(ck, jwt_cookie_name, tok_upper)
        elif not (deferred and "{{" in auth):
            u_jwt = unsigned_jwt(auth, alg_value="none")
            u_jwt_mixed = unsigned_jwt(auth, alg_value="None")
            u_jwt_upper = unsigned_jwt(auth, alg_value="NONE")

    raw_field = cur_data.get("field", "")
    if raw_field is None:
        raw_field = ""
    if not isinstance(raw_field, str):
        raise AssessmentInputError("Поле field должно быть строкой.")
    if raw_field and not is_valid_field_path(raw_field, allow_digit_start=False):
        raise AssessmentInputError("Укажите корректный путь к полю JSON длиной до 64 символов.")
    raw_param = cur_data.get("parameter", "")
    if raw_param is None:
        raw_param = ""
    if not isinstance(raw_param, str):
        raise AssessmentInputError("Поле parameter должно быть строкой.")
    if raw_param and not is_valid_field_path(raw_param, allow_digit_start=False):
        raise AssessmentInputError("Укажите корректное имя параметра до 64 символов.")

    explicit_loc = str(cur_data.get("parameter_location") or "").strip().lower()
    nosql_bracket_mode = (
        "nosql_operator" in checks
        and (
            loc == "form"
            or explicit_loc == "query"
            or (loc == "query" and bool(raw_param) and not cur_data.get("json_body"))
        )
    )
    nosql_json_needed = "nosql_operator" in checks and not nosql_bracket_mode
    j_body = None
    if nosql_json_needed or "mass_assignment" in checks or (
        "ssrf_probe" in checks
        and (loc == "json" or (m in MUTATING_METHOD_SET and cur_data.get("json_body") and loc != "query"))
    ):
        raw_jb = cur_data.get("json_body")
        if raw_jb is None or raw_jb == "":
            raw_jb = t_body if loc == "json" else ""
        if not (deferred and isinstance(raw_jb, str) and "{{" in raw_jb):
            j_body = json_object(raw_jb)

    nosql_target = None
    if "nosql_operator" in checks:
        if nosql_bracket_mode:
            candidate = raw_param or raw_field
            if not candidate:
                raise AssessmentInputError("Укажите параметр (parameter или field) для NoSQL-пробы.")
            if loc == "form":
                form_pairs = dict(parse_qsl(t_body, keep_blank_values=True))
                if candidate not in form_pairs:
                    raise AssessmentInputError("Указанный параметр не найден в теле form.")
                nosql_target = ("form", candidate, form_pairs[candidate])
            else:
                query_pairs = dict(parse_qsl(cur_parsed.query, keep_blank_values=True))
                nosql_target = ("query", candidate, query_pairs.get(candidate, ""))
        else:
            if not raw_field:
                raise AssessmentInputError("Укажите путь к строковому полю JSON до 64 символов.")
            if j_body is not None:
                _, _, orig_val = nested_string(j_body, raw_field)
                nosql_target = ("json", raw_field, orig_val)
            else:
                nosql_target = ("json", raw_field, "")

    cleanup_flag = cur_data.get("cleanup", False)
    if not isinstance(cleanup_flag, bool):
        raise AssessmentInputError("Поле cleanup должно быть булевым.")
    allow_existing_flag = cur_data.get("allow_existing_field", False)
    if not isinstance(allow_existing_flag, bool):
        raise AssessmentInputError("Поле allow_existing_field должно быть булевым.")
    has_extra, extra_map = validate_extra_fields(cur_data.get("extra_fields"))

    rb_url = cur_data.get("readback_url", "")
    if rb_url is None:
        rb_url = ""
    if not isinstance(rb_url, str):
        raise AssessmentInputError("readback_url должен быть строкой.")
    rb_parsed = None
    ma_target_path = MARKER_FIELD
    if "mass_assignment" in checks:
        if j_body is not None:
            ma_target_path = resolve_mass_assignment_path(
                j_body, raw_field, allow_existing=allow_existing_flag
            )
            existing_val, exists = nested_get(j_body, ma_target_path)
            if ma_target_path == MARKER_FIELD and MARKER_FIELD in j_body:
                raise AssessmentInputError(f"Тело запроса уже содержит поле {MARKER_FIELD}.")
            if exists and isinstance(existing_val, str) and existing_val.startswith("audit-"):
                raise AssessmentInputError(f"Тело запроса уже содержит маркер в {ma_target_path}.")
        if rb_url:
            check_rb_url = _placeholder_safe(rb_url) if (deferred and "{{" in rb_url) else rb_url
            rb_parsed = validate_target_url(check_rb_url)
            if not target_in_scope(rb_parsed, policy) or url_origin(rb_parsed) != url_origin(cur_parsed):
                raise AssessmentInputError("URL чтения должен быть в scope и на том же origin.")
            validate_target_ip_literal(rb_parsed, policy)

    ssrf_target = None
    if "ssrf_probe" in checks and not (deferred and j_body is None and loc == "json"):
        ssrf_target = resolve_ssrf_target(cur_data, cur_parsed, loc, m, j_body, t_body)
        if (
            ssrf_target[0] in ("json", "form")
            and not (deferred and "{{" in cur_url_str)
            and not mutation_allowed(cur_parsed, policy)
        ):
            raise AssessmentInputError(
                "URL цели вне разрешённого scope (раздел «Разрешённые цели» SCOPE.md или некорректный путь)."
            )

    parsed_spec_obj = None
    spec_url_str = ""
    spec_url_parsed = None
    if "openapi_inventory" in checks:
        raw_spec_text = cur_data.get("openapi_spec")
        raw_spec_url = cur_data.get("openapi_url")
        if raw_spec_text is not None and raw_spec_text != "":
            parsed_spec_obj = parse_openapi_spec(raw_spec_text, base_url=cur_url_str)
        elif raw_spec_url is not None and raw_spec_url != "":
            if not isinstance(raw_spec_url, str):
                raise AssessmentInputError("openapi_url должен быть строкой.")
            check_spec_url = (
                _placeholder_safe(raw_spec_url)
                if (deferred and "{{" in raw_spec_url)
                else raw_spec_url
            )
            spec_url_parsed = validate_target_url(check_spec_url)
            if not target_in_scope(spec_url_parsed, policy) or url_origin(spec_url_parsed) != url_origin(cur_parsed):
                raise AssessmentInputError("openapi_url должен быть в scope и на том же origin.")
            validate_target_ip_literal(spec_url_parsed, policy)
            spec_url_str = raw_spec_url

    return {
        "url": cur_url_str,
        "parsed": cur_parsed,
        "method": m,
        "location": loc,
        "template_body": t_body,
        "content_type": ct,
        "authorization": auth,
        "cookie": ck,
        "replay_headers": r_headers,
        "graphql_is_get": gql_get,
        "unsigned_jwt": u_jwt,
        "unsigned_jwt_mixed": u_jwt_mixed,
        "unsigned_jwt_upper": u_jwt_upper,
        "jwt_carrier": jwt_carrier,
        "jwt_cookie_name": jwt_cookie_name,
        "jwt_unauth_cookie": jwt_unauth_cookie,
        "jwt_cookie_none": jwt_cookie_none,
        "jwt_cookie_mixed": jwt_cookie_mixed,
        "jwt_cookie_upper": jwt_cookie_upper,
        "field": raw_field,
        "nosql_target": nosql_target,
        "json_body": j_body,
        "readback_url": rb_url,
        "readback": rb_parsed,
        "ma_target_path": ma_target_path,
        "has_extra": has_extra,
        "extra_fields": extra_map,
        "cleanup": cleanup_flag,
        "ssrf_target": ssrf_target,
        "parsed_spec": parsed_spec_obj,
        "openapi_url": spec_url_str,
        "openapi_parsed": spec_url_parsed,
    }


def _api_check_default_method(chk: str, state: dict) -> str:
    method = state["method"]
    if chk == "graphql_schema":
        return "GET" if state["graphql_is_get"] else "POST"
    if chk == "nosql_operator":
        nt = state.get("nosql_target")
        if nt and nt[0] == "query" and method not in MUTATING_METHOD_SET:
            return method
        return method if method in ("POST", "PUT", "PATCH") else "POST"
    if chk == "mass_assignment":
        return method if method in ("POST", "PUT", "PATCH") else "POST"
    if chk == "ssrf_probe":
        ssrf_t = state.get("ssrf_target")
        if ssrf_t and ssrf_t[0] in ("json", "form"):
            return method if method in MUTATING_METHOD_SET else "POST"
        return method if method in MUTATING_METHOD_SET else "GET"
    return method


def _build_check_diagnostics(
    chk: str,
    outcome: CheckOutcome,
    *,
    fallback_path: str,
    duration_ms: int,
    added_findings: list[dict],
) -> dict:
    if added_findings:
        first_f = added_findings[0]
        owasp_api = first_f.get("owasp_api", "")
        cwe = first_f.get("cwe", "")
    else:
        owasp_api, cwe = API_CHECK_CLASSIFICATION.get(chk, ("API8:2023", "CWE-200"))

    resp = outcome.last_resp
    if resp is not None:
        diag_method = outcome.last_method or outcome.primary_method
        diag_path = urlsplit(outcome.last_url).path or "/"
    else:
        diag_method = outcome.primary_method
        diag_path = fallback_path or "/"

    return build_diagnostics(
        method=diag_method,
        path=diag_path,
        status=resp[0] if resp else None,
        headers=resp[1] if resp else None,
        body=resp[2] if resp else None,
        duration_ms=duration_ms,
        owasp_api=owasp_api,
        cwe=cwe,
        baseline_resp=outcome.bvp_baseline,
        probe_resp=outcome.bvp_probe,
    )


def run_api_assessment(
    data: dict,
    scope_text: str,
    *,
    cancel_event: threading.Event | None = None,
    deadline_seconds: float = DEFAULT_ASSESSMENT_DEADLINE_SECONDS,
    request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
) -> dict:
    """Run bounded checks against explicit API endpoints."""
    policy = parse_scope_policy(scope_text)
    url = data.get("url")
    parsed = validate_target_url(url)
    if not target_in_scope(parsed, policy):
        raise AssessmentInputError("URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    checks = data.get("checks")
    if (
        not isinstance(checks, list)
        or not checks
        or len(checks) > len(API_CHECKS)
        or any(not isinstance(item, str) or item not in API_CHECKS for item in checks)
        or len(set(checks)) != len(checks)
    ):
        raise AssessmentInputError("Выберите поддерживаемые API-проверки без повторов.")
    delay = validate_delay_ms(data)
    setup_spec = validate_setup_request(
        data, parsed, policy, request_template_fn=validate_request_template
    )
    defer_subst = setup_spec is not None

    state = _prepare_request_state(data, parsed, checks, policy, deferred=defer_subst)
    validate_target_ip_literal(parsed, policy)

    scope_targets_list = [parsed]
    for extra_t in (
        state["readback"],
        state["openapi_parsed"],
        setup_spec["parsed"] if setup_spec is not None else None,
    ):
        if extra_t is not None and extra_t not in scope_targets_list:
            scope_targets_list.append(extra_t)

    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    results: list[dict] = []
    findings: list[dict] = []
    executed_primary_methods: list[str] = []
    count = 0
    max_requests = int(MAX_API_REQUESTS)
    probe_id = secrets.token_hex(8)
    aborted_detail = ""
    budget_detail = ""
    setup_secrets: tuple[str, ...] = ()
    effective_input = data
    spec_summary = state["parsed_spec"]["spec_summary"] if state["parsed_spec"] else None

    with scoped_ip_policy(policy, *scope_targets_list) as scope_ip_validator, _opener() as client:
        if setup_spec is not None:
            count += 1
            try:
                text_vars, raw_vars = execute_setup_request(
                    client,
                    setup_spec,
                    fetch_fn=fetch_http,
                    request_deadline=request_deadline_seconds,
                    overall_deadline=overall_deadline,
                    cancel_event=cancel_event,
                )
                setup_secrets = record_setup_secrets(data, setup_spec["extract"], text_vars)
                effective_input = apply_setup_vars(
                    data, text_vars, raw_vars, extract_map=setup_spec["extract"]
                )
                eff_parsed = validate_target_url(effective_input.get("url"))
                if not target_in_scope(eff_parsed, policy):
                    raise AssessmentInputError("Подставленный URL отсутствует в разделе «Разрешённые цели» SCOPE.md.")
                validate_target_ip_literal(eff_parsed, policy)
                state = _prepare_request_state(effective_input, eff_parsed, checks, policy, deferred=False)
                post_targets = [
                    t
                    for t in (
                        eff_parsed,
                        state["readback"],
                        state["openapi_parsed"],
                        setup_spec["parsed"],
                    )
                    if t is not None
                ]
                scope_ip_validator.update(*post_targets)
                if state["parsed_spec"] is not None:
                    spec_summary = state["parsed_spec"]["spec_summary"]
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = format_fetch_error(exc)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                aborted_detail = str(exc)[:240] if isinstance(exc, AssessmentInputError) else format_fetch_error(exc)

        headers = dict(state["replay_headers"])
        if state["authorization"]:
            headers["Authorization"] = state["authorization"]
        if state["cookie"]:
            headers["Cookie"] = state["cookie"]

        def fetch(
            target,
            req_method="GET",
            body=None,
            override_headers=None,
            req_content_type=None,
            *,
            no_delay: bool = False,
            read_body: bool = True,
            max_bytes: int = MAX_RESPONSE_BYTES,
        ):
            nonlocal count
            if count >= max_requests:
                raise ApiBudgetExhausted(
                    f"Достигнут лимит {max_requests} запросов за один запуск API-проверки."
                )
            if count and not no_delay:
                sleep_bounded(
                    delay,
                    cancel_event=cancel_event,
                    overall_deadline=overall_deadline,
                )
            elif cancel_event is not None and cancel_event.is_set():
                raise AssessmentCancelled("Проверка отменена")
            elif time.monotonic() > overall_deadline:
                raise AssessmentTimedOut("Превышен общий лимит времени проверки")
            count += 1
            request_headers = dict(headers) if override_headers is None else dict(override_headers)
            if body is not None:
                request_headers["Content-Type"] = req_content_type or "application/json"
            return fetch_http(
                client,
                target,
                req_method,
                request_headers,
                read_body=read_body,
                body=body,
                request_deadline=request_deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
                max_bytes=max_bytes,
            )

        target_url = state["url"]
        fallback_path = state["parsed"].path or "/"
        probe_ctx = ApiProbeContext(
            data=data,
            policy=policy,
            state=state,
            probe_id=probe_id,
            max_requests=max_requests,
            fetch=fetch,
            remaining_budget=lambda: max(0, max_requests - count),
            findings=findings,
        )

        total_checks = len(checks)
        for check_idx, check in enumerate(checks, 1):
            default_method = _api_check_default_method(check, state)
            outcome = CheckOutcome(
                primary_method=default_method,
                last_url=target_url,
                last_method=default_method,
            )
            if aborted_detail:
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_check_diagnostics(
                        check, outcome, fallback_path=fallback_path, duration_ms=0, added_findings=[]
                    ),
                })
                if total_checks > 1:
                    emit_assessment_progress(
                        completed=check_idx,
                        total=total_checks,
                        check=check,
                        check_status="error",
                        findings_count=len(findings),
                        requests=count,
                    )
                continue
            if budget_detail:
                results.append({
                    "scenario": check,
                    "status": "inconclusive",
                    "detail": budget_detail,
                    "diagnostics": _build_check_diagnostics(
                        check, outcome, fallback_path=fallback_path, duration_ms=0, added_findings=[]
                    ),
                })
                if total_checks > 1:
                    emit_assessment_progress(
                        completed=check_idx,
                        total=total_checks,
                        check=check,
                        check_status="inconclusive",
                        findings_count=len(findings),
                        requests=count,
                    )
                continue
            if cancel_event is not None and cancel_event.is_set():
                aborted_detail = "Проверка отменена"
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_check_diagnostics(
                        check, outcome, fallback_path=fallback_path, duration_ms=0, added_findings=[]
                    ),
                })
                if total_checks > 1:
                    emit_assessment_progress(
                        completed=check_idx,
                        total=total_checks,
                        check=check,
                        check_status="error",
                        findings_count=len(findings),
                        requests=count,
                    )
                continue
            if time.monotonic() > overall_deadline:
                aborted_detail = "Превышен общий лимит времени проверки"
                results.append({
                    "scenario": check,
                    "status": "error",
                    "detail": aborted_detail,
                    "diagnostics": _build_check_diagnostics(
                        check, outcome, fallback_path=fallback_path, duration_ms=0, added_findings=[]
                    ),
                })
                if total_checks > 1:
                    emit_assessment_progress(
                        completed=check_idx,
                        total=total_checks,
                        check=check,
                        check_status="error",
                        findings_count=len(findings),
                        requests=count,
                    )
                continue

            before = len(findings)
            check_started = time.monotonic()
            try:
                API_CHECK_HANDLERS[check](probe_ctx, outcome)
                if outcome.spec_summary is not None:
                    spec_summary = outcome.spec_summary
                status_label = (
                    "error"
                    if outcome.http_error
                    else "finding"
                    if len(findings) > before
                    else "inconclusive"
                    if outcome.inconclusive
                    else "clear"
                )
                detail_text = outcome.detail
            except ApiBudgetExhausted as exc:
                budget_detail = str(exc)
                has_new_finding = len(findings) > before
                status_label = "finding" if has_new_finding else "inconclusive"
                detail_text = (
                    f"{outcome.detail}; {budget_detail}"
                    if (has_new_finding and outcome.detail)
                    else budget_detail
                )
            except (AssessmentCancelled, AssessmentTimedOut, SSRFBlockedError) as exc:
                aborted_detail = format_fetch_error(exc)
                status_label = "error"
                detail_text = aborted_detail
            except (OSError, ValueError, http.client.HTTPException) as exc:
                status_label = "error"
                detail_text = format_fetch_error(exc)

            if outcome.primary_method and outcome.primary_method not in executed_primary_methods:
                executed_primary_methods.append(outcome.primary_method)
            results.append({
                "scenario": check,
                "status": status_label,
                "detail": detail_text,
                "diagnostics": _build_check_diagnostics(
                    check,
                    outcome,
                    fallback_path=fallback_path,
                    duration_ms=int(round((time.monotonic() - check_started) * 1000)),
                    added_findings=findings[before:],
                ),
            })
            if total_checks > 1:
                emit_assessment_progress(
                    completed=check_idx,
                    total=total_checks,
                    check=check,
                    check_status=status_label,
                    findings_count=len(findings),
                    requests=count,
                )

    if len(executed_primary_methods) == 1:
        top_method = executed_primary_methods[0]
    elif state["method"] in executed_primary_methods:
        top_method = state["method"]
    elif executed_primary_methods:
        top_method = executed_primary_methods[0]
    else:
        top_method = state["method"]

    output = {
        "results": results,
        "findings": findings,
        "requests": count,
        "method": top_method,
    }
    if spec_summary is not None:
        output["spec_summary"] = spec_summary
    return scrub_setup_secrets_output(output, setup_secrets)
