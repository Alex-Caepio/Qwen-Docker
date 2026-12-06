"""Facade re-exporting tool validation, scope policy, SSRF/HTTP guards, redaction, and approval."""

from __future__ import annotations

import socket

from qwen_client.approval import (
    MAX_ASSESSMENT_RUNS_PER_TURN,
    _show_output,
    handle_tool_call as _handle_tool_call,
    invoke_call_fn as _invoke_call_fn,
    invoke_wait_for_approval as _invoke_wait_for_approval,
    validate_tool_args as _validate_tool_args,
)
from qwen_client.raw_http_guard import (
    is_mutating_assessment as _is_mutating_assessment,
    validate_assessment_target_urls as _validate_assessment_target_urls,
    validate_custom_headers as _validate_custom_headers,
    validate_host_header_field as _validate_host_header_field,
    validate_raw_http_request as _validate_raw_http_request,
    validate_single_authority_token as _validate_single_authority_token,
    validate_tool_target_url as _validate_tool_target_url,
)
from qwen_client.redaction import (
    _build_redaction_secrets,
    _read_caido_access_token,
    _read_caido_tokens,
    _redact_arg_value,
    _tool_start_args,
    collect_auth_value_secrets as _collect_auth_value_secrets,
    collect_cookie_value_secrets as _collect_cookie_value_secrets,
    collect_custom_header_secrets as _collect_custom_header_secrets,
    collect_raw_request_secrets as _collect_raw_request_secrets,
    collect_url_secrets as _collect_url_password_secrets,
    extract_assessment_secrets as _extract_assessment_secrets,
)
from qwen_client.rpc_protocol import _rpc_emit
from qwen_client.scope_policy import (
    assessment_url_in_scope_targets as _assessment_url_in_scope_targets,
    extract_allowed_scope_text as _extract_allowed_scope_text,
    get_read_scope_fn as _get_read_scope_fn,
    scope_allows_host as _scope_allows_host,
    scope_has_targets_section as _scope_has_targets_section,
)
from qwen_client.ssrf_guard import (
    build_assessment_ip_validator as _build_assessment_ip_validator,
    canonical_host_candidates as _canonical_host_candidates,
    check_assessment_host as _check_assessment_host,
    check_metadata_host as _check_metadata_host,
    check_single_url_value as _check_single_url_value,
    hosts_match as _hosts_match,
    parse_valid_http_url as _parse_valid_http_url,
    resolve_host_ips as _resolve_host_ips,
    split_http_url as _split_http_url,
    strip_host_port as _strip_host_port,
)

__all__ = [
    "MAX_ASSESSMENT_RUNS_PER_TURN",
    "_assessment_url_in_scope_targets",
    "_build_assessment_ip_validator",
    "_build_redaction_secrets",
    "_canonical_host_candidates",
    "_check_assessment_host",
    "_check_metadata_host",
    "_check_single_url_value",
    "_collect_auth_value_secrets",
    "_collect_cookie_value_secrets",
    "_collect_custom_header_secrets",
    "_collect_raw_request_secrets",
    "_collect_url_password_secrets",
    "_extract_allowed_scope_text",
    "_extract_assessment_secrets",
    "_get_read_scope_fn",
    "_handle_tool_call",
    "_hosts_match",
    "_invoke_call_fn",
    "_invoke_wait_for_approval",
    "_is_mutating_assessment",
    "_parse_valid_http_url",
    "_read_caido_access_token",
    "_read_caido_tokens",
    "_redact_arg_value",
    "_resolve_host_ips",
    "_rpc_emit",
    "_scope_allows_host",
    "_scope_has_targets_section",
    "_show_output",
    "_split_http_url",
    "_strip_host_port",
    "_tool_start_args",
    "_validate_assessment_target_urls",
    "_validate_custom_headers",
    "_validate_host_header_field",
    "_validate_raw_http_request",
    "_validate_single_authority_token",
    "_validate_tool_args",
    "_validate_tool_target_url",
    "socket",
]
