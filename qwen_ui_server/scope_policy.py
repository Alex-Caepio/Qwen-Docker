"""SCOPE.md authorization policy, URL safety validation, and SSRF IP policy."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
import ipaddress
from urllib.parse import SplitResult

from qwen_common import (  # noqa: F401 - re-exported for callers/tests
    is_metadata_host_or_ip,
    normalized_url_origin,
    parse_scope_excluded_entries,
    parse_scope_private_ip_opt_ins,
    parse_scope_target_entries,
    query_matches_scope,
    safe_url_path,
    scope_excluded_section_is_active,
    split_http_url,
    url_in_scope_targets,
)

from .constants import MAX_URL_LENGTH
from .http_client import (
    SSRFBlockedError,
    classify_ip_address,
    default_ip_validator,
    get_blocked_loopback_ports,
    is_loopback_host,
    parse_ip_literal,
    unwrap_ip_address,
    validate_header_value,
)


class AssessmentInputError(ValueError):
    """Raised when assessment input or SCOPE.md policy rejects a request before execution."""


class ResponseTooLarge(ValueError):
    """Raised when an HTTP response exceeds the bounded read limit."""


class AssessmentCancelled(RuntimeError):
    """Raised when an assessment run is explicitly cancelled."""


class AssessmentTimedOut(TimeoutError):
    """Raised when a per-request or overall assessment deadline expires."""


CURRENT_IP_VALIDATOR: contextvars.ContextVar = contextvars.ContextVar(
    "qwen_assessment_ip_validator", default=None
)
CURRENT_PROGRESS_CALLBACK: contextvars.ContextVar = contextvars.ContextVar(
    "qwen_assessment_progress_callback", default=None
)

# Public aliases to shared qwen_common primitives preserved for callers/tests.
url_origin = normalized_url_origin
is_safe_path = safe_url_path

_TARGET_HEADERS = ("## разрешённые цели", "## allowed targets")
_EXCLUDE_HEADERS = ("## исключённые цели", "## out of scope")
_MUTATION_HEADERS = ("## разрешённые изменения", "## allowed mutations")
_PRIVATE_IP_HEADERS = ("## разрешённые локальные адреса", "## allow private ips")


@dataclass(frozen=True)
class ScopePolicy:
    """Parsed SCOPE.md rules reused across checks within a single assessment run.

    Note: allowed_mutations and private_optin_* are retained for parser/test compatibility;
    effective target authorization is governed solely by allowed_targets, excluded_targets,
    and default SSRF policy.
    """

    allowed_targets: tuple[SplitResult, ...]
    allowed_mutations: tuple[SplitResult, ...]
    private_optin_hosts: frozenset[str]
    private_optin_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    excluded_targets: tuple[SplitResult, ...] = ()
    excluded_targets_invalid: bool = False


def validate_target_url(raw: str) -> SplitResult:
    """Validate and split an explicit HTTP(S) target URL without credentials or fragments."""
    if not isinstance(raw, str) or not raw or len(raw) > MAX_URL_LENGTH or raw != raw.strip():
        raise AssessmentInputError("Укажите HTTP(S) URL длиной до 2048 символов.")
    parsed, err_code, _ = split_http_url(
        raw,
        allow_about_blank=False,
        allow_userinfo=False,
        allow_fragment=False,
        require_safe_path=False,
        max_length=MAX_URL_LENGTH,
    )
    if err_code in ("empty", "too_long"):
        raise AssessmentInputError("Укажите HTTP(S) URL длиной до 2048 символов.")
    if err_code == "parse_error":
        raise AssessmentInputError("Некорректный URL цели.")
    if err_code is not None or parsed is None:
        raise AssessmentInputError("Допустим только HTTP(S) URL без учётных данных и фрагмента.")
    return parsed


def validate_private_header(value, name: str) -> str:
    """Validate header text using strict CRLF/length checks mapped to AssessmentInputError."""
    try:
        return validate_header_value(value, name)
    except ValueError as exc:
        raise AssessmentInputError(str(exc)) from exc


def _filter_strict_scope_entries(entries: list[SplitResult]) -> tuple[SplitResult, ...]:
    kept: list[SplitResult] = []
    for entry in entries:
        raw_url = entry.geturl()
        if (
            len(raw_url) > MAX_URL_LENGTH
            or entry.username is not None
            or entry.password is not None
            or entry.fragment
            or any(ord(ch) < 33 for ch in raw_url)
        ):
            continue
        kept.append(entry)
    return tuple(kept)


def parse_scope_policy(scope_text: str) -> ScopePolicy:
    """Parse SCOPE.md target grants, exclusions, mutation grants, and private-IP opt-ins via qwen_common."""
    raw_text = str(scope_text or "")
    targets = _filter_strict_scope_entries(
        parse_scope_target_entries(raw_text, section_headers=_TARGET_HEADERS)
    )
    excl_active = scope_excluded_section_is_active(
        raw_text, section_headers=_EXCLUDE_HEADERS
    )
    exclusions = _filter_strict_scope_entries(
        parse_scope_excluded_entries(raw_text, section_headers=_EXCLUDE_HEADERS)
    )
    mutations = _filter_strict_scope_entries(
        parse_scope_target_entries(raw_text, section_headers=_MUTATION_HEADERS)
    )
    optin_hosts, optin_nets = parse_scope_private_ip_opt_ins(
        raw_text, section_headers=_PRIVATE_IP_HEADERS
    )
    return ScopePolicy(
        allowed_targets=targets,
        allowed_mutations=mutations,
        private_optin_hosts=frozenset(optin_hosts),
        private_optin_nets=tuple(optin_nets),
        excluded_targets=exclusions,
        excluded_targets_invalid=bool(excl_active and not exclusions),
    )


def _ensure_policy(scope: ScopePolicy | str) -> ScopePolicy:
    return scope if isinstance(scope, ScopePolicy) else parse_scope_policy(scope)


def target_in_scope(target: SplitResult, scope: ScopePolicy | str) -> bool:
    """Return True if path is safe, not excluded by Out-of-Scope rules, and allowed by target allowlist (or empty)."""
    target_path = target.path or "/"
    if not safe_url_path(target_path):
        return False
    policy = _ensure_policy(scope)
    if policy.excluded_targets_invalid:
        return False
    if policy.excluded_targets and url_in_scope_targets(
        target, policy.excluded_targets, check_query=True
    ):
        return False
    if not policy.allowed_targets:
        return True
    return url_in_scope_targets(target, policy.allowed_targets, check_query=True)


def mutation_allowed(parsed: SplitResult, scope: ScopePolicy | str) -> bool:
    """Return True if state-changing request path is safe and within optional target scope."""
    return target_in_scope(parsed, scope)


def parse_private_ip_opt_ins(
    scope: ScopePolicy | str,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Return explicit hostnames and CIDR networks opted-in for loopback/private targets."""
    policy = _ensure_policy(scope)
    return set(policy.private_optin_hosts), list(policy.private_optin_nets)


def build_scope_ip_validator(scope: ScopePolicy | str, *targets):
    """Return SSRF IP validator allowing public/loopback/private IPs and blocking metadata/reserved."""
    _ = scope, targets
    return default_ip_validator


def validate_target_ip_literal(parsed: SplitResult, scope: ScopePolicy | str, validator=None) -> None:
    """Reject metadata hosts, UI self-port loopback targets, disallowed IPs, and obfuscated forms."""
    host = (parsed.hostname or "").lower().rstrip(".")
    stripped = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if is_metadata_host_or_ip(stripped):
        raise AssessmentInputError(
            "Запрос к метаданным облака или запрещённому адресу заблокирован политикой SSRF."
        )
    blocked_ports = get_blocked_loopback_ports()
    try:
        target_port = parsed.port
    except ValueError as exc:
        raise AssessmentInputError("Некорректный порт в URL цели.") from exc
    if target_port is None:
        target_port = 443 if (parsed.scheme or "").lower() == "https" else 80
    if is_loopback_host(stripped) and target_port in blocked_ports:
        raise AssessmentInputError(
            f"Запрос к локальному порту UI ({target_port}) заблокирован политикой безопасности."
        )
    lit = parse_ip_literal(host)
    if lit is None:
        return
    if not lit[1]:
        raise AssessmentInputError("Обфусцированный IP-адрес цели запрещён политикой SSRF.")
    ip_obj = unwrap_ip_address(lit[0])
    try:
        lit_category, _ = classify_ip_address(str(ip_obj))
    except SSRFBlockedError as exc:
        raise AssessmentInputError(str(exc)) from exc
    if lit_category == "loopback" and target_port in blocked_ports:
        raise AssessmentInputError(
            f"Запрос к локальному порту UI ({target_port}) заблокирован политикой безопасности."
        )
    check = validator or build_scope_ip_validator(scope, parsed)
    try:
        check(host, str(ip_obj))
    except SSRFBlockedError as exc:
        raise AssessmentInputError(str(exc)) from exc


@contextmanager
def scoped_ip_policy(scope: ScopePolicy | str, *targets):
    """Bind a mutable per-run IP validator into contextvars with update() support."""
    policy = _ensure_policy(scope)
    active = [build_scope_ip_validator(policy, *targets)]

    def _validator(host: str, ip_str: str) -> None:
        return active[0](host, ip_str)

    def _update(*new_targets) -> None:
        active[0] = build_scope_ip_validator(policy, *new_targets)

    _validator.update = _update  # type: ignore[attr-defined]
    token = CURRENT_IP_VALIDATOR.set(_validator)
    try:
        yield _validator
    finally:
        CURRENT_IP_VALIDATOR.reset(token)


def get_current_ip_validator():
    """Return the active SSRF IP validator from the current context, or None."""
    return CURRENT_IP_VALIDATOR.get()


@contextmanager
def scoped_progress_callback(callback):
    """Bind an optional per-run assessment progress callback into contextvars."""
    token = CURRENT_PROGRESS_CALLBACK.set(callback)
    try:
        yield callback
    finally:
        CURRENT_PROGRESS_CALLBACK.reset(token)


def emit_assessment_progress(**event_fields) -> None:
    """Invoke the active assessment progress callback if one is bound."""
    callback = CURRENT_PROGRESS_CALLBACK.get()
    if callable(callback):
        callback(**event_fields)
