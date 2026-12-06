"""SCOPE.md authorization policy, URL safety validation, and SSRF IP policy."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
import ipaddress
from urllib.parse import SplitResult

from qwen_common import (
    normalized_url_origin,
    parse_scope_private_ip_opt_ins,
    parse_scope_target_entries,
    query_matches_scope,
    safe_url_path,
    split_http_url,
    url_in_scope_targets,
)

from .constants import MAX_URL_LENGTH
from .http_client import (
    SSRFBlockedError,
    classify_ip_address,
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

# Public aliases to shared qwen_common primitives preserved for callers/tests.
url_origin = normalized_url_origin
is_safe_path = safe_url_path

_TARGET_HEADERS = ("## разрешённые цели", "## allowed targets")
_MUTATION_HEADERS = ("## разрешённые изменения", "## allowed mutations")
_PRIVATE_IP_HEADERS = ("## разрешённые локальные адреса", "## allow private ips")


@dataclass(frozen=True)
class ScopePolicy:
    """Parsed SCOPE.md rules reused across checks within a single assessment run."""

    allowed_targets: tuple[SplitResult, ...]
    allowed_mutations: tuple[SplitResult, ...]
    private_optin_hosts: frozenset[str]
    private_optin_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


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
    """Parse SCOPE.md target grants, mutation grants, and private-IP opt-ins via qwen_common."""
    raw_text = str(scope_text or "")
    targets = _filter_strict_scope_entries(
        parse_scope_target_entries(raw_text, section_headers=_TARGET_HEADERS)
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
    )


def _ensure_policy(scope: ScopePolicy | str) -> ScopePolicy:
    return scope if isinstance(scope, ScopePolicy) else parse_scope_policy(scope)


def target_in_scope(target: SplitResult, scope: ScopePolicy | str) -> bool:
    """Return True if parsed target matches an explicit entry under Allowed Targets."""
    policy = _ensure_policy(scope)
    return url_in_scope_targets(target, policy.allowed_targets, check_query=True)


def mutation_allowed(parsed: SplitResult, scope: ScopePolicy | str) -> bool:
    """Return True if state-changing probe path has an exact match under Allowed Mutations."""
    target_path = parsed.path or "/"
    if not safe_url_path(target_path):
        return False
    policy = _ensure_policy(scope)
    parsed_orig = normalized_url_origin(parsed)
    for entry in policy.allowed_mutations:
        entry_path = entry.path or "/"
        if (
            normalized_url_origin(entry) == parsed_orig
            and entry_path == target_path
            and query_matches_scope(parsed.query, entry.query)
        ):
            return True
    return False


def parse_private_ip_opt_ins(
    scope: ScopePolicy | str,
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Return explicit hostnames and CIDR networks opted-in for loopback/private targets."""
    policy = _ensure_policy(scope)
    return set(policy.private_optin_hosts), list(policy.private_optin_nets)


def build_scope_ip_validator(scope: ScopePolicy | str, *targets):
    """Build a host/IP validator honoring SCOPE.md explicit target literals and opt-ins."""
    policy = _ensure_policy(scope)
    optin_hosts = policy.private_optin_hosts
    optin_nets = policy.private_optin_nets
    explicit_localhost = False
    explicit_target_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for target in targets:
        if target is None:
            continue
        host = (target.hostname or "").lower().rstrip(".")
        if not host:
            continue
        if host == "localhost":
            explicit_localhost = True
            continue
        lit = parse_ip_literal(host)
        if lit is not None and lit[1]:
            ip_obj = unwrap_ip_address(lit[0])
            cat, _ = classify_ip_address(str(ip_obj))
            if cat in ("loopback", "private"):
                explicit_target_ips.add(ip_obj)

    def _validate(host: str, ip_str: str) -> None:
        category, ip_obj = classify_ip_address(ip_str)
        if category == "public":
            return
        if category in ("link_local", "multicast", "unspecified", "reserved"):
            raise SSRFBlockedError(
                f"Запрос к запрещённому адресу ({category}) заблокирован политикой SSRF."
            )
        norm_host = str(host or "").strip().lower().rstrip(".")
        if category == "loopback" and norm_host == "localhost" and explicit_localhost:
            return
        lit = parse_ip_literal(norm_host)
        if (
            lit is not None
            and lit[1]
            and unwrap_ip_address(lit[0]) == ip_obj
            and ip_obj in explicit_target_ips
        ):
            return
        if norm_host in optin_hosts or any(ip_obj in net for net in optin_nets):
            return
        raise SSRFBlockedError(
            f"Запрос к локальному/приватному адресу ({category}) для {norm_host} не разрешён в SCOPE.md."
        )

    return _validate


def validate_target_ip_literal(parsed: SplitResult, scope: ScopePolicy | str, validator=None) -> None:
    """Reject disallowed IP literals (including obfuscated forms) before any network call."""
    host = (parsed.hostname or "").lower().rstrip(".")
    lit = parse_ip_literal(host)
    if lit is None:
        return
    ip_obj = unwrap_ip_address(lit[0])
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
