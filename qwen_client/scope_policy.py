"""Client-side SCOPE.md reading and target/host section helpers."""

from __future__ import annotations

import sys
import urllib.parse

from qwen_common import (
    connect_excluded_by_scope,
    extract_allowed_scope_text,
    parse_scope_excluded_entries,
    parse_scope_target_entries,
    scope_allows_host,
    scope_excluded_section_is_active,
    scope_has_section,
    scope_target_section_is_active,
    url_excluded_by_scope,
    url_in_scope_targets,
)
from qwen_client.config import (
    _read_policy_scope as _default_read_policy_scope,
    _read_scope as _default_read_scope,
    get_client_override,
)

_ORIG_READ_SCOPE = _default_read_scope
_ORIG_READ_POLICY_SCOPE = _default_read_policy_scope
_TARGET_SECTIONS = ("## разрешённые цели", "## allowed targets")
_EXCLUDE_SECTIONS = ("## исключённые цели", "## out of scope")


def get_read_scope_fn():
    """Return effective scope reader, honoring client._read_scope, rpc._read_scope, or config._read_scope."""
    client_fn = get_client_override("_read_scope", None, _ORIG_READ_SCOPE)
    if callable(client_fn):
        return client_fn
    rpc_mod = sys.modules.get("qwen_client.rpc")
    if rpc_mod is not None:
        rpc_fn = getattr(rpc_mod, "_read_scope", _ORIG_READ_SCOPE)
        if callable(rpc_fn) and rpc_fn is not _ORIG_READ_SCOPE:
            return rpc_fn
    cfg_mod = sys.modules.get("qwen_client.config")
    if cfg_mod is not None:
        cfg_fn = getattr(cfg_mod, "_read_scope", _ORIG_READ_SCOPE)
        if callable(cfg_fn) and cfg_fn is not _ORIG_READ_SCOPE:
            return cfg_fn
    return _ORIG_READ_SCOPE


def get_policy_scope_fn():
    """Return policy scope reader (higher byte cap, fail-closed on truncation), honoring _read_scope test overrides."""
    read_fn = get_read_scope_fn()
    if read_fn is not _ORIG_READ_SCOPE:
        return read_fn
    client_fn = get_client_override("_read_policy_scope", None, _ORIG_READ_POLICY_SCOPE)
    if callable(client_fn):
        return client_fn
    cfg_mod = sys.modules.get("qwen_client.config")
    if cfg_mod is not None:
        cfg_fn = getattr(cfg_mod, "_read_policy_scope", _ORIG_READ_POLICY_SCOPE)
        if callable(cfg_fn) and cfg_fn is not _ORIG_READ_POLICY_SCOPE:
            return cfg_fn
    return _ORIG_READ_POLICY_SCOPE


def scope_has_targets_section(scope_text: str) -> bool:
    """Return True if SCOPE.md contains an allowed-targets heading."""
    return scope_has_section(scope_text, _TARGET_SECTIONS)


def scope_has_active_targets(scope_text: str) -> bool:
    """Return True when SCOPE.md defines an allowed-targets section that is not empty/comment-only (fail closed on unparseable non-comment entries)."""
    return scope_target_section_is_active(scope_text, section_headers=_TARGET_SECTIONS)


def scope_has_active_exclusions(scope_text: str) -> bool:
    """Return True when SCOPE.md defines an Out-of-Scope section that is not empty/comment-only (fail closed)."""
    return scope_excluded_section_is_active(scope_text, section_headers=_EXCLUDE_SECTIONS)


def assessment_url_in_scope_targets(
    parsed: urllib.parse.SplitResult, scope_text: str
) -> bool:
    """Validate URL against strict `- ` bullets in ## Разрешённые цели / ## Allowed targets."""
    entries = parse_scope_target_entries(scope_text, section_headers=_TARGET_SECTIONS)
    return url_in_scope_targets(parsed, entries, check_query=True)


def assessment_url_excluded_by_scope(
    parsed: urllib.parse.SplitResult, scope_text: str
) -> bool:
    """Return True if URL is blocked by ## Исключённые цели / ## Out of Scope (failing closed if malformed)."""
    if not scope_has_active_exclusions(scope_text):
        return False
    excluded = parse_scope_excluded_entries(scope_text, section_headers=_EXCLUDE_SECTIONS)
    return url_excluded_by_scope(parsed, excluded, active_section=True)


__all__ = [
    "_ORIG_READ_POLICY_SCOPE",
    "_ORIG_READ_SCOPE",
    "assessment_url_excluded_by_scope",
    "assessment_url_in_scope_targets",
    "connect_excluded_by_scope",
    "extract_allowed_scope_text",
    "get_policy_scope_fn",
    "get_read_scope_fn",
    "parse_scope_excluded_entries",
    "scope_allows_host",
    "scope_has_active_exclusions",
    "scope_has_active_targets",
    "scope_has_targets_section",
    "url_excluded_by_scope",
]
