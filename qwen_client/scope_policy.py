"""Client-side SCOPE.md reading and target/host section helpers."""

from __future__ import annotations

import sys
import urllib.parse

from qwen_common import (
    extract_allowed_scope_text,
    parse_scope_target_entries,
    scope_allows_host,
    scope_has_section,
    url_in_scope_targets,
)
from qwen_client.config import _read_scope as _default_read_scope, get_client_override

_ORIG_READ_SCOPE = _default_read_scope
_TARGET_SECTIONS = ("## разрешённые цели", "## allowed targets")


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


def scope_has_targets_section(scope_text: str) -> bool:
    """Return True if SCOPE.md contains an allowed-targets heading."""
    return scope_has_section(scope_text, _TARGET_SECTIONS)


def scope_has_active_targets(scope_text: str) -> bool:
    """Return True only when SCOPE.md defines an allowed-targets section with >= 1 valid target."""
    if not scope_has_targets_section(scope_text):
        return False
    return bool(
        parse_scope_target_entries(scope_text, section_headers=_TARGET_SECTIONS)
    )


def assessment_url_in_scope_targets(
    parsed: urllib.parse.SplitResult, scope_text: str
) -> bool:
    """Validate URL against strict `- ` bullets in ## Разрешённые цели / ## Allowed targets."""
    entries = parse_scope_target_entries(scope_text, section_headers=_TARGET_SECTIONS)
    return url_in_scope_targets(parsed, entries, check_query=True)


__all__ = [
    "_ORIG_READ_SCOPE",
    "assessment_url_in_scope_targets",
    "extract_allowed_scope_text",
    "get_read_scope_fn",
    "scope_allows_host",
    "scope_has_active_targets",
    "scope_has_targets_section",
]
