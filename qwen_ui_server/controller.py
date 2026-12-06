"""Session controller, RPC state machine, lifecycle locking, and SSE pub/sub."""

from __future__ import annotations

import collections
import copy
import json
import math
import os
from pathlib import Path
import queue
import secrets
import subprocess
import threading
import time
import urllib.parse
import uuid

from qwen_common import _SENSITIVE_QUERY_KEYS

from .assessment_runner import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    ResponseTooLarge,
    _collect_setup_secrets,
    get_assessment_catalog,
    run_access_comparison,
    run_assessment,
)
from .api_assessment import run_api_assessment
from .constants import (
    BASE_DIR,
    CHAT_ASSESSMENT_WINDOW_SECONDS,
    CLIENT_IMAGE_NAME,
    DEFAULT_CHAT_ASSESSMENT_RPM,
    DEFAULT_PORT,
    MAX_LOGS,
    MAX_OPENAPI_SPEC_BYTES,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    history_limit_for_provider,
    normalize_caido_url,
    now_iso,
    now_utc_iso,
    provider_env_key_name,
    redact_secret,
    redact_url_credentials,
    resolve_api_key,
    resolve_base_url,
    resolve_model,
    strip_ansi,
    validate_api_key,
    validate_base_url,
    validate_model_name,
)
from .docker_ops import (
    SessionResources,
    cleanup_session_resources,  # noqa: F401 - monkeypatch hook for SessionSupervisor
    docker_rm_force,
    env_require_apparmor,
)
from .docker_probe import probe_caido_http  # noqa: F401 - monkeypatch hook for HealthCoordinator
from .event_bus import EventBus, TooManySubscribersError
from .health_coordinator import HealthCoordinator
from .host_probe import (
    detect_host_capabilities,
    ensure_scope_file,  # noqa: F401 - monkeypatch hook for SessionSupervisor
    read_scope_safe,
    write_scope_inplace,
)
from .http_client import SSRFBlockedError, build_safe_opener, is_sensitive_header_name
from .llm_probe import fallback_models_for, fetch_llm_models
from .openapi_assessment import fetch_and_parse_openapi_spec, parse_openapi_spec
from .rpc_reducer import RpcEventReducer, new_assistant_message, truncate_tool_output
from .runners import BuildRunner, CaidoLoginRunner
from .session_supervisor import SessionSupervisor


_is_sensitive_header_name = is_sensitive_header_name
_AUTH_SCHEME_PREFIXES = ("bearer", "basic", "token", "apikey", "api-key", "oauth")


def _is_trackable_secret_token(val: str) -> bool:
    s = val.strip()
    if len(s) < 6:
        return False
    low = s.lower()
    if low in ("true", "false", "null", "none", "undefined"):
        return False
    if s.isalpha() and len(s) < 10:
        return False
    return True


def _append_header_secret_variants(hdr_name: str, hdr_val: str, out: list[str]) -> None:
    cleaned = hdr_val.strip()
    if not cleaned:
        return
    out.append(cleaned)
    low_name = hdr_name.strip().lower()
    if low_name in ("cookie", "set-cookie"):
        for part in cleaned.split(";"):
            if "=" not in part:
                continue
            _, raw_v = part.split("=", 1)
            val = raw_v.strip().strip('"')
            if _is_trackable_secret_token(val):
                out.append(val)
        return
    parts = cleaned.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEME_PREFIXES:
        bare = parts[1].strip()
        if _is_trackable_secret_token(bare):
            out.append(bare)


def _extract_raw_request_secrets(raw_request: str, out: list[str]) -> None:
    if not isinstance(raw_request, str) or not raw_request.strip():
        return
    idx_crlf = raw_request.find("\r\n\r\n")
    idx_lf = raw_request.find("\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
        head = raw_request[:idx_crlf]
    elif idx_lf != -1:
        head = raw_request[:idx_lf]
    else:
        head = raw_request
    lines = head.replace("\r\n", "\n").split("\n")
    for line in lines[1:]:
        if ":" not in line:
            continue
        hdr_name, hdr_val = line.split(":", 1)
        if _is_sensitive_header_name(hdr_name):
            _append_header_secret_variants(hdr_name, hdr_val, out)


def _extract_url_secrets(raw_url: str, out: list[str]) -> None:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return
    try:
        sp = urllib.parse.urlsplit(raw_url.strip())
    except ValueError:
        return
    if sp.password and _is_trackable_secret_token(sp.password):
        out.append(sp.password)
    if sp.query:
        for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
            if k.strip().lower() in _SENSITIVE_QUERY_KEYS and _is_trackable_secret_token(v):
                out.append(v.strip())


def _extract_dict_secrets(obj: object, out: list[str]) -> None:
    if not isinstance(obj, dict):
        return
    for key in ("authorization", "cookie"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            _append_header_secret_variants(key, val, out)
    for hdr_map_key in ("custom_headers", "headers"):
        hdr_map = obj.get(hdr_map_key)
        if isinstance(hdr_map, dict):
            for hdr_name, hdr_val in hdr_map.items():
                if (
                    isinstance(hdr_name, str)
                    and isinstance(hdr_val, str)
                    and hdr_val.strip()
                    and _is_sensitive_header_name(hdr_name)
                ):
                    _append_header_secret_variants(hdr_name, hdr_val, out)
    raw_req = obj.get("raw_request")
    if isinstance(raw_req, str) and raw_req.strip():
        _extract_raw_request_secrets(raw_req, out)
    for url_key in ("url", "other_url", "readback_url", "openapi_url"):
        url_val = obj.get(url_key)
        if isinstance(url_val, str) and url_val.strip():
            _extract_url_secrets(url_val, out)


def _assessment_body_secrets(body: dict) -> tuple[str, ...]:
    """Extract credential strings from an assessment payload for defensive redaction."""
    secrets_list: list[str] = []
    _extract_dict_secrets(body, secrets_list)
    for nested_key in ("owner", "other", "setup_request"):
        _extract_dict_secrets(body.get(nested_key), secrets_list)
    return tuple(dict.fromkeys(secrets_list))


def _sanitize_assessment_text(text: object, extra_secrets: tuple[str, ...]) -> str:
    """Scrub URL credentials, auth headers, and known secrets from assessment text."""
    raw = "" if text is None else str(text)
    if not raw:
        return ""
    return redact_secret(raw, extra_secrets=extra_secrets)


def _clean_assessment_single_line(
    raw: object, extra_secrets: tuple[str, ...], limit: int
) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in raw)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return ""
    return _sanitize_assessment_text(collapsed, extra_secrets)[:limit]


def _sanitize_assessment_path(
    raw: object, extra_secrets: tuple[str, ...], limit: int = 256
) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(ch for ch in raw.strip() if ord(ch) >= 32 and ord(ch) != 127)
    if not cleaned:
        return ""
    if "://" in cleaned:
        cleaned = redact_url_credentials(cleaned)
        try:
            cleaned = urllib.parse.urlsplit(cleaned).path or "/"
        except ValueError:
            cleaned = cleaned.split("?", 1)[0].split("#", 1)[0]
    else:
        cleaned = cleaned.split("?", 1)[0].split("#", 1)[0]
    return _sanitize_assessment_text(cleaned, extra_secrets)[:limit]


def _sanitize_assessment_diagnostics(
    raw_diag: object, extra_secrets: tuple[str, ...]
) -> dict | None:
    """Allowlist and redact per-result diagnostics for SSE emission."""
    if not isinstance(raw_diag, dict):
        return None
    safe: dict = {}
    if "method" in raw_diag and isinstance(raw_diag["method"], str):
        safe["method"] = _clean_assessment_single_line(
            raw_diag["method"], extra_secrets, 32
        )
    if "path" in raw_diag and isinstance(raw_diag["path"], str):
        safe["path"] = _sanitize_assessment_path(
            raw_diag["path"], extra_secrets, 256
        )
    if "status" in raw_diag:
        st_val = raw_diag["status"]
        if st_val is None or (isinstance(st_val, int) and not isinstance(st_val, bool)):
            safe["status"] = st_val
    if "content_type" in raw_diag and isinstance(raw_diag["content_type"], str):
        ct_raw = raw_diag["content_type"].split(";", 1)[0].strip().lower()
        safe["content_type"] = _clean_assessment_single_line(
            ct_raw, extra_secrets, 128
        )
    for int_key in ("bytes", "duration_ms"):
        if int_key in raw_diag:
            iv = raw_diag[int_key]
            if isinstance(iv, int) and not isinstance(iv, bool) and iv >= 0:
                safe[int_key] = iv
            elif (
                int_key == "duration_ms"
                and isinstance(iv, float)
                and math.isfinite(iv)
                and iv >= 0
            ):
                safe[int_key] = int(iv)
    for tag_key in ("owasp_api", "cwe"):
        if tag_key in raw_diag and isinstance(raw_diag[tag_key], str):
            safe[tag_key] = _clean_assessment_single_line(
                raw_diag[tag_key], extra_secrets, 32
            )
    raw_bvp = raw_diag.get("baseline_vs_probe")
    if isinstance(raw_bvp, dict):
        safe_bvp: dict = {}
        for st_key in ("baseline_status", "probe_status"):
            if st_key in raw_bvp:
                val = raw_bvp[st_key]
                if val is None or (isinstance(val, int) and not isinstance(val, bool)):
                    safe_bvp[st_key] = val
        for b_key in ("baseline_bytes", "probe_bytes"):
            if b_key in raw_bvp:
                val = raw_bvp[b_key]
                if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                    safe_bvp[b_key] = val
        for list_key in ("added_keys", "removed_keys", "changed_keys"):
            raw_list = raw_bvp.get(list_key)
            if isinstance(raw_list, list):
                clean_items: list[str] = []
                for k_item in raw_list[:20]:
                    if not isinstance(k_item, str):
                        continue
                    cleaned_k = _clean_assessment_single_line(
                        k_item, extra_secrets, 64
                    )
                    if cleaned_k:
                        clean_items.append(cleaned_k)
                safe_bvp[list_key] = clean_items
        if safe_bvp:
            safe["baseline_vs_probe"] = safe_bvp
    return safe or None


def _sanitize_assessment_output(
    result: object, extra_secrets: tuple[str, ...]
) -> tuple[list[dict], list[dict]]:
    """Return allowlisted, redacted `results` and `findings` lists for SSE emission."""
    safe_results: list[dict] = []
    raw_results = result.get("results") if isinstance(result, dict) else None
    if isinstance(raw_results, list):
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            entry: dict = {
                "scenario": str(item.get("scenario") or ""),
                "status": str(item.get("status") or ""),
                "detail": _sanitize_assessment_text(
                    item.get("detail") or "", extra_secrets
                ),
            }
            safe_diag = _sanitize_assessment_diagnostics(
                item.get("diagnostics"), extra_secrets
            )
            if safe_diag is not None:
                entry["diagnostics"] = safe_diag
            safe_results.append(entry)

    safe_findings: list[dict] = []
    raw_findings = result.get("findings") if isinstance(result, dict) else None
    if isinstance(raw_findings, list):
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            entry = {
                "rule": str(item.get("rule") or ""),
                "severity": str(item.get("severity") or ""),
                "title": _sanitize_assessment_text(
                    item.get("title") or "", extra_secrets
                ),
                "evidence": _sanitize_assessment_text(
                    item.get("evidence") or "", extra_secrets
                ),
                "recommendation": _sanitize_assessment_text(
                    item.get("recommendation") or "", extra_secrets
                ),
            }
            for tag_key in ("owasp_api", "cwe", "method"):
                tag_val = item.get(tag_key)
                if isinstance(tag_val, str):
                    clean_tag = _clean_assessment_single_line(
                        tag_val, extra_secrets, 32
                    )
                    if clean_tag:
                        entry[tag_key] = clean_tag
            safe_findings.append(entry)
    return safe_results, safe_findings


def _build_assessment_meta(
    body: dict,
    *,
    run_id: str,
    source: str,
    mode: str,
    extra_secrets: tuple[str, ...],
) -> dict:
    """Build the strictly allowlisted, credential-free assessment metadata for SSE."""
    raw_url = body.get("url")
    safe_url = redact_url_credentials(raw_url.strip()) if isinstance(raw_url, str) else ""
    safe_url = _sanitize_assessment_text(safe_url, extra_secrets)[:2048]
    raw_access_kind = body.get("access_kind")
    access_kind = (
        raw_access_kind[:32]
        if mode == "access" and isinstance(raw_access_kind, str) and raw_access_kind
        else None
    )
    raw_scenarios = body.get("scenarios")
    scenarios = (
        [s[:64] for s in raw_scenarios if isinstance(s, str)][:32]
        if mode in ("http", "assessment") and isinstance(raw_scenarios, list)
        else []
    )
    raw_checks = body.get("checks")
    checks = (
        [c[:64] for c in raw_checks if isinstance(c, str)][:32]
        if mode == "api" and isinstance(raw_checks, list)
        else []
    )
    raw_param = body.get("parameter")
    parameter = (
        _sanitize_assessment_text(raw_param.strip(), extra_secrets)[:64]
        if isinstance(raw_param, str) and raw_param.strip()
        else ""
    )
    raw_loc = body.get("parameter_location")
    norm_loc = raw_loc.strip().lower() if isinstance(raw_loc, str) else ""
    parameter_location = norm_loc if norm_loc in ("query", "json", "form") else ""
    raw_field = body.get("field")
    field = (
        _sanitize_assessment_text(raw_field.strip(), extra_secrets)[:64]
        if isinstance(raw_field, str) and raw_field.strip()
        else ""
    )
    other_url = (
        _sanitize_sse_url(body.get("other_url"), extra_secrets, limit=2048)
        if mode == "access"
        else ""
    )
    include_unauth = (
        bool(body.get("include_unauth"))
        if mode == "access" and isinstance(body.get("include_unauth"), bool)
        else False
    )
    return {
        "run_id": run_id,
        "source": source,
        "mode": mode,
        "url": safe_url,
        "access_kind": access_kind,
        "scenarios": scenarios,
        "checks": checks,
        "parameter": parameter,
        "parameter_location": parameter_location,
        "field": field,
        "other_url": other_url,
        "include_unauth": include_unauth,
    }


def _sanitize_sse_url(raw: object, extra_secrets: tuple[str, ...], limit: int = 512) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return ""
    scrubbed = redact_url_credentials(raw.strip())
    return _sanitize_assessment_text(scrubbed, extra_secrets)[:limit]


def _extract_safe_assessment_p1_meta(
    result: object, extra_secrets: tuple[str, ...]
) -> dict:
    """Allowlist and sanitize optional P1 runner metadata for assessment_finished SSE."""
    if not isinstance(result, dict):
        return {}
    meta: dict = {}

    raw_method = result.get("method")
    if isinstance(raw_method, str) and raw_method.strip():
        clean_method = _sanitize_assessment_text(
            " ".join(raw_method.split()), extra_secrets
        )[:64]
        if clean_method:
            meta["method"] = clean_method

    if "comparison" in result and isinstance(result.get("comparison"), list):
        safe_comparison: list[dict] = []
        for item in result["comparison"][:16]:
            if not isinstance(item, dict):
                continue
            entry: dict = {}
            for str_key, limit in (("role", 32), ("sha256", 128)):
                val = item.get(str_key)
                if isinstance(val, str) and val.strip():
                    entry[str_key] = _sanitize_assessment_text(
                        val.strip(), extra_secrets
                    )[:limit]
            raw_item_method = item.get("method")
            if isinstance(raw_item_method, str) and raw_item_method.strip():
                entry["method"] = _sanitize_assessment_text(
                    " ".join(raw_item_method.split()), extra_secrets
                )[:64]
            safe_item_url = _sanitize_sse_url(item.get("url"), extra_secrets)
            if safe_item_url:
                entry["url"] = safe_item_url
            for int_key in ("status", "bytes"):
                val = item.get(int_key)
                if isinstance(val, int) and not isinstance(val, bool):
                    entry[int_key] = val
            if entry:
                safe_comparison.append(entry)
        meta["comparison"] = safe_comparison

    raw_summary = result.get("spec_summary")
    if isinstance(raw_summary, dict) and raw_summary:
        safe_summary: dict = {}
        for key in ("format", "spec_version", "title", "api_version"):
            val = raw_summary.get(key)
            if isinstance(val, str):
                cleaned = (
                    redact_url_credentials(val.strip())
                    if "://" in val
                    else val.strip()
                )
                safe_summary[key] = _sanitize_assessment_text(
                    cleaned, extra_secrets
                )[:160]
        for key in ("path_count", "endpoint_count"):
            val = raw_summary.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                safe_summary[key] = val
        raw_servers = raw_summary.get("server_urls")
        if isinstance(raw_servers, list):
            safe_summary["server_urls"] = [
                safe_u
                for s in raw_servers[:16]
                if (safe_u := _sanitize_sse_url(s, extra_secrets, limit=256))
            ]
        raw_prefixes = raw_summary.get("version_prefixes")
        if isinstance(raw_prefixes, list):
            safe_summary["version_prefixes"] = [
                _sanitize_assessment_text(p.strip(), extra_secrets)[:64]
                for p in raw_prefixes[:16]
                if isinstance(p, str) and p.strip()
            ]
        if safe_summary:
            meta["spec_summary"] = safe_summary

    return meta


class AppController:
    """Manages session state, Docker containers, health checks, SCOPE.md, and SSE."""

    def __init__(
        self,
        *,
        base_dir: Path = BASE_DIR,
        initial_flags: dict | None = None,
        token: str | None = None,
        chat_assessment_rpm: int | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.web_dir = base_dir / "web"
        self.scope_path = base_dir / "SCOPE.md"
        self.caido_cert_path = base_dir / "caido.crt"
        self.token = token or secrets.token_urlsafe(24)
        self._cookie_token = secrets.token_urlsafe(24)
        self._csrf_token = secrets.token_urlsafe(24)
        self.port: int = DEFAULT_PORT

        if chat_assessment_rpm is None:
            raw_rpm = (os.getenv("QWEN_CHAT_ASSESSMENT_RPM") or "").strip()
            if raw_rpm:
                try:
                    parsed_rpm = int(raw_rpm)
                    if parsed_rpm >= 0:
                        chat_assessment_rpm = parsed_rpm
                except ValueError:
                    pass
        elif isinstance(chat_assessment_rpm, bool) or not isinstance(
            chat_assessment_rpm, int
        ):
            raise ValueError("chat_assessment_rpm must be an integer")
        self.chat_assessment_rpm: int = (
            DEFAULT_CHAT_ASSESSMENT_RPM
            if chat_assessment_rpm is None
            else chat_assessment_rpm
        )
        self._chat_assessment_window_seconds: float = CHAT_ASSESSMENT_WINDOW_SECONDS
        self._chat_assessment_timestamps: collections.deque[float] = (
            collections.deque()
        )

        # Strict lock acquisition order: _lifecycle_lock -> _lock -> _event_bus._sub_lock.
        # _scope_io_lock -> _lock -> _event_bus._sub_lock (never acquire _scope_io_lock under _lock).
        # _rpc_write_lock is never acquired while holding _lock.
        self._lifecycle_lock = threading.Lock()
        self._lock = threading.RLock()
        self._rpc_write_lock = threading.Lock()
        self._scope_io_lock = threading.Lock()
        self._assessment_lock = threading.Lock()
        self._assessment_cancel_event = threading.Event()
        self._active_assessment: dict | None = None
        self._pending_assessment_cancel: str | None = None
        self._cancelled_rpc_requests: collections.deque[tuple[int, str]] = (
            collections.deque(maxlen=64)
        )
        self._assessment_rpc_ctx = threading.local()
        self._assessment_tool_token = secrets.token_urlsafe(24)
        self._event_bus = EventBus()
        self._shutdown_event = threading.Event()
        self._api_key_overrides: dict[str, str] = {}
        self._retired_secrets: set[str] = set()
        self._bootstrap_codes: dict[str, float] = {}

        env_warnings: list[str] = []
        raw_env_provider = (os.getenv("LLM_PROVIDER") or "").strip().lower()
        if not raw_env_provider:
            env_provider = "aimlapi"
        elif raw_env_provider not in VALID_PROVIDERS:
            env_warnings.append(
                f"Неизвестный LLM_PROVIDER={raw_env_provider!r} в окружении — используется aimlapi"
            )
            env_provider = "aimlapi"
        else:
            env_provider = raw_env_provider

        raw_env_model = (os.getenv("LLM_MODEL") or "").strip()
        if raw_env_model and not validate_model_name(raw_env_model):
            env_warnings.append("Некорректный LLM_MODEL в окружении проигнорирован")
            raw_env_model = ""

        raw_env_url = (os.getenv("LLM_BASE_URL") or "").strip()
        if raw_env_url and not validate_base_url(raw_env_url):
            env_warnings.append("Некорректный LLM_BASE_URL в окружении проигнорирован")
            raw_env_url = ""
        else:
            raw_env_url = raw_env_url.rstrip("/")

        env_req_aa = env_require_apparmor()
        flags: dict = {
            "caido": False,
            "network": False,
            "proxy": False,
            "login": False,
            "security": "auto",
            "bypass_permissions": False,
            "require_apparmor": env_req_aa,
            "provider": env_provider,
            "model": raw_env_model,
            "base_url": raw_env_url,
        }
        if initial_flags:
            for k, v in initial_flags.items():
                if (
                    k in ("provider", "model", "base_url", "bypass_permissions", "require_apparmor")
                    and v is None
                ):
                    continue
                flags[k] = v

        for bkey in (
            "caido",
            "network",
            "proxy",
            "login",
            "bypass_permissions",
            "require_apparmor",
        ):
            default_val = env_req_aa if bkey == "require_apparmor" else False
            val = flags.get(bkey, default_val)
            flags[bkey] = val if isinstance(val, bool) else bool(val)

        if flags.get("security") not in VALID_SECURITY_MODES:
            flags["security"] = "auto"

        raw_init_prov = flags.get("provider")
        provider = str(raw_init_prov or "aimlapi").strip().lower()
        if provider not in VALID_PROVIDERS:
            if raw_init_prov is not None and str(raw_init_prov).strip():
                env_warnings.append(
                    f"Неизвестный провайдер {provider!r} проигнорирован — используется aimlapi"
                )
            provider = "aimlapi"
        flags["provider"] = provider

        init_model = str(flags.get("model") or "").strip()
        if not validate_model_name(init_model):
            env_warnings.append("Некорректное начальное имя модели проигнорировано")
            init_model = ""
        flags["model"] = init_model

        init_url = str(flags.get("base_url") or "").strip().rstrip("/")
        if init_url and not validate_base_url(init_url):
            env_warnings.append("Некорректный начальный Base URL проигнорирован")
            init_url = ""
        flags["base_url"] = init_url

        active_url = resolve_base_url(provider, flags["base_url"])
        active_model = resolve_model(provider, flags["model"])
        eff_key, key_source = resolve_api_key(provider, session_override="")
        caido_url = redact_url_credentials(normalize_caido_url())
        env_all_img = (os.getenv("QWEN_IMAGE") or "").strip()
        if env_all_img:
            client_img = shell_img = env_all_img
        else:
            client_img = (os.getenv("QWEN_CLIENT_IMAGE") or "").strip() or CLIENT_IMAGE_NAME
            shell_img = (os.getenv("QWEN_SHELL_IMAGE") or "").strip() or SHELL_IMAGE_NAME
        display_img = (
            f"{client_img} + {shell_img}" if client_img != shell_img else client_img
        )

        self._state_seq = 1
        self._log_seq = 0
        self._session = {
            "status": "stopped",
            "phase": "idle",
            "flags": flags,
            "effective_security": None,
            "tools": [],
            "mcp_servers": {},
            "history_bytes": 0,
            "history_limit": history_limit_for_provider(provider),
            "last_error": env_warnings[0] if env_warnings else None,
        }
        self._host_caps = detect_host_capabilities()
        initial_llm_detail = (
            env_warnings[0]
            if env_warnings
            else (
                f"Не задан API-ключ {provider_env_key_name(provider)}"
                if not eff_key
                else "Проверка не выполнялась"
            )
        )
        self._health = {
            "llm": {
                "ok": False,
                "provider": provider,
                "url": redact_url_credentials(active_url),
                "model": active_model,
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "api_keys_set": {},
                "key_sources": {},
                "detail": initial_llm_detail,
            },
            "caido": {
                "ok": False,
                "url": caido_url,
                "token_exists": False,
                "cert_exists": self.caido_cert_path.is_file(),
                "detail": "Проверка не выполнялась",
            },
            "docker": {
                "ok": False,
                "image": display_img,
                "client_image": client_img,
                "shell_image": shell_img,
                "image_exists": False,
                "image_stale": False,
                "apparmor_loaded": False,
                "apparmor_enabled": self._host_caps["apparmor_enabled"],
                "apparmor_restrict_userns": self._host_caps["apparmor_restrict_userns"],
                "unprivileged_userns_disabled": self._host_caps[
                    "unprivileged_userns_disabled"
                ],
                "selinux": self._host_caps["selinux_enforcing"],
                "rootless": self._host_caps["rootless"],
                "building": False,
                "detail": "Проверка не выполнялась",
            },
        }
        scope_content, scope_mtime_ns, scope_size = self._stat_and_read_scope()
        self._scope_mtime_ns = scope_mtime_ns
        self._scope_size = scope_size
        self._scope = {
            "content": scope_content,
            "dirty_since_session": False,
        }
        self._messages: list[dict] = []
        self._streaming_msg_by_id: dict[str, dict] = {}
        self._pending_approval: dict | None = None
        self._pending_args_by_id: dict[str, dict] = {}
        self._logs: collections.deque[dict] = collections.deque(maxlen=MAX_LOGS)

        self._session_gen = 0
        self._pending_bypass_override: bool | None = None
        self._client_proc: subprocess.Popen | None = None
        self._client_name: str | None = None
        self._shell_cid: str | None = None
        self._ipc_volume: str | None = None
        self._active_resources: dict[int, SessionResources] = {}
        self._session_threads: dict[int, threading.Thread] = {}

        self._health_cv = threading.Condition()
        self._health_inflight = False
        self._health_inflight_key: tuple | None = None
        self._health_committed_key: tuple | None = None
        self._health_committed_ok = False
        self._health_gen = 0
        self._health_commit_gen = 0
        self._caido_token_cache: tuple[bool | None, float, str | None] | None = None

        self._rpc_reducer = RpcEventReducer(self)
        self._health_coordinator = HealthCoordinator(self)
        self._session_supervisor = SessionSupervisor(self)
        self._build_runner = BuildRunner(self)
        self._caido_login_runner = CaidoLoginRunner(
            self,
            docker_rm_fn=lambda name, **kw: docker_rm_force(name, **kw),
        )
        self._docker_apparmor_ok: bool = False

        self._opener = build_safe_opener()
        keys_set, key_sources = self._llm_key_maps_unlocked()
        self._health["llm"]["api_keys_set"] = keys_set
        self._health["llm"]["key_sources"] = key_sources

        for warn in env_warnings:
            self.append_log("session", warn)

    # ------------------------------------------------------------------
    # Token accessors
    # ------------------------------------------------------------------
    @property
    def cookie_token(self) -> str:
        return self._cookie_token

    @property
    def csrf_token(self) -> str:
        return self._csrf_token

    def issue_bootstrap_code(self, *, ttl_seconds: float = 60.0) -> str:
        """Issue a single-use short-lived bootstrap code for opening the UI URL."""
        now = time.monotonic()
        code = secrets.token_urlsafe(24)
        with self._lock:
            expired = [k for k, exp in self._bootstrap_codes.items() if exp <= now]
            for k in expired:
                self._bootstrap_codes.pop(k, None)
            self._bootstrap_codes[code] = now + max(1.0, float(ttl_seconds))
        return code

    def _match_bootstrap_code_unlocked(self, candidate: str) -> str | None:
        now = time.monotonic()
        expired = [k for k, exp in self._bootstrap_codes.items() if exp <= now]
        for k in expired:
            self._bootstrap_codes.pop(k, None)
        matched_key: str | None = None
        for k in self._bootstrap_codes:
            if secrets.compare_digest(candidate, k):
                matched_key = k
        return matched_key

    def has_bootstrap_code(self, candidate: str) -> bool:
        """Check whether candidate matches a non-expired bootstrap code without consuming it."""
        if not candidate or not isinstance(candidate, str):
            return False
        with self._lock:
            return self._match_bootstrap_code_unlocked(candidate) is not None

    def consume_bootstrap_code(self, candidate: str) -> bool:
        """Consume a valid non-expired bootstrap code exactly once."""
        if not candidate or not isinstance(candidate, str):
            return False
        with self._lock:
            matched_key = self._match_bootstrap_code_unlocked(candidate)
            if matched_key is None:
                return False
            self._bootstrap_codes.pop(matched_key, None)
            return True

    def _all_known_secrets_unlocked(self) -> tuple[str, ...]:
        secrets_list: list[str] = [
            val for val in self._api_key_overrides.values() if val
        ]
        for val in self._retired_secrets:
            if val:
                secrets_list.append(val)
        for env_name in ("AIMLAPI_API_KEY", "OPENAI_API_KEY"):
            val = (os.getenv(env_name) or "").strip()
            if val:
                secrets_list.append(val)
        return tuple(secrets_list)

    def redact_text(self, text: str) -> str:
        """Scrub known API keys and credentials from text."""
        with self._lock:
            extra = self._all_known_secrets_unlocked()
        return redact_secret(text, extra_secrets=extra)

    def _cancel_active_assessment_unlocked(
        self,
        *,
        source: str | None = None,
        session_gen: int | None = None,
        request_id: str | None = None,
    ) -> bool:
        """Cancel an in-flight (not yet completed) assessment under self._lock."""
        active = self._active_assessment
        if active is not None:
            if active.get("completed"):
                return False
            if source is not None and active.get("source") != source:
                return False
            if session_gen is not None:
                act_gen = active.get("session_gen")
                if act_gen is None or act_gen != session_gen:
                    return False
            if request_id is not None and active.get("request_id") != request_id:
                return False
            active["cancel_event"].set()
            self._assessment_cancel_event.set()
            return True
        if self._assessment_lock.locked():
            if request_id is not None:
                return False
            if source is None:
                self._pending_assessment_cancel = "all"
                return True
            if source == "chat":
                if session_gen is not None:
                    self._pending_assessment_cancel = f"chat:{session_gen}"
                elif self._pending_assessment_cancel != "all":
                    self._pending_assessment_cancel = "chat"
                return True
        return False

    def run_http_assessment(
        self, body: dict, *, source: str = "ui"
    ) -> tuple[int, dict]:
        """Run bounded checks using the current on-disk scope, one run at a time."""
        if self._shutdown_event.is_set():
            return 503, {"error": "Сервер завершает работу"}
        if not isinstance(body, dict):
            return 400, {"error": "Тело запроса должно быть JSON-объектом."}
        norm_source = "chat" if source == "chat" else "ui"
        raw_mode = body.get("mode")
        mode = "http" if raw_mode in (None, "") else raw_mode
        if mode not in ("http", "assessment", "access", "api"):
            return 400, {"error": "Неизвестный режим проверки."}
        if not self._assessment_lock.acquire(blocking=False):
            return 409, {"error": "Другая проверка уже выполняется."}
        eff_gen: int | None = None
        rpc_req_id = getattr(self._assessment_rpc_ctx, "request_id", None)
        try:
            run_id = uuid.uuid4().hex
            run_cancel_event = threading.Event()
            rpc_gen = getattr(self._assessment_rpc_ctx, "session_gen", None)
            with self._lock:
                if self._shutdown_event.is_set():
                    self._pending_assessment_cancel = None
                    return 503, {"error": "Сервер завершает работу"}
                if norm_source == "chat":
                    now_ts = time.monotonic()
                    window_s = max(0.001, float(self._chat_assessment_window_seconds))
                    rpm_limit = int(self.chat_assessment_rpm)
                    while (
                        self._chat_assessment_timestamps
                        and (now_ts - self._chat_assessment_timestamps[0]) >= window_s
                    ):
                        self._chat_assessment_timestamps.popleft()
                    if (
                        rpm_limit <= 0
                        or len(self._chat_assessment_timestamps) >= rpm_limit
                    ):
                        self._pending_assessment_cancel = None
                        self._append_log_unlocked(
                            "assessment",
                            f"Отклонён запуск проверки из чата: превышен лимит {max(0, rpm_limit)}/мин.",
                        )
                        return 429, {
                            "error": (
                                f"Превышен лимит запусков проверок из чата "
                                f"({max(0, rpm_limit)} за 60 с). Повторите попытку позже."
                            )
                        }
                    self._chat_assessment_timestamps.append(now_ts)

                eff_gen = (
                    rpc_gen
                    if rpc_gen is not None
                    else (
                        self._session_gen
                        if norm_source == "chat"
                        and self._session.get("status") in ("starting", "running")
                        else None
                    )
                )
                pending = self._pending_assessment_cancel
                self._pending_assessment_cancel = None
                pre_cancelled = False
                if pending == "all":
                    pre_cancelled = True
                elif pending == "chat" and norm_source == "chat":
                    pre_cancelled = True
                elif (
                    pending is not None
                    and pending.startswith("chat:")
                    and norm_source == "chat"
                    and eff_gen is not None
                    and pending == f"chat:{eff_gen}"
                ):
                    pre_cancelled = True
                if (
                    norm_source == "chat"
                    and eff_gen is not None
                    and rpc_req_id
                    and (eff_gen, rpc_req_id) in self._cancelled_rpc_requests
                ):
                    pre_cancelled = True
                    self._cancelled_rpc_requests = collections.deque(
                        (
                            item
                            for item in self._cancelled_rpc_requests
                            if item != (eff_gen, rpc_req_id)
                        ),
                        maxlen=64,
                    )
                if (
                    norm_source == "chat"
                    and rpc_gen is not None
                    and rpc_gen != self._session_gen
                ):
                    pre_cancelled = True
                if pre_cancelled:
                    run_cancel_event.set()
                    self._assessment_cancel_event.set()
                else:
                    self._assessment_cancel_event.clear()

                self._active_assessment = {
                    "run_id": run_id,
                    "source": norm_source,
                    "session_gen": eff_gen,
                    "request_id": rpc_req_id if norm_source == "chat" else None,
                    "cancel_event": run_cancel_event,
                    "completed": False,
                }
                known_secrets = self._all_known_secrets_unlocked()

            all_secrets = known_secrets + _assessment_body_secrets(body)
            base_meta = _build_assessment_meta(
                body,
                run_id=run_id,
                source=norm_source,
                mode=mode,
                extra_secrets=all_secrets,
            )
            safe_url = base_meta["url"] or "-"
            started_payload = {
                **base_meta,
                "status": "running",
                "timestamp": now_utc_iso(),
            }
            with self._lock:
                self._append_log_unlocked(
                    "assessment",
                    f"Старт проверки ({norm_source}, режим={mode}, цель={safe_url})",
                )
                self._emit_event_unlocked("assessment_started", started_payload)

            setup_secrets: list[str] = []
            try:
                with self._scope_io_lock:
                    scope_text = read_scope_safe(self.scope_path)
                runner = {
                    "access": run_access_comparison,
                    "api": run_api_assessment,
                }.get(mode, run_assessment)
                with _collect_setup_secrets() as collected_setup_secrets:
                    setup_secrets = collected_setup_secrets
                    result = runner(
                        body,
                        scope_text,
                        cancel_event=run_cancel_event,
                    )
            except AssessmentInputError as exc:
                combined_secrets = tuple(
                    dict.fromkeys(all_secrets + tuple(setup_secrets))
                )
                safe_err = _sanitize_assessment_text(str(exc), combined_secrets)
                finished_payload = {
                    **base_meta,
                    "results": [],
                    "findings": [],
                    "requests": 0,
                    "status": "error",
                    "error": safe_err,
                    "timestamp": now_utc_iso(),
                }
                with self._lock:
                    if self._active_assessment is not None:
                        self._active_assessment["completed"] = True
                    self._append_log_unlocked(
                        "assessment",
                        f"Проверка отклонена ({norm_source}, режим={mode}, цель={safe_url}): {safe_err}",
                    )
                    self._emit_event_unlocked("assessment_finished", finished_payload)
                return 400, {"error": safe_err}
            except Exception as exc:
                combined_secrets = tuple(
                    dict.fromkeys(all_secrets + tuple(setup_secrets))
                )
                safe_err = _sanitize_assessment_text(
                    f"Внутренняя ошибка проверки: {type(exc).__name__}",
                    combined_secrets,
                )
                finished_payload = {
                    **base_meta,
                    "results": [],
                    "findings": [],
                    "requests": 0,
                    "status": "error",
                    "error": safe_err,
                    "timestamp": now_utc_iso(),
                }
                with self._lock:
                    if self._active_assessment is not None:
                        self._active_assessment["completed"] = True
                    self._append_log_unlocked(
                        "assessment",
                        f"Сбой проверки ({norm_source}, режим={mode}, цель={safe_url}): {safe_err}",
                    )
                    self._emit_event_unlocked("assessment_finished", finished_payload)
                raise

            with self._lock:
                if self._active_assessment is not None:
                    self._active_assessment["completed"] = True
                cancelled = run_cancel_event.is_set()
                if cancelled:
                    self._assessment_cancel_event.set()

            combined_secrets = tuple(
                dict.fromkeys(all_secrets + tuple(setup_secrets))
            )
            safe_results, safe_findings = _sanitize_assessment_output(
                result, combined_secrets
            )
            p1_meta = _extract_safe_assessment_p1_meta(result, combined_secrets)
            requests_count = (
                int(result.get("requests") or 0) if isinstance(result, dict) else 0
            )
            fin_status = "cancelled" if cancelled else "completed"
            sanitized_result: dict = {
                "results": safe_results,
                "findings": safe_findings,
                "requests": requests_count,
                **p1_meta,
            }
            if cancelled:
                sanitized_result["status"] = "cancelled"
                sanitized_result["cancelled"] = True

            finished_payload = {
                **base_meta,
                **p1_meta,
                "results": safe_results,
                "findings": safe_findings,
                "requests": requests_count,
                "status": fin_status,
                "error": None,
                "timestamp": now_utc_iso(),
            }
            with self._lock:
                verb = "отменена" if cancelled else "завершена"
                self._append_log_unlocked(
                    "assessment",
                    f"Проверка {verb} ({norm_source}, режим={mode}, цель={safe_url}, запросов={requests_count}, находок={len(safe_findings)})",
                )
                self._emit_event_unlocked("assessment_finished", finished_payload)
            return 200, sanitized_result
        finally:
            with self._lock:
                self._active_assessment = None
                self._pending_assessment_cancel = None
                if eff_gen is not None and rpc_req_id:
                    self._cancelled_rpc_requests = collections.deque(
                        (
                            item
                            for item in self._cancelled_rpc_requests
                            if item != (eff_gen, rpc_req_id)
                        ),
                        maxlen=64,
                    )
            self._assessment_lock.release()

    def cancel_http_assessment(self) -> dict:
        """Signal cancellation for any active host-side HTTP/API assessment."""
        with self._lock:
            cancelling = self._cancel_active_assessment_unlocked()
            self._assessment_cancel_event.set()
        if cancelling:
            self.append_log("assessment", "Запрошена отмена активной проверки.")
        return {"ok": True, "cancelling": cancelling}

    def authorize_assessment_tool(self, candidate: str) -> bool:
        """Authenticate the Qwen client's narrow assessment-only endpoint."""
        with self._lock:
            token = self._assessment_tool_token
        return bool(candidate) and secrets.compare_digest(candidate, token)

    def get_assessment_catalog(self) -> dict:
        """Return the canonical assessment catalog from the runner."""
        return copy.deepcopy(get_assessment_catalog())

    def parse_openapi(
        self, body: dict, *, cancel_event: threading.Event | None = None
    ) -> tuple[int, dict]:
        """Parse an OpenAPI/Swagger spec from text or an explicitly scoped URL."""
        if self._shutdown_event.is_set():
            return 503, {"error": "Сервер завершает работу"}
        if not isinstance(body, dict):
            return 400, {"error": "Тело запроса должно быть JSON-объектом."}

        raw_spec_text = body.get("spec_text")
        raw_spec_url = body.get("spec_url")
        raw_base_url = body.get("base_url")
        if raw_spec_text is not None and not isinstance(raw_spec_text, str):
            return 400, {"error": "Поле spec_text должно быть строкой."}
        if raw_spec_url is not None and not isinstance(raw_spec_url, str):
            return 400, {"error": "Поле spec_url должно быть строкой."}
        if raw_base_url is not None and not isinstance(raw_base_url, str):
            return 400, {"error": "Поле base_url должно быть строкой."}

        spec_text = raw_spec_text or ""
        has_spec_text = bool(spec_text.strip())
        spec_url = (raw_spec_url or "").strip()
        base_url = (raw_base_url or "").strip()

        if not has_spec_text and not spec_url:
            return 400, {"error": "Укажите spec_text или spec_url для разбора OpenAPI."}
        if has_spec_text and spec_url:
            return 400, {"error": "Передайте либо spec_text, либо spec_url."}

        with self._lock:
            known_secrets = self._all_known_secrets_unlocked()

        try:
            if has_spec_text:
                if len(spec_text.encode("utf-8")) > MAX_OPENAPI_SPEC_BYTES:
                    return 400, {
                        "error": f"Спецификация OpenAPI превышает лимит {MAX_OPENAPI_SPEC_BYTES // 1024} КиБ."
                    }
                parsed_spec = parse_openapi_spec(spec_text, base_url=base_url)
            else:
                with self._scope_io_lock:
                    scope_text = read_scope_safe(self.scope_path)
                parsed_spec = fetch_and_parse_openapi_spec(
                    spec_url,
                    scope_text,
                    base_url=base_url,
                    cancel_event=cancel_event or self._shutdown_event,
                )
        except AssessmentCancelled as exc:
            return 499, {"error": _sanitize_assessment_text(str(exc), known_secrets)}
        except (AssessmentInputError, SSRFBlockedError, ResponseTooLarge, ValueError) as exc:
            return 400, {"error": _sanitize_assessment_text(str(exc), known_secrets)}
        except AssessmentTimedOut as exc:
            return 504, {"error": _sanitize_assessment_text(str(exc), known_secrets)}
        except OSError as exc:
            return 502, {
                "error": _sanitize_assessment_text(
                    f"Не удалось загрузить спецификацию OpenAPI: {type(exc).__name__}",
                    known_secrets,
                )
            }
        return 200, parsed_spec

    # ------------------------------------------------------------------
    # Scope disk caching & state snapshot / SSE pub/sub
    # ------------------------------------------------------------------
    def _stat_and_read_scope_unlocked(self) -> tuple[str, int | None, int | None]:
        try:
            st = self.scope_path.stat()
            return read_scope_safe(self.scope_path), st.st_mtime_ns, st.st_size
        except OSError:
            return "", None, None

    def _stat_and_read_scope(self) -> tuple[str, int | None, int | None]:
        with self._scope_io_lock:
            return self._stat_and_read_scope_unlocked()

    def _sync_scope_from_disk(self) -> None:
        with self._scope_io_lock:
            try:
                st = self.scope_path.stat()
                sig: tuple[int | None, int | None] = (st.st_mtime_ns, st.st_size)
            except OSError:
                sig = (None, None)

            with self._lock:
                cached_sig = (self._scope_mtime_ns, self._scope_size)
            if sig == cached_sig:
                return

            new_content = read_scope_safe(self.scope_path) if sig[0] is not None else ""
            with self._lock:
                self._scope_mtime_ns, self._scope_size = sig
                if new_content != self._scope.get("content"):
                    self._scope["content"] = new_content
                    self._state_seq += 1
                    self._emit_domain_unlocked("scope")

    def _snapshot_unlocked(self) -> dict:
        return {
            "state_seq": self._state_seq,
            "csrf_token": self._csrf_token,
            "session": copy.deepcopy(self._session),
            "health": copy.deepcopy(self._health),
            "scope": dict(self._scope),
            "messages": copy.deepcopy(self._messages),
            "pending_approval": copy.deepcopy(self._pending_approval),
            "caido_login": dict(self._caido_login),
            "logs": [dict(entry) for entry in self._logs],
        }

    # ------------------------------------------------------------------
    # Component delegation accessors (test/backwards-compat properties)
    # ------------------------------------------------------------------
    @property
    def _subscribers(self) -> set[queue.Queue]:
        return self._event_bus.subscribers

    @property
    def _build_proc(self) -> subprocess.Popen | None:
        return self._build_runner._proc

    @_build_proc.setter
    def _build_proc(self, proc: subprocess.Popen | None) -> None:
        self._build_runner._proc = proc

    @property
    def _caido_login(self) -> dict:
        return self._caido_login_runner._state

    @property
    def _login_gen(self) -> int:
        return self._caido_login_runner._gen

    @_login_gen.setter
    def _login_gen(self, val: int) -> None:
        self._caido_login_runner._gen = val

    @property
    def _login_proc(self) -> subprocess.Popen | None:
        return self._caido_login_runner._proc

    @_login_proc.setter
    def _login_proc(self, proc: subprocess.Popen | None) -> None:
        self._caido_login_runner._proc = proc

    @property
    def _login_name(self) -> str | None:
        return self._caido_login_runner._name

    @_login_name.setter
    def _login_name(self, name: str | None) -> None:
        self._caido_login_runner._name = name

    def get_state(self) -> dict:
        self._sync_scope_from_disk()
        with self._lock:
            return self._snapshot_unlocked()

    def get_state_seq(self) -> int:
        with self._lock:
            return self._state_seq

    def subscribe_with_snapshot(
        self, max_subscribers: int | None = None
    ) -> tuple[queue.Queue, dict]:
        """Atomically capture state snapshot and register a new SSE subscriber queue."""
        self._sync_scope_from_disk()
        with self._lock:
            q = self._event_bus.register(max_subscribers=max_subscribers)
            try:
                snapshot = self._snapshot_unlocked()
            except Exception:
                self._event_bus.remove(q)
                raise
        return q, snapshot

    def remove_subscriber(self, q: queue.Queue) -> None:
        self._event_bus.remove(q)

    def snapshot_and_drain(self, q: queue.Queue) -> tuple[dict, bool]:
        """Atomically drain stale queued SSE events and capture a fresh state snapshot."""
        self._sync_scope_from_disk()
        saw_eof = False
        with self._lock:
            with self._event_bus._sub_lock:
                while True:
                    try:
                        item = q.get_nowait()
                    except queue.Empty:
                        break
                    if item is None:
                        saw_eof = True
                snapshot = self._snapshot_unlocked()
        return snapshot, saw_eof

    def _publish_unlocked(
        self,
        event_name: str,
        payload_json: str,
        *,
        state_seq: int | None = None,
    ) -> None:
        """Publish an event while holding self._lock (strict _lock -> _sub_lock order)."""
        cur_seq = self._state_seq if state_seq is None else state_seq
        self._event_bus.publish(event_name, payload_json, state_seq=cur_seq)

    def _publish(
        self,
        event_name: str,
        payload_json: str,
        *,
        state_seq: int | None = None,
    ) -> None:
        cur_seq = state_seq if state_seq is not None else self.get_state_seq()
        self._event_bus.publish(event_name, payload_json, state_seq=cur_seq)

    def _emit_domain_unlocked(
        self,
        event_name: str,
        *,
        msg: dict | None = None,
    ) -> None:
        """Build and atomically enqueue a domain SSE event while holding self._lock."""
        if self._shutdown_event.is_set() or not self._event_bus.has_subscribers():
            return
        seq = self._state_seq
        if event_name == "state":
            payload_obj = self._snapshot_unlocked()
        elif event_name == "health":
            payload_obj = {"state_seq": seq, "health": copy.deepcopy(self._health)}
        elif event_name == "scope":
            payload_obj = {"state_seq": seq, "scope": dict(self._scope)}
        elif event_name == "session_status":
            payload_obj = {
                "state_seq": seq,
                "session": copy.deepcopy(self._session),
                "pending_approval": copy.deepcopy(self._pending_approval),
            }
        elif event_name == "caido_login":
            payload_obj = {"state_seq": seq, "caido_login": dict(self._caido_login)}
        elif event_name == "message":
            payload_obj = {
                "state_seq": seq,
                "message": copy.deepcopy(msg),
                "session": copy.deepcopy(self._session),
                "pending_approval": copy.deepcopy(self._pending_approval),
            }
        else:
            raise ValueError(f"Unknown SSE domain event: {event_name}")
        payload = json.dumps(payload_obj, ensure_ascii=False)
        self._publish_unlocked(event_name, payload, state_seq=seq)

    def _emit_event_unlocked(self, event_name: str, payload_obj: dict) -> None:
        """Build and atomically enqueue a custom SSE event while holding self._lock."""
        if self._shutdown_event.is_set() or not self._event_bus.has_subscribers():
            return
        payload = json.dumps(payload_obj, ensure_ascii=False)
        self._publish_unlocked(event_name, payload, state_seq=self._state_seq)

    def _broadcast_state(self) -> None:
        with self._lock:
            self._emit_domain_unlocked("state")

    def _append_log_unlocked(self, source: str, text: str) -> None:
        clean = strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        self._log_seq += 1
        entry = {
            "seq": self._log_seq,
            "ts": now_iso(),
            "source": source,
            "text": clean,
        }
        self._logs.append(entry)
        if not self._shutdown_event.is_set() and self._event_bus.has_subscribers():
            payload = json.dumps(entry, ensure_ascii=False)
            self._event_bus.publish("log", payload, state_seq=self._state_seq)

    def append_log(self, source: str, text: str) -> None:
        clean = strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        with self._lock:
            self._append_log_unlocked(source, clean)

    def _append_message_unlocked(self, msg: dict) -> bool:
        return self._rpc_reducer.append_message_unlocked(msg)

    @staticmethod
    def _truncate_tool_output(output: str) -> str:
        return truncate_tool_output(output)

    # ------------------------------------------------------------------
    # API Key & Model Discovery
    # ------------------------------------------------------------------
    def _effective_api_key_unlocked(self, provider: str | None = None) -> tuple[str, str]:
        prov = str(
            provider or self._session["flags"].get("provider") or "aimlapi"
        ).strip().lower()
        if prov not in VALID_PROVIDERS:
            return "", "none"
        override = self._api_key_overrides.get(prov, "")
        return resolve_api_key(
            prov,
            session_override=override,
            env=os.environ,
        )

    def _effective_api_key(self, provider: str | None = None) -> tuple[str, str]:
        with self._lock:
            return self._effective_api_key_unlocked(provider)

    def _llm_key_maps_unlocked(self) -> tuple[dict[str, bool], dict[str, str]]:
        keys_set: dict[str, bool] = {}
        key_sources: dict[str, str] = {}
        for prov in VALID_PROVIDERS:
            eff_key, src = self._effective_api_key_unlocked(prov)
            keys_set[prov] = bool(eff_key)
            key_sources[prov] = src
        return keys_set, key_sources

    def set_api_key(
        self, raw_key: str, provider: str | None = None
    ) -> tuple[int, dict]:
        if not isinstance(raw_key, str):
            return 400, {"error": "Поле api_key должно быть строкой"}
        if provider is not None and not isinstance(provider, str):
            return 400, {"error": "Поле provider должно быть строкой"}
        req_prov = provider.strip().lower() if provider is not None else ""
        if req_prov and req_prov not in VALID_PROVIDERS:
            return 400, {"error": f"Неизвестный провайдер: {req_prov}"}
        if not validate_api_key(raw_key):
            return 400, {
                "error": "API-ключ должен содержать только печатные ASCII-символы без пробелов и управляющих символов"
            }
        key = raw_key.strip()

        sync_rpc_provider: str | None = None
        sync_rpc_key: str | None = None
        sync_rpc_gen: int | None = None
        sync_rpc_proc: subprocess.Popen | None = None

        with self._lock:
            active_prov = str(
                self._session["flags"].get("provider") or "aimlapi"
            ).strip().lower()
            if active_prov not in VALID_PROVIDERS:
                active_prov = "aimlapi"
            target_prov = req_prov or active_prov
            for prev_val in self._api_key_overrides.values():
                if prev_val:
                    self._retired_secrets.add(prev_val)
            if not key:
                self._api_key_overrides.pop(target_prov, None)
                log_msg = f"API-ключ сессии ({target_prov}) сброшен."
            else:
                self._api_key_overrides[target_prov] = key
                log_msg = f"API-ключ ({target_prov}) задан в памяти сессии."

            if (
                self._session["status"] == "running"
                and self._client_proc is not None
                and target_prov == active_prov
            ):
                active_eff_key, _ = self._effective_api_key_unlocked(active_prov)
                sync_rpc_provider = active_prov
                sync_rpc_key = active_eff_key
                sync_rpc_gen = self._session_gen
                sync_rpc_proc = self._client_proc

            llm_health = dict(self._health.get("llm") or {})
            health_prov = str(
                llm_health.get("provider")
                or self._session["flags"].get("provider")
                or "aimlapi"
            ).strip().lower()
            if health_prov not in VALID_PROVIDERS:
                health_prov = "aimlapi"
            eff_key, key_source = self._effective_api_key_unlocked(health_prov)
            llm_health["api_key_set"] = bool(eff_key)
            llm_health["key_source"] = key_source
            keys_set, key_sources = self._llm_key_maps_unlocked()
            llm_health["api_keys_set"] = keys_set
            llm_health["key_sources"] = key_sources
            if not eff_key:
                llm_health["ok"] = False
                llm_health["detail"] = (
                    f"Не задан API-ключ {provider_env_key_name(health_prov)}"
                )
            elif not llm_health.get("ok") and (
                "ключ" in str(llm_health.get("detail") or "").lower()
            ):
                llm_health["detail"] = (
                    "API-ключ задан; обновите статус или запустите сессию"
                )
            self._health["llm"] = llm_health
            self._state_seq += 1
            self._append_log_unlocked("session", log_msg)
            if sync_rpc_provider is None:
                self._emit_domain_unlocked("health")

        if sync_rpc_provider is not None and sync_rpc_key is not None:
            ok_rpc, err_rpc = self._send_rpc_cmd(
                {
                    "cmd": "set_api_key",
                    "provider": sync_rpc_provider,
                    "api_key": sync_rpc_key,
                },
                expected_gen=sync_rpc_gen,
                expected_proc=sync_rpc_proc,
            )
            if not ok_rpc:
                err_msg = err_rpc or "Ошибка передачи API-ключа контейнеру сессии"
                with self._lock:
                    self._append_log_unlocked("error", err_msg)
                    if self._session_gen == sync_rpc_gen:
                        self._session["last_error"] = err_msg
                        self._state_seq += 1
                        self._emit_domain_unlocked("session_status")
                    self._emit_domain_unlocked("health")
                if self._session_gen != sync_rpc_gen:
                    return 409, {"error": err_msg}
                return 500, {"error": err_msg}
            with self._lock:
                self._emit_domain_unlocked("health")
        return 200, {"ok": True, "state": self.get_state()}

    def fetch_llm_models(
        self,
        provider: str | None = None,
        base_url: str | None = None,
        *,
        allow_custom_url: bool = False,
        confirm_base_url: bool = False,
    ) -> tuple[int, dict]:
        if provider is not None and not isinstance(provider, str):
            return 400, {
                "ok": False,
                "provider": "aimlapi",
                "error": "Поле provider должно быть строкой",
                "models": [],
            }
        if base_url is not None and not isinstance(base_url, str):
            return 400, {
                "ok": False,
                "provider": str(provider or "aimlapi"),
                "error": "Поле base_url должно быть строкой",
                "models": [],
            }

        with self._lock:
            cur_flags = dict(self._session["flags"])
            extra_secrets = self._all_known_secrets_unlocked()

        prov = (
            provider.strip().lower()
            if provider is not None and provider.strip()
            else str(cur_flags.get("provider") or "aimlapi").strip().lower()
        )
        if prov not in VALID_PROVIDERS:
            return 400, {
                "ok": False,
                "provider": prov,
                "error": f"Неизвестный провайдер: {prov}",
                "models": [],
            }

        with self._lock:
            eff_key, _ = self._effective_api_key_unlocked(prov)

        configured_explicit = (
            str(cur_flags.get("base_url") or "").strip()
            if prov == cur_flags.get("provider")
            else ""
        )
        configured_url = resolve_base_url(prov, configured_explicit)

        explicit_url = base_url.strip().rstrip("/") if base_url is not None else ""
        if explicit_url:
            if not validate_base_url(explicit_url):
                return 400, {
                    "ok": False,
                    "provider": prov,
                    "error": "Некорректный Base URL (ожидается http:// или https:// без учётных данных)",
                    "models": fallback_models_for(prov, explicit_url),
                }
            resolved_url = resolve_base_url(prov, explicit_url)
            if resolved_url != configured_url:
                if not allow_custom_url:
                    return 400, {
                        "ok": False,
                        "provider": prov,
                        "error": "Передача пользовательского base_url через GET запрещена; используйте POST /api/llm/models",
                        "models": fallback_models_for(prov, resolved_url),
                    }
                if not confirm_base_url:
                    return 400, {
                        "ok": False,
                        "provider": prov,
                        "error": "Требуется confirm_base_url=true для пользовательского Base URL",
                        "models": fallback_models_for(prov, resolved_url),
                    }
        else:
            resolved_url = configured_url

        return fetch_llm_models(
            self._opener,
            provider=prov,
            resolved_url=resolved_url,
            api_key=eff_key,
            extra_secrets=extra_secrets,
        )

    # ------------------------------------------------------------------
    # Health checks
    # ------------------------------------------------------------------
    def _probe_llm(
        self,
        *,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> dict:
        return self._health_coordinator.probe_llm(
            provider=provider,
            model=model,
            base_url=base_url,
        )

    def _probe_docker(self) -> dict:
        return self._health_coordinator.probe_docker()

    def check_caido_token_exists(self, docker_info: dict | None = None) -> bool | None:
        return self._health_coordinator.check_caido_token_exists(docker_info)

    def _cached_caido_token_exists(
        self, docker_info: dict | None, *, force: bool = False
    ) -> bool | None:
        return self._health_coordinator.cached_caido_token_exists(
            docker_info, force=force
        )

    def _probe_caido_http(self) -> dict:
        return probe_caido_http(self.caido_cert_path)

    def _probe_caido(self, docker_info: dict) -> dict:
        return self._health_coordinator.probe_caido(docker_info)

    def _health_probe_key_unlocked(self) -> tuple:
        return self._health_coordinator.health_probe_key_unlocked()

    def refresh_health(self) -> dict:
        custom_caido = (
            "_probe_caido" in self.__dict__
            or type(self)._probe_caido is not AppController._probe_caido
        )
        return self._health_coordinator.refresh_health(custom_caido=custom_caido)

    # ------------------------------------------------------------------
    # SCOPE.md API
    # ------------------------------------------------------------------
    def get_scope(self) -> dict:
        self._sync_scope_from_disk()
        with self._lock:
            return dict(self._scope)

    def set_scope(self, content: str) -> dict:
        with self._scope_io_lock:
            with self._lock:
                old_content = self._scope.get("content", "")
            write_scope_inplace(self.scope_path, content)
            actual_content, mtime_ns, size = self._stat_and_read_scope_unlocked()
            committed_content = actual_content if mtime_ns is not None else content
            with self._lock:
                self._scope_mtime_ns = mtime_ns
                self._scope_size = size
                has_messages = bool(self._messages) or self._session["history_bytes"] > 0
                if committed_content != old_content and has_messages:
                    self._scope["dirty_since_session"] = True
                self._scope["content"] = committed_content
                self._state_seq += 1
                scope_copy = dict(self._scope)
                self._append_log_unlocked("scope", "Файл SCOPE.md обновлён на хосте.")
                self._emit_domain_unlocked("scope")
            return scope_copy

    # ------------------------------------------------------------------
    # Container command building & supervision
    # ------------------------------------------------------------------
    def _resolve_security_mode(self, security: str, apparmor_loaded: bool) -> str:
        return self._session_supervisor.resolve_security_mode(security, apparmor_loaded)

    def _sandbox_recovery_hint(self, eff_sec: str | None = None) -> str:
        return self._session_supervisor.sandbox_recovery_hint(eff_sec)

    def build_client_container_cmd(
        self,
        *,
        client_name: str,
        ipc_vol: str,
        flags: dict,
        apparmor_loaded: bool,
        apparmor_enabled: bool | None = None,
        selinux_enforcing: bool | None = None,
        client_image: str | None = None,
        pass_api_key_via_env: bool = False,
        enable_assessment_tool: bool = False,
        require_apparmor: bool | None = None,
        client_network: str | None = None,
    ) -> list[str]:
        return self._session_supervisor.build_client_container_cmd(
            client_name=client_name,
            ipc_vol=ipc_vol,
            flags=flags,
            apparmor_loaded=apparmor_loaded,
            apparmor_enabled=apparmor_enabled,
            selinux_enforcing=selinux_enforcing,
            client_image=client_image,
            pass_api_key_via_env=pass_api_key_via_env,
            enable_assessment_tool=enable_assessment_tool,
            require_apparmor=require_apparmor,
            client_network=client_network,
        )

    def _stop_session_under_lifecycle_lock(
        self, *, reset_status: bool = True
    ) -> None:
        self._session_supervisor.stop_session_under_lifecycle_lock(
            reset_status=reset_status
        )

    def stop_session(self) -> dict:
        return self._session_supervisor.stop_session()

    def _validate_session_flags(
        self, cur_flags: dict, req_flags: dict | None
    ) -> tuple[dict | None, str | None]:
        return self._session_supervisor.validate_session_flags(cur_flags, req_flags)

    def start_session_with_status(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
    ) -> tuple[int, str | None]:
        return self._session_supervisor.start_session_with_status(
            req_flags, confirm_base_url=confirm_base_url
        )

    def start_session(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
    ) -> tuple[bool, str | None]:
        return self._session_supervisor.start_session(
            req_flags, confirm_base_url=confirm_base_url
        )

    def _fail_session(self, gen: int, message: str) -> None:
        self._session_supervisor.fail_session(gen, message)

    def _redact_session_line(
        self, text: str, eff_key: str, extra_secrets: tuple[str, ...]
    ) -> str:
        return self._session_supervisor.redact_session_line(text, eff_key, extra_secrets)

    def _is_session_aborted(self, gen: int, res: SessionResources) -> bool:
        return self._session_supervisor.is_session_aborted(gen, res)

    def _run_session_thread(self, gen: int, res: SessionResources) -> None:
        self._session_supervisor.run_session_thread(gen, res)

    @staticmethod
    def _new_assistant_message(
        msg_id: str,
        *,
        content: str = "",
        tool_calls: list | None = None,
        streaming: bool = False,
        usage: dict | None = None,
        finish_reason: str | None = None,
    ) -> dict:
        return new_assistant_message(
            msg_id,
            content=content,
            tool_calls=tool_calls,
            streaming=streaming,
            usage=usage,
            finish_reason=finish_reason,
        )

    def _find_message_unlocked(
        self, msg_id: str, *, streaming_only_if_empty: bool = False
    ) -> dict | None:
        return self._rpc_reducer.find_message_unlocked(
            msg_id, streaming_only_if_empty=streaming_only_if_empty
        )

    def _finalize_streaming_messages_unlocked(self) -> None:
        self._rpc_reducer.finalize_streaming_messages_unlocked()

    def _handle_rpc_event(self, gen: int, ev: dict) -> None:
        if isinstance(ev, dict):
            event_name = ev.get("event") or ev.get("type")
            if event_name == "assessment_request":
                self._handle_assessment_request_event(gen, ev)
                return
            if event_name == "assessment_catalog_request":
                self._handle_assessment_catalog_request_event(gen, ev)
                return
            if event_name == "assessment_cancel":
                self._handle_assessment_cancel_event(gen, ev)
                return
        self._rpc_reducer.handle_event(gen, ev)

    def _handle_assessment_cancel_event(self, gen: int, ev: dict) -> None:
        """Cancel an in-flight or queued chat assessment matching (gen, request_id)."""
        request_id = ev.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            return
        with self._lock:
            if gen != self._session_gen or self._shutdown_event.is_set():
                return
            key = (gen, request_id)
            if key not in self._cancelled_rpc_requests:
                self._cancelled_rpc_requests.append(key)
            cancelled = self._cancel_active_assessment_unlocked(
                source="chat",
                session_gen=gen,
                request_id=request_id,
            )
            if cancelled:
                self._append_log_unlocked(
                    "assessment",
                    "Запрошена отмена активной проверки из чата (таймаут/отмена клиента).",
                )

    def _handle_assessment_catalog_request_event(self, gen: int, ev: dict) -> None:
        """Reply to a chat assessment_catalog_request RPC event on container stdin."""
        request_id = ev.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            return

        with self._lock:
            if gen != self._session_gen or self._shutdown_event.is_set():
                return
            snap_proc = self._client_proc

        try:
            payload = self.get_assessment_catalog()
            if not isinstance(payload, dict):
                status = 500
                payload = {"error": "Некорректный формат каталога проверок"}
            else:
                status = 200
        except Exception as exc:
            status = 500
            payload = {
                "error": f"Ошибка получения каталога проверок: {type(exc).__name__}"
            }

        self._send_rpc_cmd(
            {
                "cmd": "assessment_catalog_result",
                "request_id": request_id,
                "status": status,
                "payload": payload,
            },
            expected_gen=gen,
            expected_proc=snap_proc,
        )

    def _handle_assessment_request_event(self, gen: int, ev: dict) -> None:
        """Dispatch pipe-based chat assessment_request in a daemon thread and reply on stdin."""
        request_id = ev.get("request_id")
        args = ev.get("args")
        if (
            not isinstance(request_id, str)
            or not request_id.strip()
            or not isinstance(args, dict)
        ):
            return

        with self._lock:
            if gen != self._session_gen or self._shutdown_event.is_set():
                return
            snap_proc = self._client_proc

        def _worker() -> None:
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
            self._assessment_rpc_ctx.session_gen = gen
            self._assessment_rpc_ctx.request_id = request_id
            try:
                status, payload = self.run_http_assessment(args, source="chat")
            except Exception as exc:
                status = 500
                payload = {
                    "error": f"Ошибка выполнения проверки: {type(exc).__name__}"
                }
            finally:
                self._assessment_rpc_ctx.session_gen = None
                self._assessment_rpc_ctx.request_id = None
            self._send_rpc_cmd(
                {
                    "cmd": "assessment_result",
                    "request_id": request_id,
                    "status": status,
                    "payload": payload,
                },
                expected_gen=gen,
                expected_proc=snap_proc,
            )

        threading.Thread(
            target=_worker,
            name=f"qwen-assessment-rpc-{gen}",
            daemon=True,
        ).start()

    # ------------------------------------------------------------------
    # Chat actions (pipe I/O outside _lock, with rollback on failure)
    # ------------------------------------------------------------------
    def _send_rpc_cmd(
        self,
        payload: dict,
        *,
        expected_gen: int | None = None,
        expected_proc: subprocess.Popen | None = None,
    ) -> tuple[bool, str | None]:
        with self._lock:
            if expected_gen is not None and self._session_gen != expected_gen:
                return False, "Сессия перезапущена или остановлена"
            proc = self._client_proc
            if expected_proc is not None and proc is not expected_proc:
                return False, "Контейнер сессии изменился"
        if proc is None or proc.stdin is None or proc.stdin.closed:
            return False, "Контейнер сессии не подключён"
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._rpc_write_lock:
            try:
                if proc.stdin.closed:
                    return False, "Контейнер сессии не подключён"
                proc.stdin.write(line)
                proc.stdin.flush()
                return True, None
            except (OSError, ValueError) as exc:
                return False, f"Ошибка записи в stdin контейнера: {exc}"

    def send_prompt(self, text: str) -> tuple[int, dict]:
        if not isinstance(text, str) or not text.strip():
            return 400, {"error": "Текст запроса не должен быть пустым"}
        if text.strip() == "/new":
            return self.new_chat()

        with self._lock:
            active_prov = str(
                self._session["flags"].get("provider") or "aimlapi"
            ).strip().lower()
            if active_prov not in VALID_PROVIDERS:
                active_prov = "aimlapi"
            eff_key, _ = self._effective_api_key_unlocked(active_prov)
            if not eff_key:
                env_name = provider_env_key_name(active_prov)
                return 400, {
                    "error": (
                        f"Не задан API-ключ {env_name}. "
                        "Укажите ключ в панели «Провайдер и модель» перед отправкой сообщения."
                    )
                }
            if self._session["status"] != "running":
                return 409, {"error": "Сессия не запущена"}
            if self._session["phase"] != "idle" or self._pending_approval is not None:
                return 409, {"error": "Дождитесь завершения текущего шага"}
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            user_msg = {
                "id": str(uuid.uuid4()),
                "role": "user",
                "content": text,
                "ts": now_iso(),
            }
            trimmed = self._append_message_unlocked(user_msg)
            self._session["phase"] = "thinking"
            self._session["last_error"] = None
            self._state_seq += 1
            self._emit_domain_unlocked(
                "state" if trimmed else "message", msg=user_msg
            )

        ok, err = self._send_rpc_cmd(
            {"cmd": "prompt", "text": text},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if not ok:
            with self._lock:
                if self._session_gen != snap_gen:
                    return 409, {"error": "Сессия перезапущена или остановлена"}
                self._messages = [
                    m for m in self._messages if m.get("id") != user_msg["id"]
                ]
                self._session["phase"] = "idle"
                self._session["last_error"] = err
                self._state_seq += 1
                self._emit_domain_unlocked("state")
            return 500, {"error": err or "Ошибка отправки команды"}
        return 200, {"ok": True}

    def cancel_turn(self) -> tuple[int, dict]:
        """Request cancellation of the currently active assistant/tool turn."""
        with self._lock:
            if self._session["status"] != "running":
                return 409, {"error": "Сессия не запущена"}
            if self._session["phase"] not in (
                "thinking",
                "streaming",
                "running_tool",
                "waiting_approval",
            ):
                return 409, {"error": "Нет активного шага для отмены"}
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            self._cancel_active_assessment_unlocked(
                source="chat", session_gen=snap_gen
            )
            self._assessment_cancel_event.set()
        ok, err = self._send_rpc_cmd(
            {"cmd": "cancel"},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if not ok:
            with self._lock:
                stale = self._session_gen != snap_gen
            if stale:
                return 409, {"error": "Сессия перезапущена или остановлена"}
            self.append_log("error", err or "Ошибка отправки отмены")
            return 500, {"error": err or "Ошибка отправки команды"}
        self.append_log("session", "Запрошена отмена текущего шага.")
        return 200, {"ok": True}

    def send_approval(self, call_id: str, allow: bool) -> tuple[int, dict]:
        if not isinstance(call_id, str) or not call_id or not isinstance(allow, bool):
            return 400, {"error": "Требуются поля id (str) и allow (bool)"}

        with self._lock:
            pa = self._pending_approval
            if pa is None or pa.get("id") != call_id:
                return 409, {"error": "Нет ожидающего подтверждения с таким id"}
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            prev_pa = copy.deepcopy(pa)
            prev_phase = self._session["phase"]
            had_prev_arg = call_id in self._pending_args_by_id
            prev_arg = self._pending_args_by_id.get(call_id)
            self._pending_args_by_id[call_id] = pa.get("arguments") or {}
            self._pending_approval = None
            self._session["phase"] = "running_tool" if allow else "thinking"
            self._state_seq += 1
            self._emit_domain_unlocked("session_status")

        ok, err = self._send_rpc_cmd(
            {"cmd": "approval", "id": call_id, "allow": allow},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if not ok:
            with self._lock:
                if self._session_gen != snap_gen:
                    return 409, {"error": "Сессия перезапущена или остановлена"}
                self._pending_approval = prev_pa
                self._session["phase"] = prev_phase
                if had_prev_arg and prev_arg is not None:
                    self._pending_args_by_id[call_id] = prev_arg
                else:
                    self._pending_args_by_id.pop(call_id, None)
                self._session["last_error"] = err
                self._state_seq += 1
                self._emit_domain_unlocked("session_status")
            return 500, {"error": err or "Ошибка отправки подтверждения"}
        return 200, {"ok": True}

    def set_bypass_permissions(self, enabled: bool) -> tuple[int, dict]:
        """Toggle Bypass Permissions immediately and sync with a running RPC client."""
        if not isinstance(enabled, bool):
            return 400, {"error": "Поле enabled должно быть булевым"}

        log_msg = (
            "Bypass Permissions включён."
            if enabled
            else "Bypass Permissions выключен."
        )
        with self._lock:
            status = self._session["status"]
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            has_proc = snap_proc is not None
            if status == "starting":
                self._pending_bypass_override = enabled
                self._session["flags"]["bypass_permissions"] = enabled
                self._state_seq += 1
                self._append_log_unlocked("session", log_msg)
                self._emit_domain_unlocked("session_status")
                is_running = False
            else:
                is_running = status == "running"

        if is_running and has_proc:
            ok, err = self._send_rpc_cmd(
                {"cmd": "set_bypass", "enabled": enabled},
                expected_gen=snap_gen,
                expected_proc=snap_proc,
            )
            if not ok:
                with self._lock:
                    stale = self._session_gen != snap_gen
                if stale:
                    return 409, {"error": "Сессия перезапущена или остановлена"}
                err_msg = err or "Ошибка отправки set_bypass"
                self.append_log("error", err_msg)
                return 500, {"error": err_msg}

        if status != "starting":
            with self._lock:
                if self._session_gen != snap_gen and status == "running":
                    return 409, {"error": "Сессия перезапущена или остановлена"}
                self._session["flags"]["bypass_permissions"] = enabled
                if (
                    self._session["status"] == "running"
                    and enabled
                    and self._pending_approval is not None
                    and self._pending_approval.get("allow_bypass", True) is not False
                ):
                    pa = self._pending_approval
                    call_id = pa.get("id")
                    if call_id:
                        self._pending_args_by_id[str(call_id)] = pa.get("arguments") or {}
                    self._pending_approval = None
                    self._session["phase"] = "running_tool"
                self._state_seq += 1
                self._append_log_unlocked("session", log_msg)
                self._emit_domain_unlocked("session_status")

        return 200, self.get_state()

    def new_chat(self) -> tuple[int, dict]:
        with self._lock:
            status = self._session["status"]
            phase = self._session["phase"]
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            if status == "running":
                if phase != "idle" or self._pending_approval is not None:
                    return 409, {"error": "Нельзя очистить чат во время выполнения запроса"}
                send_to_container = True
            else:
                send_to_container = False
                self._messages = []
                self._streaming_msg_by_id.clear()
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._session["history_bytes"] = 0
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False
                self._state_seq += 1
                self._emit_domain_unlocked("state")

        if send_to_container:
            ok, err = self._send_rpc_cmd(
                {"cmd": "new"},
                expected_gen=snap_gen,
                expected_proc=snap_proc,
            )
            if not ok:
                with self._lock:
                    if self._session_gen != snap_gen:
                        return 409, {"error": "Сессия перезапущена или остановлена"}
                return 500, {"error": err or "Ошибка отправки /new"}
        return 200, {"ok": True}

    # ------------------------------------------------------------------
    # Background docker build & caido-login (delegated to runners.py)
    # ------------------------------------------------------------------
    @staticmethod
    def _build_plan() -> tuple[tuple[str | None, str], ...]:
        return BuildRunner.build_plan()

    def start_build(self, *, no_cache: bool = False) -> tuple[int, dict]:
        return self._build_runner.start(no_cache=no_cache)

    def _run_build_thread(
        self,
        builds: tuple[tuple[str | None, str], ...] | None = None,
        *,
        no_cache: bool = False,
    ) -> None:
        self._build_runner.run(builds, no_cache=no_cache)

    def _parse_caido_login_text(self, text: str) -> None:
        self._caido_login_runner.parse_text(text)

    def start_caido_login(self) -> tuple[int, dict]:
        return self._caido_login_runner.start()

    def _run_caido_login_thread(self, lgen: int, name: str) -> None:
        self._caido_login_runner.run(lgen, name)

    def stop_caido_login(self) -> tuple[int, dict]:
        return self._caido_login_runner.stop()

    def shutdown(self) -> None:
        if self._shutdown_event.is_set():
            return
        self._shutdown_event.set()
        with self._lock:
            self._cancel_active_assessment_unlocked()
            self._assessment_cancel_event.set()
        self._caido_login_runner.stop()
        self._build_runner.shutdown()
        with self._lifecycle_lock:
            self._stop_session_under_lifecycle_lock(reset_status=False)
        self._event_bus.shutdown()
