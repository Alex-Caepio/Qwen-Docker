"""Host-side assessment coordinator: execution, concurrency/rate limits, cancellation, and SSE sanitization."""

from __future__ import annotations

import collections
import copy
import math
import os
import secrets
import threading
import time
import urllib.parse
import uuid

from qwen_common import (
    is_sensitive_query_key,
    parse_raw_http_head,
    redact_secret,
    redact_url_credentials,
    split_http_url,
)

from .constants import (
    CHAT_ASSESSMENT_WINDOW_SECONDS,
    DEFAULT_CHAT_ASSESSMENT_RPM,
    DEFAULT_PORT,
    MAX_OPENAPI_SPEC_BYTES,
    now_utc_iso,
)
from .http_client import (
    SSRFBlockedError,
    is_sensitive_header_name,
    scoped_blocked_loopback_ports,
)
from .scope_policy import (
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    ResponseTooLarge,
    scoped_progress_callback,
)
from .host_probe import read_scope_safe
from .scanner_ingest import parse_scan_output
from .setup_vars import collect_setup_secrets


_AUTH_SCHEME_PREFIXES = ("bearer", "basic", "token", "apikey", "api-key", "oauth")


def is_trackable_secret_token(val: str) -> bool:
    """Return True if a token value is specific enough to redact without matching common words."""
    s = val.strip()
    if len(s) < 6:
        return False
    low = s.lower()
    if low in ("true", "false", "null", "none", "undefined"):
        return False
    if s.isalpha() and len(s) < 10:
        return False
    return True


def append_header_secret_variants(hdr_name: str, hdr_val: str, out: list[str]) -> None:
    """Extract raw header credential strings and bare tokens/cookie values into `out`."""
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
            if is_trackable_secret_token(val):
                out.append(val)
        return
    parts = cleaned.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEME_PREFIXES:
        bare = parts[1].strip()
        if is_trackable_secret_token(bare):
            out.append(bare)


def extract_raw_request_secrets(raw_request: str, out: list[str]) -> None:
    """Extract sensitive HTTP header values from a raw pasted HTTP/1.x request."""
    if not isinstance(raw_request, str) or not raw_request.strip():
        return
    parsed = parse_raw_http_head(raw_request, allow_leading_empty_lines=True)
    if parsed is None:
        return
    _, _, _, headers, _ = parsed
    for hdr_name, hdr_val in headers:
        if is_sensitive_header_name(hdr_name):
            append_header_secret_variants(hdr_name, hdr_val, out)


def extract_url_secrets(raw_url: str, out: list[str]) -> None:
    """Extract URL userinfo passwords and sensitive query parameter values into `out`."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return
    sp, err_code, _ = split_http_url(
        raw_url.strip(),
        allow_about_blank=False,
        allow_userinfo=True,
        allow_fragment=True,
        require_safe_path=False,
    )
    if err_code is not None or sp is None:
        return
    if sp.password and is_trackable_secret_token(sp.password):
        out.append(sp.password)
    if sp.query:
        for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
            if is_sensitive_query_key(k) and is_trackable_secret_token(v):
                out.append(v.strip())


def extract_dict_secrets(obj: object, out: list[str]) -> None:
    """Collect sensitive credentials from request dictionaries and nested URLs."""
    if not isinstance(obj, dict):
        return
    for key in ("authorization", "cookie"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            append_header_secret_variants(key, val, out)
    for hdr_map_key in ("custom_headers", "headers"):
        hdr_map = obj.get(hdr_map_key)
        if isinstance(hdr_map, dict):
            for hdr_name, hdr_val in hdr_map.items():
                if (
                    isinstance(hdr_name, str)
                    and isinstance(hdr_val, str)
                    and hdr_val.strip()
                    and is_sensitive_header_name(hdr_name)
                ):
                    append_header_secret_variants(hdr_name, hdr_val, out)
    raw_req = obj.get("raw_request")
    if isinstance(raw_req, str) and raw_req.strip():
        extract_raw_request_secrets(raw_req, out)
    for url_key in ("url", "other_url", "readback_url", "openapi_url"):
        url_val = obj.get(url_key)
        if isinstance(url_val, str) and url_val.strip():
            extract_url_secrets(url_val, out)


def assessment_body_secrets(body: dict) -> tuple[str, ...]:
    """Extract credential strings from an assessment payload for defensive redaction."""
    secrets_list: list[str] = []
    extract_dict_secrets(body, secrets_list)
    for nested_key in ("owner", "other", "setup_request", "baseline"):
        extract_dict_secrets(body.get(nested_key), secrets_list)
    return tuple(dict.fromkeys(secrets_list))


def sanitize_assessment_text(text: object, extra_secrets: tuple[str, ...]) -> str:
    """Scrub URL credentials, auth headers, and known secrets from assessment text."""
    raw = "" if text is None else str(text)
    if not raw:
        return ""
    return redact_secret(raw, extra_secrets=extra_secrets)


def clean_assessment_single_line(
    raw: object, extra_secrets: tuple[str, ...], limit: int
) -> str:
    """Normalize whitespace, strip control characters, redact secrets, and truncate."""
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in raw)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return ""
    return sanitize_assessment_text(collapsed, extra_secrets)[:limit]


def sanitize_assessment_path(
    raw: object, extra_secrets: tuple[str, ...], limit: int = 256
) -> str:
    """Sanitize and redact URL paths for safe SSE diagnostics."""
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
    return sanitize_assessment_text(cleaned, extra_secrets)[:limit]


def sanitize_assessment_diagnostics(
    raw_diag: object, extra_secrets: tuple[str, ...]
) -> dict | None:
    """Allowlist and redact per-result diagnostics for SSE emission."""
    if not isinstance(raw_diag, dict):
        return None
    safe: dict = {}
    if "method" in raw_diag and isinstance(raw_diag["method"], str):
        safe["method"] = clean_assessment_single_line(raw_diag["method"], extra_secrets, 32)
    if "path" in raw_diag and isinstance(raw_diag["path"], str):
        safe["path"] = sanitize_assessment_path(raw_diag["path"], extra_secrets, 256)
    if "status" in raw_diag:
        st_val = raw_diag["status"]
        if st_val is None or (isinstance(st_val, int) and not isinstance(st_val, bool)):
            safe["status"] = st_val
    if "content_type" in raw_diag and isinstance(raw_diag["content_type"], str):
        ct_raw = raw_diag["content_type"].split(";", 1)[0].strip().lower()
        safe["content_type"] = clean_assessment_single_line(ct_raw, extra_secrets, 128)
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
            safe[tag_key] = clean_assessment_single_line(raw_diag[tag_key], extra_secrets, 32)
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
                    cleaned_k = clean_assessment_single_line(k_item, extra_secrets, 64)
                    if cleaned_k:
                        clean_items.append(cleaned_k)
                safe_bvp[list_key] = clean_items
        if safe_bvp:
            safe["baseline_vs_probe"] = safe_bvp
    return safe or None


def sanitize_assessment_output(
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
                "detail": sanitize_assessment_text(item.get("detail") or "", extra_secrets),
            }
            safe_diag = sanitize_assessment_diagnostics(item.get("diagnostics"), extra_secrets)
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
                "title": sanitize_assessment_text(item.get("title") or "", extra_secrets),
                "evidence": sanitize_assessment_text(item.get("evidence") or "", extra_secrets),
                "recommendation": sanitize_assessment_text(
                    item.get("recommendation") or "", extra_secrets
                ),
            }
            for tag_key in ("owasp_api", "cwe", "method"):
                tag_val = item.get(tag_key)
                if isinstance(tag_val, str):
                    clean_tag = clean_assessment_single_line(tag_val, extra_secrets, 32)
                    if clean_tag:
                        entry[tag_key] = clean_tag
            safe_findings.append(entry)
    return safe_results, safe_findings


def sanitize_sse_url(raw: object, extra_secrets: tuple[str, ...], limit: int = 512) -> str:
    """Scrub credentials from a URL before including it in an SSE event payload."""
    if not isinstance(raw, str) or not raw.strip():
        return ""
    scrubbed = redact_url_credentials(raw.strip())
    return sanitize_assessment_text(scrubbed, extra_secrets)[:limit]


def build_assessment_meta(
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
    safe_url = sanitize_assessment_text(safe_url, extra_secrets)[:2048]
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
        sanitize_assessment_text(raw_param.strip(), extra_secrets)[:64]
        if isinstance(raw_param, str) and raw_param.strip()
        else ""
    )
    raw_loc = body.get("parameter_location")
    norm_loc = raw_loc.strip().lower() if isinstance(raw_loc, str) else ""
    parameter_location = norm_loc if norm_loc in ("query", "json", "form") else ""
    raw_field = body.get("field")
    field = (
        sanitize_assessment_text(raw_field.strip(), extra_secrets)[:64]
        if isinstance(raw_field, str) and raw_field.strip()
        else ""
    )
    other_url = (
        sanitize_sse_url(body.get("other_url"), extra_secrets, limit=2048)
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


def extract_safe_assessment_p1_meta(
    result: object, extra_secrets: tuple[str, ...]
) -> dict:
    """Allowlist and sanitize optional runner metadata for assessment_finished SSE."""
    if not isinstance(result, dict):
        return {}
    meta: dict = {}

    raw_method = result.get("method")
    if isinstance(raw_method, str) and raw_method.strip():
        clean_method = sanitize_assessment_text(" ".join(raw_method.split()), extra_secrets)[:64]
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
                    entry[str_key] = sanitize_assessment_text(val.strip(), extra_secrets)[:limit]
            raw_item_method = item.get("method")
            if isinstance(raw_item_method, str) and raw_item_method.strip():
                entry["method"] = sanitize_assessment_text(
                    " ".join(raw_item_method.split()), extra_secrets
                )[:64]
            safe_item_url = sanitize_sse_url(item.get("url"), extra_secrets)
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
                cleaned = redact_url_credentials(val.strip()) if "://" in val else val.strip()
                safe_summary[key] = sanitize_assessment_text(cleaned, extra_secrets)[:160]
        for key in ("path_count", "endpoint_count"):
            val = raw_summary.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                safe_summary[key] = val
        raw_servers = raw_summary.get("server_urls")
        if isinstance(raw_servers, list):
            safe_summary["server_urls"] = [
                safe_u
                for s in raw_servers[:16]
                if (safe_u := sanitize_sse_url(s, extra_secrets, limit=256))
            ]
        raw_prefixes = raw_summary.get("version_prefixes")
        if isinstance(raw_prefixes, list):
            safe_summary["version_prefixes"] = [
                sanitize_assessment_text(p.strip(), extra_secrets)[:64]
                for p in raw_prefixes[:16]
                if isinstance(p, str) and p.strip()
            ]
        if safe_summary:
            meta["spec_summary"] = safe_summary

    return meta


class AssessmentCoordinator:
    """Manages host-side HTTP/Access/API assessments, OpenAPI parsing, rate limits, and cancellation."""

    def __init__(
        self,
        controller,
        *,
        hooks_module,
        chat_assessment_rpm: int | None = None,
    ) -> None:
        self._ctrl = controller
        self._hooks = hooks_module

        if chat_assessment_rpm is None:
            raw_rpm = (os.getenv("QWEN_CHAT_ASSESSMENT_RPM") or "").strip()
            if raw_rpm:
                try:
                    parsed_rpm = int(raw_rpm)
                    if parsed_rpm >= 0:
                        chat_assessment_rpm = parsed_rpm
                except ValueError:
                    pass
        elif isinstance(chat_assessment_rpm, bool) or not isinstance(chat_assessment_rpm, int):
            raise ValueError("chat_assessment_rpm must be an integer")

        self.chat_assessment_rpm: int = (
            DEFAULT_CHAT_ASSESSMENT_RPM if chat_assessment_rpm is None else chat_assessment_rpm
        )
        self.chat_assessment_window_seconds: float = CHAT_ASSESSMENT_WINDOW_SECONDS
        self.chat_assessment_timestamps: collections.deque[float] = collections.deque()

        self.lock = threading.Lock()
        self.cancel_event = threading.Event()
        self.active_assessment: dict | None = None
        self.pending_cancel: str | None = None
        self.cancelled_rpc_requests: collections.deque[tuple[int, str]] = collections.deque(maxlen=64)
        self.rpc_ctx = threading.local()
        self.tool_token = secrets.token_urlsafe(24)

    def cancel_active_unlocked(
        self,
        *,
        source: str | None = None,
        session_gen: int | None = None,
        request_id: str | None = None,
    ) -> bool:
        """Cancel an in-flight (not yet completed) assessment under controller._lock."""
        active = self.active_assessment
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
            self.cancel_event.set()
            return True
        if self.lock.locked():
            if request_id is not None:
                return False
            if source is None:
                self.pending_cancel = "all"
                return True
            if source == "chat":
                if session_gen is not None:
                    self.pending_cancel = f"chat:{session_gen}"
                elif self.pending_cancel != "all":
                    self.pending_cancel = "chat"
                return True
        return False

    def run_http_assessment(
        self, body: dict, *, source: str = "ui"
    ) -> tuple[int, dict]:
        """Run bounded checks using the current on-disk scope, one run at a time."""
        ctrl = self._ctrl
        hooks = self._hooks
        if ctrl.is_shutting_down():
            return 503, {"error": "Сервер завершает работу"}
        if not isinstance(body, dict):
            return 400, {"error": "Тело запроса должно быть JSON-объектом."}
        norm_source = "chat" if source == "chat" else "ui"
        raw_mode = body.get("mode")
        mode = "http" if raw_mode in (None, "") else raw_mode
        if mode not in ("http", "assessment", "access", "api"):
            return 400, {"error": "Неизвестный режим проверки."}
        if not self.lock.acquire(blocking=False):
            return 409, {"error": "Другая проверка уже выполняется."}
        eff_gen: int | None = None
        rpc_req_id = getattr(self.rpc_ctx, "request_id", None)
        recorded_chat_ts: float | None = None
        try:
            run_id = uuid.uuid4().hex
            run_cancel_event = threading.Event()
            rpc_gen = getattr(self.rpc_ctx, "session_gen", None)
            with ctrl._lock:
                if ctrl.is_shutting_down():
                    self.pending_cancel = None
                    return 503, {"error": "Сервер завершает работу"}
                if norm_source == "chat":
                    now_ts = hooks.time.monotonic()
                    window_s = max(0.001, float(self.chat_assessment_window_seconds))
                    rpm_limit = int(self.chat_assessment_rpm)
                    while (
                        self.chat_assessment_timestamps
                        and (now_ts - self.chat_assessment_timestamps[0]) >= window_s
                    ):
                        self.chat_assessment_timestamps.popleft()
                    if rpm_limit <= 0 or len(self.chat_assessment_timestamps) >= rpm_limit:
                        self.pending_cancel = None
                        ctrl._append_log_unlocked(
                            "assessment",
                            f"Отклонён запуск проверки из чата: превышен лимит {max(0, rpm_limit)}/мин.",
                        )
                        return 429, {
                            "error": (
                                f"Превышен лимит запусков проверок из чата "
                                f"({max(0, rpm_limit)} за 60 с). Повторите попытку позже."
                            )
                        }
                    self.chat_assessment_timestamps.append(now_ts)
                    recorded_chat_ts = now_ts

                eff_gen = (
                    rpc_gen
                    if rpc_gen is not None
                    else (
                        ctrl._session_gen
                        if norm_source == "chat"
                        and ctrl._session.get("status") in ("starting", "running")
                        else None
                    )
                )
                pending = self.pending_cancel
                self.pending_cancel = None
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
                    and (eff_gen, rpc_req_id) in self.cancelled_rpc_requests
                ):
                    pre_cancelled = True
                    self.cancelled_rpc_requests = collections.deque(
                        (
                            item
                            for item in self.cancelled_rpc_requests
                            if item != (eff_gen, rpc_req_id)
                        ),
                        maxlen=64,
                    )
                if (
                    norm_source == "chat"
                    and rpc_gen is not None
                    and rpc_gen != ctrl._session_gen
                ):
                    pre_cancelled = True
                if pre_cancelled:
                    run_cancel_event.set()
                    self.cancel_event.set()
                else:
                    self.cancel_event.clear()

                self.active_assessment = {
                    "run_id": run_id,
                    "source": norm_source,
                    "session_gen": eff_gen,
                    "request_id": rpc_req_id if norm_source == "chat" else None,
                    "cancel_event": run_cancel_event,
                    "completed": False,
                }
                known_secrets = ctrl._all_known_secrets_unlocked()

            all_secrets = known_secrets + assessment_body_secrets(body)
            base_meta = build_assessment_meta(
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
            with ctrl._lock:
                ctrl._append_log_unlocked(
                    "assessment",
                    f"Старт проверки ({norm_source}, режим={mode}, цель={safe_url})",
                )
                ctrl._emit_event_unlocked("assessment_started", started_payload)

            setup_secrets: list[str] = []
            try:
                with ctrl._scope_io_lock:
                    scope_text = read_scope_safe(ctrl.scope_path)
                runner = {
                    "access": hooks.run_access_comparison,
                    "api": hooks.run_api_assessment,
                }.get(mode, hooks.run_assessment)
                setup_secrets: list[str] = []

                def _emit_progress(**info) -> None:
                    if ctrl.is_shutting_down():
                        return
                    cur_secrets = tuple(
                        dict.fromkeys(all_secrets + tuple(setup_secrets))
                    )
                    progress_payload = {
                        **base_meta,
                        "status": "running",
                        "completed": int(info.get("completed") or 0),
                        "total": int(info.get("total") or 0),
                        "check": sanitize_assessment_text(
                            str(info.get("check") or ""), cur_secrets
                        )[:64],
                        "check_status": sanitize_assessment_text(
                            str(info.get("check_status") or ""), cur_secrets
                        )[:32],
                        "findings_count": int(info.get("findings_count") or 0),
                        "requests": int(info.get("requests") or 0),
                        "timestamp": now_utc_iso(),
                    }
                    with ctrl._lock:
                        if (
                            self.active_assessment is not None
                            and self.active_assessment.get("run_id") == run_id
                        ):
                            ctrl._emit_event_unlocked(
                                "assessment_progress", progress_payload
                            )

                with (
                    scoped_blocked_loopback_ports(getattr(ctrl, "port", DEFAULT_PORT)),
                    collect_setup_secrets() as collected_setup_secrets,
                    scoped_progress_callback(_emit_progress),
                ):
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
                safe_err = sanitize_assessment_text(str(exc), combined_secrets)
                finished_payload = {
                    **base_meta,
                    "results": [],
                    "findings": [],
                    "requests": 0,
                    "status": "error",
                    "error": safe_err,
                    "timestamp": now_utc_iso(),
                }
                with ctrl._lock:
                    if recorded_chat_ts is not None:
                        for idx in range(len(self.chat_assessment_timestamps) - 1, -1, -1):
                            if self.chat_assessment_timestamps[idx] == recorded_chat_ts:
                                del self.chat_assessment_timestamps[idx]
                                break
                    if self.active_assessment is not None:
                        self.active_assessment["completed"] = True
                    ctrl._append_log_unlocked(
                        "assessment",
                        f"Проверка отклонена ({norm_source}, режим={mode}, цель={safe_url}): {safe_err}",
                    )
                    ctrl._emit_event_unlocked("assessment_finished", finished_payload)
                return 400, {"error": safe_err}
            except Exception as exc:
                combined_secrets = tuple(
                    dict.fromkeys(all_secrets + tuple(setup_secrets))
                )
                safe_err = sanitize_assessment_text(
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
                with ctrl._lock:
                    if self.active_assessment is not None:
                        self.active_assessment["completed"] = True
                    ctrl._append_log_unlocked(
                        "assessment",
                        f"Сбой проверки ({norm_source}, режим={mode}, цель={safe_url}): {safe_err}",
                    )
                    ctrl._emit_event_unlocked("assessment_finished", finished_payload)
                raise

            with ctrl._lock:
                if self.active_assessment is not None:
                    self.active_assessment["completed"] = True
                cancelled = run_cancel_event.is_set()
                if cancelled:
                    self.cancel_event.set()

            combined_secrets = tuple(dict.fromkeys(all_secrets + tuple(setup_secrets)))
            safe_results, safe_findings = hooks._sanitize_assessment_output(
                result, combined_secrets
            )
            p1_meta = extract_safe_assessment_p1_meta(result, combined_secrets)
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
            with ctrl._lock:
                verb = "отменена" if cancelled else "завершена"
                ctrl._append_log_unlocked(
                    "assessment",
                    f"Проверка {verb} ({norm_source}, режим={mode}, цель={safe_url}, запросов={requests_count}, находок={len(safe_findings)})",
                )
                ctrl._emit_event_unlocked("assessment_finished", finished_payload)
            return 200, sanitized_result
        finally:
            with ctrl._lock:
                self.active_assessment = None
                self.pending_cancel = None
                if eff_gen is not None and rpc_req_id:
                    self.cancelled_rpc_requests = collections.deque(
                        (
                            item
                            for item in self.cancelled_rpc_requests
                            if item != (eff_gen, rpc_req_id)
                        ),
                        maxlen=64,
                    )
            self.lock.release()

    def cancel_http_assessment(self) -> dict:
        """Signal cancellation for any active host-side HTTP/API assessment."""
        with self._ctrl._lock:
            cancelling = self.cancel_active_unlocked()
            self.cancel_event.set()
        if cancelling:
            self._ctrl.append_log("assessment", "Запрошена отмена активной проверки.")
        return {"ok": True, "cancelling": cancelling}

    def authorize_tool_token(self, candidate: str) -> bool:
        """Authenticate the Qwen client's narrow assessment-only endpoint."""
        with self._ctrl._lock:
            token = self.tool_token
        return bool(candidate) and secrets.compare_digest(candidate, token)

    def get_catalog(self) -> dict:
        """Return a deep copy of the canonical assessment catalog."""
        return copy.deepcopy(self._hooks.get_assessment_catalog())

    def run_http_replay(self, body: dict) -> tuple[int, dict]:
        """Execute a bounded HTTP replay/redirect inspection request against SCOPE.md."""
        ctrl = self._ctrl
        hooks = self._hooks
        if ctrl.is_shutting_down():
            return 503, {"error": "Сервер завершает работу"}
        if not isinstance(body, dict):
            return 400, {"error": "Тело запроса должно быть JSON-объектом."}
        with ctrl._lock:
            known_secrets = ctrl._all_known_secrets_unlocked()
        all_secrets = tuple(dict.fromkeys(known_secrets + assessment_body_secrets(body)))
        with ctrl._scope_io_lock:
            scope_text = read_scope_safe(ctrl.scope_path)
        try:
            with scoped_blocked_loopback_ports(getattr(ctrl, "port", DEFAULT_PORT)):
                result = hooks.run_http_replay(
                    body,
                    scope_text,
                    cancel_event=ctrl.shutdown_event,
                )
        except AssessmentCancelled as exc:
            return 499, {"error": sanitize_assessment_text(str(exc), all_secrets)}
        except AssessmentTimedOut as exc:
            return 504, {"error": sanitize_assessment_text(str(exc), all_secrets)}
        except (AssessmentInputError, SSRFBlockedError, ResponseTooLarge, ValueError) as exc:
            return 400, {"error": sanitize_assessment_text(str(exc), all_secrets)}
        except OSError as exc:
            return 502, {
                "error": sanitize_assessment_text(
                    f"Ошибка HTTP-повтора: {type(exc).__name__}", all_secrets
                )
            }
        safe_result = hooks._redact_replay_result(result, all_secrets)
        safe_url = sanitize_sse_url(body.get("url"), all_secrets) or "-"
        ctrl.record_log(
            "assessment",
            f"HTTP Replay ({safe_url}): HTTP {safe_result.get('status')} ({safe_result.get('elapsed_ms')}мс)",
        )
        return 200, safe_result

    def ingest_scan(self, body: dict) -> tuple[int, dict]:
        """Parse nuclei/ffuf/httpx output offline against SCOPE.md with secret scrubbing."""
        ctrl = self._ctrl
        if ctrl.is_shutting_down():
            return 503, {"error": "Сервер завершает работу"}
        if not isinstance(body, dict):
            return 400, {"error": "Тело запроса должно быть JSON-объектом."}
        with ctrl._lock:
            known_secrets = ctrl._all_known_secrets_unlocked()
        all_secrets = tuple(dict.fromkeys(known_secrets + assessment_body_secrets(body)))
        with ctrl._scope_io_lock:
            scope_text = read_scope_safe(ctrl.scope_path)
        try:
            result = parse_scan_output(
                body.get("tool", "auto"),
                body.get("content"),
                scope_text,
                asset_id=body.get("asset_id", ""),
                extra_secrets=all_secrets,
            )
        except AssessmentInputError as exc:
            return 400, {"error": sanitize_assessment_text(str(exc), all_secrets)}
        ctrl.record_log(
            "assessment",
            f"Импорт сканера ({result['tool']}): обработано={result['parsed_items']}, "
            f"находок={len(result['findings'])}, вне scope={result['skipped_out_of_scope']}",
        )
        return 200, result

    def parse_openapi(
        self, body: dict, *, cancel_event: threading.Event | None = None
    ) -> tuple[int, dict]:
        """Parse an OpenAPI/Swagger spec from text or an explicitly scoped URL."""
        ctrl = self._ctrl
        hooks = self._hooks
        if ctrl.is_shutting_down():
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

        with ctrl._lock:
            known_secrets = ctrl._all_known_secrets_unlocked()

        try:
            if has_spec_text:
                if len(spec_text.encode("utf-8")) > MAX_OPENAPI_SPEC_BYTES:
                    return 400, {
                        "error": f"Спецификация OpenAPI превышает лимит {MAX_OPENAPI_SPEC_BYTES // 1024} КиБ."
                    }
                parsed_spec = hooks.parse_openapi_spec(spec_text, base_url=base_url)
            else:
                with ctrl._scope_io_lock:
                    scope_text = read_scope_safe(ctrl.scope_path)
                with scoped_blocked_loopback_ports(getattr(ctrl, "port", DEFAULT_PORT)):
                    parsed_spec = hooks.fetch_and_parse_openapi_spec(
                        spec_url,
                        scope_text,
                        base_url=base_url,
                        cancel_event=cancel_event or ctrl.shutdown_event,
                    )
        except AssessmentCancelled as exc:
            return 499, {"error": sanitize_assessment_text(str(exc), known_secrets)}
        except (AssessmentInputError, SSRFBlockedError, ResponseTooLarge, ValueError) as exc:
            return 400, {"error": sanitize_assessment_text(str(exc), known_secrets)}
        except AssessmentTimedOut as exc:
            return 504, {"error": sanitize_assessment_text(str(exc), known_secrets)}
        except OSError as exc:
            return 502, {
                "error": sanitize_assessment_text(
                    f"Не удалось загрузить спецификацию OpenAPI: {type(exc).__name__}",
                    known_secrets,
                )
            }
        return 200, parsed_spec

    def handle_rpc_cancel(self, gen: int, ev: dict) -> None:
        """Cancel an in-flight or queued chat assessment matching (gen, request_id)."""
        ctrl = self._ctrl
        request_id = ev.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            return
        with ctrl._lock:
            if gen != ctrl._session_gen or ctrl.is_shutting_down():
                return
            key = (gen, request_id)
            if key not in self.cancelled_rpc_requests:
                self.cancelled_rpc_requests.append(key)
            cancelled = self.cancel_active_unlocked(
                source="chat",
                session_gen=gen,
                request_id=request_id,
            )
            if cancelled:
                ctrl._append_log_unlocked(
                    "assessment",
                    "Запрошена отмена активной проверки из чата (таймаут/отмена клиента).",
                )

    def handle_rpc_catalog_request(self, gen: int, ev: dict) -> None:
        """Reply to a chat assessment_catalog_request RPC event on container stdin."""
        ctrl = self._ctrl
        request_id = ev.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            return

        with ctrl._lock:
            if gen != ctrl._session_gen or ctrl.is_shutting_down():
                return
            snap_proc = ctrl._client_proc

        try:
            payload = ctrl.get_assessment_catalog()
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

        ctrl._send_rpc_cmd(
            {
                "cmd": "assessment_catalog_result",
                "request_id": request_id,
                "status": status,
                "payload": payload,
            },
            expected_gen=gen,
            expected_proc=snap_proc,
        )

    def handle_rpc_request(self, gen: int, ev: dict) -> None:
        """Dispatch pipe-based chat assessment_request in a daemon thread and reply on stdin."""
        ctrl = self._ctrl
        request_id = ev.get("request_id")
        args = ev.get("args")
        if (
            not isinstance(request_id, str)
            or not request_id.strip()
            or not isinstance(args, dict)
        ):
            return

        with ctrl._lock:
            if gen != ctrl._session_gen or ctrl.is_shutting_down():
                return
            snap_proc = ctrl._client_proc

        def _worker() -> None:
            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl.is_shutting_down():
                    return
            self.rpc_ctx.session_gen = gen
            self.rpc_ctx.request_id = request_id
            try:
                status, payload = ctrl.run_http_assessment(args, source="chat")
            except Exception as exc:
                status = 500
                payload = {
                    "error": f"Ошибка выполнения проверки: {type(exc).__name__}"
                }
            finally:
                self.rpc_ctx.session_gen = None
                self.rpc_ctx.request_id = None
            ctrl._send_rpc_cmd(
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
