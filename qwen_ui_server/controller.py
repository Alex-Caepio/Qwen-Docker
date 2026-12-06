"""Session controller, RPC state machine, lifecycle locking, and SSE pub/sub."""

from __future__ import annotations

import collections
import copy
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time
import uuid

from .assessment_coordinator import (
    AssessmentCoordinator,
    assessment_body_secrets as _assessment_body_secrets,  # noqa: F401
    build_assessment_meta as _build_assessment_meta,  # noqa: F401
    extract_safe_assessment_p1_meta as _extract_safe_assessment_p1_meta,  # noqa: F401
    sanitize_assessment_output as _sanitize_assessment_output,  # noqa: F401
    sanitize_assessment_text as _sanitize_assessment_text,  # noqa: F401
)
from .assessment_runner import (
    get_assessment_catalog,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
    run_access_comparison,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
    run_assessment,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
)
from .api_assessment import (
    run_api_assessment,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
)
from .constants import (
    BASE_DIR,
    CLIENT_IMAGE_NAME,
    DEFAULT_PORT,
    MAX_LOGS,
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
from .http_client import build_safe_opener
from .llm_probe import fallback_models_for, fetch_llm_models
from .openapi_assessment import (
    fetch_and_parse_openapi_spec,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
    parse_openapi_spec,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
)
from .scope_policy import (  # noqa: F401 - exception re-exports preserved for existing callers/tests
    AssessmentCancelled,
    AssessmentInputError,
    AssessmentTimedOut,
    ResponseTooLarge,
)
from .rpc_reducer import RpcEventReducer, new_assistant_message, truncate_tool_output
from .runners import BuildRunner, CaidoLoginRunner
from .session_supervisor import SessionSupervisor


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

        # Strict lock acquisition order: _lifecycle_lock -> _lock -> _event_bus._sub_lock.
        # _scope_io_lock -> _lock -> _event_bus._sub_lock (never acquire _scope_io_lock under _lock).
        # _rpc_write_lock is never acquired while holding _lock.
        self._lifecycle_lock = threading.Lock()
        self._lock = threading.RLock()
        self._rpc_write_lock = threading.Lock()
        self._scope_io_lock = threading.Lock()
        self._event_bus = EventBus()
        self._shutdown_event = threading.Event()
        self._api_key_overrides: dict[str, str] = {}
        self._retired_secrets: collections.deque[str] = collections.deque(maxlen=512)
        self._bootstrap_codes: dict[str, float] = {}
        self._assessment_coordinator = AssessmentCoordinator(
            self,
            hooks_module=sys.modules[__name__],
            chat_assessment_rpm=chat_assessment_rpm,
        )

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

    @property
    def chat_assessment_rpm(self) -> int:
        return self._assessment_coordinator.chat_assessment_rpm

    @chat_assessment_rpm.setter
    def chat_assessment_rpm(self, value: int) -> None:
        self._assessment_coordinator.chat_assessment_rpm = value

    @property
    def _chat_assessment_window_seconds(self) -> float:
        return self._assessment_coordinator.chat_assessment_window_seconds

    @property
    def _chat_assessment_timestamps(self) -> collections.deque[float]:
        return self._assessment_coordinator.chat_assessment_timestamps

    @property
    def _assessment_lock(self) -> threading.Lock:
        return self._assessment_coordinator.lock

    @property
    def _assessment_cancel_event(self) -> threading.Event:
        return self._assessment_coordinator.cancel_event

    @property
    def _active_assessment(self) -> dict | None:
        return self._assessment_coordinator.active_assessment

    @_active_assessment.setter
    def _active_assessment(self, value: dict | None) -> None:
        self._assessment_coordinator.active_assessment = value

    @property
    def _pending_assessment_cancel(self) -> str | None:
        return self._assessment_coordinator.pending_cancel

    @_pending_assessment_cancel.setter
    def _pending_assessment_cancel(self, value: str | None) -> None:
        self._assessment_coordinator.pending_cancel = value

    @property
    def _cancelled_rpc_requests(self) -> collections.deque[tuple[int, str]]:
        return self._assessment_coordinator.cancelled_rpc_requests

    @_cancelled_rpc_requests.setter
    def _cancelled_rpc_requests(self, value: collections.deque[tuple[int, str]]) -> None:
        self._assessment_coordinator.cancelled_rpc_requests = value

    @property
    def _assessment_rpc_ctx(self) -> threading.local:
        return self._assessment_coordinator.rpc_ctx

    @property
    def _assessment_tool_token(self) -> str:
        return self._assessment_coordinator.tool_token

    @_assessment_tool_token.setter
    def _assessment_tool_token(self, value: str) -> None:
        self._assessment_coordinator.tool_token = value

    def _cancel_active_assessment_unlocked(
        self,
        *,
        source: str | None = None,
        session_gen: int | None = None,
        request_id: str | None = None,
    ) -> bool:
        return self._assessment_coordinator.cancel_active_unlocked(
            source=source, session_gen=session_gen, request_id=request_id
        )

    def run_http_assessment(
        self, body: dict, *, source: str = "ui"
    ) -> tuple[int, dict]:
        """Run bounded checks using the current on-disk scope, one run at a time."""
        return self._assessment_coordinator.run_http_assessment(body, source=source)

    def cancel_http_assessment(self) -> dict:
        """Signal cancellation for any active host-side HTTP/API assessment."""
        return self._assessment_coordinator.cancel_http_assessment()

    def authorize_assessment_tool(self, candidate: str) -> bool:
        """Authenticate the Qwen client's narrow assessment-only endpoint."""
        return self._assessment_coordinator.authorize_tool_token(candidate)

    def get_assessment_catalog(self) -> dict:
        """Return the canonical assessment catalog from the runner."""
        return self._assessment_coordinator.get_catalog()

    def parse_openapi(
        self, body: dict, *, cancel_event: threading.Event | None = None
    ) -> tuple[int, dict]:
        """Parse an OpenAPI/Swagger spec from text or an explicitly scoped URL."""
        return self._assessment_coordinator.parse_openapi(body, cancel_event=cancel_event)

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
                    try:
                        self._retired_secrets.remove(prev_val)
                    except ValueError:
                        pass
                    self._retired_secrets.append(prev_val)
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
        self._assessment_coordinator.handle_rpc_cancel(gen, ev)

    def _handle_assessment_catalog_request_event(self, gen: int, ev: dict) -> None:
        """Reply to a chat assessment_catalog_request RPC event on container stdin."""
        self._assessment_coordinator.handle_rpc_catalog_request(gen, ev)

    def _handle_assessment_request_event(self, gen: int, ev: dict) -> None:
        """Dispatch pipe-based chat assessment_request in a daemon thread and reply on stdin."""
        self._assessment_coordinator.handle_rpc_request(gen, ev)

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
