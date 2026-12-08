"""Session controller, RPC state machine, lifecycle locking, and SSE pub/sub."""

from __future__ import annotations

import collections
import copy
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import TYPE_CHECKING
import uuid

from qwen_common import DEFAULT_CLOUD_MAX_TOOL_STEPS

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
    MAX_BROWSER_WS_CLIENTS,
    MAX_LOGS,
    MAX_MESSAGES,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    WS_TICKET_TTL_SECONDS,
    history_limit_for_provider,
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
    env_require_apparmor,
)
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
from .runners import BuildRunner
from .session_supervisor import (
    FLOAT_TUNING_BOUNDS,
    INT_TUNING_BOUNDS,
    SAFE_PERSISTED_FLAG_KEYS,
    SessionSupervisor,
    validate_nullable_float_flag,
    validate_nullable_int_flag,
)

if TYPE_CHECKING:
    from .docker_ops import VncSocketDir


class AppController:
    """Manages session state, Docker containers, health checks, SCOPE.md, and SSE."""

    def __init__(
        self,
        *,
        base_dir: Path = BASE_DIR,
        initial_flags: dict | None = None,
        token: str | None = None,
        chat_assessment_rpm: int | None = None,
        state_file: Path | str | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.web_dir = base_dir / "web"
        self.scope_path = base_dir / "SCOPE.md"
        self.token = token or secrets.token_urlsafe(24)
        self._cookie_token = secrets.token_urlsafe(24)
        self._csrf_token = secrets.token_urlsafe(24)
        self.port: int = DEFAULT_PORT
        self._state_file: Path | None = (
            Path(state_file).expanduser() if state_file else None
        )

        # Strict lock acquisition order: _lifecycle_lock -> _lock -> _event_bus._sub_lock.
        # _scope_io_lock -> _lock -> _event_bus._sub_lock (never acquire _scope_io_lock under _lock).
        # _rpc_write_lock and _persist_lock are never acquired while holding _lock.
        self._lifecycle_lock = threading.Lock()
        self._lock = threading.RLock()
        self._rpc_write_lock = threading.Lock()
        self._scope_io_lock = threading.Lock()
        self._persist_lock = threading.Lock()
        self._persist_seq = 0
        self._persisted_seq = 0
        self._dirty = False
        self._event_bus = EventBus()
        self._shutdown_event = threading.Event()
        self._api_key_overrides: dict[str, str] = {}
        self._retired_secrets: collections.deque[str] = collections.deque(maxlen=512)
        self._bootstrap_codes: dict[str, float] = {}
        self._ws_tickets: dict[str, tuple[float, int]] = {}
        self._active_ws_sockets: set[socket.socket] = set()
        self._vnc_socket_dir: VncSocketDir | None = None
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
            "network": False,
            "login": False,
            "security": "auto",
            "bypass_permissions": False,
            "require_apparmor": env_req_aa,
            "host_network": False,
            "local_llm_uds": False,
            "provider": env_provider,
            "model": raw_env_model,
            "base_url": raw_env_url,
            "max_steps": None,
            "read_timeout": None,
            "max_tokens": None,
            "history_limit": None,
            "token_limit": None,
            "temperature": None,
        }

        restored_messages: list[dict] = []
        restored_logs: list[dict] = []
        restored_log_seq = 0
        if self._state_file is not None:
            saved_flags, saved_msgs, saved_logs, load_warn = self._load_persisted_state()
            if load_warn:
                env_warnings.append(load_warn)
            for k, v in saved_flags.items():
                flags[k] = v
            restored_messages = saved_msgs
            restored_logs = saved_logs
            restored_log_seq = max(
                (
                    int(entry["seq"])
                    for entry in restored_logs
                    if isinstance(entry.get("seq"), int)
                    and not isinstance(entry.get("seq"), bool)
                    and entry["seq"] > 0
                ),
                default=0,
            )

        if initial_flags:
            for k, v in initial_flags.items():
                if (
                    k
                    in (
                        "provider",
                        "model",
                        "base_url",
                        "bypass_permissions",
                        "require_apparmor",
                        "host_network",
                        "local_llm_uds",
                    )
                    and v is None
                ):
                    continue
                if k in SAFE_PERSISTED_FLAG_KEYS:
                    flags[k] = v

        for bkey in (
            "network",
            "login",
            "bypass_permissions",
            "require_apparmor",
            "host_network",
            "local_llm_uds",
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

        for ikey, (ilo, ihi) in INT_TUNING_BOUNDS.items():
            parsed_i, i_err = validate_nullable_int_flag(ikey, flags.get(ikey), ilo, ihi)
            if i_err is not None:
                env_warnings.append(f"Некорректный {ikey} проигнорирован ({i_err})")
                flags[ikey] = None
            else:
                flags[ikey] = parsed_i

        for fkey, (flo, fhi) in FLOAT_TUNING_BOUNDS.items():
            parsed_f, f_err = validate_nullable_float_flag(
                fkey, flags.get(fkey), flo, fhi
            )
            if f_err is not None:
                env_warnings.append(f"Некорректный {fkey} проигнорирован ({f_err})")
                flags[fkey] = None
            else:
                flags[fkey] = parsed_f

        active_url = resolve_base_url(provider, flags["base_url"])
        active_model = resolve_model(provider, flags["model"])
        eff_key, key_source = resolve_api_key(provider, session_override="")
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
        self._log_seq = restored_log_seq
        eff_hist_limit = (
            flags["history_limit"]
            if flags.get("history_limit") is not None
            else history_limit_for_provider(provider)
        )
        eff_max_steps = (
            flags["max_steps"]
            if flags.get("max_steps") is not None
            else self._resolve_host_max_steps()
        )
        self._session = {
            "status": "stopped",
            "phase": "idle",
            "flags": flags,
            "effective_security": None,
            "tools": [],
            "mcp_servers": {},
            "history_bytes": 0,
            "history_limit": eff_hist_limit,
            "step": 0,
            "max_steps": eff_max_steps,
            "step_limit_reached": False,
            "browser_enabled": False,
            "browser_takeover": False,
            "active_tool": None,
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
        self._messages: list[dict] = list(restored_messages)
        self._streaming_msg_by_id: dict[str, dict] = {}
        self._pending_approval: dict | None = None
        self._pending_args_by_id: dict[str, dict] = {}
        self._logs: collections.deque[dict] = collections.deque(
            restored_logs, maxlen=MAX_LOGS
        )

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

        self._rpc_reducer = RpcEventReducer(self)
        self._health_coordinator = HealthCoordinator(self)
        self._session_supervisor = SessionSupervisor(self)
        self._build_runner = BuildRunner(self)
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

    def issue_ws_ticket(
        self, *, ttl_seconds: float = WS_TICKET_TTL_SECONDS
    ) -> tuple[int, dict]:
        """Issue a single-use short-lived WS capability ticket bound to active session_gen."""
        now = time.monotonic()
        ttl = max(1.0, float(ttl_seconds))
        with self._lock:
            if self._shutdown_event.is_set() or self._session.get("status") not in (
                "starting",
                "running",
            ):
                return 409, {"error": "Сессия не запущена"}
            if not self._session.get("browser_enabled") or self._vnc_socket_dir is None:
                return 409, {"error": "Встроенный браузер недоступен в текущей сессии"}
            if not getattr(self._vnc_socket_dir, "socket_path", ""):
                return 409, {"error": "VNC-сокет браузера не настроен"}

            expired = [
                k for k, (exp, _gen) in self._ws_tickets.items() if exp <= now
            ]
            for k in expired:
                self._ws_tickets.pop(k, None)
            while len(self._ws_tickets) >= 64:
                oldest_key = next(iter(self._ws_tickets))
                self._ws_tickets.pop(oldest_key, None)

            ticket = secrets.token_urlsafe(24)
            self._ws_tickets[ticket] = (now + ttl, self._session_gen)

        ttl_out: int | float = int(ttl) if ttl.is_integer() else ttl
        return 200, {"ok": True, "ticket": ticket, "ttl_seconds": ttl_out}

    def consume_ws_ticket(self, ticket: str) -> tuple[bool, int | None]:
        """Consume a single-use WS ticket if unexpired and matching the current browser session."""
        if not ticket or not isinstance(ticket, str):
            return False, None
        now = time.monotonic()
        with self._lock:
            expired = [
                k for k, (exp, _gen) in self._ws_tickets.items() if exp <= now
            ]
            for k in expired:
                self._ws_tickets.pop(k, None)
            matched_key: str | None = None
            for k in self._ws_tickets:
                if secrets.compare_digest(ticket, k):
                    matched_key = k
            if matched_key is None:
                return False, None
            _exp, gen = self._ws_tickets.pop(matched_key)
            if (
                self._shutdown_event.is_set()
                or gen != self._session_gen
                or self._session.get("status") not in ("starting", "running")
                or not self._session.get("browser_enabled")
            ):
                return False, None
            return True, gen

    def get_vnc_target(self, expected_gen: int) -> str | None:
        """Return host VNC Unix socket path when session generation is active."""
        with self._lock:
            if (
                self._shutdown_event.is_set()
                or expected_gen != self._session_gen
                or self._session.get("status") not in ("starting", "running")
                or not self._session.get("browser_enabled")
                or self._vnc_socket_dir is None
            ):
                return None
            sock_path = str(getattr(self._vnc_socket_dir, "socket_path", "") or "")
            return sock_path or None

    def is_ws_session_active(self, expected_gen: int) -> bool:
        """Return True while the WS session generation and live browser remain active."""
        with self._lock:
            return (
                not self._shutdown_event.is_set()
                and expected_gen == self._session_gen
                and self._session.get("status") in ("starting", "running")
                and bool(self._session.get("browser_enabled"))
            )

    def register_ws_connection(
        self,
        expected_gen: int,
        sock: socket.socket,
        *,
        max_clients: int = MAX_BROWSER_WS_CLIENTS,
    ) -> bool:
        """Register an active browser WebSocket socket under concurrency cap."""
        with self._lock:
            if (
                self._shutdown_event.is_set()
                or expected_gen != self._session_gen
                or self._session.get("status") not in ("starting", "running")
                or not self._session.get("browser_enabled")
            ):
                return False
            if (
                max_clients is not None
                and max_clients >= 0
                and len(self._active_ws_sockets) >= max_clients
            ):
                return False
            self._active_ws_sockets.add(sock)
            return True

    def unregister_ws_connection(self, sock: socket.socket) -> None:
        """Remove a closed browser WebSocket socket from tracking."""
        with self._lock:
            self._active_ws_sockets.discard(sock)

    def close_all_ws_connections_unlocked(self) -> None:
        """Close all tracked browser WebSocket sockets and clear WS tickets under _lock."""
        self._ws_tickets.clear()
        sockets = list(self._active_ws_sockets)
        self._active_ws_sockets.clear()
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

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

    def get_state(self) -> dict:
        self._sync_scope_from_disk()
        with self._lock:
            return self._snapshot_unlocked()

    def get_state_since(self, since_seq: int | None = None) -> dict:
        """Return unchanged marker if since_seq matches current state_seq, else full snapshot."""
        self._sync_scope_from_disk()
        with self._lock:
            if since_seq is not None and since_seq == self._state_seq:
                return {"unchanged": True, "state_seq": self._state_seq}
            return self._snapshot_unlocked()

    def get_state_seq(self) -> int:
        with self._lock:
            return self._state_seq

    @staticmethod
    def _resolve_host_max_steps() -> int:
        raw = (os.getenv("LLM_MAX_STEPS") or "").strip()
        if raw:
            try:
                val = int(raw)
                if val > 0:
                    return val
            except ValueError:
                pass
        return DEFAULT_CLOUD_MAX_TOOL_STEPS

    def _redact_value_unlocked(self, value, extra_secrets: tuple[str, ...]):
        if isinstance(value, str):
            return redact_secret(value, extra_secrets=extra_secrets)
        if isinstance(value, list):
            return [self._redact_value_unlocked(item, extra_secrets) for item in value]
        if isinstance(value, dict):
            return {
                k: self._redact_value_unlocked(v, extra_secrets)
                for k, v in value.items()
            }
        return value

    def _all_persisted_redact_secrets_unlocked(self) -> tuple[str, ...]:
        secrets_list = list(self._all_known_secrets_unlocked())
        for tok in (
            self.token,
            self._cookie_token,
            self._csrf_token,
            self._assessment_tool_token,
        ):
            if tok:
                secrets_list.append(tok)
        return tuple(secrets_list)

    def _safe_flags_snapshot_unlocked(self) -> dict:
        cur = self._session.get("flags") or {}
        safe: dict = {}
        for key in SAFE_PERSISTED_FLAG_KEYS:
            if key in cur:
                val = cur[key]
                if key == "base_url" and isinstance(val, str) and val:
                    val = redact_url_credentials(val)
                safe[key] = val
        return safe

    def _load_persisted_state(
        self,
    ) -> tuple[dict, list[dict], list[dict], str | None]:
        sf = self._state_file
        if sf is None:
            return {}, [], [], None
        try:
            if sf.is_symlink():
                return {}, [], [], "Файл состояния UI является символической ссылкой и проигнорирован"
            if not sf.exists():
                return {}, [], [], None
            if not sf.is_file():
                return {}, [], [], "Путь файла состояния UI не является обычным файлом"
            raw_text = sf.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, ValueError, TypeError) as exc:
            return {}, [], [], f"Не удалось прочитать сохранённое состояние UI ({exc})"

        if not isinstance(data, dict):
            return {}, [], [], "Некорректный формат файла состояния UI"

        safe_flags: dict = {}
        raw_flags = data.get("flags")
        if isinstance(raw_flags, dict):
            for key in SAFE_PERSISTED_FLAG_KEYS:
                if key in raw_flags:
                    safe_flags[key] = raw_flags[key]

        restored_msgs: list[dict] = []
        raw_msgs = data.get("messages")
        if isinstance(raw_msgs, list):
            for entry in raw_msgs[-MAX_MESSAGES:]:
                if not isinstance(entry, dict):
                    continue
                msg = copy.deepcopy(entry)
                if msg.get("streaming") is True:
                    msg["streaming"] = False
                    if msg.get("content") or msg.get("reasoning"):
                        msg["interrupted"] = True
                restored_msgs.append(msg)

        restored_logs: list[dict] = []
        raw_logs = data.get("logs")
        if isinstance(raw_logs, list):
            for entry in raw_logs[-MAX_LOGS:]:
                if not isinstance(entry, dict):
                    continue
                text = entry.get("text")
                source = entry.get("source")
                if not isinstance(text, str) or not text:
                    continue
                seq_val = entry.get("seq")
                log_item: dict = {
                    "ts": str(entry.get("ts") or now_iso()),
                    "source": str(source or "session"),
                    "text": text,
                }
                if isinstance(seq_val, int) and not isinstance(seq_val, bool) and seq_val > 0:
                    log_item["seq"] = seq_val
                restored_logs.append(log_item)

        return safe_flags, restored_msgs, restored_logs, None

    def persist_state(self, *, force: bool = False) -> None:
        """Atomically persist non-secret UI state (flags, messages, logs) with 0600 mode."""
        sf = self._state_file
        if sf is None:
            return
        with self._lock:
            if not self._dirty and not force:
                return
            secrets_tuple = self._all_persisted_redact_secrets_unlocked()
            safe_flags = self._safe_flags_snapshot_unlocked()
            safe_messages = [
                self._redact_value_unlocked(copy.deepcopy(m), secrets_tuple)
                for m in self._messages[-MAX_MESSAGES:]
            ]
            safe_logs = [
                self._redact_value_unlocked(dict(entry), secrets_tuple)
                for entry in list(self._logs)[-MAX_LOGS:]
            ]
            self._persist_seq += 1
            seq = self._persist_seq
            self._dirty = False

        payload = json.dumps(
            {
                "version": 1,
                "saved_at": now_utc_iso(),
                "flags": safe_flags,
                "messages": safe_messages,
                "logs": safe_logs,
            },
            ensure_ascii=False,
        )

        with self._persist_lock:
            if seq <= self._persisted_seq:
                return
            tmp_path: str | None = None
            try:
                if sf.is_symlink():
                    return
                parent = sf.parent
                parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
                fd, tmp_path = tempfile.mkstemp(
                    prefix=".ui_state.", suffix=".tmp", dir=str(parent)
                )
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, sf)
                tmp_path = None
                try:
                    os.chmod(sf, 0o600)
                except OSError:
                    pass
                self._persisted_seq = seq
            except OSError:
                if tmp_path is not None:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    def export_chat(self) -> dict:
        """Export redacted chat messages, logs, safe session metadata, and markdown."""
        with self._lock:
            secrets_tuple = self._all_persisted_redact_secrets_unlocked()
            safe_flags = self._safe_flags_snapshot_unlocked()
            safe_session = {
                "status": self._session.get("status"),
                "phase": self._session.get("phase"),
                "flags": safe_flags,
                "history_bytes": self._session.get("history_bytes", 0),
                "history_limit": self._session.get("history_limit", 0),
                "step": self._session.get("step", 0),
                "max_steps": self._session.get("max_steps", DEFAULT_CLOUD_MAX_TOOL_STEPS),
                "step_limit_reached": bool(self._session.get("step_limit_reached")),
            }
            safe_messages = [
                self._redact_value_unlocked(copy.deepcopy(m), secrets_tuple)
                for m in self._messages
            ]
            safe_logs = [
                self._redact_value_unlocked(dict(entry), secrets_tuple)
                for entry in self._logs
            ]

        lines: list[str] = [
            "# Экспорт сессии Qwen Docker",
            "",
            f"- Экспортировано: {now_utc_iso()}",
            f"- Провайдер: {safe_flags.get('provider', 'aimlapi')}",
            f"- Модель: {resolve_model(str(safe_flags.get('provider') or 'aimlapi'), str(safe_flags.get('model') or ''))}",
            "",
            "## Диалог",
            "",
        ]
        for msg in safe_messages:
            role = str(msg.get("role") or "assistant")
            ts = str(msg.get("ts") or "")
            header = f"### {role}" + (f" ({ts})" if ts else "")
            if msg.get("name"):
                header += f" — {msg['name']}"
            lines.append(header)
            lines.append("")
            if msg.get("reasoning"):
                lines.append("<details><summary>Размышления модели</summary>")
                lines.append("")
                lines.append(str(msg["reasoning"]))
                lines.append("")
                lines.append("</details>")
                lines.append("")
            if msg.get("content"):
                lines.append(str(msg["content"]))
                lines.append("")
            if msg.get("tool_calls"):
                lines.append("```json")
                lines.append(json.dumps(msg["tool_calls"], ensure_ascii=False, indent=2))
                lines.append("```")
                lines.append("")

        return {
            "ok": True,
            "exported_at": now_utc_iso(),
            "session": safe_session,
            "messages": safe_messages,
            "logs": safe_logs,
            "markdown": "\n".join(lines),
        }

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
        self._dirty = True
        if not self._shutdown_event.is_set() and self._event_bus.has_subscribers():
            payload = json.dumps(entry, ensure_ascii=False)
            self._event_bus.publish("log", payload, state_seq=self._state_seq)

    def append_log(self, source: str, text: str) -> None:
        clean = strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        with self._lock:
            self._append_log_unlocked(source, clean)
        self.persist_state()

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

    def _health_probe_key_unlocked(self) -> tuple:
        return self._health_coordinator.health_probe_key_unlocked()

    def refresh_health(self) -> dict:
        return self._health_coordinator.refresh_health()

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
        vnc_socket_dir: str | Path | None = None,
        blocked_ui_port: int | None = None,
    ) -> list[str]:
        extra_kw: dict = {}
        if vnc_socket_dir is not None:
            extra_kw["vnc_socket_dir"] = vnc_socket_dir
        if blocked_ui_port is not None:
            extra_kw["blocked_ui_port"] = blocked_ui_port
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
            **extra_kw,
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
        preserve_messages: bool = False,
    ) -> tuple[int, str | None]:
        return self._session_supervisor.start_session_with_status(
            req_flags,
            confirm_base_url=confirm_base_url,
            preserve_messages=preserve_messages,
        )

    def start_session(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
        preserve_messages: bool = False,
    ) -> tuple[bool, str | None]:
        return self._session_supervisor.start_session(
            req_flags,
            confirm_base_url=confirm_base_url,
            preserve_messages=preserve_messages,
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
        reasoning: str | None = None,
        truncated: bool = False,
        incomplete_stream: bool = False,
        step_limit: bool = False,
        interrupted: bool = False,
    ) -> dict:
        return new_assistant_message(
            msg_id,
            content=content,
            tool_calls=tool_calls,
            streaming=streaming,
            usage=usage,
            finish_reason=finish_reason,
            reasoning=reasoning,
            truncated=truncated,
            incomplete_stream=incomplete_stream,
            step_limit=step_limit,
            interrupted=interrupted,
        )

    def _find_message_unlocked(
        self, msg_id: str, *, streaming_only_if_empty: bool = False
    ) -> dict | None:
        return self._rpc_reducer.find_message_unlocked(
            msg_id, streaming_only_if_empty=streaming_only_if_empty
        )

    def _finalize_streaming_messages_unlocked(
        self,
        *,
        mark_interrupted_if_nonempty: bool = False,
        force_interrupted: bool = False,
    ) -> None:
        self._rpc_reducer.finalize_streaming_messages_unlocked(
            mark_interrupted_if_nonempty=mark_interrupted_if_nonempty,
            force_interrupted=force_interrupted,
        )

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
            self._session["step"] = 0
            self._session["step_limit_reached"] = False
            self._session["last_error"] = None
            self._dirty = True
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
                self._session["step"] = 0
                self._session["last_error"] = err
                self._dirty = True
                self._state_seq += 1
                self._emit_domain_unlocked("state")
            self.persist_state()
            return 500, {"error": err or "Ошибка отправки команды"}
        self.persist_state()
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
                "waiting_takeover",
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
                self._dirty = True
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
                self._dirty = True
                self._state_seq += 1
                self._append_log_unlocked("session", log_msg)
                self._emit_domain_unlocked("session_status")

        self.persist_state()
        return 200, self.get_state()

    def set_browser_takeover(self, enabled: bool) -> tuple[int, dict]:
        """Toggle user Takeover mode for the embedded browser and sync with RPC client."""
        if not isinstance(enabled, bool):
            return 400, {"error": "Поле enabled должно быть булевым"}

        with self._lock:
            status = self._session.get("status")
            if status != "running":
                return 409, {"error": "Сессия не запущена"}
            if not self._session.get("browser_enabled"):
                return 409, {
                    "error": "Встроенный браузер недоступен в текущей конфигурации (например, режим seccomp)"
                }
            snap_gen = self._session_gen
            snap_proc = self._client_proc

        ok, err = self._send_rpc_cmd(
            {"cmd": "set_browser_takeover", "enabled": enabled},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if not ok:
            with self._lock:
                stale = self._session_gen != snap_gen
            if stale:
                return 409, {"error": "Сессия перезапущена или остановлена"}
            err_msg = err or "Ошибка отправки set_browser_takeover"
            self.append_log("error", err_msg)
            return 500, {"error": err_msg}

        log_msg = (
            "Управление браузером передано пользователю (Takeover)."
            if enabled
            else "Управление браузером возвращено агенту."
        )
        with self._lock:
            if self._session_gen != snap_gen:
                return 409, {"error": "Сессия перезапущена или остановлена"}
            self._session["browser_takeover"] = enabled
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
                self._session["step"] = 0
                self._session["step_limit_reached"] = False
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False
                self._dirty = True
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
        else:
            self.persist_state()
        return 200, {"ok": True}

    # ------------------------------------------------------------------
    # Background docker build (delegated to runners.py)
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

    def shutdown(self) -> None:
        if self._shutdown_event.is_set():
            return
        self._shutdown_event.set()
        with self._lock:
            self._cancel_active_assessment_unlocked()
            self._assessment_cancel_event.set()
        self._build_runner.shutdown()
        with self._lifecycle_lock:
            self._stop_session_under_lifecycle_lock(reset_status=False)
        with self._lock:
            self.close_all_ws_connections_unlocked()
            self._vnc_socket_dir = None
            self._session["browser_enabled"] = False
            self._session["browser_takeover"] = False
            self._session["active_tool"] = None
            if any(m.get("streaming") for m in self._messages):
                self._finalize_streaming_messages_unlocked(
                    mark_interrupted_if_nonempty=True
                )
                self._dirty = True
        self.persist_state()
        self._event_bus.shutdown()
