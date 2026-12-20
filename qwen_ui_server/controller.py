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
    run_http_replay,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
)
from .session_store import redact_recursive as _redact_recursive
from .api_assessment import (
    run_api_assessment,  # noqa: F401 - monkeypatch hook for AssessmentCoordinator
)
from . import llm_config_ops, session_state_ops
from .chat_settings import ChatSettings
from .chat_usage import normalize_evicted_usage
from .sqlite_history import SQLiteHistory
from .chat_history import HistoryError, JsonHistory
from .constants import (
    BASE_DIR,
    CLIENT_IMAGE_NAME,
    DEFAULT_PORT,
    MAX_BROWSER_WS_CLIENTS,
    MAX_LOGS,
    MAX_MESSAGES,
    SAFE_PERSISTED_FLAG_KEYS,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    WS_TICKET_TTL_SECONDS,
    history_limit_for_provider,
    normalize_provider,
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
    env_local_llm_uds,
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
from .http_client import build_safe_opener, scoped_blocked_loopback_ports
from .key_store import (
    KeyStore,
    KeyStoreError,
    KeyStoreUnavailableError,
    endpoint_id,
)
from .llm_probe import (
    allows_empty_api_key_for_url,
    fallback_models_for,
    fetch_llm_models,
)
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
from .session_store import (
    DEFAULT_SESSION_TITLE,
    build_llm_history_from_ui_messages,
    build_session_summary,
    clean_single_line,
    compute_history_bytes,
    derive_session_title,
    normalize_persisted_logs,
    normalize_persisted_messages,
    redact_recursive,
    sanitize_llm_history,
    sanitize_saved_flags,
    sanitize_session_state,
    validate_session_id,
)
from .session_supervisor import (
    FLOAT_TUNING_BOUNDS,
    INT_TUNING_BOUNDS,
    SessionSupervisor,
    validate_nullable_float_flag,
    validate_nullable_int_flag,
)

if TYPE_CHECKING:
    from .docker_ops import VncSocketDir


def _redact_replay_result(result: dict, extra_secrets: tuple[str, ...]) -> dict:
    """Recursively redact sensitive tokens from HTTP replay results."""
    redacted = _redact_recursive(result, extra_secrets=extra_secrets)
    return redacted if isinstance(redacted, dict) else dict(result)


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
        key_store: KeyStore | None = None,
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
        self._history: SQLiteHistory | JsonHistory | None = None
        if self._state_file:
            if self._state_file.suffix.lower() in {".sqlite3", ".sqlite", ".db"}:
                self._history = SQLiteHistory(self._state_file)
            else:
                self._history = JsonHistory(self._state_file)
        self.chat_settings = ChatSettings(self)
        self._history_revision: tuple[int, ...] | int | None = None
        self._pending_archives: dict[str, dict] = {}
        self._pending_deletes: set[str] = set()
        self._sessions_cache: dict[str, dict] = {}
        self._labels: dict[str, dict] = {}
        self._sessions_cache_secrets: tuple[str, ...] | None = None
        self._active_session_id: str = str(uuid.uuid4())
        self._active_session_title: str = ""
        self._active_session_created_at: str = now_utc_iso()
        self._active_session_updated_at: str = self._active_session_created_at
        self._evicted_usage: list[dict] = []
        self._llm_history: list[dict] = []
        self._llm_session_state: dict = {}
        self._restored_history_bytes: int = 0
        self._preserve_history_on_start: bool = False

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
        self._persist_timer: threading.Timer | None = None
        self._persist_debounce_seconds: float = 0.35
        self._event_bus = EventBus()
        self._shutdown_event = threading.Event()
        self._api_key_overrides: dict[str, str] = {}
        self._key_write_lock = threading.Lock()
        self._key_store = key_store if self._state_file is not None else None
        self._key_storage = "temporary" if self._state_file is None else "unavailable"
        self._saved_key_targets: dict[str, str] = {}
        if self._key_store is not None:
            self._key_storage = "available"
            for name in VALID_PROVIDERS:
                try:
                    saved = self._key_store.load(name)
                except KeyStoreUnavailableError:
                    self._key_storage = "unavailable"
                    self._key_store = None
                    self._api_key_overrides.clear()
                    self._saved_key_targets.clear()
                    break
                except KeyStoreError:
                    self._key_storage = "locked"
                    continue
                if saved is not None:
                    self._api_key_overrides[name], self._saved_key_targets[name] = saved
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

        env_warnings: list[str] = list(
            getattr(self._history, "init_warnings", ()) or ()
        )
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
                if k == "bypass_permissions":
                    continue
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
                if k in SAFE_PERSISTED_FLAG_KEYS or k == "bypass_permissions":
                    flags[k] = v

        flags = self._sanitize_flags_dict(
            flags, env_req_aa=env_req_aa, warnings_out=env_warnings
        )
        provider = str(flags["provider"])

        active_url = resolve_base_url(provider, flags["base_url"])
        active_model = resolve_model(provider, flags["model"])
        eff_key, key_source = self._effective_api_key_unlocked(provider, base_url=active_url)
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
            "active_session_id": self._active_session_id,
            "active_session_title": "",
            "save_status": "idle" if self._history else "disabled",
            "history_backend": "sqlite" if isinstance(self._history, SQLiteHistory) else (
                "json" if self._history else "memory"
            ),
            "status": "stopped",
            "phase": "idle",
            "flags": flags,
            "effective_security": None,
            "tools": [],
            "mcp_servers": {},
            "history_bytes": self._restored_history_bytes,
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
        initial_allows_empty = allows_empty_api_key_for_url(
            active_url,
            local_llm_uds=bool(flags.get("local_llm_uds")) or env_local_llm_uds(),
        )
        initial_llm_detail = (
            env_warnings[0]
            if env_warnings
            else (
                f"Не задан API-ключ {provider_env_key_name(provider)}"
                if (not eff_key and not initial_allows_empty)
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
                "key_storage": self._key_storage,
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

        self._rpc_reducer = RpcEventReducer(self)
        self._health_coordinator = HealthCoordinator(self)
        self._session_supervisor = SessionSupervisor(self)
        self._build_runner = BuildRunner(self)
        self._docker_apparmor_ok: bool = False

        self._opener = build_safe_opener()
        keys_set, key_sources = self._llm_key_maps_unlocked()
        self._health["llm"]["api_keys_set"] = keys_set
        self._health["llm"]["key_sources"] = key_sources
        self._sync_active_session_meta_unlocked()
        if self._history is not None:
            self._sync_sessions_cache_from_disk(force=True)

        for warn in env_warnings:
            self.append_log("session", warn)

    @staticmethod
    def _sanitize_flags_dict(
        raw_flags: dict,
        *,
        env_req_aa: bool = False,
        warnings_out: list[str] | None = None,
    ) -> dict:
        flags = dict(raw_flags)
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
            if (
                warnings_out is not None
                and raw_init_prov is not None
                and str(raw_init_prov).strip()
            ):
                warnings_out.append(
                    f"Неизвестный провайдер {provider!r} проигнорирован — используется aimlapi"
                )
            provider = "aimlapi"
        flags["provider"] = provider

        init_model = str(flags.get("model") or "").strip()
        if not validate_model_name(init_model):
            if warnings_out is not None:
                warnings_out.append("Некорректное начальное имя модели проигнорировано")
            init_model = ""
        flags["model"] = init_model

        init_url = str(flags.get("base_url") or "").strip().rstrip("/")
        if init_url and not validate_base_url(init_url):
            if warnings_out is not None:
                warnings_out.append("Некорректный начальный Base URL проигнорирован")
            init_url = ""
        flags["base_url"] = init_url

        for ikey, (ilo, ihi) in INT_TUNING_BOUNDS.items():
            parsed_i, i_err = validate_nullable_int_flag(ikey, flags.get(ikey), ilo, ihi)
            if i_err is not None:
                if warnings_out is not None:
                    warnings_out.append(f"Некорректный {ikey} проигнорирован ({i_err})")
                flags[ikey] = None
            else:
                flags[ikey] = parsed_i

        for fkey, (flo, fhi) in FLOAT_TUNING_BOUNDS.items():
            parsed_f, f_err = validate_nullable_float_flag(
                fkey, flags.get(fkey), flo, fhi
            )
            if f_err is not None:
                if warnings_out is not None:
                    warnings_out.append(f"Некорректный {fkey} проигнорирован ({f_err})")
                flags[fkey] = None
            else:
                flags[fkey] = parsed_f

        return flags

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

    def is_browser_takeover_active(self, expected_gen: int) -> bool:
        """Return True only when the active browser session has interactive takeover enabled."""
        with self._lock:
            return (
                not self._shutdown_event.is_set()
                and expected_gen == self._session_gen
                and self._session.get("status") in ("starting", "running")
                and bool(self._session.get("browser_enabled"))
                and bool(self._session.get("browser_takeover"))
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

    @staticmethod
    def _redact_replay_result(result: dict, extra_secrets: tuple[str, ...]) -> dict:
        redacted = _redact_recursive(result, extra_secrets=extra_secrets)
        return redacted if isinstance(redacted, dict) else dict(result)

    def run_http_replay(self, body: dict) -> tuple[int, dict]:
        """Run a bounded HTTP replay / redirect-chain inspection under SCOPE.md and SSRF controls."""
        return self._assessment_coordinator.run_http_replay(body)

    def ingest_scan(self, body: dict) -> tuple[int, dict]:
        """Parse structured nuclei/ffuf/httpx scan output offline against SCOPE.md."""
        return self._assessment_coordinator.ingest_scan(body)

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

    def _effective_active_title_unlocked(self) -> str:
        secrets_tuple = self._all_persisted_redact_secrets_unlocked()
        if self._active_session_title:
            return clean_single_line(
                redact_secret(self._active_session_title, extra_secrets=secrets_tuple),
                max_len=120,
            )
        for msg in self._messages:
            if isinstance(msg, dict) and msg.get("role") == "user":
                cand = clean_single_line(msg.get("content"), max_len=80)
                if cand:
                    return clean_single_line(
                        redact_secret(cand, extra_secrets=secrets_tuple),
                        max_len=80,
                    )
        return ""

    def _sync_active_session_meta_unlocked(self) -> None:
        self._session["active_session_id"] = self._active_session_id
        self._session["active_session_title"] = self._effective_active_title_unlocked()

    def _effective_llm_history_unlocked(self) -> list[dict]:
        if self._llm_history:
            return self._llm_history
        if self._messages:
            secrets_tuple = self._all_persisted_redact_secrets_unlocked()
            return build_llm_history_from_ui_messages(
                self._messages, extra_secrets=secrets_tuple
            )
        return []

    def _history_for_ready_sync_unlocked(self) -> list[dict]:
        if self._llm_history:
            return self._llm_history
        if self._messages and (
            self._preserve_history_on_start
            or any(
                isinstance(m, dict) and m.get("role") in ("assistant", "tool")
                for m in self._messages
            )
        ):
            secrets_tuple = self._all_persisted_redact_secrets_unlocked()
            return build_llm_history_from_ui_messages(
                self._messages, extra_secrets=secrets_tuple
            )
        return []

    def _build_active_session_record_unlocked(
        self,
        secrets_tuple: tuple[str, ...],
        *,
        updated_at: str | None = None,
        include_logs: bool = True,
    ) -> dict:
        safe_flags = self._safe_flags_snapshot_unlocked(extra_secrets=secrets_tuple)
        safe_messages = normalize_persisted_messages(
            self._messages, extra_secrets=secrets_tuple
        )
        if self._llm_history:
            safe_llm_history = sanitize_llm_history(
                self._llm_history, extra_secrets=secrets_tuple
            )
        elif safe_messages:
            safe_llm_history = build_llm_history_from_ui_messages(
                safe_messages, extra_secrets=secrets_tuple
            )
        else:
            safe_llm_history = []
        safe_session_state = sanitize_session_state(self._llm_session_state)
        provider = normalize_provider(safe_flags.get("provider"))
        hb = int(self._session.get("history_bytes") or 0)
        if hb <= 0 and safe_llm_history:
            hb = compute_history_bytes(safe_llm_history)
        hl = int(
            self._session.get("history_limit") or history_limit_for_provider(provider)
        )
        safe_logs = (
            normalize_persisted_logs(list(self._logs), extra_secrets=secrets_tuple)
            if include_logs
            else []
        )
        raw_title = self._active_session_title or derive_session_title(safe_messages)
        safe_title = clean_single_line(
            redact_secret(raw_title, extra_secrets=secrets_tuple), max_len=120
        ) or DEFAULT_SESSION_TITLE
        eff_updated = updated_at or self._active_session_updated_at or now_utc_iso()
        return {
            "version": 1,
            "id": self._active_session_id,
            "title": safe_title,
            "created_at": self._active_session_created_at or eff_updated,
            "updated_at": eff_updated,
            "flags": safe_flags,
            "messages": safe_messages,
            "evicted_usage": normalize_evicted_usage(self._evicted_usage, secrets_tuple),
            "llm_history": safe_llm_history,
            "session_state": safe_session_state,
            "history_bytes": hb,
            "history_limit": hl,
            "logs": safe_logs,
        }

    def _redact_summary_unlocked(
        self, summary: dict, secrets_tuple: tuple[str, ...]
    ) -> dict:
        item = copy.deepcopy(summary)
        sid = str(item.get("id") or "")
        item["is_active"] = sid == self._active_session_id
        item["title"] = (
            clean_single_line(
                redact_secret(str(item.get("title") or ""), extra_secrets=secrets_tuple),
                max_len=120,
            )
            or DEFAULT_SESSION_TITLE
        )
        item["preview"] = clean_single_line(
            redact_secret(str(item.get("preview") or ""), extra_secrets=secrets_tuple),
            max_len=140,
        )
        return item

    def _sync_llm_health_for_flags_unlocked(self, flags: dict) -> None:
        prov = str(flags.get("provider") or "aimlapi")
        resolved_url = resolve_base_url(prov, str(flags.get("base_url") or ""))
        eff_key, key_source = self._effective_api_key_unlocked(prov, base_url=resolved_url)
        resolved_model = resolve_model(prov, str(flags.get("model") or ""))
        prev_llm = dict(self._health.get("llm") or {})
        changed_target = (
            prev_llm.get("provider") != prov
            or prev_llm.get("url") != redact_url_credentials(resolved_url)
            or prev_llm.get("model") != resolved_model
        )
        keys_set, key_sources = self._llm_key_maps_unlocked()
        prev_llm.update(
            {
                "provider": prov,
                "url": redact_url_credentials(resolved_url),
                "model": resolved_model,
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "api_keys_set": keys_set,
                "key_sources": key_sources,
            }
        )
        if changed_target:
            prev_llm["ok"] = False
            prev_llm["detail"] = "Проверка не выполнялась"
        if not eff_key:
            prev_llm["ok"] = False
            prev_llm["detail"] = f"Не задан API-ключ {provider_env_key_name(prov)}"
        self._health["llm"] = prev_llm

    def _reset_active_session_unlocked(
        self, *, new_id: str | None = None, history_bytes: int = 0
    ) -> str:
        fresh_id = new_id or str(uuid.uuid4())
        now_ts = now_utc_iso()
        self._active_session_id = fresh_id
        self._active_session_title = ""
        self._active_session_created_at = now_ts
        self._active_session_updated_at = now_ts
        self._llm_history = []
        self._llm_session_state = {}
        self._preserve_history_on_start = False
        self._messages = []
        self._evicted_usage = []
        self._streaming_msg_by_id.clear()
        self._pending_approval = None
        self._pending_args_by_id.clear()
        self._session["history_bytes"] = history_bytes
        self._session["step"] = 0
        self._session["step_limit_reached"] = False
        self._session["active_tool"] = None
        self._session["last_error"] = None
        self._scope["dirty_since_session"] = False
        self._sync_active_session_meta_unlocked()
        return fresh_id

    def _has_custom_send_rpc(self) -> bool:
        return (
            "_send_rpc_cmd" in self.__dict__
            or type(self)._send_rpc_cmd is not AppController._send_rpc_cmd
        )

    def _build_sessions_snapshot_unlocked(self) -> list[dict]:
        if self._state_file is None:
            return []
        secrets_tuple = self._all_persisted_redact_secrets_unlocked()
        if self._sessions_cache_secrets != secrets_tuple:
            self._sessions_cache = {
                sid: self._redact_summary_unlocked(summary, secrets_tuple)
                for sid, summary in self._sessions_cache.items()
            }
            self._labels = {
                sid: {
                    key: redact_secret(value, extra_secrets=secrets_tuple)
                    if isinstance(value, str)
                    else value
                    for key, value in lbl.items()
                }
                for sid, lbl in self._labels.items()
            }
            self._sessions_cache_secrets = secrets_tuple
        by_id: dict[str, dict] = {}
        for sid, summary in self._sessions_cache.items():
            item = dict(summary)
            item["is_active"] = sid == self._active_session_id
            lbl = self._labels.get(sid)
            if lbl:
                item.update(lbl)
            by_id[sid] = item
        if self._messages or self._llm_history:
            active_rec = self._build_active_session_record_unlocked(
                secrets_tuple, include_logs=False
            )
            active_summary = build_session_summary(
                active_rec,
                active_session_id=self._active_session_id,
                extra_secrets=secrets_tuple,
            )
            lbl = self._labels.get(self._active_session_id)
            if lbl:
                active_summary.update(lbl)
            by_id[self._active_session_id] = active_summary
        items = list(by_id.values())
        items.sort(
            key=lambda s: (
                str(s.get("updated_at") or ""),
                str(s.get("created_at") or ""),
                str(s.get("id") or ""),
            ),
            reverse=True,
        )
        return items

    def _sync_sessions_cache_from_disk(self, *, force: bool = False) -> None:
        if self._history is None:
            return
        with self._persist_lock:
            revision = self._history.revision()
            if not force and self._history_revision is not None and revision == self._history_revision:
                return
            try:
                summaries = self._history.summaries()
            except HistoryError:
                with self._lock:
                    self._set_save_status_unlocked("error")
                return
            self._history_revision = revision
            with self._lock:
                secrets_tuple = self._all_persisted_redact_secrets_unlocked()
                self._labels = {
                    item["id"]: {
                        key: redact_secret(value, extra_secrets=secrets_tuple) if isinstance(value, str) else value
                        for key, value in item.items() if key in {"pinned", "archived", "folder", "tags"}
                    } for item in summaries
                }
                self._sessions_cache = {
                    item["id"]: self._redact_summary_unlocked(item, secrets_tuple)
                    for item in summaries if item["id"] not in self._pending_deletes
                }
                self._sessions_cache_secrets = secrets_tuple

    def _queue_archive_unlocked(self, record: dict) -> None:
        self._pending_archives[record["id"]] = record
        self._dirty = True

    def _set_save_status_unlocked(self, status: str) -> None:
        if status != self._session.get("save_status"):
            self._session["save_status"] = status
            self._state_seq += 1
            self._emit_domain_unlocked("session_status")

    def _snapshot_unlocked(self) -> dict:
        self._sync_active_session_meta_unlocked()
        return {
            "state_seq": self._state_seq,
            "csrf_token": self._csrf_token,
            "session": copy.deepcopy(self._session),
            "health": copy.deepcopy(self._health),
            "scope": dict(self._scope),
            "messages": copy.deepcopy(self._messages),
            "pending_approval": copy.deepcopy(self._pending_approval),
            "logs": [dict(entry) for entry in self._logs],
            "sessions": self._build_sessions_snapshot_unlocked(),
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
        self._sync_sessions_cache_from_disk()
        with self._lock:
            return self._snapshot_unlocked()

    def get_state_since(self, since_seq: int | None = None) -> dict:
        """Return unchanged marker if since_seq matches current state_seq, else full snapshot."""
        self._sync_scope_from_disk()
        self._sync_sessions_cache_from_disk()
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
        return redact_recursive(value, extra_secrets)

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

    def _safe_flags_snapshot_unlocked(
        self, *, extra_secrets: tuple[str, ...] = ()
    ) -> dict:
        safe = sanitize_saved_flags(self._session.get("flags") or {})
        if extra_secrets and isinstance(safe.get("base_url"), str) and safe["base_url"]:
            safe["base_url"] = redact_secret(
                safe["base_url"], extra_secrets=extra_secrets
            )
        return safe

    def _load_persisted_state(
        self,
    ) -> tuple[dict, list[dict], list[dict], str | None]:
        return session_state_ops.load_persisted_state(self)

    def _build_ui_state_payload_unlocked(self) -> tuple[dict, dict | None, tuple[str, ...]]:
        return session_state_ops.build_ui_state_payload_unlocked(self)

    def _cancel_persist_timer_unlocked(self) -> None:
        session_state_ops.cancel_persist_timer_unlocked(self)

    def _run_debounced_persist(self) -> None:
        session_state_ops.run_debounced_persist(self)

    def schedule_persist_state(self) -> None:
        """Schedule a debounced persist_state() flush to avoid write amplification on bursts."""
        session_state_ops.schedule_persist_state(self)

    def _persist_state_under_lock(self, *, force: bool = False) -> bool:
        """Commit active UI state and queued archives/deletes while holding self._persist_lock."""
        return session_state_ops.persist_state_under_lock(self, force=force)

    def persist_state(self, *, force: bool = False) -> bool:
        """Serialize snapshots and retain pending changes for a retry on any write failure."""
        if self._history is None:
            return True
        with self._persist_lock:
            return self._persist_state_under_lock(force=force)

    def export_chat(self) -> dict:
        """Export redacted chat messages, logs, safe session metadata, and markdown."""
        return session_state_ops.export_chat(self)

    def export_session(self, session_id: str | None = None) -> tuple[int, dict]:
        """Export active or archived session in exact export_chat() format."""
        return session_state_ops.export_session(self, session_id=session_id)

    def export_sqlite_backup(self) -> tuple[int, bytes | None, str]:
        """Create and read a consistent hot SQLite backup snapshot."""
        return session_state_ops.export_sqlite_backup(self)

    def list_sessions(
        self, *, limit: int | None = None, offset: int = 0
    ) -> dict:
        """Return list of saved sessions and active session metadata."""
        return session_state_ops.list_sessions(self, limit=limit, offset=offset)

    def save_current_session(self, title: str | None = None) -> tuple[int, dict]:
        """Set or update active session title and persist session to disk."""
        return session_state_ops.save_current_session(self, title=title)

    def _turn_busy_unlocked(self) -> bool:
        return (
            self._session.get("phase") != "idle"
            or self._pending_approval is not None
            or bool(self._session.get("attachment_busy"))
        )

    def load_session(self, session_id: str) -> tuple[int, dict]:
        """Auto-archive active non-empty session, restore target session, and sync live container."""
        return session_state_ops.load_session(self, session_id)

    def rename_session(self, session_id: str, title: str) -> tuple[int, dict]:
        """Validate and update title for active or archived session."""
        return session_state_ops.rename_session(self, session_id, title)

    def delete_session(self, session_id: str) -> tuple[int, dict]:
        """Delete archived or idle active session cleanly."""
        return session_state_ops.delete_session(self, session_id)

    def subscribe_with_snapshot(
        self, max_subscribers: int | None = None
    ) -> tuple[queue.Queue, dict]:
        """Atomically capture state snapshot and register a new SSE subscriber queue."""
        self._sync_scope_from_disk()
        self._sync_sessions_cache_from_disk()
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
        self._sync_sessions_cache_from_disk()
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
        elif event_name == "sessions":
            self._sync_active_session_meta_unlocked()
            payload_obj = {
                "state_seq": seq,
                "sessions": self._build_sessions_snapshot_unlocked(),
                "active_session_id": self._active_session_id,
                "active_session_title": self._session["active_session_title"],
            }
        elif event_name == "session_status":
            self._sync_active_session_meta_unlocked()
            payload_obj = {
                "state_seq": seq,
                "session": copy.deepcopy(self._session),
                "pending_approval": copy.deepcopy(self._pending_approval),
            }
        elif event_name == "message":
            self._sync_active_session_meta_unlocked()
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
        secrets_tuple = self._all_persisted_redact_secrets_unlocked()
        if secrets_tuple:
            clean = redact_secret(clean, extra_secrets=secrets_tuple)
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
        self.schedule_persist_state()

    def record_log(self, source: str, text: str) -> None:
        """Record a sanitized log entry under lock without scheduling disk persistence."""
        clean = strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        with self._lock:
            self._append_log_unlocked(source, clean)

    def _bump_state_seq_unlocked(
        self,
        domain: str | None = None,
        *,
        mark_dirty: bool = False,
        **emit_kwargs,
    ) -> int:
        """Increment _state_seq under _lock, optionally mark dirty, and emit an SSE event."""
        if mark_dirty:
            self._dirty = True
        self._state_seq += 1
        if domain is not None:
            self._emit_domain_unlocked(domain, **emit_kwargs)
        return self._state_seq

    def reconcile_history_meta_unlocked(
        self,
        *,
        pruned: list[str] | tuple[str, ...] = (),
        deleted: set[str] | frozenset[str] = frozenset(),
        pending_archives: dict[str, dict] | None = None,
        pre_rev=None,
        post_rev=None,
        seq_snap: int | None = None,
        update_history_meta: bool = True,
    ) -> bool:
        """Reconcile pending archives/deletes, session cache, and revision counters under _lock."""
        if pending_archives:
            for sid, archived in pending_archives.items():
                if self._pending_archives.get(sid) is archived:
                    self._pending_archives.pop(sid)
        if deleted:
            self._pending_deletes.difference_update(deleted)
        for sid in set(pruned) | set(deleted):
            self._sessions_cache.pop(sid, None)
            self._labels.pop(sid, None)
        rev_synced = self._history_revision == pre_rev
        if update_history_meta and self._history is not None:
            if rev_synced:
                self._history_revision = post_rev
            if seq_snap is not None:
                self._persisted_seq = max(self._persisted_seq, seq_snap)
        return rev_synced

    def apply_session_cache_update(
        self,
        *,
        pre_rev,
        post_rev,
        pruned: list[str] | tuple[str, ...] = (),
        upsert_summary: tuple[str, dict] | None = None,
        label_update: tuple[str, dict] | None = None,
        default_labels: tuple[str, dict] | None = None,
    ) -> None:
        """Update in-memory session cache on expected history revision or reload cleanly from disk."""
        with self._lock:
            rev_synced = self.reconcile_history_meta_unlocked(
                pruned=pruned,
                pre_rev=pre_rev,
                post_rev=post_rev,
                update_history_meta=True,
            )
            if rev_synced:
                if upsert_summary is not None:
                    self._sessions_cache[upsert_summary[0]] = upsert_summary[1]
                if default_labels is not None:
                    self._labels.setdefault(default_labels[0], dict(default_labels[1]))
            if label_update is not None:
                self._labels.setdefault(label_update[0], {}).update(label_update[1])
        if not rev_synced:
            self._sync_sessions_cache_from_disk()
        with self._lock:
            self._bump_state_seq_unlocked("sessions")

    def reset_cleared_history(self, *, new_rev, warning: str | None = None) -> dict:
        """Reset active controller caches after SQLite history wipe (caller holds _lifecycle_lock/_persist_lock/_lock)."""
        self._history_revision = new_rev
        self._reset_active_session_unlocked()
        self._sessions_cache.clear()
        self._labels.clear()
        self._pending_deletes.clear()
        self._pending_archives.clear()
        self._logs.clear()
        self._dirty = False
        self._session["save_status"] = "idle"
        self._state_seq += 1
        if warning:
            self._append_log_unlocked("warning", warning)
        self._emit_domain_unlocked("state")
        return self._snapshot_unlocked()

    def _append_message_unlocked(self, msg: dict) -> bool:
        return self._rpc_reducer.append_message_unlocked(msg)

    @staticmethod
    def _truncate_tool_output(output: str) -> str:
        return truncate_tool_output(output)

    # ------------------------------------------------------------------
    # API Key & Model Discovery
    # ------------------------------------------------------------------
    def _effective_api_key_unlocked(
        self, provider: str | None = None, *, base_url: str | None = None,
    ) -> tuple[str, str]:
        return llm_config_ops.effective_api_key_unlocked(
            self, provider, base_url=base_url
        )

    def _effective_api_key(self, provider: str | None = None) -> tuple[str, str]:
        with self._lock:
            return self._effective_api_key_unlocked(provider)

    def _llm_key_maps_unlocked(self) -> tuple[dict[str, bool], dict[str, str]]:
        return llm_config_ops.llm_key_maps_unlocked(self)

    def set_api_key(
        self, raw_key: str, provider: str | None = None, *,
        remember: bool = False, base_url: str | None = None,
    ) -> tuple[int, dict]:
        return llm_config_ops.set_api_key(
            self,
            raw_key,
            provider,
            remember=remember,
            base_url=base_url,
        )

    def _apply_api_key(self, target_prov: str, key: str, saved_target: str | None) -> tuple[int, dict]:
        return llm_config_ops.apply_api_key(self, target_prov, key, saved_target)

    def fetch_llm_models(
        self,
        provider: str | None = None,
        base_url: str | None = None,
        *,
        allow_custom_url: bool = False,
        confirm_base_url: bool = False,
    ) -> tuple[int, dict]:
        return llm_config_ops.fetch_llm_models_for_controller(
            self,
            provider,
            base_url,
            allow_custom_url=allow_custom_url,
            confirm_base_url=confirm_base_url,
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

    @property
    def _health_cv(self) -> threading.Condition:
        return self._health_coordinator._health_cv

    @_health_cv.setter
    def _health_cv(self, value: threading.Condition) -> None:
        self._health_coordinator._health_cv = value

    @property
    def _health_inflight(self) -> bool:
        return self._health_coordinator._health_inflight

    @_health_inflight.setter
    def _health_inflight(self, value: bool) -> None:
        self._health_coordinator._health_inflight = value

    @property
    def _health_inflight_key(self) -> tuple | None:
        return self._health_coordinator._health_inflight_key

    @_health_inflight_key.setter
    def _health_inflight_key(self, value: tuple | None) -> None:
        self._health_coordinator._health_inflight_key = value

    @property
    def _health_committed_key(self) -> tuple | None:
        return self._health_coordinator._health_committed_key

    @_health_committed_key.setter
    def _health_committed_key(self, value: tuple | None) -> None:
        self._health_coordinator._health_committed_key = value

    @property
    def _health_committed_ok(self) -> bool:
        return self._health_coordinator._health_committed_ok

    @_health_committed_ok.setter
    def _health_committed_ok(self, value: bool) -> None:
        self._health_coordinator._health_committed_ok = value

    @property
    def _health_gen(self) -> int:
        return self._health_coordinator._health_gen

    @_health_gen.setter
    def _health_gen(self, value: int) -> None:
        self._health_coordinator._health_gen = value

    @property
    def _health_commit_gen(self) -> int:
        return self._health_coordinator._health_commit_gen

    @_health_commit_gen.setter
    def _health_commit_gen(self, value: int) -> None:
        self._health_coordinator._health_commit_gen = value

    @property
    def shutdown_event(self) -> threading.Event:
        """Return the controller shutdown event."""
        return self._shutdown_event

    def is_shutting_down(self) -> bool:
        """Return True once controller shutdown has been initiated."""
        return self._shutdown_event.is_set()

    def is_sqlite_history(self) -> bool:
        """Return True when the active persistence backend is SQLiteHistory."""
        return isinstance(self._history, SQLiteHistory)

    has_sqlite_history = is_sqlite_history

    def refresh_health(self, *, timeout: float | None = None) -> dict:
        return self._health_coordinator.refresh_health(timeout=timeout)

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
    def _resolve_security_mode(
        self,
        security: str,
        apparmor_loaded: bool,
        *,
        unprivileged_userns_disabled: bool | None = None,
    ) -> str:
        return self._session_supervisor.resolve_security_mode(
            security,
            apparmor_loaded,
            unprivileged_userns_disabled=unprivileged_userns_disabled,
        )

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
        unprivileged_userns_disabled: bool | None = None,
    ) -> list[str]:
        extra_kw: dict = {}
        if vnc_socket_dir is not None:
            extra_kw["vnc_socket_dir"] = vnc_socket_dir
        if blocked_ui_port is not None:
            extra_kw["blocked_ui_port"] = blocked_ui_port
        if unprivileged_userns_disabled is not None:
            extra_kw["unprivileged_userns_disabled"] = unprivileged_userns_disabled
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

    def is_gen_active_unlocked(self, gen: int) -> bool:
        """Return True when `gen` is the active session generation and server is not shutting down."""
        return gen == self._session_gen and not self._shutdown_event.is_set()

    def is_gen_active(self, gen: int) -> bool:
        """Thread-safe check returning True when `gen` is active and not shutting down."""
        with self._lock:
            return self.is_gen_active_unlocked(gen)

    def _clear_session_transient_unlocked(
        self,
        *,
        status: str | None = None,
        set_last_error: bool = False,
        last_error: str | None = None,
        clear_tools: bool = False,
        clear_security: bool = False,
        clear_browser_enabled: bool = True,
        reset_step: bool = False,
        reset_step_limit: bool = False,
        update_history_bytes: bool = False,
        rotate_tool_token: bool = True,
        clear_pending_approvals: bool = True,
        finalize_streaming: bool = True,
    ) -> None:
        """Reset transient session runtime fields under `self._lock`."""
        if rotate_tool_token:
            self._assessment_tool_token = secrets.token_urlsafe(24)
        self._vnc_socket_dir = None
        self.close_all_ws_connections_unlocked()
        self._pending_bypass_override = None
        self._session["browser_takeover"] = False
        self._session["active_tool"] = None
        if clear_browser_enabled:
            self._session["browser_enabled"] = False
        if status is not None:
            self._session["status"] = status
            self._session["phase"] = "idle"
        if clear_security:
            self._session["effective_security"] = None
        if clear_tools:
            self._session["tools"] = []
            self._session["mcp_servers"] = {}
        if set_last_error:
            self._session["last_error"] = last_error
        if reset_step:
            self._session["step"] = 0
        if reset_step_limit:
            self._session["step_limit_reached"] = False
        if update_history_bytes:
            eff_history = self._effective_llm_history_unlocked()
            prev_hb = int(self._session.get("history_bytes") or 0)
            self._session["history_bytes"] = (
                prev_hb
                if (prev_hb > 0 and eff_history)
                else compute_history_bytes(eff_history)
            )
        if clear_pending_approvals:
            self._pending_approval = None
            self._pending_args_by_id.clear()
        if finalize_streaming:
            self._streaming_msg_by_id.clear()
            self._finalize_streaming_messages_unlocked()

    def detach_session_for_stop_unlocked(
        self, *, reset_status: bool = True
    ) -> tuple[
        int,
        object | None,
        threading.Thread | None,
        subprocess.Popen | None,
        str | None,
        str | None,
        str | None,
    ]:
        """Advance session generation, clear runtime handles, and optionally mark session stopped."""
        prev_gen = self._session_gen
        self._session_gen += 1
        self._cancel_active_assessment_unlocked(source="chat", session_gen=prev_gen)
        res = self._active_resources.pop(prev_gen, None)
        prev_thread = self._session_threads.pop(prev_gen, None)
        client_proc = self._client_proc
        client_name = self._client_name
        shell_cid = self._shell_cid
        ipc_vol = self._ipc_volume
        self._client_proc = None
        self._client_name = None
        self._shell_cid = None
        self._ipc_volume = None
        self._clear_session_transient_unlocked(
            status="stopped" if reset_status else None,
            clear_tools=reset_status,
            clear_security=reset_status,
            clear_browser_enabled=reset_status,
            reset_step=reset_status,
            reset_step_limit=reset_status,
            update_history_bytes=reset_status,
            rotate_tool_token=True,
            clear_pending_approvals=reset_status,
            finalize_streaming=reset_status,
        )
        if reset_status:
            self._state_seq += 1
            self._dirty = True
        return prev_gen, res, prev_thread, client_proc, client_name, shell_cid, ipc_vol

    def prepare_session_start_unlocked(
        self,
        *,
        new_flags: dict,
        effective_preserve_messages: bool,
        res_factory,
        thread_factory,
    ) -> tuple[int, object, threading.Thread] | None:
        """Allocate generation/resources, archive old chat if needed, and register worker thread."""
        if self._health["docker"].get("building"):
            return None
        self._session_gen += 1
        gen = self._session_gen
        res = res_factory(gen)
        self._active_resources[gen] = res
        self._clear_session_transient_unlocked(
            status="starting",
            set_last_error=True,
            last_error=None,
            clear_tools=True,
            clear_security=True,
            clear_browser_enabled=True,
            reset_step=True,
            reset_step_limit=True,
            rotate_tool_token=False,
            clear_pending_approvals=False,
            finalize_streaming=False,
        )
        self._session["flags"] = dict(new_flags)
        self._session["history_limit"] = (
            new_flags["history_limit"]
            if new_flags.get("history_limit") is not None
            else history_limit_for_provider(str(new_flags.get("provider") or "aimlapi"))
        )
        self._session["max_steps"] = (
            new_flags["max_steps"]
            if new_flags.get("max_steps") is not None
            else self._resolve_host_max_steps()
        )
        if effective_preserve_messages:
            self._finalize_streaming_messages_unlocked()
            eff_history = self._effective_llm_history_unlocked()
            self._preserve_history_on_start = bool(eff_history or self._messages)
            prev_hb = int(self._session.get("history_bytes") or 0)
            self._session["history_bytes"] = (
                prev_hb
                if (prev_hb > 0 and eff_history)
                else compute_history_bytes(eff_history)
            )
        else:
            archive_record: dict | None = None
            secrets_tuple: tuple[str, ...] = ()
            if (self._messages or self._llm_history) and self._history is not None:
                secrets_tuple = self._all_persisted_redact_secrets_unlocked()
                archive_record = self._build_active_session_record_unlocked(secrets_tuple)
            new_id = str(uuid.uuid4())
            if archive_record is not None:
                self._sessions_cache[archive_record["id"]] = build_session_summary(
                    archive_record,
                    active_session_id=new_id,
                    extra_secrets=secrets_tuple,
                )
                self._queue_archive_unlocked(archive_record)
            self._reset_active_session_unlocked(new_id=new_id)
        self._sync_active_session_meta_unlocked()
        self._pending_approval = None
        self._pending_args_by_id.clear()
        self._scope["dirty_since_session"] = False
        self._sync_llm_health_for_flags_unlocked(new_flags)
        self._state_seq += 1
        self._dirty = True
        worker = thread_factory(gen, res)
        self._session_threads[gen] = worker
        self._emit_domain_unlocked("state")
        return gen, res, worker

    def finish_session_unlocked(
        self,
        gen: int,
        *,
        status: str,
        log_source: str = "session",
        log_message: str | None = None,
        set_last_error: bool = False,
        last_error: str | None = None,
        clear_security: bool = False,
    ) -> bool:
        """Finalize generation `gen` as stopped/errored if still current, returning True if applied."""
        if gen != self._session_gen:
            if log_message:
                self._append_log_unlocked(log_source, log_message)
            return False
        self._cancel_active_assessment_unlocked(source="chat", session_gen=gen)
        self._clear_session_transient_unlocked(
            status=status,
            set_last_error=set_last_error,
            last_error=last_error,
            clear_security=clear_security,
            reset_step=True,
            rotate_tool_token=True,
            clear_pending_approvals=True,
            finalize_streaming=True,
        )
        self._state_seq += 1
        self._dirty = True
        if log_message:
            self._append_log_unlocked(log_source, log_message)
        self._emit_domain_unlocked("state")
        return True

    def session_thread_preamble_unlocked(
        self, gen: int
    ) -> tuple[dict, tuple[str, ...]] | None:
        """Snapshot session flags and known redaction secrets when generation `gen` is current."""
        if not self.is_gen_active_unlocked(gen):
            return None
        return dict(self._session["flags"]), self._all_known_secrets_unlocked()

    def update_scope_cache_unlocked(
        self, gen: int, content: str, mtime_ns: int | None, size: int | None
    ) -> bool:
        """Update cached scope content/stat metadata for current generation `gen` and emit scope."""
        if gen != self._session_gen:
            return False
        self._scope_mtime_ns = mtime_ns
        self._scope_size = size
        self._scope["content"] = content
        self._state_seq += 1
        self._emit_domain_unlocked("scope")
        return True

    def update_docker_health_unlocked(self, docker_probe: dict) -> None:
        """Store fresh Docker health probe and host capability metadata and emit health."""
        self._health["docker"] = docker_probe
        if "unprivileged_userns_disabled" in docker_probe:
            self._host_caps["unprivileged_userns_disabled"] = bool(
                docker_probe["unprivileged_userns_disabled"]
            )
        self._state_seq += 1
        self._emit_domain_unlocked("health")

    def attach_ipc_volume_unlocked(self, gen: int, ipc_vol: str) -> bool:
        if not self.is_gen_active_unlocked(gen):
            return False
        self._ipc_volume = ipc_vol
        return True

    def attach_shell_container_unlocked(self, gen: int, shell_cid: str) -> bool:
        if not self.is_gen_active_unlocked(gen):
            return False
        self._shell_cid = shell_cid
        return True

    def snapshot_launch_flags_unlocked(
        self, gen: int, provider: str
    ) -> tuple[dict, str, tuple[str, ...]] | None:
        """Capture latest flags, key override, and secrets right before client container launch."""
        if not self.is_gen_active_unlocked(gen):
            return None
        live_flags = dict(self._session["flags"])
        self._pending_bypass_override = None
        key_value, source = self._effective_api_key_unlocked(provider)
        key_override = key_value if source in ("session", "saved") else ""
        return live_flags, key_override, self._all_known_secrets_unlocked()

    def attach_browser_security_unlocked(
        self, gen: int, eff_sec: str, vnc_dir: object | None
    ) -> bool:
        """Bind effective sandbox mode and optional VNC socket directory for current generation."""
        if not self.is_gen_active_unlocked(gen):
            return False
        self._session["effective_security"] = eff_sec
        self._vnc_socket_dir = vnc_dir
        self._session["browser_enabled"] = vnc_dir is not None and eff_sec != "seccomp"
        self._session["browser_takeover"] = False
        self._session["active_tool"] = None
        self._state_seq += 1
        self._emit_domain_unlocked("session_status")
        return True

    def attach_client_process_unlocked(
        self, gen: int, client_proc: subprocess.Popen, client_name: str
    ) -> bool:
        if not self.is_gen_active_unlocked(gen):
            return False
        self._client_proc = client_proc
        self._client_name = client_name
        return True

    def session_exit_snapshot_unlocked(self, gen: int) -> tuple[bool, str, str]:
        still_current = gen == self._session_gen and not self._shutdown_event.is_set()
        return (
            still_current,
            str(self._session.get("status") or ""),
            str(self._session.get("last_error") or "").strip(),
        )

    def mark_apparmor_broken_unlocked(self) -> None:
        self._docker_apparmor_ok = False

    def detach_matching_handles_unlocked(
        self,
        gen: int,
        *,
        res_proc=None,
        res_cname: str | None = None,
        res_scid: str | None = None,
        res_vol: str | None = None,
        res_vnc=None,
    ) -> None:
        """Detach matching container handles and WS sockets before resource teardown."""
        if self._client_proc is res_proc:
            self._client_proc = None
        if self._client_name == res_cname:
            self._client_name = None
        if self._shell_cid == res_scid:
            self._shell_cid = None
        if self._ipc_volume == res_vol:
            self._ipc_volume = None
        if res_vnc is not None and self._vnc_socket_dir is res_vnc:
            self._vnc_socket_dir = None
            self.close_all_ws_connections_unlocked()
        if gen == self._session_gen:
            self._session["browser_enabled"] = False
            self._session["browser_takeover"] = False
            self._session["active_tool"] = None

    def release_session_handles_unlocked(
        self,
        gen: int,
        *,
        res_proc=None,
        res_cname: str | None = None,
        res_scid: str | None = None,
        res_vol: str | None = None,
        res_vnc=None,
    ) -> None:
        """Clear matching container handles, WS sockets, and worker tracking for `gen`."""
        self.detach_matching_handles_unlocked(
            gen,
            res_proc=res_proc,
            res_cname=res_cname,
            res_scid=res_scid,
            res_vol=res_vol,
            res_vnc=res_vnc,
        )
        self._active_resources.pop(gen, None)
        self._session_threads.pop(gen, None)

    def try_begin_build_unlocked(self, log_message: str) -> tuple[int, str | None]:
        """Mark Docker image build active under `self._lock`, or return conflict/shutdown status."""
        if self._shutdown_event.is_set():
            return 503, "Сервер завершает работу"
        if self._session["status"] in ("starting", "running"):
            return 409, "Остановите активную сессию перед сборкой образа"
        if self._health["docker"].get("building"):
            return 409, "Сборка образа уже выполняется"
        self._health["docker"]["building"] = True
        self._state_seq += 1
        self._append_log_unlocked("build", log_message)
        self._emit_domain_unlocked("health")
        return 200, None

    def finish_build_unlocked(self) -> None:
        """Mark Docker build finished under `self._lock` and emit health update."""
        self._health["docker"]["building"] = False
        self._state_seq += 1
        self._emit_domain_unlocked("health")

    def session_flags_snapshot_unlocked(self) -> dict:
        """Return a shallow copy of current session flags under `self._lock`."""
        return dict(self._session["flags"])

    def is_building_or_busy_unlocked(self) -> bool:
        """Return True if a Docker build is currently in progress under `self._lock`."""
        return bool(self._health["docker"].get("building"))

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

    def send_prompt(self, text: str, *, session_id: str | None = None) -> tuple[int, dict]:
        if not isinstance(text, str) or not text.strip():
            return 400, {"error": "Текст запроса не должен быть пустым"}
        if text.strip() == "/new":
            with self._lock:
                if session_id is not None and session_id != self._active_session_id:
                    return 409, {"error": "Активный чат изменился. Обновите страницу перед созданием чата."}
            return self.new_chat()

        if isinstance(self._history, SQLiteHistory):
            try:
                if self.chat_settings.usage_report()["blocked"]:
                    return 409, {"error": "Достигнут заданный бюджет. Проверьте раздел «Расходы»."}
            except HistoryError as exc:
                return 500, {"error": str(exc)}

        # A session load holds _persist_lock across its database commit and in-memory switch.
        with self._persist_lock, self._lock:
            if session_id is not None and session_id != self._active_session_id:
                return 409, {"error": "Активный чат изменился. Проверьте выбранный диалог и повторите отправку."}
            active_prov = str(
                self._session["flags"].get("provider") or "aimlapi"
            ).strip().lower()
            if active_prov not in VALID_PROVIDERS:
                active_prov = "aimlapi"
            eff_key, _ = self._effective_api_key_unlocked(active_prov)
            cur_flags = self._session["flags"]
            active_url = resolve_base_url(
                active_prov, str(cur_flags.get("base_url") or "")
            )
            allows_empty = allows_empty_api_key_for_url(
                active_url,
                local_llm_uds=bool(cur_flags.get("local_llm_uds")) or env_local_llm_uds(),
            )
            if not eff_key and not allows_empty:
                env_name = provider_env_key_name(active_prov)
                return 400, {
                    "error": (
                        f"Не задан API-ключ {env_name}. "
                        "Укажите ключ в панели «Провайдер и модель» перед отправкой сообщения."
                    )
                }
            if self._session["status"] != "running":
                return 409, {"error": "Сессия не запущена"}
            if self._turn_busy_unlocked():
                return 409, {"error": "Дождитесь завершения текущего шага"}
            snap_gen = self._session_gen
            snap_proc = self._client_proc
            secrets_tuple = self._all_persisted_redact_secrets_unlocked()
            user_msg = {
                "id": str(uuid.uuid4()),
                "role": "user",
                "content": redact_secret(text, extra_secrets=secrets_tuple),
                "ts": now_iso(),
            }
            # The optimistic append may evict a paid turn before the pipe write succeeds.
            snap_sid = self._active_session_id
            previous_messages = self._messages.copy()
            previous_usage = self._evicted_usage
            previous_updated_at = self._active_session_updated_at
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
                if self._session_gen != snap_gen or self._active_session_id != snap_sid:
                    return 409, {"error": "Сессия перезапущена или остановлена"}
                # Restore the prefix only. Events received during I/O stay after it.
                for index, message in enumerate(self._messages):
                    if message is user_msg:
                        if index == len(self._messages) - 1:
                            self._active_session_updated_at = previous_updated_at
                        self._messages[:index + 1] = previous_messages
                        self._evicted_usage = previous_usage
                        self._rpc_reducer.trim_messages_unlocked()
                        self._sync_active_session_meta_unlocked()
                        break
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
        return session_state_ops.new_chat(self)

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
        should_force_archive = False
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
            should_force_archive = bool(self._messages) or bool(self._llm_history)
        self.persist_state(force=should_force_archive)
        self._event_bus.shutdown()
