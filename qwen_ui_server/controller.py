"""Session controller, RPC state machine, lifecycle locking, and SSE pub/sub."""

from __future__ import annotations

import collections
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import threading
import time
import uuid

from .assessment_runner import AssessmentInputError, run_access_comparison, run_assessment
from .api_assessment import run_api_assessment
from .constants import (
    BASE_DIR,
    DEFAULT_PORT,
    IMAGE_NAME,
    MAX_LOGS,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    history_limit_for_provider,
    normalize_caido_url,
    now_iso,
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
    build_child_env,
    build_client_container_cmd,
    build_shell_container_cmd,
    cleanup_session_resources,
    docker_rm_force,
    ensure_profiles_volume,
    resolve_security_mode,
)
from .docker_probe import (
    check_caido_token_exists,
    probe_caido,
    probe_caido_http,
    probe_docker,
    build_caido_status,
)
from .event_bus import EventBus, TooManySubscribersError
from .host_probe import (
    detect_apparmor_loaded,
    detect_host_capabilities,
    ensure_scope_file,
    read_scope_safe,
    resolve_runtime_images,
    write_scope_inplace,
)
from .llm_probe import (
    build_safe_opener,
    fallback_models_for,
    fetch_llm_models,
    probe_llm,
    probe_ollama,
)
from .rpc_reducer import RpcEventReducer, new_assistant_message, truncate_tool_output
from .runners import BuildRunner, CaidoLoginRunner


_CAIDO_TOKEN_CACHE_TTL = 60.0


class AppController:
    """Manages session state, Docker containers, health checks, SCOPE.md, and SSE."""

    def __init__(
        self,
        *,
        base_dir: Path = BASE_DIR,
        initial_flags: dict | None = None,
        token: str | None = None,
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
        # _rpc_write_lock is never acquired while holding _lock.
        self._lifecycle_lock = threading.Lock()
        self._lock = threading.RLock()
        self._rpc_write_lock = threading.Lock()
        self._assessment_lock = threading.Lock()
        self._assessment_tool_token = secrets.token_urlsafe(24)
        self._event_bus = EventBus()
        self._shutdown_event = threading.Event()
        self._api_key_overrides: dict[str, str] = {}
        self._staged_api_key: str | None = None
        self._retired_secrets: set[str] = set()
        self._bootstrap_codes: dict[str, float] = {}

        env_warnings: list[str] = []
        env_provider = (os.getenv("LLM_PROVIDER") or "ollama").strip().lower()
        if env_provider not in VALID_PROVIDERS:
            env_warnings.append(
                f"Неизвестный LLM_PROVIDER={env_provider!r} в окружении — используется ollama"
            )
            env_provider = "ollama"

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

        env_req_aa = (os.getenv("QWEN_REQUIRE_APPARMOR") or "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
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

        provider = str(flags.get("provider") or "ollama").strip().lower()
        if provider not in VALID_PROVIDERS:
            provider = "ollama"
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

        ollama_url = resolve_base_url(
            "ollama", flags["base_url"] if provider == "ollama" else ""
        )
        ollama_model = resolve_model(
            "ollama", flags["model"] if provider == "ollama" else ""
        )
        active_url = resolve_base_url(provider, flags["base_url"])
        active_model = resolve_model(provider, flags["model"])
        eff_key, key_source = resolve_api_key(provider, session_override="")
        caido_url = redact_url_credentials(normalize_caido_url())
        client_img, shell_img = resolve_runtime_images()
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
        self._health = {
            "ollama": {
                "ok": False,
                "url": redact_url_credentials(ollama_url),
                "model": ollama_model,
                "model_installed": False,
                "model_loaded": False,
                "detail": "Проверка не выполнялась",
            },
            "llm": {
                "ok": False,
                "provider": provider,
                "url": redact_url_credentials(active_url),
                "model": active_model,
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "api_keys_set": {},
                "key_sources": {},
                "detail": env_warnings[0] if env_warnings else "Проверка не выполнялась",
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
                "apparmor_loaded": detect_apparmor_loaded(),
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
        if self._staged_api_key:
            secrets_list.append(self._staged_api_key)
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

    def run_http_assessment(self, body: dict) -> tuple[int, dict]:
        """Run bounded checks using the current on-disk scope, one run at a time."""
        if body.get("mode", "http") not in ("http", "access", "api"):
            return 400, {"error": "Неизвестный режим проверки."}
        if not self._assessment_lock.acquire(blocking=False):
            return 409, {"error": "Другая проверка уже выполняется."}
        try:
            try:
                runner = {"access": run_access_comparison, "api": run_api_assessment}.get(
                    body.get("mode"), run_assessment
                )
                result = runner(body, read_scope_safe(self.scope_path))
            except AssessmentInputError as exc:
                return 400, {"error": str(exc)}
            return 200, result
        finally:
            self._assessment_lock.release()

    def authorize_assessment_tool(self, candidate: str) -> bool:
        """Authenticate the Qwen client's narrow assessment-only endpoint."""
        with self._lock:
            token = self._assessment_tool_token
        return bool(candidate) and secrets.compare_digest(candidate, token)

    # ------------------------------------------------------------------
    # Scope disk caching & state snapshot / SSE pub/sub
    # ------------------------------------------------------------------
    def _stat_and_read_scope(self) -> tuple[str, int | None, int | None]:
        try:
            st = self.scope_path.stat()
            return read_scope_safe(self.scope_path), st.st_mtime_ns, st.st_size
        except OSError:
            return "", None, None

    def _sync_scope_from_disk(self) -> None:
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
            provider or self._session["flags"].get("provider") or "ollama"
        ).strip().lower()
        if prov == "ollama":
            return "", "none"
        override = self._api_key_overrides.get(prov, "")
        if (
            not override
            and self._staged_api_key
            and self._session["flags"].get("provider") == "ollama"
        ):
            override = self._staged_api_key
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
        for prov in ("aimlapi", "openai"):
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
        if req_prov == "ollama" and key:
            return 400, {"error": "Провайдер ollama не использует API-ключ"}

        sync_rpc_provider: str | None = None
        sync_rpc_key: str | None = None
        sync_rpc_gen: int | None = None
        sync_rpc_proc: subprocess.Popen | None = None

        with self._lock:
            active_prov = str(
                self._session["flags"].get("provider") or "ollama"
            ).strip().lower()
            target_prov = req_prov or active_prov
            for prev_val in self._api_key_overrides.values():
                if prev_val:
                    self._retired_secrets.add(prev_val)
            if self._staged_api_key:
                self._retired_secrets.add(self._staged_api_key)
            if not key:
                if req_prov:
                    self._api_key_overrides.pop(req_prov, None)
                    if req_prov == "ollama":
                        self._staged_api_key = None
                    log_msg = f"API-ключ сессии ({req_prov}) сброшен."
                elif active_prov in ("aimlapi", "openai"):
                    self._api_key_overrides.pop(active_prov, None)
                    self._staged_api_key = None
                    log_msg = f"API-ключ сессии ({active_prov}) сброшен."
                else:
                    self._staged_api_key = None
                    self._api_key_overrides.clear()
                    log_msg = "API-ключ сессии сброшен."
            elif target_prov in ("aimlapi", "openai"):
                self._api_key_overrides[target_prov] = key
                self._staged_api_key = None
                log_msg = f"API-ключ ({target_prov}) задан в памяти сессии."
            else:
                self._staged_api_key = key
                log_msg = "API-ключ задан в памяти сессии."

            if (
                self._session["status"] == "running"
                and self._client_proc is not None
                and target_prov == active_prov
                and active_prov in ("aimlapi", "openai")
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
                or "ollama"
            ).strip().lower()
            eff_key, key_source = self._effective_api_key_unlocked(health_prov)
            if health_prov == "ollama" and self._staged_api_key:
                # Preserve visibility in UI when user enters a key while switching from ollama.
                llm_health["api_key_set"] = True
                llm_health["key_source"] = "session"
            else:
                llm_health["api_key_set"] = bool(eff_key)
                llm_health["key_source"] = key_source
            keys_set, key_sources = self._llm_key_maps_unlocked()
            llm_health["api_keys_set"] = keys_set
            llm_health["key_sources"] = key_sources
            if health_prov == "aimlapi" and not eff_key:
                llm_health["ok"] = False
                llm_health["detail"] = "Не задан API-ключ AIMLAPI_API_KEY"
            elif health_prov in ("aimlapi", "openai") and eff_key:
                if not llm_health.get("ok") and (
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
                "provider": "ollama",
                "error": "Поле provider должно быть строкой",
                "models": [],
            }
        if base_url is not None and not isinstance(base_url, str):
            return 400, {
                "ok": False,
                "provider": str(provider or "ollama"),
                "error": "Поле base_url должно быть строкой",
                "models": [],
            }

        with self._lock:
            cur_flags = dict(self._session["flags"])
            extra_secrets = self._all_known_secrets_unlocked()

        prov = (
            provider.strip().lower()
            if provider is not None and provider.strip()
            else str(cur_flags.get("provider") or "ollama").strip().lower()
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
    def _probe_ollama(
        self, url: str | None = None, model: str | None = None
    ) -> dict:
        with self._lock:
            cur_flags = dict(self._session["flags"])
        return probe_ollama(self._opener, cur_flags=cur_flags, url=url, model=model)

    def _probe_llm(
        self,
        *,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        ollama_info: dict | None = None,
    ) -> dict:
        with self._lock:
            cur_flags = dict(self._session["flags"])
            prov = (
                str(provider or cur_flags.get("provider") or "ollama").strip().lower()
            )
            if prov not in VALID_PROVIDERS:
                prov = "ollama"
            eff_key, key_source = self._effective_api_key_unlocked(prov)
            extra_secrets = self._all_known_secrets_unlocked()

        explicit_url = (
            str(base_url).strip()
            if base_url is not None
            else str(cur_flags.get("base_url") or "").strip()
        )
        explicit_model = (
            str(model).strip()
            if model is not None
            else str(cur_flags.get("model") or "").strip()
        )
        active_url = resolve_base_url(prov, explicit_url)
        active_model = resolve_model(prov, explicit_model)

        return probe_llm(
            self._opener,
            provider=prov,
            active_url=active_url,
            active_model=active_model,
            api_key=eff_key,
            key_source=key_source,
            cur_flags=cur_flags,
            ollama_info=ollama_info,
            extra_secrets=extra_secrets,
        )

    def _probe_docker(self) -> dict:
        with self._lock:
            building = bool(self._health["docker"].get("building"))
            cached_aa = self._docker_apparmor_ok
        docker_info, host_caps, new_cached_aa = probe_docker(
            self.base_dir,
            building=building,
            cached_apparmor_ok=cached_aa,
        )
        with self._lock:
            self._host_caps = dict(host_caps)
            self._docker_apparmor_ok = new_cached_aa
        return docker_info

    def check_caido_token_exists(self, docker_info: dict | None = None) -> bool | None:
        client_img = None
        if isinstance(docker_info, dict):
            client_img = docker_info.get("client_image")
        return check_caido_token_exists(docker_info, image_name=client_img)

    def _cached_caido_token_exists(
        self, docker_info: dict | None, *, force: bool = False
    ) -> bool | None:
        """Return cached Caido token existence within TTL unless forced."""
        if not isinstance(docker_info, dict) or not docker_info.get("ok"):
            return None
        client_img = docker_info.get("client_image")
        if not force:
            with self._lock:
                cached = self._caido_token_cache
            if cached is not None:
                c_val, c_ts, c_img = cached
                if (
                    c_img == client_img
                    and c_val is not None
                    and (time.monotonic() - c_ts) < _CAIDO_TOKEN_CACHE_TTL
                ):
                    return c_val
        val = self.check_caido_token_exists(docker_info)
        if val is not None:
            with self._lock:
                self._caido_token_cache = (val, time.monotonic(), client_img)
        return val

    def _probe_caido(self, docker_info: dict) -> dict:
        client_img = (
            docker_info.get("client_image")
            if isinstance(docker_info, dict)
            else None
        )
        token_state = self._cached_caido_token_exists(docker_info)
        return probe_caido(
            self.caido_cert_path,
            docker_info,
            client_image=client_img,
            token_state=token_state,
        )

    def _health_probe_key_unlocked(self) -> tuple:
        cur_flags = self._session["flags"]
        return (
            self._session_gen,
            str(cur_flags.get("provider") or "ollama"),
            str(cur_flags.get("base_url") or ""),
            str(cur_flags.get("model") or ""),
            tuple(sorted(self._api_key_overrides.items())),
            self._staged_api_key,
        )

    def refresh_health(self) -> dict:
        """Run health probes with single-flight coalescing and monotonic commit ordering."""
        joined_gen: int | None = None
        break_to_return = False
        my_health_gen = 0
        desired_key: tuple = ()

        while True:
            with self._lock:
                desired_key = self._health_probe_key_unlocked()
            with self._health_cv:
                if not self._health_inflight:
                    if (
                        joined_gen is not None
                        and self._health_committed_ok
                        and self._health_committed_key == desired_key
                    ):
                        break_to_return = True
                        break
                    self._health_inflight = True
                    self._health_inflight_key = desired_key
                    self._health_gen += 1
                    my_health_gen = self._health_gen
                    break
                if self._health_inflight_key == desired_key:
                    joined_gen = self._health_gen
                self._health_cv.wait()

        if break_to_return:
            with self._lock:
                return copy.deepcopy(self._health)

        snap_provider = str(desired_key[1])
        custom_caido = (
            "_probe_caido" in self.__dict__
            or type(self)._probe_caido is not AppController._probe_caido
        )
        committed_ok = False
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                fut_ollama = pool.submit(self._probe_ollama)
                fut_docker = pool.submit(self._probe_docker)
                fut_llm = (
                    pool.submit(self._probe_llm) if snap_provider != "ollama" else None
                )
                fut_caido_http = (
                    None
                    if custom_caido
                    else pool.submit(probe_caido_http, self.caido_cert_path)
                )
                ollama = fut_ollama.result()
                docker = fut_docker.result()
                llm = (
                    fut_llm.result()
                    if fut_llm is not None
                    else self._probe_llm(provider="ollama", ollama_info=ollama)
                )
                if custom_caido:
                    caido = self._probe_caido(docker)
                else:
                    assert fut_caido_http is not None
                    caido_http = fut_caido_http.result()
                    token_state = self._cached_caido_token_exists(docker)
                    caido = build_caido_status(caido_http, token_state)

            with self._lock:
                if my_health_gen >= self._health_commit_gen:
                    self._health_commit_gen = my_health_gen
                    docker["building"] = bool(self._health["docker"].get("building"))
                    self._health["ollama"] = ollama
                    self._health["docker"] = docker
                    self._health["caido"] = caido

                    if self._health_probe_key_unlocked() == desired_key:
                        keys_set, key_sources = self._llm_key_maps_unlocked()
                        llm["api_keys_set"] = keys_set
                        llm["key_sources"] = key_sources
                        self._health["llm"] = llm
                    self._state_seq += 1
                    self._emit_domain_unlocked("health")
                result_health = copy.deepcopy(self._health)
            committed_ok = True
            return result_health
        finally:
            with self._health_cv:
                self._health_inflight = False
                self._health_inflight_key = None
                self._health_committed_key = desired_key
                self._health_committed_ok = committed_ok
                self._health_cv.notify_all()

    # ------------------------------------------------------------------
    # SCOPE.md API
    # ------------------------------------------------------------------
    def get_scope(self) -> dict:
        self._sync_scope_from_disk()
        with self._lock:
            return dict(self._scope)

    def set_scope(self, content: str) -> dict:
        with self._lock:
            old_content = self._scope.get("content", "")
        write_scope_inplace(self.scope_path, content)
        _, mtime_ns, size = self._stat_and_read_scope()
        with self._lock:
            self._scope_mtime_ns = mtime_ns
            self._scope_size = size
            has_messages = bool(self._messages) or self._session["history_bytes"] > 0
            if content != old_content and has_messages:
                self._scope["dirty_since_session"] = True
            self._scope["content"] = content
            self._state_seq += 1
            scope_copy = dict(self._scope)
            self._append_log_unlocked("scope", "Файл SCOPE.md обновлён на хосте.")
            self._emit_domain_unlocked("scope")
        return scope_copy

    # ------------------------------------------------------------------
    # Container command building & supervision
    # ------------------------------------------------------------------
    def _resolve_security_mode(self, security: str, apparmor_loaded: bool) -> str:
        return resolve_security_mode(self.base_dir, security, apparmor_loaded)

    def _sandbox_recovery_hint(self, eff_sec: str | None = None) -> str:
        with self._lock:
            caps = dict(self._host_caps)
        if caps.get("unprivileged_userns_disabled"):
            return "Ядро хоста запрещает user namespaces (kernel.unprivileged_userns_clone=0)"
        if not caps.get("apparmor_enabled", True):
            return (
                "AppArmor на хосте не активен — используйте режим auto или unconfined "
                "(browser-seccomp) и проверьте поддержку user namespaces в ядре"
            )
        if eff_sec == "seccomp" and (self.base_dir / "browser-seccomp.json").is_file():
            return (
                "Переключитесь на режим изоляции auto или unconfined (browser-seccomp без sudo) "
                "либо загрузите профиль AppArmor: sudo apparmor_parser -r -W qwen-browser.apparmor"
            )
        return "Загрузите профиль AppArmor: sudo apparmor_parser -r -W qwen-browser.apparmor"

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
        require_apparmor: bool | None = None,
    ) -> list[str]:
        with self._lock:
            caps = dict(self._host_caps)
            cached_client_img = str(
                self._health.get("docker", {}).get("client_image") or ""
            )
        aa_enabled = (
            caps["apparmor_enabled"]
            if apparmor_enabled is None
            else bool(apparmor_enabled)
        )
        selinux = (
            caps["selinux_enforcing"]
            if selinux_enforcing is None
            else bool(selinux_enforcing)
        )
        img = client_image or cached_client_img or resolve_runtime_images()[0]
        return build_client_container_cmd(
            base_dir=self.base_dir,
            scope_path=self.scope_path,
            caido_cert_path=self.caido_cert_path,
            client_name=client_name,
            ipc_vol=ipc_vol,
            flags=flags,
            apparmor_loaded=apparmor_loaded,
            apparmor_enabled=aa_enabled,
            selinux_enforcing=selinux,
            client_image=img,
            pass_api_key_via_env=pass_api_key_via_env,
            enable_assessment_tool=True,
            require_apparmor=require_apparmor,
            log_fn=self.append_log,
        )

    def _stop_session_under_lifecycle_lock(
        self, *, reset_status: bool = True
    ) -> None:
        with self._lock:
            prev_gen = self._session_gen
            self._session_gen += 1
            self._assessment_tool_token = secrets.token_urlsafe(24)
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
            self._pending_bypass_override = None
            if reset_status:
                self._session["status"] = "stopped"
                self._session["phase"] = "idle"
                self._session["effective_security"] = None
                self._session["tools"] = []
                self._session["mcp_servers"] = {}
                self._session["history_bytes"] = 0
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._streaming_msg_by_id.clear()
                self._finalize_streaming_messages_unlocked()
                self._state_seq += 1

        if res is not None:
            res.cleanup_once(log_fn=self.append_log)
        else:
            cleanup_session_resources(
                client_proc,
                client_name,
                shell_cid,
                ipc_vol,
                log_fn=self.append_log,
            )

        if prev_thread is not None and prev_thread is not threading.current_thread():
            prev_thread.join(timeout=6.0)

        if reset_status:
            self._broadcast_state()

    def stop_session(self) -> dict:
        self.append_log("session", "Остановка сессии...")
        with self._lifecycle_lock:
            self._stop_session_under_lifecycle_lock(reset_status=True)
        return self.get_state()

    def _validate_session_flags(
        self, cur_flags: dict, req_flags: dict | None
    ) -> tuple[dict | None, str | None]:
        new_flags = dict(cur_flags)
        if req_flags is None:
            req_flags = {}
        if not isinstance(req_flags, dict):
            return None, "Параметры сессии должны быть JSON-объектом"

        for key in ("caido", "network", "proxy", "login"):
            if key in req_flags:
                val = req_flags[key]
                if not isinstance(val, bool):
                    return None, f"Поле {key} должно быть булевым"
                new_flags[key] = val

        if "require_apparmor" in req_flags and req_flags["require_apparmor"] is not None:
            val = req_flags["require_apparmor"]
            if not isinstance(val, bool):
                return None, "Поле require_apparmor должно быть булевым"
            new_flags["require_apparmor"] = val

        if "bypass_permissions" in req_flags and req_flags["bypass_permissions"] is not None:
            val = req_flags["bypass_permissions"]
            if not isinstance(val, bool):
                return None, "Поле bypass_permissions должно быть булевым"
            new_flags["bypass_permissions"] = val

        if "security" in req_flags:
            sec = req_flags["security"]
            if not isinstance(sec, str) or sec.strip() not in VALID_SECURITY_MODES:
                return None, f"Неизвестный режим изоляции: {sec}"
            new_flags["security"] = sec.strip()

        cur_prov = str(cur_flags.get("provider") or "ollama").strip().lower()
        if "provider" in req_flags and req_flags["provider"] is not None:
            raw_prov = req_flags["provider"]
            if not isinstance(raw_prov, str):
                return None, "Поле provider должно быть строкой"
            prov = raw_prov.strip().lower()
            if prov not in VALID_PROVIDERS:
                return None, f"Неизвестный провайдер: {prov}"
            new_flags["provider"] = prov

        provider_changed = str(new_flags.get("provider") or "ollama") != cur_prov
        new_prov = str(new_flags.get("provider") or "ollama")
        if provider_changed:
            if "model" not in req_flags:
                cur_model = str(cur_flags.get("model") or "").strip()
                if cur_model != resolve_model(new_prov, ""):
                    new_flags["model"] = ""
            if "base_url" not in req_flags:
                cur_url = str(cur_flags.get("base_url") or "").strip()
                if cur_url and resolve_base_url(new_prov, cur_url) != resolve_base_url(
                    new_prov, ""
                ):
                    new_flags["base_url"] = ""

        if "model" in req_flags:
            raw_model = req_flags["model"]
            if raw_model is None:
                model_val = ""
            elif not isinstance(raw_model, str):
                return None, "Поле model должно быть строкой"
            else:
                model_val = raw_model.strip()
            if not validate_model_name(model_val):
                return None, "Некорректное имя модели"
            new_flags["model"] = model_val

        if "base_url" in req_flags:
            raw_url = req_flags["base_url"]
            if raw_url is None:
                url_val = ""
            elif not isinstance(raw_url, str):
                return None, "Поле base_url должно быть строкой"
            else:
                url_val = raw_url.strip()
            if url_val and not validate_base_url(url_val):
                return (
                    None,
                    "Некорректный Base URL (ожидается http:// или https:// без учётных данных)",
                )
            new_flags["base_url"] = url_val.rstrip("/") if url_val else ""

        if new_flags.get("provider") not in VALID_PROVIDERS:
            return None, f"Неизвестный провайдер: {new_flags.get('provider')}"
        if new_flags.get("base_url") and not validate_base_url(
            str(new_flags["base_url"])
        ):
            return (
                None,
                "Некорректный Base URL (ожидается http:// или https:// без учётных данных)",
            )
        return new_flags, None

    def start_session_with_status(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
    ) -> tuple[int, str | None]:
        """Validate session flags, reconcile lifecycle, and return HTTP status + error."""
        with self._lifecycle_lock:
            if self._shutdown_event.is_set():
                return 503, "Сервер завершает работу"

            with self._lock:
                if self._health["docker"].get("building"):
                    return 409, "Дождитесь завершения сборки образа"
                new_flags, err = self._validate_session_flags(
                    self._session["flags"], req_flags
                )
                if err is not None or new_flags is None:
                    return 400, err

                prov = str(new_flags.get("provider") or "ollama")
                new_url_raw = str(new_flags.get("base_url") or "").strip()
                if new_url_raw:
                    resolved_new = resolve_base_url(prov, new_url_raw)
                    default_url = resolve_base_url(prov, "")
                    cur_flags = self._session["flags"]
                    cur_configured = (
                        resolve_base_url(
                            prov, str(cur_flags.get("base_url") or "").strip()
                        )
                        if cur_flags.get("provider") == prov
                        and str(cur_flags.get("base_url") or "").strip()
                        else ""
                    )
                    confirmed = bool(confirm_base_url) or (
                        isinstance(req_flags, dict)
                        and req_flags.get("confirm_base_url") is True
                    )
                    if (
                        resolved_new != default_url
                        and resolved_new != cur_configured
                        and not confirmed
                    ):
                        return (
                            400,
                            "Требуется confirm_base_url=true для пользовательского Base URL",
                        )

            self._stop_session_under_lifecycle_lock(reset_status=False)

            if self._shutdown_event.is_set():
                return 503, "Сервер завершает работу"

            with self._lock:
                self._session_gen += 1
                gen = self._session_gen
                res = SessionResources(gen)
                self._active_resources[gen] = res
                self._pending_bypass_override = None

                self._session["status"] = "starting"
                self._session["phase"] = "idle"
                self._session["flags"] = dict(new_flags)
                self._session["effective_security"] = None
                self._session["history_limit"] = history_limit_for_provider(
                    str(new_flags.get("provider") or "ollama")
                )
                self._session["tools"] = []
                self._session["mcp_servers"] = {}
                self._session["history_bytes"] = 0
                self._session["last_error"] = None
                self._messages = []
                self._streaming_msg_by_id.clear()
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._scope["dirty_since_session"] = False
                self._caido_token_cache = None

                prov = str(new_flags.get("provider") or "ollama")
                if prov in ("aimlapi", "openai") and self._staged_api_key:
                    if prov not in self._api_key_overrides:
                        self._api_key_overrides[prov] = self._staged_api_key
                    self._staged_api_key = None
                eff_key, key_source = self._effective_api_key_unlocked(prov)
                resolved_url = resolve_base_url(prov, str(new_flags.get("base_url") or ""))
                resolved_model = resolve_model(prov, str(new_flags.get("model") or ""))
                prev_llm = dict(self._health.get("llm") or {})
                changed_target = (
                    prev_llm.get("provider") != prov
                    or prev_llm.get("url") != redact_url_credentials(resolved_url)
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
                if prov == "aimlapi" and not eff_key:
                    prev_llm["ok"] = False
                    prev_llm["detail"] = "Не задан API-ключ AIMLAPI_API_KEY"
                self._health["llm"] = prev_llm
                self._state_seq += 1

                t = threading.Thread(
                    target=self._run_session_thread,
                    args=(gen, res),
                    daemon=True,
                )
                self._session_threads[gen] = t
                self._emit_domain_unlocked("state")

            t.start()
            return 200, None

    def start_session(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
    ) -> tuple[bool, str | None]:
        status, err = self.start_session_with_status(
            req_flags, confirm_base_url=confirm_base_url
        )
        return status == 200, err

    def _fail_session(self, gen: int, message: str) -> None:
        with self._lock:
            self._append_log_unlocked("session", f"Ошибка: {message}")
            if gen != self._session_gen:
                return
            self._session["status"] = "error"
            self._session["phase"] = "idle"
            self._session["last_error"] = message
            self._pending_approval = None
            self._pending_bypass_override = None
            self._pending_args_by_id.clear()
            self._streaming_msg_by_id.clear()
            self._finalize_streaming_messages_unlocked()
            self._state_seq += 1
            self._emit_domain_unlocked("state")

    def _redact_session_line(
        self, text: str, eff_key: str, extra_secrets: tuple[str, ...]
    ) -> str:
        scrubbed = redact_secret(text, eff_key, extra_secrets=extra_secrets)
        return self.redact_text(scrubbed)

    def _is_session_aborted(self, gen: int, res: SessionResources) -> bool:
        with res._lock:
            if res.aborted:
                return True
        with self._lock:
            return gen != self._session_gen or self._shutdown_event.is_set()

    def _run_session_thread(self, gen: int, res: SessionResources) -> None:
        stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        eff_key = ""
        extra_secrets: tuple[str, ...] = ()

        try:
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                flags = dict(self._session["flags"])
                extra_secrets = self._all_known_secrets_unlocked()

            provider = str(flags.get("provider") or "ollama").strip().lower()
            if provider not in VALID_PROVIDERS:
                self._fail_session(gen, f"Неизвестный провайдер: {provider}")
                return

            eff_key, key_source = self._effective_api_key(provider)
            if provider == "aimlapi" and key_source == "none":
                self._fail_session(
                    gen,
                    "Не задан API-ключ AIMLAPI_API_KEY. Укажите ключ в панели «Провайдер и модель» или через переменную окружения AIMLAPI_API_KEY.",
                )
                return

            try:
                created_scope = ensure_scope_file(
                    self.scope_path, self.base_dir / "SCOPE.md.example"
                )
            except OSError as exc:
                self._fail_session(gen, str(exc))
                return
            if created_scope:
                content, mtime_ns, size = self._stat_and_read_scope()
                with self._lock:
                    self._scope_mtime_ns = mtime_ns
                    self._scope_size = size
                    self._scope["content"] = content
                    self._state_seq += 1
                    self._emit_domain_unlocked("scope")

            docker_probe = self._probe_docker()
            with self._lock:
                self._health["docker"] = docker_probe
                self._state_seq += 1
                self._emit_domain_unlocked("health")
            if not docker_probe.get("ok"):
                self._fail_session(
                    gen, docker_probe.get("detail") or "Docker недоступен"
                )
                return

            env_req_aa = (os.getenv("QWEN_REQUIRE_APPARMOR") or "").strip().lower() in (
                "1",
                "true",
                "yes",
                "on",
            )
            if (flags.get("require_apparmor") or env_req_aa) and (
                not docker_probe.get("apparmor_loaded")
                or not docker_probe.get("apparmor_enabled", True)
                or self._resolve_security_mode(
                    str(flags.get("security", "auto")),
                    bool(docker_probe.get("apparmor_loaded")),
                )
                != "apparmor"
            ):
                self._fail_session(
                    gen,
                    "Профиль AppArmor 'qwen-browser' не загружен (режим require_apparmor). "
                    "Выполните: sudo apparmor_parser -r -W qwen-browser.apparmor",
                )
                return

            if flags.get("caido"):
                token_exists = self.check_caido_token_exists(docker_probe)
                if token_exists is not None:
                    with self._lock:
                        self._caido_token_cache = (
                            token_exists,
                            time.monotonic(),
                            docker_probe.get("client_image"),
                        )
                if token_exists is False:
                    self._fail_session(
                        gen,
                        "Токен Caido не найден в томе qwen-state. Выполните «Авторизация Caido» перед запуском с --caido.",
                    )
                    return

            if self._is_session_aborted(gen, res):
                return

            vol_res = subprocess.run(
                ["docker", "volume", "create"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if vol_res.returncode != 0:
                err = (vol_res.stderr or vol_res.stdout or "volume create failed").strip()
                self._fail_session(gen, f"Не удалось создать IPC том: {err}")
                return
            ipc_vol = vol_res.stdout.strip()
            with res._lock:
                if res.aborted:
                    aborted_vol = ipc_vol
                else:
                    aborted_vol = ""
                    res.ipc_volume = ipc_vol
            if aborted_vol:
                cleanup_session_resources(
                    None, None, None, aborted_vol, log_fn=self.append_log
                )
                return

            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._ipc_volume = ipc_vol

            net_mode = "bridge" if flags.get("network") else "none"
            default_client_img, default_shell_img = resolve_runtime_images()
            probe_single_img = str(docker_probe.get("image") or "")
            if "+" in probe_single_img:
                probe_single_img = ""
            shell_image = str(
                docker_probe.get("shell_image")
                or probe_single_img
                or default_shell_img
            )
            client_image = str(
                docker_probe.get("client_image")
                or probe_single_img
                or default_client_img
            )
            if shell_image == IMAGE_NAME and client_image != IMAGE_NAME:
                self.append_log(
                    "session",
                    f"Внимание: используется устаревший fallback-образ {IMAGE_NAME} для shell вместо {SHELL_IMAGE_NAME}.",
                )
            shell_name = f"qwen-ui-shell-{os.getpid()}-{gen}"
            shell_cmd = build_shell_container_cmd(
                shell_name=shell_name,
                ipc_vol=ipc_vol,
                net_mode=net_mode,
                shell_image=shell_image,
                base_dir=self.base_dir,
            )

            # Register deterministic container name BEFORE docker run so timeouts still clean up.
            with res._lock:
                if res.aborted:
                    return
                res.shell_cid = shell_name
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._shell_cid = shell_name

            shell_res = subprocess.run(
                shell_cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if shell_res.returncode != 0:
                err = (shell_res.stderr or shell_res.stdout or "serve-shell failed").strip()
                self._fail_session(gen, f"Ошибка запуска serve-shell: {err}")
                return
            shell_cid = shell_res.stdout.strip() or shell_name
            with res._lock:
                if res.aborted:
                    aborted_shell = shell_cid
                else:
                    aborted_shell = ""
                    res.shell_cid = shell_cid
            if aborted_shell:
                cleanup_session_resources(
                    None, None, aborted_shell, None, log_fn=self.append_log
                )
                return

            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._shell_cid = shell_cid
                # Re-read live flags right before spawning client (captures bypass toggle while starting).
                live_flags = dict(self._session["flags"])
                self._pending_bypass_override = None
                key_override = (
                    self._api_key_overrides.get(provider, "")
                    if provider in ("aimlapi", "openai")
                    else ""
                )
                extra_secrets = self._all_known_secrets_unlocked()

            apparmor_loaded = bool(docker_probe.get("apparmor_loaded"))
            if live_flags.get("login") and not live_flags.get("caido"):
                prof_ok, prof_err = ensure_profiles_volume(client_image)
                if not prof_ok:
                    self._fail_session(
                        gen,
                        f"Не удалось подготовить том профилей браузера qwen-profiles: {prof_err}",
                    )
                    return

            client_name = f"qwen-ui-client-{os.getpid()}-{gen}"
            client_cmd = self.build_client_container_cmd(
                client_name=client_name,
                ipc_vol=ipc_vol,
                flags=live_flags,
                apparmor_loaded=apparmor_loaded,
                apparmor_enabled=bool(docker_probe.get("apparmor_enabled", True)),
                selinux_enforcing=bool(docker_probe.get("selinux", False)),
                client_image=client_image,
                pass_api_key_via_env=False,
            )

            eff_sec = self._resolve_security_mode(
                str(live_flags.get("security", "auto")), apparmor_loaded
            )
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._session["effective_security"] = eff_sec
                self._state_seq += 1
                self._emit_domain_unlocked("session_status")

            eff_model = resolve_model(provider, str(live_flags.get("model") or ""))
            self.append_log(
                "session",
                f"Запуск контейнеров (провайдер={provider}, модель={eff_model}, изоляция={eff_sec}, сеть_bash={net_mode}, caido={live_flags.get('caido')}, proxy={live_flags.get('proxy')}, login={live_flags.get('login')})",
            )

            child_env = build_child_env(
                provider=provider,
                model=str(live_flags.get("model") or ""),
                base_url=str(live_flags.get("base_url") or ""),
                api_key_override=key_override,
            )
            with self._lock:
                child_env["QWEN_ASSESSMENT_TOKEN"] = self._assessment_tool_token
                child_env["QWEN_ASSESSMENT_PORT"] = str(self.port)

            with res._lock:
                if res.aborted:
                    return
                res.client_name = client_name
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
            client_proc = subprocess.Popen(
                client_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with res._lock:
                if res.aborted:
                    aborted_proc = client_proc
                else:
                    aborted_proc = None
                    res.client_proc = client_proc
            if aborted_proc is not None:
                cleanup_session_resources(
                    aborted_proc, client_name, None, None, log_fn=self.append_log
                )
                return
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._client_proc = client_proc
                self._client_name = client_name

            sandbox_hint_logged = False

            def _read_stderr() -> None:
                nonlocal sandbox_hint_logged
                assert client_proc.stderr is not None
                try:
                    for raw in client_proc.stderr:
                        line = self._redact_session_line(
                            strip_ansi(raw).rstrip("\r\n"),
                            eff_key,
                            extra_secrets,
                        )
                        if line:
                            stderr_tail.append(line)
                            self.append_log("client", line)
                            low = line.lower()
                            if (
                                not sandbox_hint_logged
                                and "credentials.cc" in low
                                and "permission denied" in low
                                and (self.base_dir / "qwen-browser.apparmor").is_file()
                            ):
                                sandbox_hint_logged = True
                                self.append_log(
                                    "session",
                                    f"Chromium: ошибка песочницы (credentials.cc Permission denied). {self._sandbox_recovery_hint(eff_sec)}",
                                )
                except (OSError, ValueError):
                    # Pipe closed concurrently during stop_session/shutdown teardown.
                    pass

            err_thread = threading.Thread(target=_read_stderr, daemon=True)
            err_thread.start()

            assert client_proc.stdout is not None
            try:
                for raw_line in client_proc.stdout:
                    with self._lock:
                        if gen != self._session_gen or self._shutdown_event.is_set():
                            break
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        self.append_log(
                            "client",
                            self._redact_session_line(line, eff_key, extra_secrets),
                        )
                        continue
                    if isinstance(event, dict) and "event" in event:
                        self._handle_rpc_event(gen, event)
                    else:
                        self.append_log(
                            "client",
                            self._redact_session_line(line, eff_key, extra_secrets),
                        )
            except (OSError, ValueError):
                with self._lock:
                    tearing_down = (
                        gen != self._session_gen or self._shutdown_event.is_set()
                    )
                if not tearing_down:
                    raise

            rc = client_proc.wait()
            err_thread.join(timeout=1.5)

            with self._lock:
                still_current = (
                    gen == self._session_gen and not self._shutdown_event.is_set()
                )
                was_starting = self._session["status"] == "starting"
            if still_current:
                if rc != 0 or was_starting:
                    tail_list = list(stderr_tail)
                    tail_txt = "; ".join(tail_list[-3:])
                    tail_lower = "\n".join(tail_list).lower()
                    if eff_sec == "apparmor" and "apparmor" in tail_lower:
                        with self._lock:
                            self._docker_apparmor_ok = False
                    msg = f"Контейнер клиента завершился (код {rc})"
                    if tail_txt:
                        msg = f"{msg}: {tail_txt}"
                    if (
                        (
                            "apparmor" in tail_lower
                            or (
                                "credentials.cc" in tail_lower
                                and "permission denied" in tail_lower
                            )
                        )
                        and (self.base_dir / "qwen-browser.apparmor").is_file()
                    ):
                        msg = f"{msg} ({self._sandbox_recovery_hint(eff_sec)})"
                    self._fail_session(gen, msg)
                else:
                    with self._lock:
                        if gen == self._session_gen:
                            self._session["status"] = "stopped"
                            self._session["phase"] = "idle"
                            self._session["effective_security"] = None
                            self._pending_approval = None
                            self._pending_args_by_id.clear()
                            self._streaming_msg_by_id.clear()
                            self._finalize_streaming_messages_unlocked()
                            self._state_seq += 1
                            self._append_log_unlocked(
                                "session", "Контейнер клиента завершил работу."
                            )
                            self._emit_domain_unlocked("state")
        except Exception as exc:
            self._fail_session(
                gen,
                f"Сбой супервизора: {self._redact_session_line(str(exc), eff_key, extra_secrets)}",
            )
        finally:
            with self._lock:
                if self._client_proc is res.client_proc:
                    self._client_proc = None
                if self._client_name == res.client_name:
                    self._client_name = None
                if self._shell_cid == res.shell_cid:
                    self._shell_cid = None
                if self._ipc_volume == res.ipc_volume:
                    self._ipc_volume = None
            res.cleanup_once(log_fn=self.append_log)
            with self._lock:
                self._active_resources.pop(gen, None)
                self._session_threads.pop(gen, None)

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
        self._rpc_reducer.handle_event(gen, ev)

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
        self._caido_login_runner.stop()
        self._build_runner.shutdown()
        with self._lifecycle_lock:
            self._stop_session_under_lifecycle_lock(reset_status=False)
        self._event_bus.shutdown()
