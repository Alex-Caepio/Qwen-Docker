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
import urllib.parse
import uuid

from .constants import (
    BASE_DIR,
    CLIENT_IMAGE_NAME,
    CODE_HYPHEN_RE,
    CODE_IS_RE,
    CODE_LABELED_RE,
    DEFAULT_PORT,
    MAX_LOGS,
    SHELL_IMAGE_NAME,
    URL_RE,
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
    build_caido_login_cmd,
    build_child_env,
    build_client_container_cmd,
    build_shell_container_cmd,
    docker_rm_force,
    resolve_security_mode,
)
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
    check_caido_token_exists,
    fallback_models_for,
    fetch_llm_models,
    probe_caido,
    probe_docker,
    probe_llm,
    probe_ollama,
)
from .assessment_runner import AssessmentInputError, run_assessment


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

        # Strict lock acquisition order: _lifecycle_lock -> _lock -> _sub_lock.
        # _rpc_write_lock is never acquired while holding _lock.
        self._lifecycle_lock = threading.Lock()
        self._lock = threading.RLock()
        self._sub_lock = threading.Lock()
        self._rpc_write_lock = threading.Lock()
        self._assessment_lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()
        self._shutdown_event = threading.Event()
        self._api_key_override: str | None = None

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

        flags: dict = {
            "caido": False,
            "network": False,
            "proxy": False,
            "login": False,
            "security": "auto",
            "bypass_permissions": True,
            "provider": env_provider,
            "model": raw_env_model,
            "base_url": raw_env_url,
        }
        if initial_flags:
            for k, v in initial_flags.items():
                if k in ("provider", "model", "base_url", "bypass_permissions") and v is None:
                    continue
                flags[k] = v

        for bkey in ("caido", "network", "proxy", "login", "bypass_permissions"):
            default_val = True if bkey == "bypass_permissions" else False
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
        self._pending_approval: dict | None = None
        self._pending_args_by_id: dict[str, dict] = {}
        self._caido_login: dict = {
            "running": False,
            "url": None,
            "code": None,
        }
        self._login_code_from_url = False
        self._logs: collections.deque[dict] = collections.deque(maxlen=MAX_LOGS)

        self._session_gen = 0
        self._client_proc: subprocess.Popen | None = None
        self._client_name: str | None = None
        self._shell_cid: str | None = None
        self._ipc_volume: str | None = None
        self._active_resources: dict[int, SessionResources] = {}
        self._session_threads: dict[int, threading.Thread] = {}

        self._login_gen = 0
        self._login_proc: subprocess.Popen | None = None
        self._login_name: str | None = None
        self._build_proc: subprocess.Popen | None = None
        self._docker_apparmor_ok: bool = False

        self._opener = build_safe_opener()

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

    def _all_known_secrets_unlocked(self) -> tuple[str, ...]:
        secrets_list: list[str] = []
        if self._api_key_override:
            secrets_list.append(self._api_key_override)
        for env_name in ("AIMLAPI_API_KEY", "OPENAI_API_KEY"):
            val = (os.getenv(env_name) or "").strip()
            if val:
                secrets_list.append(val)
        return tuple(secrets_list)

    def run_http_assessment(self, body: dict) -> tuple[int, dict]:
        """Run bounded checks using the current on-disk scope, one run at a time."""
        if not self._assessment_lock.acquire(blocking=False):
            return 409, {"error": "Другая проверка уже выполняется."}
        try:
            try:
                result = run_assessment(body, read_scope_safe(self.scope_path))
            except AssessmentInputError as exc:
                return 400, {"error": str(exc)}
            return 200, result
        finally:
            self._assessment_lock.release()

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

    def get_state(self) -> dict:
        self._sync_scope_from_disk()
        with self._lock:
            return self._snapshot_unlocked()

    def get_state_seq(self) -> int:
        with self._lock:
            return self._state_seq

    def subscribe_with_snapshot(self) -> tuple[queue.Queue, dict]:
        """Atomically capture state snapshot and register a new SSE subscriber queue."""
        self._sync_scope_from_disk()
        q: queue.Queue = queue.Queue(maxsize=4096)
        with self._lock:
            snapshot = self._snapshot_unlocked()
            with self._sub_lock:
                self._subscribers.add(q)
        return q, snapshot

    def add_subscriber(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=4096)
        with self._sub_lock:
            self._subscribers.add(q)
        return q

    def remove_subscriber(self, q: queue.Queue) -> None:
        with self._sub_lock:
            self._subscribers.discard(q)

    def _publish(
        self,
        event_name: str,
        payload_json: str,
        *,
        state_seq: int | None = None,
    ) -> None:
        dead: list[queue.Queue] = []
        item = (event_name, payload_json)
        with self._sub_lock:
            subs = list(self._subscribers)
        if not subs:
            return
        cur_seq = state_seq if state_seq is not None else self.get_state_seq()
        for q in subs:
            try:
                q.put_nowait(item)
            except queue.Full:
                while True:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        break
                resync_payload = json.dumps({"state_seq": cur_seq}, ensure_ascii=False)
                try:
                    q.put_nowait(("resync", resync_payload))
                except queue.Full:
                    try:
                        q.put_nowait(None)
                    except queue.Full:
                        pass
                    dead.append(q)
        if dead:
            with self._sub_lock:
                for q in dead:
                    self._subscribers.discard(q)

    def _broadcast_state(self) -> None:
        if self._shutdown_event.is_set():
            return
        with self._lock:
            snap = self._snapshot_unlocked()
        payload = json.dumps(snap, ensure_ascii=False)
        self._publish("state", payload, state_seq=snap["state_seq"])

    def append_log(self, source: str, text: str) -> None:
        clean = strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        with self._lock:
            self._log_seq += 1
            entry = {
                "seq": self._log_seq,
                "ts": now_iso(),
                "source": source,
                "text": clean,
            }
            self._logs.append(entry)
            cur_seq = self._state_seq
        if not self._shutdown_event.is_set():
            self._publish(
                "log",
                json.dumps(entry, ensure_ascii=False),
                state_seq=cur_seq,
            )

    # ------------------------------------------------------------------
    # API Key & Model Discovery
    # ------------------------------------------------------------------
    def _effective_api_key_unlocked(self, provider: str | None = None) -> tuple[str, str]:
        prov = str(
            provider or self._session["flags"].get("provider") or "ollama"
        ).strip().lower()
        return resolve_api_key(
            prov,
            session_override=self._api_key_override or "",
            env=os.environ,
        )

    def _effective_api_key(self, provider: str | None = None) -> tuple[str, str]:
        with self._lock:
            return self._effective_api_key_unlocked(provider)

    def set_api_key(self, raw_key: str) -> tuple[int, dict]:
        if not isinstance(raw_key, str):
            return 400, {"error": "Поле api_key должно быть строкой"}
        if not validate_api_key(raw_key):
            return 400, {
                "error": "API-ключ должен содержать только печатные ASCII-символы без пробелов и управляющих символов"
            }
        key = raw_key.strip()

        with self._lock:
            if not key:
                self._api_key_override = None
                log_msg = "API-ключ сессии сброшен."
            else:
                self._api_key_override = key
                log_msg = "API-ключ задан в памяти сессии."

            llm_health = dict(self._health.get("llm") or {})
            provider = str(
                llm_health.get("provider")
                or self._session["flags"].get("provider")
                or "ollama"
            )
            eff_key, key_source = self._effective_api_key_unlocked(provider)
            if provider == "ollama" and self._api_key_override:
                # Preserve visibility in UI when user enters a key while switching from ollama.
                llm_health["api_key_set"] = True
                llm_health["key_source"] = "session"
            else:
                llm_health["api_key_set"] = bool(eff_key)
                llm_health["key_source"] = key_source
            if provider == "aimlapi" and not eff_key:
                llm_health["ok"] = False
                llm_health["detail"] = "Не задан API-ключ AIMLAPI_API_KEY"
            elif provider in ("aimlapi", "openai") and eff_key:
                if not llm_health.get("ok") and (
                    "ключ" in str(llm_health.get("detail") or "").lower()
                ):
                    llm_health["detail"] = (
                        "API-ключ задан; обновите статус или запустите сессию"
                    )
            self._health["llm"] = llm_health
            self._state_seq += 1

        self.append_log("session", log_msg)
        self._broadcast_state()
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
                    return 403, {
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

    def _probe_caido(self, docker_info: dict) -> dict:
        client_img = (
            docker_info.get("client_image")
            if isinstance(docker_info, dict)
            else None
        )
        return probe_caido(
            self.caido_cert_path,
            docker_info,
            client_image=client_img,
        )

    def refresh_health(self) -> dict:
        with self._lock:
            snap_gen = self._session_gen
            snap_flags = dict(self._session["flags"])
            snap_provider = str(snap_flags.get("provider") or "ollama")
            snap_url = str(snap_flags.get("base_url") or "")
            snap_model = str(snap_flags.get("model") or "")
            snap_key = self._api_key_override

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            fut_ollama = pool.submit(self._probe_ollama)
            fut_docker = pool.submit(self._probe_docker)
            fut_llm = (
                pool.submit(self._probe_llm) if snap_provider != "ollama" else None
            )
            ollama = fut_ollama.result()
            docker = fut_docker.result()
            llm = (
                fut_llm.result()
                if fut_llm is not None
                else self._probe_llm(provider="ollama", ollama_info=ollama)
            )
        caido = self._probe_caido(docker)

        with self._lock:
            docker["building"] = bool(self._health["docker"].get("building"))
            self._health["ollama"] = ollama
            self._health["docker"] = docker
            self._health["caido"] = caido

            cur_flags = self._session["flags"]
            same_llm_target = (
                self._session_gen == snap_gen
                and cur_flags.get("provider") == snap_provider
                and cur_flags.get("base_url") == snap_url
                and cur_flags.get("model") == snap_model
                and self._api_key_override == snap_key
            )
            if same_llm_target:
                self._health["llm"] = llm
            self._state_seq += 1
        self._broadcast_state()
        return self.get_state()["health"]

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
        self.append_log("scope", "Файл SCOPE.md обновлён на хосте.")
        self._broadcast_state()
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
            log_fn=self.append_log,
        )

    def _stop_session_under_lifecycle_lock(
        self, *, reset_status: bool = True
    ) -> None:
        with self._lock:
            prev_gen = self._session_gen
            self._session_gen += 1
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
            if reset_status:
                self._session["status"] = "stopped"
                self._session["phase"] = "idle"
                self._session["effective_security"] = None
                self._session["tools"] = []
                self._session["mcp_servers"] = {}
                self._session["history_bytes"] = 0
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._finalize_streaming_messages_unlocked()
                self._state_seq += 1

        if res is not None:
            res.cleanup_once(log_fn=self.append_log)
        else:
            from .docker_ops import cleanup_session_resources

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

        if "provider" in req_flags and req_flags["provider"] is not None:
            raw_prov = req_flags["provider"]
            if not isinstance(raw_prov, str):
                return None, "Поле provider должно быть строкой"
            prov = raw_prov.strip().lower()
            if prov not in VALID_PROVIDERS:
                return None, f"Неизвестный провайдер: {prov}"
            new_flags["provider"] = prov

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

    def start_session(self, req_flags: dict | None = None) -> tuple[bool, str | None]:
        with self._lifecycle_lock:
            if self._shutdown_event.is_set():
                return False, "Сервер завершает работу"

            with self._lock:
                if self._health["docker"].get("building"):
                    return False, "Дождитесь завершения сборки образа"
                new_flags, err = self._validate_session_flags(
                    self._session["flags"], req_flags
                )
                if err is not None or new_flags is None:
                    return False, err

            self._stop_session_under_lifecycle_lock(reset_status=False)

            if self._shutdown_event.is_set():
                return False, "Сервер завершает работу"

            with self._lock:
                self._session_gen += 1
                gen = self._session_gen
                res = SessionResources(gen)
                self._active_resources[gen] = res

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
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._scope["dirty_since_session"] = False

                prov = str(new_flags.get("provider") or "ollama")
                eff_key, key_source = self._effective_api_key_unlocked(prov)
                resolved_url = resolve_base_url(prov, str(new_flags.get("base_url") or ""))
                resolved_model = resolve_model(prov, str(new_flags.get("model") or ""))
                prev_llm = dict(self._health.get("llm") or {})
                changed_target = (
                    prev_llm.get("provider") != prov
                    or prev_llm.get("url") != redact_url_credentials(resolved_url)
                )
                prev_llm.update(
                    {
                        "provider": prov,
                        "url": redact_url_credentials(resolved_url),
                        "model": resolved_model,
                        "api_key_set": bool(eff_key),
                        "key_source": key_source,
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

            self._broadcast_state()
            t.start()
            return True, None

    def _fail_session(self, gen: int, message: str) -> None:
        self.append_log("session", f"Ошибка: {message}")
        with self._lock:
            if gen != self._session_gen:
                return
            self._session["status"] = "error"
            self._session["phase"] = "idle"
            self._session["last_error"] = message
            self._pending_approval = None
            self._pending_args_by_id.clear()
            self._finalize_streaming_messages_unlocked()
            self._state_seq += 1
        self._broadcast_state()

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

            docker_probe = self._probe_docker()
            with self._lock:
                self._health["docker"] = docker_probe
                self._state_seq += 1
            if not docker_probe.get("ok"):
                self._fail_session(
                    gen, docker_probe.get("detail") or "Docker недоступен"
                )
                return

            if flags.get("caido"):
                token_exists = self.check_caido_token_exists(docker_probe)
                if token_exists is False:
                    self._fail_session(
                        gen,
                        "Токен Caido не найден в томе qwen-state. Выполните «Авторизация Caido» перед запуском с --caido.",
                    )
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
                res.ipc_volume = ipc_vol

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
            shell_name = f"qwen-ui-shell-{os.getpid()}-{gen}"
            shell_cmd = build_shell_container_cmd(
                shell_name=shell_name,
                ipc_vol=ipc_vol,
                net_mode=net_mode,
                shell_image=shell_image,
            )

            # Register deterministic container name BEFORE docker run so timeouts still clean up.
            with res._lock:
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
                res.shell_cid = shell_cid

            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._shell_cid = shell_cid
                # Re-read live flags right before spawning client (captures bypass toggle while starting).
                live_flags = dict(self._session["flags"])
                key_override = self._api_key_override
                extra_secrets = self._all_known_secrets_unlocked()

            apparmor_loaded = bool(docker_probe.get("apparmor_loaded"))
            client_name = f"qwen-ui-client-{os.getpid()}-{gen}"
            client_cmd = self.build_client_container_cmd(
                client_name=client_name,
                ipc_vol=ipc_vol,
                flags=live_flags,
                apparmor_loaded=apparmor_loaded,
                apparmor_enabled=bool(docker_probe.get("apparmor_enabled", True)),
                selinux_enforcing=bool(docker_probe.get("selinux", False)),
                client_image=client_image,
            )

            eff_sec = self._resolve_security_mode(
                str(live_flags.get("security", "auto")), apparmor_loaded
            )
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._session["effective_security"] = eff_sec
                self._state_seq += 1
            self._broadcast_state()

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

            with res._lock:
                res.client_name = client_name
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
                res.client_proc = client_proc
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._client_proc = client_proc
                self._client_name = client_name

            sandbox_hint_logged = False

            def _read_stderr() -> None:
                nonlocal sandbox_hint_logged
                assert client_proc.stderr is not None
                for raw in client_proc.stderr:
                    line = redact_secret(
                        strip_ansi(raw).rstrip("\r\n"),
                        eff_key,
                        extra_secrets=extra_secrets,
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

            err_thread = threading.Thread(target=_read_stderr, daemon=True)
            err_thread.start()

            assert client_proc.stdout is not None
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
                        redact_secret(line, eff_key, extra_secrets=extra_secrets),
                    )
                    continue
                if isinstance(event, dict) and "event" in event:
                    self._handle_rpc_event(gen, event)
                else:
                    self.append_log(
                        "client",
                        redact_secret(line, eff_key, extra_secrets=extra_secrets),
                    )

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
                            self._finalize_streaming_messages_unlocked()
                            self._state_seq += 1
                    self.append_log("session", "Контейнер клиента завершил работу.")
                    self._broadcast_state()
        except Exception as exc:
            self._fail_session(
                gen,
                f"Сбой супервизора: {redact_secret(str(exc), eff_key, extra_secrets=extra_secrets)}",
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
    ) -> dict:
        """Build a JSON-serializable assistant chat message dict."""
        return {
            "id": msg_id,
            "role": "assistant",
            "content": content,
            "tool_calls": list(tool_calls or []),
            "streaming": streaming,
            "ts": now_iso(),
        }

    def _find_message_unlocked(
        self, msg_id: str, *, streaming_only_if_empty: bool = False
    ) -> dict | None:
        """Return the message matching msg_id under self._lock, or None."""
        for msg in self._messages:
            if msg.get("id") != msg_id:
                continue
            if (
                msg_id == ""
                and streaming_only_if_empty
                and msg.get("streaming") is not True
            ):
                continue
            return msg
        return None

    def _finalize_streaming_messages_unlocked(self) -> None:
        """Clear streaming flag on any partial messages when session stops or fails."""
        for msg in self._messages:
            if msg.get("streaming"):
                msg["streaming"] = False

    def _sync_history_limit_unlocked(self, ev: dict) -> None:
        """Sync session history_limit from an RPC event when positive integer."""
        raw_limit = ev.get("history_limit")
        if raw_limit is None or isinstance(raw_limit, bool):
            return
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            return
        if limit > 0:
            self._session["history_limit"] = limit

    def _sync_history_bytes_unlocked(
        self, ev: dict, *, default_zero: bool = False
    ) -> None:
        """Sync session history_bytes from an RPC event when non-negative integer."""
        raw_bytes = ev.get("history_bytes")
        if raw_bytes is None:
            if default_zero:
                self._session["history_bytes"] = 0
            return
        if isinstance(raw_bytes, bool):
            return
        try:
            val = int(raw_bytes)
        except (TypeError, ValueError):
            return
        if val >= 0:
            self._session["history_bytes"] = val

    def _handle_rpc_event(self, gen: int, ev: dict) -> None:
        etype = ev.get("event")
        delta_payload: str | None = None
        delta_seq: int | None = None
        should_broadcast = True
        log_entries: list[tuple[str, str]] = []

        with self._lock:
            if gen != self._session_gen:
                return

            if etype == "mcp_ready":
                label = str(ev.get("label") or "MCP")
                tools = list(ev.get("tools") or [])
                self._session["mcp_servers"][label] = tools
                merged: list[str] = []
                for tlist in self._session["mcp_servers"].values():
                    for tname in tlist:
                        if tname not in merged:
                            merged.append(tname)
                self._session["tools"] = merged
                self._state_seq += 1
                log_entries.append(("mcp", f"{label}: {', '.join(tools)}"))

            elif etype == "ready":
                self._session["status"] = "running"
                self._session["phase"] = "idle"
                self._session["last_error"] = None
                if isinstance(ev.get("tools"), list):
                    self._session["tools"] = list(ev["tools"])
                if "bypass_permissions" in ev:
                    self._session["flags"]["bypass_permissions"] = bool(
                        ev["bypass_permissions"]
                    )
                self._sync_history_limit_unlocked(ev)
                self._scope["dirty_since_session"] = False
                self._state_seq += 1
                log_entries.append(("session", "Сессия готова к работе."))

            elif etype == "bypass_changed":
                self._session["flags"]["bypass_permissions"] = bool(ev.get("enabled"))
                self._state_seq += 1

            elif etype == "tool_start":
                call_id = ev.get("id")
                args = ev.get("arguments")
                if call_id is not None and isinstance(args, dict):
                    self._pending_args_by_id[str(call_id)] = args
                self._session["phase"] = "running_tool"
                self._state_seq += 1
                if ev.get("auto_approved"):
                    log_entries.append(("tool", f"Запуск {ev.get('name')} (Bypass)"))

            elif etype == "status":
                state = str(ev.get("state") or "idle")
                self._session["phase"] = state
                self._state_seq += 1

            elif etype == "assistant_start":
                msg_id = str(ev.get("id") or uuid.uuid4())
                existing = self._find_message_unlocked(msg_id)
                if existing is None:
                    self._messages.append(
                        self._new_assistant_message(msg_id, streaming=True)
                    )
                else:
                    existing["streaming"] = True
                self._session["phase"] = "streaming"
                self._state_seq += 1

            elif etype == "assistant_delta":
                msg_id = str(ev.get("id") or "")
                raw_delta = ev.get("delta")
                delta = "" if raw_delta is None else str(raw_delta)
                msg = self._find_message_unlocked(msg_id, streaming_only_if_empty=True)
                if msg is None:
                    msg = self._new_assistant_message(msg_id, streaming=True)
                    self._messages.append(msg)
                msg["content"] = (msg.get("content") or "") + delta
                msg["streaming"] = True
                self._session["phase"] = "streaming"
                self._state_seq += 1
                delta_seq = self._state_seq
                delta_payload = json.dumps(
                    {"id": msg_id, "delta": delta, "state_seq": delta_seq},
                    ensure_ascii=False,
                )
                should_broadcast = False

            elif etype == "assistant":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                msg_id = str(ev.get("id") or "")
                content = str(ev.get("content") or "")
                tool_calls = list(ev.get("tool_calls") or [])
                existing = self._find_message_unlocked(
                    msg_id, streaming_only_if_empty=True
                )
                if existing is not None:
                    existing["content"] = content
                    existing["tool_calls"] = tool_calls
                    existing["streaming"] = False
                    existing["ts"] = now_iso()
                else:
                    self._messages.append(
                        self._new_assistant_message(
                            msg_id or str(uuid.uuid4()),
                            content=content,
                            tool_calls=tool_calls,
                            streaming=False,
                        )
                    )
                self._state_seq += 1

            elif etype == "approval_request":
                call_id = str(ev.get("id") or uuid.uuid4())
                name = str(ev.get("name") or "")
                args = ev.get("arguments")
                if not isinstance(args, dict):
                    args = {}
                self._session["phase"] = "waiting_approval"
                self._pending_approval = {
                    "id": call_id,
                    "name": name,
                    "arguments": args,
                }
                self._pending_args_by_id[call_id] = args
                self._state_seq += 1

            elif etype == "tool_result":
                call_id = str(ev.get("id") or uuid.uuid4())
                name = str(ev.get("name") or "")
                approved = bool(ev.get("approved"))
                auto_approved = bool(ev.get("auto_approved"))
                output = str(ev.get("output") or "")
                args = self._pending_args_by_id.pop(call_id, None)
                if (
                    self._pending_approval is not None
                    and self._pending_approval.get("id") == call_id
                ):
                    if args is None:
                        args = self._pending_approval.get("arguments")
                    self._pending_approval = None
                msg: dict = {
                    "id": call_id,
                    "role": "tool",
                    "name": name,
                    "approved": approved,
                    "auto_approved": auto_approved,
                    "content": output,
                    "ts": now_iso(),
                }
                if args is not None:
                    msg["arguments"] = args
                self._messages.append(msg)
                if name.startswith("browser_") and (
                    "credentials.cc" in output
                    or (
                        "Permission denied" in output
                        and "Target page, context or browser has been closed" in output
                    )
                ):
                    eff_sec_cur = self._session.get("effective_security")
                    sandbox_err = (
                        f"Chromium sandbox заблокирован. "
                        f"{self._sandbox_recovery_hint(eff_sec_cur)} и перезапустите сессию."
                    )
                    self._session["last_error"] = sandbox_err
                    if eff_sec_cur == "apparmor":
                        self._docker_apparmor_ok = False
                        if isinstance(self._health.get("docker"), dict):
                            self._health["docker"]["apparmor_loaded"] = False
                    log_entries.append(("error", sandbox_err))
                self._state_seq += 1

            elif etype == "history_limit":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                notice = str(
                    ev.get("message") or "Лимит истории. Начни заново через /new."
                )
                self._session["last_error"] = notice
                self._messages.append(
                    {
                        "id": str(uuid.uuid4()),
                        "role": "error",
                        "content": notice,
                        "ts": now_iso(),
                    }
                )
                self._state_seq += 1

            elif etype == "history_cleared":
                self._messages = []
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._sync_history_bytes_unlocked(ev, default_zero=True)
                self._sync_history_limit_unlocked(ev)
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False
                self._state_seq += 1
                log_entries.append(("session", "История чата очищена (/new)."))

            elif etype == "error":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                raw_err_id = ev.get("id")
                if raw_err_id is not None:
                    err_id = str(raw_err_id)
                    self._messages = [
                        m
                        for m in self._messages
                        if not (m.get("id") == err_id and m.get("streaming") is True)
                    ]
                if self._session["phase"] in ("thinking", "streaming", "running_tool"):
                    self._session["phase"] = "idle"
                    self._finalize_streaming_messages_unlocked()
                eff_key, _ = self._effective_api_key_unlocked()
                err_msg = redact_secret(
                    str(ev.get("message") or "Неизвестная ошибка"),
                    eff_key,
                    extra_secrets=self._all_known_secrets_unlocked(),
                )
                self._session["last_error"] = err_msg
                self._messages.append(
                    {
                        "id": str(uuid.uuid4()),
                        "role": "error",
                        "content": err_msg,
                        "ts": now_iso(),
                    }
                )
                self._state_seq += 1
                log_entries.append(("error", err_msg))

        for src, text in log_entries:
            self.append_log(src, text)

        if delta_payload is not None:
            if not self._shutdown_event.is_set():
                self._publish("assistant_delta", delta_payload, state_seq=delta_seq)
        elif should_broadcast:
            self._broadcast_state()

    # ------------------------------------------------------------------
    # Chat actions (pipe I/O outside _lock, with rollback on failure)
    # ------------------------------------------------------------------
    def _send_rpc_cmd(self, payload: dict) -> tuple[bool, str | None]:
        with self._lock:
            proc = self._client_proc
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
            user_msg = {
                "id": str(uuid.uuid4()),
                "role": "user",
                "content": text,
                "ts": now_iso(),
            }
            self._messages.append(user_msg)
            self._session["phase"] = "thinking"
            self._session["last_error"] = None
            self._state_seq += 1

        self._broadcast_state()
        ok, err = self._send_rpc_cmd({"cmd": "prompt", "text": text})
        if not ok:
            with self._lock:
                self._messages = [
                    m for m in self._messages if m.get("id") != user_msg["id"]
                ]
                self._session["phase"] = "idle"
                self._session["last_error"] = err
                self._state_seq += 1
            self._broadcast_state()
            return 500, {"error": err or "Ошибка отправки команды"}
        return 200, {"ok": True}

    def send_approval(self, call_id: str, allow: bool) -> tuple[int, dict]:
        if not isinstance(call_id, str) or not call_id or not isinstance(allow, bool):
            return 400, {"error": "Требуются поля id (str) и allow (bool)"}

        with self._lock:
            pa = self._pending_approval
            if pa is None or pa.get("id") != call_id:
                return 409, {"error": "Нет ожидающего подтверждения с таким id"}
            prev_pa = copy.deepcopy(pa)
            prev_phase = self._session["phase"]
            had_prev_arg = call_id in self._pending_args_by_id
            prev_arg = self._pending_args_by_id.get(call_id)
            self._pending_args_by_id[call_id] = pa.get("arguments") or {}
            self._pending_approval = None
            if allow:
                self._session["phase"] = "running_tool"
            self._state_seq += 1

        self._broadcast_state()
        ok, err = self._send_rpc_cmd({"cmd": "approval", "id": call_id, "allow": allow})
        if not ok:
            with self._lock:
                self._pending_approval = prev_pa
                self._session["phase"] = prev_phase
                if had_prev_arg and prev_arg is not None:
                    self._pending_args_by_id[call_id] = prev_arg
                else:
                    self._pending_args_by_id.pop(call_id, None)
                self._session["last_error"] = err
                self._state_seq += 1
            self._broadcast_state()
            return 500, {"error": err or "Ошибка отправки подтверждения"}
        return 200, {"ok": True}

    def set_bypass_permissions(self, enabled: bool) -> tuple[int, dict]:
        """Toggle Bypass Permissions immediately and sync with a running RPC client."""
        if not isinstance(enabled, bool):
            return 400, {"error": "Поле enabled должно быть булевым"}

        with self._lock:
            is_running = self._session["status"] == "running"
            has_proc = self._client_proc is not None

        if is_running and has_proc:
            ok, err = self._send_rpc_cmd({"cmd": "set_bypass", "enabled": enabled})
            if not ok:
                err_msg = err or "Ошибка отправки set_bypass"
                self.append_log("error", err_msg)
                return 500, {"error": err_msg}

        with self._lock:
            self._session["flags"]["bypass_permissions"] = enabled
            if self._session["status"] == "running" and enabled and self._pending_approval is not None:
                pa = self._pending_approval
                call_id = pa.get("id")
                if call_id:
                    self._pending_args_by_id[str(call_id)] = pa.get("arguments") or {}
                self._pending_approval = None
                self._session["phase"] = "running_tool"
            self._state_seq += 1

        self.append_log(
            "session",
            "Bypass Permissions включён." if enabled else "Bypass Permissions выключен.",
        )
        self._broadcast_state()
        return 200, self.get_state()

    def new_chat(self) -> tuple[int, dict]:
        with self._lock:
            status = self._session["status"]
            phase = self._session["phase"]
            if status == "running":
                if phase != "idle" or self._pending_approval is not None:
                    return 409, {"error": "Нельзя очистить чат во время выполнения запроса"}
                send_to_container = True
            else:
                send_to_container = False
                self._messages = []
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._session["history_bytes"] = 0
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False
                self._state_seq += 1

        if send_to_container:
            ok, err = self._send_rpc_cmd({"cmd": "new"})
            if not ok:
                return 500, {"error": err or "Ошибка отправки /new"}
        else:
            self._broadcast_state()
        return 200, {"ok": True}

    # ------------------------------------------------------------------
    # Background docker build & caido-login
    # ------------------------------------------------------------------
    def start_build(self) -> tuple[int, dict]:
        with self._lock:
            if self._health["docker"].get("building"):
                return 409, {"error": "Сборка образа уже выполняется"}
            self._health["docker"]["building"] = True
            self._state_seq += 1

        explicit_img = (os.getenv("QWEN_IMAGE") or "").strip()
        if explicit_img:
            self.append_log("build", f"Запуск сборки образа {explicit_img}...")
        else:
            self.append_log(
                "build",
                f"Запуск сборки образов {SHELL_IMAGE_NAME} и {CLIENT_IMAGE_NAME}...",
            )
        self._broadcast_state()
        threading.Thread(target=self._run_build_thread, daemon=True).start()
        return 200, {"ok": True, "building": True}

    def _run_build_thread(self) -> None:
        explicit_img = (os.getenv("QWEN_IMAGE") or "").strip()
        if explicit_img:
            builds: tuple[tuple[str | None, str], ...] = ((None, explicit_img),)
        else:
            builds = (
                ("shell", SHELL_IMAGE_NAME),
                ("client", CLIENT_IMAGE_NAME),
            )
        try:
            for target_name, image_tag in builds:
                if self._shutdown_event.is_set():
                    break
                if target_name:
                    self.append_log(
                        "build", f"Сборка target={target_name} ({image_tag})..."
                    )
                    cmd = [
                        "docker",
                        "build",
                        "--target",
                        target_name,
                        "-t",
                        image_tag,
                        ".",
                    ]
                else:
                    self.append_log("build", f"Сборка {image_tag}...")
                    cmd = ["docker", "build", "-t", image_tag, "."]
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.base_dir),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                with self._lock:
                    self._build_proc = proc
                assert proc.stdout is not None
                for line in proc.stdout:
                    self.append_log("build", line)
                rc = proc.wait()
                with self._lock:
                    if self._build_proc is proc:
                        self._build_proc = None
                if rc == 0:
                    self.append_log(
                        "build", f"Образ {image_tag} успешно собран."
                    )
                else:
                    self.append_log(
                        "build",
                        f"Ошибка сборки образа {image_tag} (код {rc}).",
                    )
                    break
        except Exception as exc:
            self.append_log("build", f"Ошибка запуска сборки: {exc}")
        finally:
            with self._lock:
                self._build_proc = None
                self._health["docker"]["building"] = False
                self._state_seq += 1
            if not self._shutdown_event.is_set():
                self.refresh_health()

    def _parse_caido_login_text(self, text: str) -> None:
        clean = strip_ansi(text)
        url_match = URL_RE.search(clean)
        labeled_match = CODE_LABELED_RE.search(clean) or CODE_IS_RE.search(clean)
        hyphen_match = CODE_HYPHEN_RE.search(clean)
        changed = False
        with self._lock:
            if url_match:
                found_url = url_match.group(0).rstrip(".,;:")
                cur_url = self._caido_login["url"]
                if not cur_url or (
                    found_url.startswith(cur_url) and len(found_url) > len(cur_url)
                ):
                    self._caido_login["url"] = found_url
                    changed = True
                if not self._caido_login["code"]:
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(found_url).query)
                    for qk in ("user_code", "code"):
                        if qs.get(qk):
                            self._caido_login["code"] = qs[qk][0]
                            self._login_code_from_url = True
                            changed = True
                            break
            if labeled_match:
                candidate = labeled_match.group(1)
                if candidate != self._caido_login["code"]:
                    self._caido_login["code"] = candidate
                    self._login_code_from_url = False
                    changed = True
            elif hyphen_match and not self._login_code_from_url and not self._caido_login["code"]:
                candidate = hyphen_match.group(1)
                if candidate != self._caido_login["code"]:
                    self._caido_login["code"] = candidate
                    changed = True
            if changed:
                self._state_seq += 1
        if changed:
            self._broadcast_state()

    def start_caido_login(self) -> tuple[int, dict]:
        with self._lock:
            if self._caido_login["running"]:
                return 409, {"error": "Авторизация Caido уже выполняется"}
            self._login_gen += 1
            lgen = self._login_gen
            name = f"qwen-ui-caido-login-{os.getpid()}-{lgen}-{uuid.uuid4().hex[:6]}"
            self._login_name = name
            self._login_code_from_url = False
            self._caido_login = {"running": True, "url": None, "code": None}
            self._state_seq += 1

        self.append_log("caido-login", "Запуск авторизации Caido MCP (--caido-login)...")
        self._broadcast_state()
        threading.Thread(
            target=self._run_caido_login_thread,
            args=(lgen, name),
            daemon=True,
        ).start()
        return 200, {"ok": True}

    def _run_caido_login_thread(self, lgen: int, name: str) -> None:
        proc: subprocess.Popen | None = None
        with self._lock:
            selinux = bool(self._host_caps.get("selinux_enforcing"))
            client_img = str(
                self._health.get("docker", {}).get("client_image") or ""
            ) or resolve_runtime_images()[0]
        cmd = build_caido_login_cmd(
            base_dir=self.base_dir,
            caido_cert_path=self.caido_cert_path,
            name=name,
            selinux_enforcing=selinux,
            client_image=client_img,
            log_fn=self.append_log,
        )

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
            with self._lock:
                if lgen != self._login_gen or self._shutdown_event.is_set():
                    try:
                        proc.terminate()
                    except OSError:
                        pass
                    docker_rm_force(name)
                    return
                self._login_proc = proc
                self._login_name = name

            assert proc.stdout is not None
            buf = ""
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                buf += text
                while "\n" in buf or "\r" in buf:
                    n_idx = buf.find("\n")
                    r_idx = buf.find("\r")
                    idxs = [i for i in (n_idx, r_idx) if i != -1]
                    cut = min(idxs)
                    line = buf[:cut]
                    buf = buf[cut + 1 :]
                    if line.strip():
                        self.append_log("caido-login", line)
                        self._parse_caido_login_text(line)

            if buf.strip():
                self.append_log("caido-login", buf)
                self._parse_caido_login_text(buf)

            rc = proc.wait()
            if rc == 0:
                self.append_log("caido-login", "Авторизация Caido завершена успешно.")
            else:
                self.append_log("caido-login", f"Авторизация Caido завершена с кодом {rc}.")
        except Exception as exc:
            self.append_log("caido-login", f"Ошибка запуска авторизации Caido: {exc}")
        finally:
            with self._lock:
                if self._login_gen == lgen:
                    if self._login_proc is proc:
                        self._login_proc = None
                    if self._login_name == name:
                        self._login_name = None
                    self._caido_login["running"] = False
                    self._state_seq += 1
            if not self._shutdown_event.is_set():
                self.refresh_health()

    def stop_caido_login(self) -> tuple[int, dict]:
        with self._lock:
            self._login_gen += 1
            proc = self._login_proc
            name = self._login_name
            was_running = self._caido_login["running"]
            self._login_proc = None
            self._login_name = None
            self._caido_login["running"] = False
            if was_running:
                self._state_seq += 1

        if name:
            docker_rm_force(name, timeout=5.0)
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        if was_running:
            self.append_log("caido-login", "Авторизация Caido остановлена пользователем.")
            self._broadcast_state()
        return 200, {"ok": True}

    def shutdown(self) -> None:
        if self._shutdown_event.is_set():
            return
        self._shutdown_event.set()
        self.stop_caido_login()
        with self._lock:
            bproc = self._build_proc
            self._build_proc = None
        if bproc is not None:
            try:
                bproc.terminate()
                bproc.wait(timeout=2.0)
            except Exception:
                try:
                    bproc.kill()
                    bproc.wait(timeout=1.0)
                except Exception:
                    pass
        with self._lifecycle_lock:
            self._stop_session_under_lifecycle_lock(reset_status=False)
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass
