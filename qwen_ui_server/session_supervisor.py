"""Container session lifecycle supervisor and RPC stream reader."""

from __future__ import annotations

import collections
import json
import math
import os
from pathlib import Path
import secrets
import subprocess
import threading
from typing import TYPE_CHECKING
import uuid

from qwen_common import DEFAULT_CLOUD_MAX_TOOL_STEPS

from .constants import (
    IMAGE_NAME,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    VALID_SECURITY_MODES,
    history_limit_for_provider,
    provider_env_key_name,
    redact_secret,
    redact_url_credentials,
    resolve_base_url,
    resolve_model,
    strip_ansi,
    validate_base_url,
    validate_model_name,
)
from .docker_ops import (
    SessionResources,
    VncSocketDir,
    build_child_env,
    build_client_container_cmd,
    build_shell_container_cmd,
    create_vnc_socket_dir,
    env_local_llm_uds,
    env_require_apparmor,
    ensure_profiles_volume,
    extract_loopback_target,
    resolve_client_network,
    resolve_security_mode,
    start_loopback_uds_relay,
)
from .host_probe import resolve_runtime_images

if TYPE_CHECKING:
    from .controller import AppController


INT_TUNING_BOUNDS: dict[str, tuple[int, int]] = {
    "max_steps": (1, 2000),
    "max_tokens": (128, 262144),
    "history_limit": (4096, 10485760),
    "token_limit": (512, 2097152),
}

FLOAT_TUNING_BOUNDS: dict[str, tuple[float, float]] = {
    "read_timeout": (10.0, 7200.0),
    "temperature": (0.0, 2.0),
}

SAFE_PERSISTED_FLAG_KEYS: tuple[str, ...] = (
    "network",
    "login",
    "security",
    "bypass_permissions",
    "require_apparmor",
    "host_network",
    "local_llm_uds",
    "provider",
    "model",
    "base_url",
    "max_steps",
    "read_timeout",
    "max_tokens",
    "history_limit",
    "token_limit",
    "temperature",
)


def validate_nullable_int_flag(
    key: str, raw: object, lo: int, hi: int
) -> tuple[int | None, str | None]:
    """Validate an optional bounded integer flag where None or '' clears."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, None
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None, f"Поле {key} должно быть целым числом"
    if raw < lo or raw > hi:
        return None, f"Поле {key} должно быть в диапазоне {lo}..{hi}"
    return raw, None


def validate_nullable_float_flag(
    key: str, raw: object, lo: float, hi: float
) -> tuple[float | None, str | None]:
    """Validate an optional bounded finite float flag where None or '' clears."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None, f"Поле {key} должно быть числом"
    val = float(raw)
    if not math.isfinite(val):
        return None, f"Поле {key} должно быть конечным числом"
    if val < lo or val > hi:
        return None, f"Поле {key} должно быть в диапазоне {lo:g}..{hi:g}"
    return val, None


class SessionSupervisor:
    """Supervises Docker session startup, teardown, flags, and RPC stdout/stderr streams."""

    def __init__(self, ctrl: AppController) -> None:
        self._ctrl = ctrl

    def resolve_security_mode(self, security: str, apparmor_loaded: bool) -> str:
        return resolve_security_mode(self._ctrl.base_dir, security, apparmor_loaded)

    def sandbox_recovery_hint(self, eff_sec: str | None = None) -> str:
        ctrl = self._ctrl
        with ctrl._lock:
            caps = dict(ctrl._host_caps)
        if caps.get("unprivileged_userns_disabled"):
            return "Ядро хоста запрещает user namespaces (kernel.unprivileged_userns_clone=0)"
        if not caps.get("apparmor_enabled", True):
            return (
                "AppArmor на хосте не активен — используйте режим auto или unconfined "
                "(browser-seccomp) и проверьте поддержку user namespaces в ядре"
            )
        if eff_sec == "seccomp" and (ctrl.base_dir / "browser-seccomp.json").is_file():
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
        enable_assessment_tool: bool = False,
        require_apparmor: bool | None = None,
        client_network: str | None = None,
        uds_socket_dir: str | Path | None = None,
        uds_target_port: int | None = None,
        uds_listen_port: int | None = None,
        vnc_socket_dir: str | Path | None = None,
        blocked_ui_port: int | None = None,
    ) -> list[str]:
        ctrl = self._ctrl
        with ctrl._lock:
            caps = dict(ctrl._host_caps)
            cached_client_img = str(
                ctrl._health.get("docker", {}).get("client_image") or ""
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
        extra_kw: dict = {}
        if vnc_socket_dir is not None:
            extra_kw["vnc_socket_dir"] = vnc_socket_dir
        if blocked_ui_port is not None:
            extra_kw["blocked_ui_port"] = blocked_ui_port
        return build_client_container_cmd(
            base_dir=ctrl.base_dir,
            scope_path=ctrl.scope_path,
            client_name=client_name,
            ipc_vol=ipc_vol,
            flags=flags,
            apparmor_loaded=apparmor_loaded,
            apparmor_enabled=aa_enabled,
            selinux_enforcing=selinux,
            client_image=img,
            pass_api_key_via_env=pass_api_key_via_env,
            enable_assessment_tool=enable_assessment_tool,
            require_apparmor=require_apparmor,
            client_network=client_network,
            uds_socket_dir=uds_socket_dir,
            uds_target_port=uds_target_port,
            uds_listen_port=uds_listen_port,
            log_fn=ctrl.append_log,
            **extra_kw,
        )

    def stop_session_under_lifecycle_lock(self, *, reset_status: bool = True) -> None:
        from . import controller as ctrl_mod

        ctrl = self._ctrl
        with ctrl._lock:
            prev_gen = ctrl._session_gen
            ctrl._session_gen += 1
            ctrl._assessment_tool_token = secrets.token_urlsafe(24)
            cancel_chat = getattr(ctrl, "_cancel_active_assessment_unlocked", None)
            if callable(cancel_chat):
                cancel_chat(source="chat", session_gen=prev_gen)
            res = ctrl._active_resources.pop(prev_gen, None)
            prev_thread = ctrl._session_threads.pop(prev_gen, None)
            client_proc = ctrl._client_proc
            client_name = ctrl._client_name
            shell_cid = ctrl._shell_cid
            ipc_vol = ctrl._ipc_volume
            ctrl._client_proc = None
            ctrl._client_name = None
            ctrl._shell_cid = None
            ctrl._ipc_volume = None
            ctrl._vnc_socket_dir = None
            ctrl.close_all_ws_connections_unlocked()
            ctrl._pending_bypass_override = None
            ctrl._session["browser_takeover"] = False
            ctrl._session["active_tool"] = None
            if reset_status:
                ctrl._session["status"] = "stopped"
                ctrl._session["phase"] = "idle"
                ctrl._session["effective_security"] = None
                ctrl._session["browser_enabled"] = False
                ctrl._session["tools"] = []
                ctrl._session["mcp_servers"] = {}
                ctrl._session["history_bytes"] = 0
                ctrl._session["step"] = 0
                ctrl._session["step_limit_reached"] = False
                ctrl._pending_approval = None
                ctrl._pending_args_by_id.clear()
                ctrl._streaming_msg_by_id.clear()
                ctrl._finalize_streaming_messages_unlocked()
                ctrl._state_seq += 1
                ctrl._dirty = True

        if res is not None:
            res.cleanup_once(log_fn=ctrl.append_log)
        else:
            ctrl_mod.cleanup_session_resources(
                client_proc,
                client_name,
                shell_cid,
                ipc_vol,
                log_fn=ctrl.append_log,
            )

        if prev_thread is not None and prev_thread is not threading.current_thread():
            prev_thread.join(timeout=6.0)

        if reset_status:
            ctrl.persist_state()
            ctrl._broadcast_state()

    def stop_session(self) -> dict:
        ctrl = self._ctrl
        ctrl.append_log("session", "Остановка сессии...")
        with ctrl._lifecycle_lock:
            ctrl._stop_session_under_lifecycle_lock(reset_status=True)
        return ctrl.get_state()

    def validate_session_flags(
        self, cur_flags: dict, req_flags: dict | None
    ) -> tuple[dict | None, str | None]:
        new_flags = dict(cur_flags)
        if req_flags is None:
            req_flags = {}
        if not isinstance(req_flags, dict):
            return None, "Параметры сессии должны быть JSON-объектом"

        for key in ("network", "login"):
            if key in req_flags:
                val = req_flags[key]
                if not isinstance(val, bool):
                    return None, f"Поле {key} должно быть булевым"
                new_flags[key] = val

        for opt_bkey in (
            "require_apparmor",
            "host_network",
            "local_llm_uds",
            "bypass_permissions",
        ):
            if opt_bkey in req_flags and req_flags[opt_bkey] is not None:
                val = req_flags[opt_bkey]
                if not isinstance(val, bool):
                    return None, f"Поле {opt_bkey} должно быть булевым"
                new_flags[opt_bkey] = val

        for ikey, (ilo, ihi) in INT_TUNING_BOUNDS.items():
            if ikey in req_flags:
                parsed_i, i_err = validate_nullable_int_flag(
                    ikey, req_flags[ikey], ilo, ihi
                )
                if i_err is not None:
                    return None, i_err
                new_flags[ikey] = parsed_i

        for fkey, (flo, fhi) in FLOAT_TUNING_BOUNDS.items():
            if fkey in req_flags:
                parsed_f, f_err = validate_nullable_float_flag(
                    fkey, req_flags[fkey], flo, fhi
                )
                if f_err is not None:
                    return None, f_err
                new_flags[fkey] = parsed_f

        if "security" in req_flags:
            sec = req_flags["security"]
            if not isinstance(sec, str) or sec.strip() not in VALID_SECURITY_MODES:
                return None, f"Неизвестный режим изоляции: {sec}"
            new_flags["security"] = sec.strip()

        cur_prov = str(cur_flags.get("provider") or "aimlapi").strip().lower()
        if cur_prov not in VALID_PROVIDERS:
            cur_prov = "aimlapi"
        if "provider" in req_flags and req_flags["provider"] is not None:
            raw_prov = req_flags["provider"]
            if not isinstance(raw_prov, str):
                return None, "Поле provider должно быть строкой"
            prov = raw_prov.strip().lower()
            if prov not in VALID_PROVIDERS:
                return None, f"Неизвестный провайдер: {prov}"
            new_flags["provider"] = prov

        provider_changed = str(new_flags.get("provider") or "aimlapi") != cur_prov
        new_prov = str(new_flags.get("provider") or "aimlapi")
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
        new_flags.pop("confirm_base_url", None)
        new_flags.pop("preserve_messages", None)
        return new_flags, None

    def start_session_with_status(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
        preserve_messages: bool = False,
    ) -> tuple[int, str | None]:
        """Validate session flags, reconcile lifecycle, and return HTTP status + error."""
        ctrl = self._ctrl
        with ctrl._lifecycle_lock:
            if ctrl._shutdown_event.is_set():
                return 503, "Сервер завершает работу"

            with ctrl._lock:
                if ctrl._health["docker"].get("building"):
                    return 409, "Дождитесь завершения сборки образа"
                if isinstance(req_flags, dict) and "preserve_messages" in req_flags:
                    raw_pm = req_flags.get("preserve_messages")
                    if raw_pm is not None and not isinstance(raw_pm, bool):
                        return 400, "Поле preserve_messages должно быть булевым"
                new_flags, err = ctrl._validate_session_flags(
                    ctrl._session["flags"], req_flags
                )
                if err is not None or new_flags is None:
                    return 400, err

                prov = str(new_flags.get("provider") or "aimlapi")
                new_url_raw = str(new_flags.get("base_url") or "").strip()
                if new_url_raw:
                    resolved_new = resolve_base_url(prov, new_url_raw)
                    default_url = resolve_base_url(prov, "")
                    cur_flags = ctrl._session["flags"]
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

            effective_preserve_messages = bool(preserve_messages) or (
                isinstance(req_flags, dict)
                and req_flags.get("preserve_messages") is True
            )

            ctrl._stop_session_under_lifecycle_lock(reset_status=False)

            if ctrl._shutdown_event.is_set():
                return 503, "Сервер завершает работу"

            with ctrl._lock:
                if ctrl._health["docker"].get("building"):
                    return 409, "Дождитесь завершения сборки образа"
                ctrl._session_gen += 1
                gen = ctrl._session_gen
                res = SessionResources(gen)
                ctrl._active_resources[gen] = res
                ctrl._pending_bypass_override = None

                ctrl._session["status"] = "starting"
                ctrl._session["phase"] = "idle"
                ctrl._session["flags"] = dict(new_flags)
                ctrl._session["effective_security"] = None
                ctrl._session["history_limit"] = (
                    new_flags["history_limit"]
                    if new_flags.get("history_limit") is not None
                    else history_limit_for_provider(
                        str(new_flags.get("provider") or "aimlapi")
                    )
                )
                ctrl._session["step"] = 0
                ctrl._session["max_steps"] = (
                    new_flags["max_steps"]
                    if new_flags.get("max_steps") is not None
                    else ctrl._resolve_host_max_steps()
                )
                ctrl._session["step_limit_reached"] = False
                ctrl._session["browser_enabled"] = False
                ctrl._session["browser_takeover"] = False
                ctrl._session["active_tool"] = None
                ctrl._vnc_socket_dir = None
                ctrl.close_all_ws_connections_unlocked()
                ctrl._session["tools"] = []
                ctrl._session["mcp_servers"] = {}
                ctrl._session["history_bytes"] = 0
                ctrl._session["last_error"] = None
                if effective_preserve_messages:
                    ctrl._finalize_streaming_messages_unlocked()
                else:
                    ctrl._messages = []
                    ctrl._streaming_msg_by_id.clear()
                ctrl._pending_approval = None
                ctrl._pending_args_by_id.clear()
                ctrl._scope["dirty_since_session"] = False

                prov = str(new_flags.get("provider") or "aimlapi")
                eff_key, key_source = ctrl._effective_api_key_unlocked(prov)
                resolved_url = resolve_base_url(prov, str(new_flags.get("base_url") or ""))
                resolved_model = resolve_model(prov, str(new_flags.get("model") or ""))
                prev_llm = dict(ctrl._health.get("llm") or {})
                changed_target = (
                    prev_llm.get("provider") != prov
                    or prev_llm.get("url") != redact_url_credentials(resolved_url)
                    or prev_llm.get("model") != resolved_model
                )
                keys_set, key_sources = ctrl._llm_key_maps_unlocked()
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
                ctrl._health["llm"] = prev_llm
                ctrl._state_seq += 1
                ctrl._dirty = True

                t = threading.Thread(
                    target=ctrl._run_session_thread,
                    args=(gen, res),
                    daemon=True,
                )
                ctrl._session_threads[gen] = t
                ctrl._emit_domain_unlocked("state")

            ctrl.persist_state()
            t.start()
            return 200, None

    def start_session(
        self,
        req_flags: dict | None = None,
        *,
        confirm_base_url: bool = False,
        preserve_messages: bool = False,
    ) -> tuple[bool, str | None]:
        status, err = self.start_session_with_status(
            req_flags,
            confirm_base_url=confirm_base_url,
            preserve_messages=preserve_messages,
        )
        return status == 200, err

    def fail_session(self, gen: int, message: str) -> None:
        ctrl = self._ctrl
        with ctrl._lock:
            ctrl._append_log_unlocked("session", f"Ошибка: {message}")
            if gen == ctrl._session_gen:
                ctrl._assessment_tool_token = secrets.token_urlsafe(24)
                cancel_chat = getattr(ctrl, "_cancel_active_assessment_unlocked", None)
                if callable(cancel_chat):
                    cancel_chat(source="chat", session_gen=gen)
                ctrl._session["status"] = "error"
                ctrl._session["phase"] = "idle"
                ctrl._session["step"] = 0
                ctrl._session["last_error"] = message
                ctrl._vnc_socket_dir = None
                ctrl.close_all_ws_connections_unlocked()
                ctrl._session["browser_enabled"] = False
                ctrl._session["browser_takeover"] = False
                ctrl._session["active_tool"] = None
                ctrl._pending_approval = None
                ctrl._pending_bypass_override = None
                ctrl._pending_args_by_id.clear()
                ctrl._streaming_msg_by_id.clear()
                ctrl._finalize_streaming_messages_unlocked()
                ctrl._state_seq += 1
                ctrl._dirty = True
                ctrl._emit_domain_unlocked("state")
        ctrl.persist_state()

    def redact_session_line(
        self, text: str, eff_key: str, extra_secrets: tuple[str, ...]
    ) -> str:
        scrubbed = redact_secret(text, eff_key, extra_secrets=extra_secrets)
        return self._ctrl.redact_text(scrubbed)

    def is_session_aborted(self, gen: int, res: SessionResources) -> bool:
        ctrl = self._ctrl
        with res._lock:
            if res.aborted:
                return True
        with ctrl._lock:
            return gen != ctrl._session_gen or ctrl._shutdown_event.is_set()

    def run_session_thread(self, gen: int, res: SessionResources) -> None:
        from . import controller as ctrl_mod

        ctrl = self._ctrl
        stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        eff_key = ""
        extra_secrets: tuple[str, ...] = ()
        err_thread: threading.Thread | None = None

        try:
            with res._lock:
                if res.aborted:
                    return
            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                flags = dict(ctrl._session["flags"])
                extra_secrets = ctrl._all_known_secrets_unlocked()

            provider = str(flags.get("provider") or "aimlapi").strip().lower()
            if provider not in VALID_PROVIDERS:
                ctrl._fail_session(gen, f"Неизвестный провайдер: {provider}")
                return

            eff_key, _key_source = ctrl._effective_api_key(provider)

            try:
                with ctrl._scope_io_lock:
                    created_scope = ctrl_mod.ensure_scope_file(
                        ctrl.scope_path, ctrl.base_dir / "SCOPE.md.example"
                    )
                    if created_scope:
                        content, mtime_ns, size = ctrl._stat_and_read_scope_unlocked()
            except OSError as exc:
                ctrl._fail_session(gen, str(exc))
                return
            if created_scope:
                with ctrl._lock:
                    if gen != ctrl._session_gen:
                        return
                    ctrl._scope_mtime_ns = mtime_ns
                    ctrl._scope_size = size
                    ctrl._scope["content"] = content
                    ctrl._state_seq += 1
                    ctrl._emit_domain_unlocked("scope")

            docker_probe = ctrl._probe_docker()
            with ctrl._lock:
                ctrl._health["docker"] = docker_probe
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("health")
            if not docker_probe.get("ok"):
                ctrl._fail_session(
                    gen, docker_probe.get("detail") or "Docker недоступен"
                )
                return

            if (flags.get("require_apparmor") or env_require_apparmor()) and (
                not docker_probe.get("apparmor_loaded")
                or not docker_probe.get("apparmor_enabled", True)
                or ctrl._resolve_security_mode(
                    str(flags.get("security", "auto")),
                    bool(docker_probe.get("apparmor_loaded")),
                )
                != "apparmor"
            ):
                ctrl._fail_session(
                    gen,
                    "Профиль AppArmor 'qwen-browser' не загружен (режим require_apparmor). "
                    "Выполните: sudo apparmor_parser -r -W qwen-browser.apparmor",
                )
                return

            if ctrl._is_session_aborted(gen, res):
                return

            ipc_vol_name = f"qwen-ipc-{os.getpid()}-{gen}-{uuid.uuid4().hex[:6]}"
            vol_res = ctrl_mod.subprocess.run(
                ["docker", "volume", "create", ipc_vol_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if vol_res.returncode != 0:
                err = (vol_res.stderr or vol_res.stdout or "volume create failed").strip()
                ctrl._fail_session(gen, f"Не удалось создать IPC том: {err}")
                return
            ipc_vol = vol_res.stdout.strip() or ipc_vol_name
            with res._lock:
                if res.aborted:
                    aborted_vol = ipc_vol
                else:
                    aborted_vol = ""
                    res.ipc_volume = ipc_vol
            if aborted_vol:
                ctrl_mod.cleanup_session_resources(
                    None, None, None, aborted_vol, log_fn=ctrl.append_log
                )
                return

            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                ctrl._ipc_volume = ipc_vol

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
                ctrl.append_log(
                    "session",
                    f"Внимание: используется устаревший fallback-образ {IMAGE_NAME} для shell вместо {SHELL_IMAGE_NAME}.",
                )
            shell_name = f"qwen-ui-shell-{os.getpid()}-{gen}"
            shell_cmd = build_shell_container_cmd(
                shell_name=shell_name,
                ipc_vol=ipc_vol,
                net_mode=net_mode,
                shell_image=shell_image,
                base_dir=ctrl.base_dir,
            )

            # Register deterministic container name BEFORE docker run so timeouts still clean up.
            with res._lock:
                if res.aborted:
                    return
                res.shell_cid = shell_name
            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                ctrl._shell_cid = shell_name

            shell_res = ctrl_mod.subprocess.run(
                shell_cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if shell_res.returncode != 0:
                err = (shell_res.stderr or shell_res.stdout or "serve-shell failed").strip()
                ctrl._fail_session(gen, f"Ошибка запуска serve-shell: {err}")
                return
            shell_cid = shell_res.stdout.strip() or shell_name
            with res._lock:
                if res.aborted:
                    aborted_shell = shell_cid
                else:
                    aborted_shell = ""
                    res.shell_cid = shell_cid
            if aborted_shell:
                ctrl_mod.cleanup_session_resources(
                    None, None, aborted_shell, ipc_vol, log_fn=ctrl.append_log
                )
                return

            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                ctrl._shell_cid = shell_cid
                # Re-read live flags right before spawning client (captures bypass toggle while starting).
                live_flags = dict(ctrl._session["flags"])
                ctrl._pending_bypass_override = None
                key_override = (
                    ctrl._api_key_overrides.get(provider, "")
                    if provider in ("aimlapi", "openai")
                    else ""
                )
                extra_secrets = ctrl._all_known_secrets_unlocked()

            apparmor_loaded = bool(docker_probe.get("apparmor_loaded"))
            if live_flags.get("login"):
                prof_ok, prof_err = ensure_profiles_volume(client_image)
                if not prof_ok:
                    ctrl._fail_session(
                        gen,
                        f"Не удалось подготовить том профилей браузера qwen-profiles: {prof_err}",
                    )
                    return

            try:
                client_network = resolve_client_network(
                    "host" if live_flags.get("host_network") is True else None
                )
            except ValueError as exc:
                ctrl._fail_session(gen, str(exc))
                return

            uds_relay = None
            if client_network == "bridge" and (
                live_flags.get("local_llm_uds") is True or env_local_llm_uds()
            ):
                eff_base_url = resolve_base_url(
                    provider, str(live_flags.get("base_url") or "")
                )
                uds_target = extract_loopback_target(eff_base_url)
                if uds_target is not None:
                    socat_target, uds_tport, uds_lport = uds_target
                    try:
                        uds_relay = start_loopback_uds_relay(
                            socat_target,
                            target_port=uds_tport,
                            listen_port=uds_lport,
                            rootless=bool(docker_probe.get("rootless", False)),
                        )
                    except Exception as exc:
                        ctrl._fail_session(
                            gen, f"Ошибка запуска локального UDS-туннеля (socat): {exc}"
                        )
                        return
                    with res._lock:
                        if res.aborted:
                            uds_relay.close()
                            return
                        res.uds_relay = uds_relay
                    ctrl.append_log(
                        "session",
                        f"Включён локальный UDS-туннель (socat) для loopback-адреса LLM (127.0.0.1:{uds_lport}).",
                    )

            eff_sec = ctrl._resolve_security_mode(
                str(live_flags.get("security", "auto")), apparmor_loaded
            )
            vnc_dir: VncSocketDir | None = None
            if eff_sec != "seccomp":
                try:
                    vnc_dir = create_vnc_socket_dir(
                        rootless=bool(docker_probe.get("rootless", False))
                    )
                except Exception as exc:
                    ctrl._fail_session(
                        gen, f"Ошибка подготовки VNC-сокета браузера: {exc}"
                    )
                    return
                with res._lock:
                    if res.aborted:
                        vnc_dir.close()
                        return
                    res.vnc_socket_dir = vnc_dir

            vnc_mount_dir = vnc_dir.vnc_dir if vnc_dir is not None else None
            blocked_ui_port = (
                ctrl.port if (vnc_dir is not None and client_network == "host") else None
            )

            client_name = f"qwen-ui-client-{os.getpid()}-{gen}"
            if uds_relay is not None:
                client_cmd = self.build_client_container_cmd(
                    client_name=client_name,
                    ipc_vol=ipc_vol,
                    flags=live_flags,
                    apparmor_loaded=apparmor_loaded,
                    apparmor_enabled=bool(docker_probe.get("apparmor_enabled", True)),
                    selinux_enforcing=bool(docker_probe.get("selinux", False)),
                    client_image=client_image,
                    pass_api_key_via_env=False,
                    enable_assessment_tool=True,
                    client_network=client_network,
                    uds_socket_dir=uds_relay.socket_dir,
                    uds_target_port=uds_relay.target_port,
                    uds_listen_port=uds_relay.listen_port,
                    vnc_socket_dir=vnc_mount_dir,
                    blocked_ui_port=blocked_ui_port,
                )
            else:
                client_cmd = ctrl.build_client_container_cmd(
                    client_name=client_name,
                    ipc_vol=ipc_vol,
                    flags=live_flags,
                    apparmor_loaded=apparmor_loaded,
                    apparmor_enabled=bool(docker_probe.get("apparmor_enabled", True)),
                    selinux_enforcing=bool(docker_probe.get("selinux", False)),
                    client_image=client_image,
                    pass_api_key_via_env=False,
                    enable_assessment_tool=True,
                    client_network=client_network,
                    vnc_socket_dir=vnc_mount_dir,
                    blocked_ui_port=blocked_ui_port,
                )

            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                ctrl._session["effective_security"] = eff_sec
                ctrl._vnc_socket_dir = vnc_dir
                ctrl._session["browser_enabled"] = (
                    vnc_dir is not None and eff_sec != "seccomp"
                )
                ctrl._session["browser_takeover"] = False
                ctrl._session["active_tool"] = None
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("session_status")

            eff_model = resolve_model(provider, str(live_flags.get("model") or ""))
            ctrl.append_log(
                "session",
                f"Запуск контейнеров (провайдер={provider}, модель={eff_model}, изоляция={eff_sec}, сеть_клиента={client_network}, сеть_bash={net_mode}, login={live_flags.get('login')})",
            )

            net_warnings: list[str] = []
            child_env = build_child_env(
                provider=provider,
                model=str(live_flags.get("model") or ""),
                base_url=str(live_flags.get("base_url") or ""),
                api_key_override=key_override,
                client_network=client_network,
                uds_target_port=uds_relay.target_port if uds_relay is not None else None,
                uds_listen_port=uds_relay.listen_port if uds_relay is not None else None,
                warnings_out=net_warnings,
                flags=live_flags,
            )
            for w in net_warnings:
                ctrl.append_log("session", w)

            with res._lock:
                if res.aborted:
                    return
                res.client_name = client_name
            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
            client_proc = ctrl_mod.subprocess.Popen(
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
                ctrl_mod.cleanup_session_resources(
                    aborted_proc,
                    client_name,
                    shell_cid,
                    ipc_vol,
                    log_fn=ctrl.append_log,
                )
                return
            with ctrl._lock:
                if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                    return
                ctrl._client_proc = client_proc
                ctrl._client_name = client_name

            sandbox_hint_logged = False

            def _read_stderr() -> None:
                nonlocal sandbox_hint_logged
                assert client_proc.stderr is not None
                try:
                    for raw in client_proc.stderr:
                        line = ctrl._redact_session_line(
                            strip_ansi(raw).rstrip("\r\n"),
                            eff_key,
                            extra_secrets,
                        )
                        if line:
                            stderr_tail.append(line)
                            ctrl.append_log("client", line)
                            low = line.lower()
                            if (
                                not sandbox_hint_logged
                                and "credentials.cc" in low
                                and "permission denied" in low
                                and (ctrl.base_dir / "qwen-browser.apparmor").is_file()
                            ):
                                sandbox_hint_logged = True
                                ctrl.append_log(
                                    "session",
                                    f"Chromium: ошибка песочницы (credentials.cc Permission denied). {ctrl._sandbox_recovery_hint(eff_sec)}",
                                )
                except (OSError, ValueError):
                    # Pipe closed concurrently during stop_session/shutdown teardown.
                    pass

            err_thread = threading.Thread(target=_read_stderr, daemon=True)
            err_thread.start()
            res.set_reader_threads(err_thread)

            assert client_proc.stdout is not None
            saw_rpc_error = False
            try:
                for raw_line in client_proc.stdout:
                    with ctrl._lock:
                        if gen != ctrl._session_gen or ctrl._shutdown_event.is_set():
                            break
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        ctrl.append_log(
                            "client",
                            ctrl._redact_session_line(line, eff_key, extra_secrets),
                        )
                        continue
                    if isinstance(event, dict) and (
                        "event" in event or event.get("type") == "assessment_cancel"
                    ):
                        if event.get("event") == "error":
                            saw_rpc_error = True
                        ctrl._handle_rpc_event(gen, event)
                    else:
                        ctrl.append_log(
                            "client",
                            ctrl._redact_session_line(line, eff_key, extra_secrets),
                        )
            except (OSError, ValueError):
                with ctrl._lock:
                    tearing_down = (
                        gen != ctrl._session_gen or ctrl._shutdown_event.is_set()
                    )
                if not tearing_down:
                    raise

            rc = client_proc.wait()
            err_thread.join(timeout=1.5)

            with ctrl._lock:
                still_current = (
                    gen == ctrl._session_gen and not ctrl._shutdown_event.is_set()
                )
                cur_status = ctrl._session["status"]
                cur_last_error = str(ctrl._session.get("last_error") or "").strip()
            was_starting = cur_status == "starting"
            was_error = cur_status == "error"
            if still_current:
                if rc != 0 or was_starting or was_error:
                    tail_list = list(stderr_tail)
                    tail_txt = "; ".join(tail_list[-3:])
                    tail_lower = "\n".join(tail_list).lower()
                    if eff_sec == "apparmor" and "apparmor" in tail_lower:
                        with ctrl._lock:
                            ctrl._docker_apparmor_ok = False
                    if was_error and rc == 0 and cur_last_error and not tail_txt:
                        msg = cur_last_error
                    else:
                        msg = f"Контейнер клиента завершился (код {rc})"
                        details: list[str] = []
                        if (
                            (was_error or (saw_rpc_error and cur_last_error))
                            and cur_last_error
                            and cur_last_error not in tail_txt
                        ):
                            details.append(cur_last_error)
                        if tail_txt:
                            details.append(tail_txt)
                        elif rc == 137:
                            details.append(
                                "процесс прерван (SIGKILL — возможно, превышен лимит памяти)"
                            )
                        if details:
                            msg = f"{msg}: {'; '.join(details)}"
                    if (
                        (
                            "apparmor" in tail_lower
                            or (
                                "credentials.cc" in tail_lower
                                and "permission denied" in tail_lower
                            )
                        )
                        and (ctrl.base_dir / "qwen-browser.apparmor").is_file()
                    ):
                        msg = f"{msg} ({ctrl._sandbox_recovery_hint(eff_sec)})"
                    ctrl._fail_session(gen, msg)
                else:
                    with ctrl._lock:
                        if gen == ctrl._session_gen:
                            ctrl._assessment_tool_token = secrets.token_urlsafe(24)
                            cancel_chat = getattr(
                                ctrl, "_cancel_active_assessment_unlocked", None
                            )
                            if callable(cancel_chat):
                                cancel_chat(source="chat", session_gen=gen)
                            ctrl._session["status"] = "stopped"
                            ctrl._session["phase"] = "idle"
                            ctrl._session["step"] = 0
                            ctrl._session["effective_security"] = None
                            ctrl._vnc_socket_dir = None
                            ctrl.close_all_ws_connections_unlocked()
                            ctrl._session["browser_enabled"] = False
                            ctrl._session["browser_takeover"] = False
                            ctrl._session["active_tool"] = None
                            ctrl._pending_approval = None
                            ctrl._pending_args_by_id.clear()
                            ctrl._streaming_msg_by_id.clear()
                            ctrl._finalize_streaming_messages_unlocked()
                            ctrl._state_seq += 1
                            ctrl._dirty = True
                            ctrl._append_log_unlocked(
                                "session", "Контейнер клиента завершил работу."
                            )
                            ctrl._emit_domain_unlocked("state")
                    ctrl.persist_state()
        except Exception as exc:
            ctrl._fail_session(
                gen,
                f"Сбой супервизора: {ctrl._redact_session_line(str(exc), eff_key, extra_secrets)}",
            )
        finally:
            with res._lock:
                res_proc = res.client_proc
                res_cname = res.client_name
                res_scid = res.shell_cid
                res_vol = res.ipc_volume
                res_vnc = getattr(res, "vnc_socket_dir", None)
            with ctrl._lock:
                if ctrl._client_proc is res_proc:
                    ctrl._client_proc = None
                if ctrl._client_name == res_cname:
                    ctrl._client_name = None
                if ctrl._shell_cid == res_scid:
                    ctrl._shell_cid = None
                if ctrl._ipc_volume == res_vol:
                    ctrl._ipc_volume = None
                if res_vnc is not None and ctrl._vnc_socket_dir is res_vnc:
                    ctrl._vnc_socket_dir = None
                    ctrl.close_all_ws_connections_unlocked()
                if gen == ctrl._session_gen:
                    ctrl._session["browser_enabled"] = False
                    ctrl._session["browser_takeover"] = False
                    ctrl._session["active_tool"] = None
            res.cleanup_once(log_fn=ctrl.append_log)
            if err_thread is not None and err_thread.is_alive():
                err_thread.join(timeout=1.5)
            with ctrl._lock:
                ctrl._active_resources.pop(gen, None)
                ctrl._session_threads.pop(gen, None)
