"""Host-side LLM API key management, keyring integration, and model discovery helpers."""

from __future__ import annotations

import os
import subprocess
from typing import TYPE_CHECKING

from .constants import (
    DEFAULT_PORT,
    VALID_PROVIDERS,
    normalize_provider,
    provider_env_key_name,
    resolve_api_key,
    resolve_base_url,
    validate_api_key,
    validate_base_url,
)
from .docker_ops import env_local_llm_uds
from .http_client import scoped_blocked_loopback_ports
from .key_store import KeyStoreError, KeyStoreUnavailableError, endpoint_id
from .llm_probe import fallback_models_for, fetch_llm_models

if TYPE_CHECKING:
    from .controller import AppController


def effective_api_key_unlocked(
    ctrl: AppController,
    provider: str | None = None,
    *,
    base_url: str | None = None,
) -> tuple[str, str]:
    """Resolve the active API key and its source ('session', 'saved', 'env', or 'none') under lock."""
    prov = str(
        provider or ctrl._session["flags"].get("provider") or "aimlapi"
    ).strip().lower()
    if prov not in VALID_PROVIDERS:
        return "", "none"
    override = ctrl._api_key_overrides.get(prov, "")
    target = ctrl._saved_key_targets.get(prov)
    if target:
        if base_url is None:
            flags = ctrl._session["flags"]
            base_url = flags.get("base_url") if prov == flags.get("provider") else ""
        if endpoint_id(resolve_base_url(prov, base_url)) == target:
            return override, "saved"
        return "", "none"
    return resolve_api_key(
        prov,
        session_override=override,
        env=os.environ,
    )


def llm_key_maps_unlocked(ctrl: AppController) -> tuple[dict[str, bool], dict[str, str]]:
    """Return per-provider key presence booleans and sources under lock."""
    keys_set: dict[str, bool] = {}
    key_sources: dict[str, str] = {}
    for prov in VALID_PROVIDERS:
        eff_key, src = ctrl._effective_api_key_unlocked(prov)
        keys_set[prov] = bool(eff_key)
        key_sources[prov] = "other_url" if not eff_key and prov in ctrl._saved_key_targets else src
    return keys_set, key_sources


def set_api_key(
    ctrl: AppController,
    raw_key: str,
    provider: str | None = None,
    *,
    remember: bool = False,
    base_url: str | None = None,
) -> tuple[int, dict]:
    """Validate, optionally persist to the OS key store, and apply an LLM API key."""
    if type(remember) is not bool:
        return 400, {"error": "Поле remember должно быть булевым"}
    if base_url is not None and (not isinstance(base_url, str) or (base_url and not validate_base_url(base_url))):
        return 400, {"error": "Некорректный адрес API"}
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
    # Serialize writes, but keep the controller lock free while the desktop may prompt for unlock.
    with ctrl._key_write_lock:
        with ctrl._lock:
            flags = ctrl._session["flags"]
            target_prov = req_prov or normalize_provider(flags.get("provider"))
            if base_url is None:
                base_url = flags.get("base_url") if target_prov == flags.get("provider") else ""
            target = endpoint_id(resolve_base_url(target_prov, base_url))
        if remember:
            if ctrl._key_store is None:
                return 409, {"error": "Сохранение ключей недоступно. Снимите отметку «Запомнить»."}
            try:
                if key:
                    ctrl._key_store.save(target_prov, key, target)
                else:
                    ctrl._key_store.clear(target_prov)
            except KeyStoreUnavailableError:
                with ctrl._lock:
                    ctrl._key_storage = "unavailable"
                    ctrl._key_store = None
                return 409, {"error": "Сохранение ключей недоступно. Снимите отметку «Запомнить»."}
            except KeyStoreError:
                return 503, {"error": "Не удалось изменить ключ. Разблокируйте системное хранилище и повторите."}
        return apply_api_key(ctrl, target_prov, key, target if remember else None)


def apply_api_key(
    ctrl: AppController,
    target_prov: str,
    key: str,
    saved_target: str | None,
) -> tuple[int, dict]:
    """Apply an API key change to in-memory state, health, and a running client container."""
    sync_rpc_provider: str | None = None
    sync_rpc_key: str | None = None
    sync_rpc_gen: int | None = None
    sync_rpc_proc: subprocess.Popen | None = None

    with ctrl._lock:
        active_prov = str(
            ctrl._session["flags"].get("provider") or "aimlapi"
        ).strip().lower()
        if active_prov not in VALID_PROVIDERS:
            active_prov = "aimlapi"
        for prev_val in ctrl._api_key_overrides.values():
            if prev_val:
                try:
                    ctrl._retired_secrets.remove(prev_val)
                except ValueError:
                    pass
                ctrl._retired_secrets.append(prev_val)
        ctrl._saved_key_targets.pop(target_prov, None)
        if saved_target:
            ctrl._key_storage = "available"
        if not key:
            ctrl._api_key_overrides.pop(target_prov, None)
            log_msg = f"API-ключ ({target_prov}) сброшен."
        else:
            ctrl._api_key_overrides[target_prov] = key
            log_msg = f"API-ключ ({target_prov}) задан в памяти сессии."
            if saved_target:
                ctrl._saved_key_targets[target_prov] = saved_target
                log_msg = f"API-ключ ({target_prov}) сохранён в системном хранилище."

        if (
            ctrl._session["status"] == "running"
            and ctrl._client_proc is not None
            and target_prov == active_prov
        ):
            active_eff_key, _ = ctrl._effective_api_key_unlocked(active_prov)
            sync_rpc_provider = active_prov
            sync_rpc_key = active_eff_key
            sync_rpc_gen = ctrl._session_gen
            sync_rpc_proc = ctrl._client_proc

        llm_health = dict(ctrl._health.get("llm") or {})
        llm_health["key_storage"] = ctrl._key_storage
        health_prov = str(
            llm_health.get("provider")
            or ctrl._session["flags"].get("provider")
            or "aimlapi"
        ).strip().lower()
        if health_prov not in VALID_PROVIDERS:
            health_prov = "aimlapi"
        eff_key, key_source = ctrl._effective_api_key_unlocked(health_prov)
        llm_health["api_key_set"] = bool(eff_key)
        llm_health["key_source"] = key_source
        keys_set, key_sources = ctrl._llm_key_maps_unlocked()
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
        ctrl._health["llm"] = llm_health
        ctrl._state_seq += 1
        ctrl._append_log_unlocked("session", log_msg)
        if sync_rpc_provider is None:
            ctrl._emit_domain_unlocked("health")

    if sync_rpc_provider is not None and sync_rpc_key is not None:
        ok_rpc, err_rpc = ctrl._send_rpc_cmd(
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
            with ctrl._lock:
                ctrl._append_log_unlocked("error", err_msg)
                if ctrl._session_gen == sync_rpc_gen:
                    ctrl._session["last_error"] = err_msg
                    ctrl._state_seq += 1
                    ctrl._emit_domain_unlocked("session_status")
                ctrl._emit_domain_unlocked("health")
            if ctrl._session_gen != sync_rpc_gen:
                return 409, {"error": err_msg}
            return 500, {"error": err_msg}
        with ctrl._lock:
            ctrl._emit_domain_unlocked("health")
    return 200, {"ok": True, "state": ctrl.get_state()}


def fetch_llm_models_for_controller(
    ctrl: AppController,
    provider: str | None = None,
    base_url: str | None = None,
    *,
    allow_custom_url: bool = False,
    confirm_base_url: bool = False,
) -> tuple[int, dict]:
    """Validate target provider/URL parameters and fetch live LLM model choices."""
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

    with ctrl._lock:
        cur_flags = dict(ctrl._session["flags"])
        extra_secrets = ctrl._all_known_secrets_unlocked()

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

    with ctrl._lock:
        eff_key, _ = ctrl._effective_api_key_unlocked(prov, base_url=resolved_url)
        local_uds = bool(
            ctrl._session["flags"].get("local_llm_uds")
        ) or env_local_llm_uds()
    with scoped_blocked_loopback_ports(getattr(ctrl, "port", DEFAULT_PORT)):
        return fetch_llm_models(
            ctrl._opener,
            provider=prov,
            resolved_url=resolved_url,
            api_key=eff_key,
            local_llm_uds=local_uds,
            extra_secrets=extra_secrets,
        )
