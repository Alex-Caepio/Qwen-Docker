"""Health probe coordination, single-flight coalescing, and Caido token caching."""

from __future__ import annotations

import concurrent.futures
import copy
import time
from typing import TYPE_CHECKING

from .constants import VALID_PROVIDERS, resolve_base_url, resolve_model
from .docker_probe import (
    build_caido_status,
    check_caido_token_exists,
    probe_caido,
    probe_docker,
)
from .llm_probe import probe_llm, probe_ollama

if TYPE_CHECKING:
    from .controller import AppController

_CAIDO_TOKEN_CACHE_TTL = 60.0


class HealthCoordinator:
    """Runs Docker, Ollama, LLM, and Caido health checks with coalescing and TTL caching."""

    def __init__(self, ctrl: AppController) -> None:
        self._ctrl = ctrl

    def probe_ollama(
        self, url: str | None = None, model: str | None = None
    ) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            cur_flags = dict(ctrl._session["flags"])
        return probe_ollama(ctrl._opener, cur_flags=cur_flags, url=url, model=model)

    def probe_llm(
        self,
        *,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        ollama_info: dict | None = None,
    ) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            cur_flags = dict(ctrl._session["flags"])
            prov = (
                str(provider or cur_flags.get("provider") or "ollama").strip().lower()
            )
            if prov not in VALID_PROVIDERS:
                prov = "ollama"
            eff_key, key_source = ctrl._effective_api_key_unlocked(prov)
            extra_secrets = ctrl._all_known_secrets_unlocked()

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
            ctrl._opener,
            provider=prov,
            active_url=active_url,
            active_model=active_model,
            api_key=eff_key,
            key_source=key_source,
            cur_flags=cur_flags,
            ollama_info=ollama_info,
            extra_secrets=extra_secrets,
        )

    def probe_docker(self) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            building = bool(ctrl._health["docker"].get("building"))
            cached_aa = ctrl._docker_apparmor_ok
        docker_info, host_caps, new_cached_aa = probe_docker(
            ctrl.base_dir,
            building=building,
            cached_apparmor_ok=cached_aa,
        )
        with ctrl._lock:
            ctrl._host_caps = dict(host_caps)
            ctrl._docker_apparmor_ok = new_cached_aa
        return docker_info

    def check_caido_token_exists(self, docker_info: dict | None = None) -> bool | None:
        client_img = None
        if isinstance(docker_info, dict):
            client_img = docker_info.get("client_image")
        return check_caido_token_exists(docker_info, image_name=client_img)

    def cached_caido_token_exists(
        self, docker_info: dict | None, *, force: bool = False
    ) -> bool | None:
        """Return cached Caido token existence within TTL unless forced."""
        ctrl = self._ctrl
        if not isinstance(docker_info, dict) or not docker_info.get("ok"):
            return None
        client_img = docker_info.get("client_image")
        if not force:
            with ctrl._lock:
                cached = ctrl._caido_token_cache
            if cached is not None:
                c_val, c_ts, c_img = cached
                if (
                    c_img == client_img
                    and c_val is not None
                    and (time.monotonic() - c_ts) < _CAIDO_TOKEN_CACHE_TTL
                ):
                    return c_val
        val = ctrl.check_caido_token_exists(docker_info)
        if val is not None:
            with ctrl._lock:
                ctrl._caido_token_cache = (val, time.monotonic(), client_img)
        return val

    def probe_caido(self, docker_info: dict) -> dict:
        ctrl = self._ctrl
        client_img = (
            docker_info.get("client_image")
            if isinstance(docker_info, dict)
            else None
        )
        token_state = ctrl._cached_caido_token_exists(docker_info)
        return probe_caido(
            ctrl.caido_cert_path,
            docker_info,
            client_image=client_img,
            token_state=token_state,
        )

    def health_probe_key_unlocked(self) -> tuple:
        ctrl = self._ctrl
        cur_flags = ctrl._session["flags"]
        return (
            ctrl._session_gen,
            str(cur_flags.get("provider") or "ollama"),
            str(cur_flags.get("base_url") or ""),
            str(cur_flags.get("model") or ""),
            tuple(sorted(ctrl._api_key_overrides.items())),
            ctrl._staged_api_key,
        )

    def refresh_health(self, *, custom_caido: bool = False) -> dict:
        """Run health probes with single-flight coalescing and monotonic commit ordering."""
        ctrl = self._ctrl
        joined_gen: int | None = None
        break_to_return = False
        my_health_gen = 0
        desired_key: tuple = ()

        while True:
            with ctrl._lock:
                desired_key = ctrl._health_probe_key_unlocked()
            with ctrl._health_cv:
                if not ctrl._health_inflight:
                    if (
                        joined_gen is not None
                        and ctrl._health_committed_ok
                        and ctrl._health_committed_key == desired_key
                    ):
                        break_to_return = True
                        break
                    ctrl._health_inflight = True
                    ctrl._health_inflight_key = desired_key
                    ctrl._health_gen += 1
                    my_health_gen = ctrl._health_gen
                    break
                if ctrl._health_inflight_key == desired_key:
                    joined_gen = ctrl._health_gen
                ctrl._health_cv.wait()

        if break_to_return:
            with ctrl._lock:
                return copy.deepcopy(ctrl._health)

        snap_provider = str(desired_key[1])
        committed_ok = False
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                fut_ollama = pool.submit(ctrl._probe_ollama)
                fut_docker = pool.submit(ctrl._probe_docker)
                fut_llm = (
                    pool.submit(ctrl._probe_llm) if snap_provider != "ollama" else None
                )
                fut_caido_http = (
                    None
                    if custom_caido
                    else pool.submit(ctrl._probe_caido_http)
                )
                docker = fut_docker.result()
                if custom_caido:
                    fut_custom_caido = pool.submit(ctrl._probe_caido, docker)
                    fut_token = None
                else:
                    fut_custom_caido = None
                    fut_token = pool.submit(ctrl._cached_caido_token_exists, docker)
                ollama = fut_ollama.result()
                llm = (
                    fut_llm.result()
                    if fut_llm is not None
                    else ctrl._probe_llm(provider="ollama", ollama_info=ollama)
                )
                if custom_caido:
                    assert fut_custom_caido is not None
                    caido = fut_custom_caido.result()
                else:
                    assert fut_caido_http is not None
                    assert fut_token is not None
                    caido_http = fut_caido_http.result()
                    token_state = fut_token.result()
                    caido = build_caido_status(caido_http, token_state)

            with ctrl._lock:
                if ctrl._shutdown_event.is_set():
                    return copy.deepcopy(ctrl._health)
                if my_health_gen >= ctrl._health_commit_gen:
                    ctrl._health_commit_gen = my_health_gen
                    docker["building"] = bool(ctrl._health["docker"].get("building"))
                    ctrl._health["ollama"] = ollama
                    ctrl._health["docker"] = docker
                    ctrl._health["caido"] = caido

                    if ctrl._health_probe_key_unlocked() == desired_key:
                        keys_set, key_sources = ctrl._llm_key_maps_unlocked()
                        llm["api_keys_set"] = keys_set
                        llm["key_sources"] = key_sources
                        if snap_provider == "ollama" and ctrl._staged_api_key:
                            llm["api_key_set"] = True
                            llm["key_source"] = "session"
                        ctrl._health["llm"] = llm
                    ctrl._state_seq += 1
                    ctrl._emit_domain_unlocked("health")
                result_health = copy.deepcopy(ctrl._health)

            committed_ok = True
            return result_health
        finally:
            with ctrl._health_cv:
                ctrl._health_inflight = False
                ctrl._health_inflight_key = None
                ctrl._health_committed_key = desired_key
                ctrl._health_committed_ok = committed_ok
                ctrl._health_cv.notify_all()
