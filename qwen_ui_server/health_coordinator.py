"""Health probe coordination and single-flight coalescing for Docker and LLM."""

from __future__ import annotations

import concurrent.futures
import copy
from typing import TYPE_CHECKING

from .constants import VALID_PROVIDERS, resolve_base_url, resolve_model
from .docker_probe import probe_docker
from .llm_probe import probe_llm

if TYPE_CHECKING:
    from .controller import AppController


class HealthCoordinator:
    """Runs Docker and LLM health checks with single-flight coalescing."""

    def __init__(self, ctrl: AppController) -> None:
        self._ctrl = ctrl

    def probe_llm(
        self,
        *,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            cur_flags = dict(ctrl._session["flags"])
            session_status = str(ctrl._session.get("status") or "").strip().lower()
            raw_phase = str(ctrl._session.get("phase") or "").strip().lower()
            active_phase = raw_phase if session_status == "running" else "idle"
            if provider is not None:
                prov = str(provider).strip().lower()
            else:
                prov = str(cur_flags.get("provider") or "aimlapi").strip().lower()
                if prov not in VALID_PROVIDERS:
                    prov = "aimlapi"
            eff_key, key_source = ctrl._effective_api_key_unlocked(
                prov, base_url=base_url if base_url is not None else cur_flags.get("base_url")
            )
            extra_secrets = ctrl._all_known_secrets_unlocked()

        if prov not in VALID_PROVIDERS:
            return {
                "ok": False,
                "provider": prov,
                "url": "",
                "model": "",
                "api_key_set": False,
                "key_source": "none",
                "detail": f"Неизвестный провайдер: {prov}",
            }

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
            session_phase=active_phase,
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

    def health_probe_key_unlocked(self) -> tuple:
        ctrl = self._ctrl
        cur_flags = ctrl._session["flags"]
        return (
            ctrl._session_gen,
            str(cur_flags.get("provider") or "aimlapi"),
            str(cur_flags.get("base_url") or ""),
            str(cur_flags.get("model") or ""),
            tuple(sorted(ctrl._api_key_overrides.items())),
            tuple(sorted(ctrl._saved_key_targets.items())),
        )

    def refresh_health(self) -> dict:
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

        committed_ok = False
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fut_docker = pool.submit(ctrl._probe_docker)
                fut_llm = pool.submit(ctrl._probe_llm)
                docker = fut_docker.result()
                llm = fut_llm.result()

            with ctrl._lock:
                if ctrl._shutdown_event.is_set():
                    return copy.deepcopy(ctrl._health)
                if my_health_gen >= ctrl._health_commit_gen:
                    ctrl._health_commit_gen = my_health_gen
                    docker["building"] = bool(ctrl._health["docker"].get("building"))
                    ctrl._health["docker"] = docker

                    if ctrl._health_probe_key_unlocked() == desired_key:
                        keys_set, key_sources = ctrl._llm_key_maps_unlocked()
                        llm["api_keys_set"] = keys_set
                        llm["key_sources"] = key_sources
                        llm["key_storage"] = ctrl._key_storage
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
