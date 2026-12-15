"""Health probe coordination and single-flight coalescing for Docker and LLM."""

from __future__ import annotations

import concurrent.futures
import copy
import threading
import time
from typing import TYPE_CHECKING

from .constants import DEFAULT_PORT, VALID_PROVIDERS, resolve_base_url, resolve_model
from .docker_probe import probe_docker
from .http_client import scoped_blocked_loopback_ports
from .llm_probe import probe_llm

if TYPE_CHECKING:
    from .controller import AppController


class HealthCoordinator:
    """Runs Docker and LLM health checks with single-flight coalescing."""

    DEFAULT_PROBE_TIMEOUT = 12.0

    def __init__(self, ctrl: AppController, *, probe_timeout: float = DEFAULT_PROBE_TIMEOUT) -> None:
        self._ctrl = ctrl
        self._probe_timeout = max(0.05, float(probe_timeout))
        self._docker_cv = threading.Condition()
        self._docker_inflight = False
        self._docker_inflight_building = False
        self._docker_last_result: dict | None = None
        self._docker_last_building = False
        self._docker_last_ts = 0.0
        self._health_cv = threading.Condition()
        self._health_inflight = False
        self._health_inflight_key: tuple | None = None
        self._health_committed_key: tuple | None = None
        self._health_committed_ok = False
        self._health_gen = 0
        self._health_commit_gen = 0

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

        with scoped_blocked_loopback_ports(getattr(ctrl, "port", DEFAULT_PORT)):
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

    def probe_docker(self, *, max_age: float = 0.0) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            building = bool(ctrl._health["docker"].get("building"))
            cached_aa = ctrl._docker_apparmor_ok

        joined = False
        with self._docker_cv:
            while self._docker_inflight:
                joined = True
                self._docker_cv.wait()
            if (
                joined
                and self._docker_last_result is not None
                and self._docker_last_building == building
            ):
                return copy.deepcopy(self._docker_last_result)
            if (
                max_age > 0
                and self._docker_last_result is not None
                and self._docker_last_building == building
                and (time.monotonic() - self._docker_last_ts) <= max_age
            ):
                return copy.deepcopy(self._docker_last_result)
            self._docker_inflight = True
            self._docker_inflight_building = building

        try:
            docker_info, host_caps, new_cached_aa = probe_docker(
                ctrl.base_dir,
                building=building,
                cached_apparmor_ok=cached_aa,
            )
            with ctrl._lock:
                ctrl._host_caps = dict(host_caps)
                ctrl._docker_apparmor_ok = new_cached_aa
            with self._docker_cv:
                self._docker_last_result = copy.deepcopy(docker_info)
                self._docker_last_building = building
                self._docker_last_ts = time.monotonic()
            return docker_info
        finally:
            with self._docker_cv:
                self._docker_inflight = False
                self._docker_cv.notify_all()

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

    def _docker_timeout_result(self, timeout_s: float) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            prev = dict(ctrl._health.get("docker") or {})
        prev["ok"] = False
        prev["detail"] = f"Проверка Docker превысила таймаут ({timeout_s:.1f}с)"
        return prev

    def _llm_timeout_result(self, timeout_s: float) -> dict:
        ctrl = self._ctrl
        with ctrl._lock:
            cur_flags = dict(ctrl._session.get("flags") or {})
            prov = str(cur_flags.get("provider") or "aimlapi").strip().lower()
            if prov not in VALID_PROVIDERS:
                prov = "aimlapi"
            explicit_url = str(cur_flags.get("base_url") or "").strip()
            explicit_model = str(cur_flags.get("model") or "").strip()
            eff_key, key_source = ctrl._effective_api_key_unlocked(
                prov, base_url=cur_flags.get("base_url")
            )
            prev = dict(ctrl._health.get("llm") or {})
        prev.update({
            "ok": False,
            "provider": prov,
            "url": resolve_base_url(prov, explicit_url),
            "model": resolve_model(prov, explicit_model),
            "api_key_set": bool(eff_key),
            "key_source": key_source,
            "detail": f"Проверка LLM превысила таймаут ({timeout_s:.1f}с)",
        })
        return prev

    def refresh_health(self, *, timeout: float | None = None) -> dict:
        """Run health probes with single-flight coalescing and monotonic commit ordering."""
        ctrl = self._ctrl
        eff_timeout = self._probe_timeout if timeout is None else max(0.05, float(timeout))
        joined_gen: int | None = None
        break_to_return = False
        my_health_gen = 0
        desired_key: tuple = ()

        while True:
            with ctrl._lock:
                desired_key = ctrl._health_probe_key_unlocked()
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
                self._health_cv.wait(timeout=eff_timeout + 1.0)

        if break_to_return:
            with ctrl._lock:
                return copy.deepcopy(ctrl._health)

        committed_ok = False
        try:
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
            try:
                fut_docker = pool.submit(ctrl._probe_docker)
                fut_llm = pool.submit(ctrl._probe_llm)
                done, _ = concurrent.futures.wait(
                    (fut_docker, fut_llm),
                    timeout=eff_timeout,
                )
                if fut_docker in done:
                    docker = fut_docker.result()
                else:
                    fut_docker.cancel()
                    docker = self._docker_timeout_result(eff_timeout)
                if fut_llm in done:
                    llm = fut_llm.result()
                else:
                    fut_llm.cancel()
                    llm = self._llm_timeout_result(eff_timeout)
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            with ctrl._lock:
                if ctrl.is_shutting_down():
                    return copy.deepcopy(ctrl._health)
                if my_health_gen >= self._health_commit_gen:
                    self._health_commit_gen = my_health_gen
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
            with self._health_cv:
                self._health_inflight = False
                self._health_inflight_key = None
                self._health_committed_key = desired_key
                self._health_committed_ok = committed_ok
                self._health_cv.notify_all()
