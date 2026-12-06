"""Background Docker image build runner for AppController."""

from __future__ import annotations

import os
import subprocess
import threading
from typing import TYPE_CHECKING

from .constants import CLIENT_IMAGE_NAME, SHELL_IMAGE_NAME

if TYPE_CHECKING:
    from .controller import AppController


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _close_stdout(proc: subprocess.Popen | None) -> None:
    if proc is not None and proc.stdout is not None:
        try:
            if not proc.stdout.closed:
                proc.stdout.close()
        except (OSError, ValueError):
            pass


class BuildRunner:
    """Runs background Docker image builds with shutdown, no-cache, and conflict guards."""

    def __init__(self, ctrl: AppController) -> None:
        self._ctrl = ctrl
        self._proc: subprocess.Popen | None = None

    @staticmethod
    def build_plan() -> tuple[tuple[str | None, str], ...]:
        explicit_img = (os.getenv("QWEN_IMAGE") or "").strip()
        if explicit_img:
            return ((None, explicit_img),)
        shell_img = (os.getenv("QWEN_SHELL_IMAGE") or "").strip() or SHELL_IMAGE_NAME
        client_img = (os.getenv("QWEN_CLIENT_IMAGE") or "").strip() or CLIENT_IMAGE_NAME
        return (("shell", shell_img), ("client", client_img))

    def start(self, *, no_cache: bool = False) -> tuple[int, dict]:
        ctrl = self._ctrl
        builds = self.build_plan()
        if not ctrl._lifecycle_lock.acquire(blocking=False):
            return 409, {"error": "Выполняется запуск или остановка сессии"}
        try:
            with ctrl._lock:
                if ctrl._shutdown_event.is_set():
                    return 503, {"error": "Сервер завершает работу"}
                if ctrl._session["status"] in ("starting", "running"):
                    return 409, {"error": "Остановите активную сессию перед сборкой образа"}
                if ctrl._health["docker"].get("building"):
                    return 409, {"error": "Сборка образа уже выполняется"}
                ctrl._health["docker"]["building"] = True
                ctrl._state_seq += 1
                suffix = " (--no-cache)" if no_cache else ""
                if len(builds) == 1:
                    msg = f"Запуск сборки образа {builds[0][1]}{suffix}..."
                else:
                    msg = f"Запуск сборки образов {builds[0][1]} и {builds[1][1]}{suffix}..."
                ctrl._append_log_unlocked("build", msg)
                ctrl._emit_domain_unlocked("health")
        finally:
            ctrl._lifecycle_lock.release()

        threading.Thread(
            target=ctrl._run_build_thread,
            args=(builds,),
            kwargs={"no_cache": no_cache},
            daemon=True,
        ).start()
        return 200, {"ok": True, "building": True, "no_cache": no_cache}

    def run(
        self,
        builds: tuple[tuple[str | None, str], ...] | None = None,
        *,
        no_cache: bool = False,
    ) -> None:
        ctrl = self._ctrl
        plan = builds if builds is not None else self.build_plan()
        try:
            for target_name, image_tag in plan:
                if ctrl._shutdown_event.is_set():
                    break
                cmd = ["docker", "build"]
                if no_cache:
                    cmd.append("--no-cache")
                if target_name:
                    ctrl.append_log(
                        "build", f"Сборка target={target_name} ({image_tag})..."
                    )
                    cmd.extend(["--target", target_name, "-t", image_tag, "."])
                else:
                    ctrl.append_log("build", f"Сборка {image_tag}...")
                    cmd.extend(["-t", image_tag, "."])

                proc = subprocess.Popen(
                    cmd,
                    cwd=str(ctrl.base_dir),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                rc = -1
                try:
                    with ctrl._lock:
                        if ctrl._shutdown_event.is_set():
                            aborted = True
                        else:
                            aborted = False
                            self._proc = proc
                    if aborted:
                        break
                    assert proc.stdout is not None
                    for line in proc.stdout:
                        if ctrl._shutdown_event.is_set():
                            break
                        ctrl.append_log("build", line)
                    rc = proc.wait()
                finally:
                    _close_stdout(proc)
                    if proc.poll() is None:
                        _terminate_proc(proc)
                    with ctrl._lock:
                        if self._proc is proc:
                            self._proc = None
                if rc == 0:
                    ctrl.append_log("build", f"Образ {image_tag} успешно собран.")
                else:
                    ctrl.append_log(
                        "build", f"Ошибка сборки образа {image_tag} (код {rc})."
                    )
                    break
        except Exception as exc:
            ctrl.append_log("build", f"Ошибка запуска сборки: {exc}")
        finally:
            with ctrl._lock:
                self._proc = None
                ctrl._health["docker"]["building"] = False
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("health")
            if not ctrl._shutdown_event.is_set():
                ctrl.refresh_health()

    def shutdown(self) -> None:
        with self._ctrl._lock:
            bproc = self._proc
            self._proc = None
        _terminate_proc(bproc)
