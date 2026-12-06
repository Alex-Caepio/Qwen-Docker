"""Background Docker build and Caido OAuth login runners for AppController."""

from __future__ import annotations

import codecs
import os
import subprocess
import threading
from typing import TYPE_CHECKING, Callable
import urllib.parse
import uuid

from .constants import (
    CLIENT_IMAGE_NAME,
    CODE_HYPHEN_RE,
    CODE_IS_RE,
    CODE_LABELED_RE,
    SHELL_IMAGE_NAME,
    URL_RE,
    strip_ansi,
)
from .docker_ops import (
    apply_bridge_network_urls,
    build_caido_login_cmd,
    docker_rm_force,
    resolve_client_network,
)
from .host_probe import resolve_runtime_images

if TYPE_CHECKING:
    from .controller import AppController

_MAX_LOGIN_LINE_BUF = 65536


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


class CaidoLoginRunner:
    """Runs background `caido-login` container lifecycle and parses OAuth URL/code."""

    def __init__(
        self,
        ctrl: AppController,
        *,
        docker_rm_fn: Callable[..., None] | None = None,
    ) -> None:
        self._ctrl = ctrl
        self._docker_rm_fn = docker_rm_fn or docker_rm_force
        self._gen: int = 0
        self._proc: subprocess.Popen | None = None
        self._name: str | None = None
        self._code_from_url: bool = False
        self._state: dict = {"running": False, "url": None, "code": None}

    @property
    def state(self) -> dict:
        return self._state

    def parse_text(self, text: str) -> None:
        ctrl = self._ctrl
        clean = strip_ansi(text)
        url_match = URL_RE.search(clean)
        labeled_match = CODE_LABELED_RE.search(clean) or CODE_IS_RE.search(clean)
        hyphen_match = CODE_HYPHEN_RE.search(clean)
        with ctrl._lock:
            changed = False
            if url_match:
                found_url = url_match.group(0).rstrip(".,;:")
                cur_url = self._state["url"]
                oauth_markers = ("oauth", "user_code", "code=", "caido.io")
                found_is_oauth = any(m in found_url.lower() for m in oauth_markers)
                cur_is_oauth = bool(cur_url) and any(
                    m in cur_url.lower() for m in oauth_markers
                )
                should_replace = (
                    not cur_url
                    or (found_is_oauth and not cur_is_oauth)
                    or (found_url.startswith(cur_url) and len(found_url) > len(cur_url))
                )
                if should_replace:
                    self._state["url"] = found_url
                    changed = True
                if not self._state["code"]:
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(found_url).query)
                    for qk in ("user_code", "code"):
                        if qs.get(qk):
                            self._state["code"] = qs[qk][0]
                            self._code_from_url = True
                            changed = True
                            break
            if labeled_match:
                candidate = labeled_match.group(1)
                if candidate != self._state["code"]:
                    self._state["code"] = candidate
                    self._code_from_url = False
                    changed = True
            elif hyphen_match and not self._code_from_url and not self._state["code"]:
                candidate = hyphen_match.group(1)
                if candidate != self._state["code"]:
                    self._state["code"] = candidate
                    changed = True
            if changed:
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("caido_login")

    def start(self) -> tuple[int, dict]:
        ctrl = self._ctrl
        with ctrl._lock:
            if ctrl._shutdown_event.is_set():
                return 503, {"error": "Сервер завершает работу"}
            if self._state["running"]:
                return 409, {"error": "Авторизация Caido уже выполняется"}
            self._gen += 1
            lgen = self._gen
            name = f"qwen-ui-caido-login-{os.getpid()}-{lgen}-{uuid.uuid4().hex[:6]}"
            self._name = name
            self._code_from_url = False
            self._state.clear()
            self._state.update({"running": True, "url": None, "code": None})
            ctrl._state_seq += 1
            ctrl._append_log_unlocked(
                "caido-login", "Запуск авторизации Caido MCP (--caido-login)..."
            )
            ctrl._emit_domain_unlocked("caido_login")

        threading.Thread(
            target=ctrl._run_caido_login_thread,
            args=(lgen, name),
            daemon=True,
        ).start()
        return 200, {"ok": True}

    def run(self, lgen: int, name: str) -> None:
        ctrl = self._ctrl
        proc: subprocess.Popen | None = None
        try:
            client_network = resolve_client_network()
            with ctrl._lock:
                selinux = bool(ctrl._host_caps.get("selinux_enforcing"))
                client_img = str(
                    ctrl._health.get("docker", {}).get("client_image") or ""
                ) or resolve_runtime_images()[0]
            cmd = build_caido_login_cmd(
                base_dir=ctrl.base_dir,
                caido_cert_path=ctrl.caido_cert_path,
                name=name,
                selinux_enforcing=selinux,
                client_image=client_img,
                client_network=client_network,
                log_fn=ctrl.append_log,
            )
            login_env = os.environ.copy()
            for w in apply_bridge_network_urls(
                login_env,
                client_network=client_network,
                include_ollama=False,
                include_caido=True,
                include_llm_bases=False,
                warn_caido=True,
            ):
                ctrl.append_log("caido-login", w)

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=login_env,
                bufsize=0,
            )
            with ctrl._lock:
                abort_early = lgen != self._gen or ctrl._shutdown_event.is_set()
                if not abort_early:
                    self._proc = proc
                    self._name = name

            if abort_early:
                try:
                    proc.terminate()
                except OSError:
                    pass
                self._docker_rm_fn(name)
                _terminate_proc(proc)
                return

            assert proc.stdout is not None
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            buf = ""
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    buf += decoder.decode(b"", final=True)
                    break
                text = decoder.decode(chunk, final=False)
                buf += text
                while "\n" in buf or "\r" in buf:
                    n_idx = buf.find("\n")
                    r_idx = buf.find("\r")
                    idxs = [i for i in (n_idx, r_idx) if i != -1]
                    cut = min(idxs)
                    line = buf[:cut]
                    buf = buf[cut + 1 :]
                    if line.strip():
                        ctrl.append_log("caido-login", line)
                        self.parse_text(line)
                if len(buf) > _MAX_LOGIN_LINE_BUF:
                    clipped = buf[:4096]
                    buf = ""
                    if clipped.strip():
                        ctrl.append_log("caido-login", f"{clipped} ...[truncated]")
                        self.parse_text(clipped)

            if buf.strip():
                ctrl.append_log("caido-login", buf)
                self.parse_text(buf)

            rc = proc.wait()
            if rc == 0:
                ctrl.append_log("caido-login", "Авторизация Caido завершена успешно.")
            else:
                ctrl.append_log(
                    "caido-login", f"Авторизация Caido завершена с кодом {rc}."
                )
        except Exception as exc:
            ctrl.append_log("caido-login", f"Ошибка запуска авторизации Caido: {exc}")
        finally:
            _close_stdout(proc)
            with ctrl._lock:
                ctrl._caido_token_cache = None
                if self._gen == lgen:
                    if self._proc is proc:
                        self._proc = None
                    if self._name == name:
                        self._name = None
                    if self._state["running"]:
                        self._state["running"] = False
                        ctrl._state_seq += 1
                        ctrl._emit_domain_unlocked("caido_login")
            if not ctrl._shutdown_event.is_set():
                ctrl.refresh_health()

    def stop(self) -> tuple[int, dict]:
        ctrl = self._ctrl
        with ctrl._lock:
            self._gen += 1
            proc = self._proc
            name = self._name
            was_running = self._state["running"]
            self._proc = None
            self._name = None
            self._state["running"] = False
            if was_running:
                ctrl._state_seq += 1
                ctrl._append_log_unlocked(
                    "caido-login", "Авторизация Caido остановлена пользователем."
                )
                ctrl._emit_domain_unlocked("caido_login")

        if name:
            self._docker_rm_fn(name, timeout=5.0)
        _terminate_proc(proc)
        return 200, {"ok": True}
