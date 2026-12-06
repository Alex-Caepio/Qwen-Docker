"""Docker container command builders, env forwarding, and idempotent resource cleanup."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Callable

from .constants import (
    CLIENT_RESOURCE_FLAGS,
    COMMON_DOCKER_FLAGS,
    LOGIN_RESOURCE_FLAGS,
    SHELL_RESOURCE_FLAGS,
    VALID_PROVIDERS,
    history_limit_for_provider,
    provider_env_key_name,
    resolve_api_key,
)
from .host_probe import (
    check_caido_cert_readable,
    validate_xauth_env,
)


class SessionResources:
    """Tracks containers and IPC volume for one session generation with race-safe cleanup."""

    def __init__(self, gen: int) -> None:
        self.gen = gen
        self._lock = threading.Lock()
        self.client_proc: subprocess.Popen | None = None
        self.client_name: str | None = None
        self.shell_cid: str | None = None
        self.ipc_volume: str | None = None
        self.aborted = False

    def cleanup_once(
        self,
        *,
        log_fn: Callable[[str, str], None] | None = None,
    ) -> None:
        """Atomically pop and tear down any currently registered containers/volume."""
        with self._lock:
            self.aborted = True
            client_proc = self.client_proc
            client_name = self.client_name
            shell_cid = self.shell_cid
            ipc_vol = self.ipc_volume
            self.client_proc = None
            self.client_name = None
            self.shell_cid = None
            self.ipc_volume = None
        if client_proc is None and not client_name and not shell_cid and not ipc_vol:
            return
        cleanup_session_resources(
            client_proc,
            client_name,
            shell_cid,
            ipc_vol,
            log_fn=log_fn,
        )


def docker_rm_force(name_or_id: str, *, timeout: float = 5.0) -> tuple[bool, str]:
    """Force-remove a Docker container by name or ID."""
    try:
        res = subprocess.run(
            ["docker", "rm", "-f", name_or_id],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode == 0:
            return True, ""
        err = (res.stderr or res.stdout or "").strip()
        if "no such container" in err.lower():
            return True, ""
        return False, err
    except Exception as exc:
        return False, str(exc)


def docker_volume_rm(
    vol_name: str,
    *,
    retries: int = 2,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    """Remove a Docker volume with brief retry if a dying container just released it."""
    last_err = ""
    for attempt in range(max(1, retries)):
        try:
            res = subprocess.run(
                ["docker", "volume", "rm", vol_name],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if res.returncode == 0:
                return True, ""
            err = (res.stderr or res.stdout or "").strip()
            if "no such volume" in err.lower():
                return True, ""
            last_err = err
        except Exception as exc:
            last_err = str(exc)
        if attempt + 1 < retries:
            time.sleep(0.25)
    return False, last_err


def cleanup_session_resources(
    client_proc: subprocess.Popen | None,
    client_name: str | None,
    shell_cid: str | None,
    ipc_vol: str | None,
    *,
    log_fn: Callable[[str, str], None] | None = None,
) -> None:
    """Stop client process/container, remove shell container, and remove IPC volume."""
    if client_proc is not None:
        try:
            if client_proc.stdin and not client_proc.stdin.closed:
                try:
                    client_proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                    client_proc.stdin.flush()
                except OSError:
                    pass
                try:
                    client_proc.stdin.close()
                except OSError:
                    pass
            try:
                client_proc.wait(timeout=2.5)
            except subprocess.TimeoutExpired:
                if client_name:
                    docker_rm_force(client_name, timeout=5.0)
                client_proc.terminate()
                try:
                    client_proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    client_proc.kill()
                    try:
                        client_proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
        except Exception as exc:
            if log_fn:
                log_fn("session", f"Ошибка остановки процесса клиента: {exc}")
    elif client_name:
        docker_rm_force(client_name, timeout=5.0)

    if shell_cid:
        ok, err = docker_rm_force(shell_cid, timeout=5.0)
        if not ok and err and log_fn:
            log_fn("session", f"Предупреждение при удалении shell-контейнера {shell_cid}: {err}")

    if ipc_vol:
        ok, err = docker_volume_rm(ipc_vol, retries=2, timeout=5.0)
        if not ok and err and log_fn:
            log_fn("session", f"Предупреждение при удалении тома {ipc_vol}: {err}")


def resolve_security_mode(
    base_dir: Path, security: str, apparmor_loaded: bool
) -> str:
    """Resolve requested security mode into effective mode (apparmor/unconfined/seccomp)."""
    mode = str(security or "auto").strip().lower()
    has_browser_seccomp = (base_dir / "browser-seccomp.json").is_file()
    if mode == "apparmor":
        return "apparmor"
    if mode == "unconfined":
        return "unconfined" if has_browser_seccomp else "seccomp"
    if mode == "seccomp":
        return "seccomp"
    if apparmor_loaded:
        return "apparmor"
    return "unconfined" if has_browser_seccomp else "seccomp"


def build_shell_container_cmd(
    *,
    shell_name: str,
    ipc_vol: str,
    net_mode: str,
    shell_image: str,
) -> list[str]:
    """Build `docker run -d` command for the serve-shell container."""
    return [
        "docker",
        "run",
        "-d",
        "--name",
        shell_name,
        *COMMON_DOCKER_FLAGS,
        *SHELL_RESOURCE_FLAGS,
        "--network",
        net_mode,
        "-v",
        f"{ipc_vol}:/ipc",
        "-v",
        "qwen-data:/data",
        shell_image,
        "serve-shell",
    ]


def build_client_container_cmd(
    *,
    base_dir: Path,
    scope_path: Path,
    caido_cert_path: Path,
    client_name: str,
    ipc_vol: str,
    flags: dict,
    apparmor_loaded: bool,
    apparmor_enabled: bool,
    selinux_enforcing: bool,
    client_image: str,
    log_fn: Callable[[str, str], None] | None = None,
) -> list[str]:
    """Build `docker run` command for the RPC client container."""
    ro_opt = "ro,z" if selinux_enforcing else "ro"
    eff_sec = resolve_security_mode(
        base_dir, str(flags.get("security", "auto")), apparmor_loaded
    )
    has_browser_seccomp = (base_dir / "browser-seccomp.json").is_file()
    seccomp_profile = (
        base_dir / "browser-seccomp.json"
        if has_browser_seccomp
        else base_dir / "seccomp.json"
    )
    if eff_sec == "apparmor":
        sec_opts = [
            "--security-opt",
            f"seccomp={seccomp_profile}",
            "--security-opt",
            "apparmor=qwen-browser",
        ]
    elif eff_sec == "unconfined":
        sec_opts = [
            "--security-opt",
            f"seccomp={seccomp_profile}",
        ]
        if apparmor_enabled:
            sec_opts += ["--security-opt", "apparmor=unconfined"]
    else:
        sec_opts = [
            "--security-opt",
            f"seccomp={base_dir / 'seccomp.json'}",
        ]

    provider = str(flags.get("provider") or "ollama").strip().lower()
    if provider not in VALID_PROVIDERS:
        provider = "ollama"

    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        client_name,
        *COMMON_DOCKER_FLAGS,
        *CLIENT_RESOURCE_FLAGS,
        "--network",
        "host",
        *sec_opts,
        "-v",
        f"{ipc_vol}:/ipc:ro",
        "-v",
        "qwen-state:/state",
        "-v",
        f"{scope_path}:/app/SCOPE.md:{ro_opt}",
        "-e",
        "OLLAMA_URL",
        "-e",
        "CAIDO_URL",
        "-e",
        "LLM_PROVIDER",
        "-e",
        "LLM_MODEL",
        "-e",
        "LLM_BASE_URL",
        "-e",
        "AIMLAPI_BASE_URL",
        "-e",
        "OPENAI_BASE_URL",
        "-e",
        "LLM_HISTORY_LIMIT",
        "-e",
        "LLM_MAX_STEPS",
        "-e",
        "LLM_MAX_TOKENS",
        "-e",
        "LLM_NUM_CTX",
        "-e",
        "LLM_NUM_PREDICT",
        "-e",
        "PYTHONUNBUFFERED=1",
    ]

    key_env = provider_env_key_name(provider)
    if key_env:
        cmd += ["-e", key_env]

    cert_ok, cert_warn = check_caido_cert_readable(caido_cert_path)
    if cert_ok:
        cmd += ["-v", f"{caido_cert_path}:/ca.crt:{ro_opt}"]
    elif cert_warn and log_fn:
        log_fn("session", f"Сертификат CA пропущен{cert_warn}")

    xauth_path, socket_path, x11_warnings = validate_xauth_env(
        os.environ.get("QWEN_XAUTH", ""),
        os.environ.get("DISPLAY", ""),
    )
    if log_fn:
        for w in x11_warnings:
            log_fn("session", w)
        if flags.get("login") and not xauth_path:
            log_fn(
                "session",
                "Внимание: режим --login без валидного QWEN_XAUTH/DISPLAY запускает браузер в headless-режиме.",
            )

    if xauth_path:
        cmd += [
            "-e",
            "DISPLAY",
            "-e",
            "XAUTHORITY=/xauth",
            "-v",
            f"{xauth_path}:/xauth:{ro_opt}",
        ]
        if socket_path:
            cmd += ["-v", f"{socket_path}:{socket_path}:{ro_opt}"]

    cmd += [client_image, "--rpc"]
    for flag in ("caido", "network", "proxy", "login"):
        if flags.get(flag):
            cmd.append(f"--{flag}")
    if flags.get("bypass_permissions", True):
        cmd.append("--bypass-permissions")
    else:
        cmd.append("--no-bypass")

    cmd += ["--provider", provider]
    model = str(flags.get("model") or "").strip()
    if model:
        cmd += ["--model", model]
    base_url = str(flags.get("base_url") or "").strip()
    if base_url:
        cmd += ["--base-url", base_url]
    return cmd


def build_child_env(
    *,
    provider: str,
    model: str,
    base_url: str,
    api_key_override: str | None,
) -> dict[str, str]:
    """Prepare child environment forwarding only active-provider secrets and LLM vars."""
    child_env = os.environ.copy()
    child_env["LLM_PROVIDER"] = provider
    child_env["LLM_MODEL"] = model.strip()
    child_env["LLM_BASE_URL"] = base_url.strip()

    explicit_hist = (os.getenv("LLM_HISTORY_LIMIT") or "").strip()
    if explicit_hist:
        child_env["LLM_HISTORY_LIMIT"] = explicit_hist
    else:
        child_env["LLM_HISTORY_LIMIT"] = str(history_limit_for_provider(provider))

    # Strip unrelated provider keys from host copy before passing to docker run.
    active_key_var = provider_env_key_name(provider)
    for env_name in ("AIMLAPI_API_KEY", "OPENAI_API_KEY"):
        if env_name != active_key_var:
            child_env.pop(env_name, None)

    if active_key_var:
        eff_key, _ = resolve_api_key(
            provider, session_override=api_key_override or "", env=os.environ
        )
        if eff_key:
            child_env[active_key_var] = eff_key

    return child_env


def build_caido_login_cmd(
    *,
    base_dir: Path,
    caido_cert_path: Path,
    name: str,
    selinux_enforcing: bool,
    client_image: str,
    log_fn: Callable[[str, str], None] | None = None,
) -> list[str]:
    """Build `docker run` command for `--caido-login`."""
    ro_opt = "ro,z" if selinux_enforcing else "ro"
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        name,
        *COMMON_DOCKER_FLAGS,
        *LOGIN_RESOURCE_FLAGS,
        "--network",
        "host",
        "--security-opt",
        f"seccomp={base_dir / 'seccomp.json'}",
        "-v",
        "qwen-state:/state",
        "-e",
        "CAIDO_URL",
    ]
    cert_ok, cert_warn = check_caido_cert_readable(caido_cert_path)
    if cert_ok:
        cmd += ["-v", f"{caido_cert_path}:/ca.crt:{ro_opt}"]
    elif cert_warn and log_fn:
        log_fn("caido-login", f"Сертификат CA пропущен{cert_warn}")
    cmd += [client_image, "--caido-login"]
    return cmd
