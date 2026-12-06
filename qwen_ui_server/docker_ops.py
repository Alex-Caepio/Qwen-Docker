"""Docker container command builders, env forwarding, and idempotent resource cleanup."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Callable
import urllib.parse

from .constants import (
    BASE_DIR,
    CLIENT_RESOURCE_FLAGS,
    COMMON_DOCKER_FLAGS,
    DEFAULT_CAIDO_URL,
    DEFAULT_OLLAMA_URL,
    IMAGE_NAME,
    LOGIN_RESOURCE_FLAGS,
    SHELL_RESOURCE_FLAGS,
    VALID_CLIENT_NETWORKS,
    VALID_PROVIDERS,
    history_limit_for_provider,
    is_loopback_host,
    provider_env_key_name,
    resolve_api_key,
)
from .host_probe import (
    check_caido_cert_readable,
    validate_xauth_env,
)


def env_require_apparmor() -> bool:
    """Return True when QWEN_REQUIRE_APPARMOR requires an enforcing AppArmor profile."""
    return (os.getenv("QWEN_REQUIRE_APPARMOR") or "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def append_ca_cert_mount(
    cmd: list[str],
    caido_cert_path: Path,
    *,
    ro_opt: str,
    log_source: str,
    log_fn: Callable[[str, str], None] | None = None,
) -> None:
    """Append `/ca.crt` bind mount when readable by container UID 10001."""
    cert_ok, cert_warn = check_caido_cert_readable(caido_cert_path)
    if cert_ok:
        cmd += ["-v", f"{caido_cert_path}:/ca.crt:{ro_opt}"]
    elif cert_warn and log_fn:
        log_fn(log_source, f"Сертификат CA пропущен{cert_warn}")


class SessionResources:
    """Tracks containers and IPC volume for one session generation with race-safe cleanup."""

    def __init__(self, gen: int) -> None:
        self.gen = gen
        self._lock = threading.Lock()
        self.client_proc: subprocess.Popen | None = None
        self.client_name: str | None = None
        self.shell_cid: str | None = None
        self.ipc_volume: str | None = None
        self.reader_threads: tuple[threading.Thread, ...] = ()
        self.aborted = False

    def set_reader_threads(self, *threads: threading.Thread) -> None:
        """Register pipe reader threads so teardown joins them before closing streams."""
        with self._lock:
            self.reader_threads = tuple(t for t in threads if t is not None)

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
            reader_threads = self.reader_threads
            self.client_proc = None
            self.client_name = None
            self.shell_cid = None
            self.ipc_volume = None
            self.reader_threads = ()
        if client_proc is None and not client_name and not shell_cid and not ipc_vol:
            return
        cleanup_session_resources(
            client_proc,
            client_name,
            shell_cid,
            ipc_vol,
            reader_threads=reader_threads,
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
    reader_threads: tuple[threading.Thread, ...] = (),
    log_fn: Callable[[str, str], None] | None = None,
) -> None:
    """Stop client process/container, remove shell container, and remove IPC volume."""
    if client_proc is not None:
        try:
            if client_proc.stdin and not client_proc.stdin.closed:
                try:
                    client_proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                    client_proc.stdin.flush()
                except (OSError, ValueError):
                    pass
                try:
                    client_proc.stdin.close()
                except (OSError, ValueError):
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
        finally:
            poll_fn = getattr(client_proc, "poll", None)
            if callable(poll_fn) and poll_fn() is not None:
                cur_th = threading.current_thread()
                for th in reader_threads:
                    if th is not None and th is not cur_th and th.is_alive():
                        th.join(timeout=1.5)
            for stream_name in ("stdin", "stdout", "stderr"):
                stream = getattr(client_proc, stream_name, None)
                if stream is None:
                    continue
                close_fn = getattr(stream, "close", None)
                if not callable(close_fn):
                    continue
                try:
                    if not getattr(stream, "closed", False):
                        close_fn()
                except (OSError, ValueError):
                    pass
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
    base_dir: Path | None = None,
) -> list[str]:
    """Build `docker run -d` command for the serve-shell container."""
    seccomp_path = (base_dir if base_dir is not None else BASE_DIR) / "seccomp.json"
    sec_opts = (
        ["--security-opt", f"seccomp={seccomp_path}"]
        if seccomp_path.is_file()
        else []
    )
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
        *sec_opts,
        "-v",
        f"{ipc_vol}:/ipc",
        "-v",
        "qwen-data:/data",
        shell_image,
        "serve-shell",
    ]


def sanitize_cli_base_url(raw_url: str) -> str:
    """Strip userinfo, query parameters, and fragments before passing URL on CLI argv."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned
    if not parsed.scheme or not parsed.hostname:
        return cleaned
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def ensure_profiles_volume(
    image_name: str,
    *,
    volume_name: str = "qwen-profiles",
) -> tuple[bool, str]:
    """Create qwen-profiles owned by UID 10001 if missing so --login works under tmpfs /state."""
    try:
        inspect_res = subprocess.run(
            ["docker", "volume", "inspect", volume_name],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if inspect_res.returncode == 0:
            return True, ""
        create_res = subprocess.run(
            ["docker", "volume", "create", volume_name],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if create_res.returncode != 0:
            err = (create_res.stderr or create_res.stdout or "volume create failed").strip()
            return False, err
        chown_res = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--read-only",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "0:0",
                "--entrypoint",
                "chown",
                "-v",
                f"{volume_name}:/state/profiles",
                image_name,
                "10001:10001",
                "/state/profiles",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if chown_res.returncode != 0:
            err = (chown_res.stderr or chown_res.stdout or "chown failed").strip()
            return False, err
        return True, ""
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def resolve_client_network(explicit: str | None = None) -> str:
    """Resolve client container network mode (`bridge` default, `host` opt-in)."""
    raw = os.getenv("QWEN_CLIENT_NETWORK") if explicit is None else explicit
    cleaned = str(raw or "").strip().lower() or "bridge"
    if cleaned not in VALID_CLIENT_NETWORKS:
        raise ValueError(
            f"Неизвестный режим сети клиента QWEN_CLIENT_NETWORK={cleaned!r} (допустимо: bridge, host)"
        )
    return cleaned


def _client_network_flags(client_network: str) -> list[str]:
    if client_network == "host":
        return ["--network", "host"]
    return ["--network", "bridge", "--add-host=host.docker.internal:host-gateway"]


def rewrite_loopback_url_for_bridge(raw_url: str) -> tuple[str, bool]:
    """Map loopback URL host to host.docker.internal for bridge containers."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return "", False
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned, False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not is_loopback_host(parsed.hostname):
        return cleaned, False
    auth = ""
    if parsed.username is not None:
        auth = parsed.username
        if parsed.password is not None:
            auth = f"{auth}:{parsed.password}"
        auth = f"{auth}@"
    try:
        port = parsed.port
    except ValueError:
        port = None
    host = "host.docker.internal"
    netloc = f"{auth}{host}:{port}" if port is not None else f"{auth}{host}"
    rebuilt = urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )
    return rebuilt, True


def apply_bridge_network_urls(
    env: dict[str, str],
    *,
    client_network: str,
    include_ollama: bool = True,
    include_caido: bool = True,
    include_llm_bases: bool = True,
    active_provider: str = "",
    warn_caido: bool = True,
) -> list[str]:
    """Rewrite loopback service URLs in container env when using bridge networking."""
    if client_network != "bridge":
        return []
    warnings: list[str] = []

    if include_caido:
        explicit_caido = (env.get("CAIDO_URL") or "").strip()
        raw_caido = explicit_caido or DEFAULT_CAIDO_URL
        rewritten_caido, changed_caido = rewrite_loopback_url_for_bridge(raw_caido)
        if changed_caido:
            env["CAIDO_URL"] = rewritten_caido
            if warn_caido:
                if raw_caido.lower().startswith("https://"):
                    warnings.append(
                        f"Внимание: в режиме bridge CAIDO_URL ({raw_caido}) перенаправлен на {rewritten_caido}; "
                        "если caido.crt выписан только на 127.0.0.1/localhost или Caido слушает только 127.0.0.1, "
                        "используйте QWEN_CLIENT_NETWORK=host (--host-network)."
                    )
                else:
                    warnings.append(
                        f"Внимание: в режиме bridge CAIDO_URL ({raw_caido}) перенаправлен на {rewritten_caido}; "
                        "убедитесь, что Caido доступен с Docker bridge, или используйте QWEN_CLIENT_NETWORK=host (--host-network)."
                    )

    if include_ollama:
        explicit_ollama = (env.get("OLLAMA_URL") or "").strip()
        raw_ollama = explicit_ollama or DEFAULT_OLLAMA_URL
        rewritten_ollama, changed_ollama = rewrite_loopback_url_for_bridge(raw_ollama)
        if changed_ollama:
            env["OLLAMA_URL"] = rewritten_ollama
            if active_provider == "ollama" or explicit_ollama:
                warnings.append(
                    f"Внимание: в режиме bridge OLLAMA_URL ({raw_ollama}) перенаправлен на {rewritten_ollama}; "
                    "если Ollama слушает только 127.0.0.1, настройте её на 0.0.0.0/bridge или используйте QWEN_CLIENT_NETWORK=host (--host-network)."
                )

    if include_llm_bases:
        for var_name in ("LLM_BASE_URL", "AIMLAPI_BASE_URL", "OPENAI_BASE_URL"):
            raw_val = (env.get(var_name) or "").strip()
            if not raw_val:
                continue
            rewritten_val, changed_val = rewrite_loopback_url_for_bridge(raw_val)
            if changed_val:
                env[var_name] = rewritten_val
                if (
                    var_name == "LLM_BASE_URL"
                    and raw_val.lower().startswith("http://")
                    and active_provider in ("aimlapi", "openai")
                ):
                    warnings.append(
                        f"Внимание: {var_name} ({raw_val}) перенаправлен на {rewritten_val}; "
                        "передача API-ключа по открытому HTTP на host.docker.internal ограничена — "
                        "используйте HTTPS или QWEN_CLIENT_NETWORK=host (--host-network)."
                    )

    return warnings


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
    pass_api_key_via_env: bool = False,
    enable_assessment_tool: bool = False,
    require_apparmor: bool | None = None,
    client_network: str | None = None,
    log_fn: Callable[[str, str], None] | None = None,
) -> list[str]:
    """Build `docker run` command for the RPC client container."""
    ro_opt = "ro,z" if selinux_enforcing else "ro"
    eff_net = resolve_client_network(
        "host" if flags.get("host_network") is True else client_network
    )
    req_sec = str(flags.get("security", "auto") or "auto").strip().lower()
    eff_sec = resolve_security_mode(base_dir, req_sec, apparmor_loaded)

    must_apparmor = (
        bool(flags.get("require_apparmor")) or env_require_apparmor()
        if require_apparmor is None
        else bool(require_apparmor)
    )
    if must_apparmor and (
        eff_sec != "apparmor" or not apparmor_loaded or not apparmor_enabled
    ):
        raise RuntimeError(
            "Требуется профиль AppArmor 'qwen-browser' (require_apparmor=true), но он не загружен или AppArmor отключён"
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
        if req_sec == "auto" and log_fn:
            log_fn(
                "session",
                "Внимание: профиль AppArmor 'qwen-browser' не загружен — режим auto использует browser-seccomp с apparmor=unconfined.",
            )
    else:
        sec_opts = [
            "--security-opt",
            f"seccomp={base_dir / 'seccomp.json'}",
        ]

    if client_image == IMAGE_NAME and log_fn:
        log_fn(
            "session",
            f"Внимание: используется устаревший fallback-образ {IMAGE_NAME} вместо раздельных образов client/shell.",
        )

    provider = str(flags.get("provider") or "ollama").strip().lower()
    if provider not in VALID_PROVIDERS:
        provider = "ollama"

    use_caido = bool(flags.get("caido"))
    use_login = bool(flags.get("login"))
    if use_caido:
        state_mounts = ["-v", "qwen-state:/state"]
    elif use_login:
        state_mounts = [
            "--tmpfs",
            "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m",
            "-v",
            "qwen-profiles:/state/profiles",
        ]
    else:
        state_mounts = [
            "--tmpfs",
            "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m",
        ]

    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        client_name,
        *COMMON_DOCKER_FLAGS,
        *CLIENT_RESOURCE_FLAGS,
        *_client_network_flags(eff_net),
        *sec_opts,
        "-v",
        f"{ipc_vol}:/ipc:ro",
        *state_mounts,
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

    if pass_api_key_via_env:
        key_env = provider_env_key_name(provider)
        if key_env:
            cmd += ["-e", key_env]

    if enable_assessment_tool:
        cmd += ["-e", "QWEN_ASSESSMENT_RPC=1"]

    append_ca_cert_mount(
        cmd,
        caido_cert_path,
        ro_opt=ro_opt,
        log_source="session",
        log_fn=log_fn,
    )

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
            cmd += ["-v", f"{socket_path}:{socket_path}:ro"]

    cmd += [client_image, "--rpc"]
    for flag in ("caido", "network", "proxy", "login"):
        if flags.get(flag):
            cmd.append(f"--{flag}")
    if flags.get("bypass_permissions", False):
        cmd.append("--bypass-permissions")
    else:
        cmd.append("--no-bypass")

    cmd += ["--provider", provider]
    model = str(flags.get("model") or "").strip()
    if model:
        cmd += ["--model", model]
    raw_base_url = str(flags.get("base_url") or "").strip()
    cli_base_url = sanitize_cli_base_url(raw_base_url) if raw_base_url else ""
    if cli_base_url and eff_net == "bridge":
        cli_base_url, _ = rewrite_loopback_url_for_bridge(cli_base_url)
    if cli_base_url:
        cmd += ["--base-url", cli_base_url]
    return cmd


def build_child_env(
    *,
    provider: str,
    model: str,
    base_url: str,
    api_key_override: str | None,
    pass_api_key_via_env: bool = False,
    client_network: str | None = None,
    warn_caido: bool = True,
    warnings_out: list[str] | None = None,
) -> dict[str, str]:
    """Prepare child environment forwarding LLM config (and key only when explicitly enabled)."""
    eff_net = resolve_client_network(client_network)
    child_env = os.environ.copy()
    child_env["LLM_PROVIDER"] = provider
    child_env["LLM_MODEL"] = model.strip()
    cleaned_url = base_url.strip()
    child_env["LLM_BASE_URL"] = (
        sanitize_cli_base_url(cleaned_url) if cleaned_url else ""
    )

    explicit_hist = (os.getenv("LLM_HISTORY_LIMIT") or "").strip()
    if explicit_hist:
        child_env["LLM_HISTORY_LIMIT"] = explicit_hist
    else:
        child_env["LLM_HISTORY_LIMIT"] = str(history_limit_for_provider(provider))

    # Strip provider keys and assessment capability env vars from host copy.
    active_key_var = provider_env_key_name(provider)
    for env_name in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY"):
        if not pass_api_key_via_env or env_name != active_key_var:
            child_env.pop(env_name, None)
    for env_name in (
        "QWEN_ASSESSMENT_TOKEN",
        "QWEN_ASSESSMENT_PORT",
        "QWEN_ASSESSMENT_RPC",
    ):
        child_env.pop(env_name, None)

    if pass_api_key_via_env and active_key_var:
        eff_key, _ = resolve_api_key(
            provider, session_override=api_key_override or "", env=os.environ
        )
        if eff_key:
            child_env[active_key_var] = eff_key

    net_warnings = apply_bridge_network_urls(
        child_env,
        client_network=eff_net,
        include_ollama=True,
        include_caido=True,
        include_llm_bases=True,
        active_provider=provider,
        warn_caido=warn_caido,
    )
    if warnings_out is not None:
        warnings_out.extend(net_warnings)

    return child_env


def build_caido_login_cmd(
    *,
    base_dir: Path,
    caido_cert_path: Path,
    name: str,
    selinux_enforcing: bool,
    client_image: str,
    client_network: str | None = None,
    log_fn: Callable[[str, str], None] | None = None,
) -> list[str]:
    """Build `docker run` command for `--caido-login`."""
    ro_opt = "ro,z" if selinux_enforcing else "ro"
    eff_net = resolve_client_network(client_network)
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        name,
        *COMMON_DOCKER_FLAGS,
        *LOGIN_RESOURCE_FLAGS,
        *_client_network_flags(eff_net),
        "--security-opt",
        f"seccomp={base_dir / 'seccomp.json'}",
        "-v",
        "qwen-state:/state",
        "-e",
        "CAIDO_URL",
    ]
    append_ca_cert_mount(
        cmd,
        caido_cert_path,
        ro_opt=ro_opt,
        log_source="caido-login",
        log_fn=log_fn,
    )
    cmd += [client_image, "--caido-login"]
    return cmd
