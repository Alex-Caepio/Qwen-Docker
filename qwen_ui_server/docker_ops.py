"""Docker container command builders, env forwarding, and idempotent resource cleanup."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
import urllib.parse

from .constants import (
    BASE_DIR,
    COMMON_DOCKER_FLAGS,
    IMAGE_NAME,
    VALID_CLIENT_NETWORKS,
    VALID_PROVIDERS,
    history_limit_for_provider,
    is_loopback_host,
    provider_env_key_name,
    resolve_api_key,
)
from .host_probe import is_container_readable, validate_xauth_env


def env_require_apparmor() -> bool:
    """Return True when QWEN_REQUIRE_APPARMOR requires an enforcing AppArmor profile."""
    return (os.getenv("QWEN_REQUIRE_APPARMOR") or "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def env_local_llm_uds() -> bool:
    """Return True when QWEN_LOCAL_LLM_UDS enables host-to-bridge UDS relaying."""
    return (os.getenv("QWEN_LOCAL_LLM_UDS") or "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _resolve_resource_arg(
    env_name: str, default: str, *, allow_minus_one: bool = False
) -> str:
    """Read and validate a Docker resource flag value from env with a safe default."""
    raw = (os.getenv(env_name) or "").strip()
    if not raw:
        return default
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"Некорректное значение {env_name}: {raw!r}")
    if raw.startswith("-") and not (allow_minus_one and raw == "-1"):
        raise ValueError(f"Некорректное значение {env_name}: {raw!r}")
    return raw


def resolve_shell_resource_flags() -> list[str]:
    """Resolve Docker resource flags for serve-shell from env with run defaults."""
    memory = _resolve_resource_arg("QWEN_SHELL_MEMORY", "2g")
    memory_swap = _resolve_resource_arg(
        "QWEN_SHELL_MEMORY_SWAP", memory, allow_minus_one=True
    )
    cpus = _resolve_resource_arg("QWEN_SHELL_CPUS", "2")
    return [
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,mode=1777,size=512m",
        "--memory",
        memory,
        "--memory-swap",
        memory_swap,
        "--cpus",
        cpus,
    ]


def resolve_client_resource_flags() -> list[str]:
    """Resolve Docker resource flags for client from env with run defaults."""
    memory = _resolve_resource_arg("QWEN_CLIENT_MEMORY", "4g")
    memory_swap = _resolve_resource_arg(
        "QWEN_CLIENT_MEMORY_SWAP", memory, allow_minus_one=True
    )
    cpus = _resolve_resource_arg("QWEN_CLIENT_CPUS", "2")
    return [
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,mode=1777,size=1g",
        "--memory",
        memory,
        "--memory-swap",
        memory_swap,
        "--cpus",
        cpus,
        "--shm-size",
        "1g",
    ]


class LoopbackUdsRelay:
    """Host-side socat Unix domain socket relay to a host loopback LLM TCP port."""

    def __init__(
        self,
        *,
        socket_dir: str,
        socket_path: str,
        target_port: int,
        listen_port: int,
        proc: subprocess.Popen,
        parent_dir: str | None = None,
        stderr_thread: threading.Thread | None = None,
    ) -> None:
        self.parent_dir = parent_dir or socket_dir
        self.socket_dir = socket_dir
        self.socket_path = socket_path
        self.target_port = target_port
        self.listen_port = listen_port
        self._proc = proc
        self._stderr_thread = stderr_thread
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        for stream_name in ("stdin", "stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            if stream is not None:
                try:
                    if not getattr(stream, "closed", False):
                        stream.close()
                except Exception:
                    pass
        stderr_thread = self._stderr_thread
        if stderr_thread is not None and stderr_thread.is_alive():
            try:
                stderr_thread.join(timeout=1.0)
            except Exception:
                pass
        shutil.rmtree(self.parent_dir, ignore_errors=True)


def extract_loopback_target(raw_url: str) -> tuple[str, int, int] | None:
    """Return (socat_target_spec, host_port, container_listen_port) for loopback URLs."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return None
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not is_loopback_host(parsed.hostname):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    target_port = port if port is not None else (443 if scheme == "https" else 80)
    if target_port < 1 or target_port > 65535:
        return None
    listen_port = target_port if target_port >= 1024 else 18000 + target_port
    norm_host = (parsed.hostname or "").strip().lower().rstrip(".")
    try:
        ip_obj = ipaddress.ip_address(norm_host)
    except ValueError:
        socat_target = f"TCP:localhost:{target_port}"
    else:
        if ip_obj.version == 6:
            if ip_obj.ipv4_mapped is not None:
                socat_target = f"TCP4:{ip_obj.ipv4_mapped}:{target_port}"
            else:
                socat_target = f"TCP6:[{ip_obj.compressed}]:{target_port}"
        else:
            socat_target = f"TCP4:{ip_obj.compressed}:{target_port}"
    return socat_target, target_port, listen_port


def start_loopback_uds_relay(
    socat_target: str,
    *,
    target_port: int,
    listen_port: int,
    rootless: bool = False,
) -> LoopbackUdsRelay:
    """Launch host socat UNIX-LISTEN relay for an opt-in bridge-mode loopback endpoint."""
    socat_bin = shutil.which("socat")
    if not socat_bin:
        raise RuntimeError(
            "Для QWEN_LOCAL_LLM_UDS=1 требуется утилита 'socat' на хосте."
        )
    parent_dir = tempfile.mkdtemp(prefix="qwen-llm-uds-")
    sock_dir = os.path.join(parent_dir, "uds")
    sock_path = os.path.join(sock_dir, "llm.sock")
    proc: subprocess.Popen | None = None
    try:
        os.chmod(parent_dir, 0o700)
        os.mkdir(sock_dir, 0o700)
        os.chmod(sock_dir, 0o700)
        proc = subprocess.Popen(
            [
                socat_bin,
                f"UNIX-LISTEN:{sock_path},fork,reuseaddr,unlink-early,mode=0600",
                socat_target,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_txt = ""
                if proc.stderr is not None:
                    try:
                        err_txt = (proc.stderr.read() or "").strip()
                    except Exception:
                        pass
                raise RuntimeError(
                    f"socat UDS-туннель завершился (код {proc.returncode}): {err_txt}"
                )
            if os.path.exists(sock_path):
                break
            time.sleep(0.025)
        if not os.path.exists(sock_path):
            raise RuntimeError("socat не создал Unix-сокет вовремя.")

        acl_ok = _try_setfacl_uid_10001(
            ((sock_dir, "u:10001:rx"), (sock_path, "u:10001:rw")),
            rootless=rootless,
        )
        if not acl_ok:
            # Keep parent_dir 0700 on host; Docker mounts inner uds/ directory directly.
            os.chmod(sock_dir, 0o711)
            os.chmod(sock_path, 0o666)

        def _drain_stderr(stream: Any) -> None:
            try:
                while stream.read(4096):
                    pass
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        stderr_thread: threading.Thread | None = None
        if proc.stderr is not None:
            stderr_thread = threading.Thread(
                target=_drain_stderr,
                args=(proc.stderr,),
                name="qwen-uds-stderr-drain",
                daemon=True,
            )
            stderr_thread.start()

        return LoopbackUdsRelay(
            parent_dir=parent_dir,
            socket_dir=sock_dir,
            socket_path=sock_path,
            target_port=target_port,
            listen_port=listen_port,
            proc=proc,
            stderr_thread=stderr_thread,
        )
    except Exception:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if proc is not None and proc.stderr is not None:
            try:
                if not getattr(proc.stderr, "closed", False):
                    proc.stderr.close()
            except Exception:
                pass
        shutil.rmtree(parent_dir, ignore_errors=True)
        raise


def _try_setfacl_uid_10001(
    entries: tuple[tuple[str, str], ...],
    *,
    rootless: bool = False,
) -> bool:
    """Apply POSIX ACL entries for container UID 10001 when running non-rootless."""
    setfacl_bin = None if rootless else shutil.which("setfacl")
    if not setfacl_bin:
        return False
    for target_path, acl_spec in entries:
        res = subprocess.run(
            [setfacl_bin, "-m", acl_spec, target_path],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if res.returncode != 0:
            return False
    return True


class VncSocketDir:
    """Host-isolated temporary directory holding the container VNC Unix socket."""

    def __init__(self, parent_dir: str, vnc_dir: str, socket_path: str) -> None:
        self.parent_dir = parent_dir
        self.vnc_dir = vnc_dir
        self.socket_path = socket_path
        self._closed = False

    def close(self) -> None:
        """Idempotently remove the host temporary parent directory."""
        if self._closed:
            return
        self._closed = True
        shutil.rmtree(self.parent_dir, ignore_errors=True)


def create_vnc_socket_dir(*, rootless: bool = False) -> VncSocketDir:
    """Create a 0700 host parent dir with an inner vnc/ mount dir writable by UID 10001."""
    parent_dir = tempfile.mkdtemp(prefix="qwen-vnc-")
    try:
        os.chmod(parent_dir, 0o700)
        vnc_dir = os.path.join(parent_dir, "vnc")
        os.mkdir(vnc_dir, 0o700)
        os.chmod(vnc_dir, 0o700)
        if not _try_setfacl_uid_10001(((vnc_dir, "u:10001:rwx"),), rootless=rootless):
            os.chmod(vnc_dir, 0o777)
        return VncSocketDir(
            parent_dir=parent_dir,
            vnc_dir=vnc_dir,
            socket_path=os.path.join(vnc_dir, "vnc.sock"),
        )
    except Exception:
        shutil.rmtree(parent_dir, ignore_errors=True)
        raise


class SessionResources:
    """Tracks containers and IPC volume for one session generation with race-safe cleanup."""

    def __init__(self, gen: int) -> None:
        self.gen = gen
        self._lock = threading.Lock()
        self.client_proc: subprocess.Popen | None = None
        self.client_name: str | None = None
        self.shell_cid: str | None = None
        self.ipc_volume: str | None = None
        self.uds_relay: LoopbackUdsRelay | None = None
        self.vnc_socket_dir: VncSocketDir | None = None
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
            uds_relay = self.uds_relay
            vnc_socket_dir = self.vnc_socket_dir
            reader_threads = self.reader_threads
            self.client_proc = None
            self.client_name = None
            self.shell_cid = None
            self.ipc_volume = None
            self.uds_relay = None
            self.vnc_socket_dir = None
            self.reader_threads = ()
        if (
            client_proc is None
            and not client_name
            and not shell_cid
            and not ipc_vol
            and uds_relay is None
            and vnc_socket_dir is None
        ):
            return
        cleanup_session_resources(
            client_proc,
            client_name,
            shell_cid,
            ipc_vol,
            uds_relay=uds_relay,
            vnc_socket_dir=vnc_socket_dir,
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
    uds_relay: LoopbackUdsRelay | None = None,
    vnc_socket_dir: VncSocketDir | None = None,
    reader_threads: tuple[threading.Thread, ...] = (),
    log_fn: Callable[[str, str], None] | None = None,
) -> None:
    """Stop client process/container, remove shell container, IPC volume, and UDS relay."""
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

    if uds_relay is not None:
        try:
            uds_relay.close()
        except Exception as exc:
            if log_fn:
                log_fn("session", f"Предупреждение при остановке UDS-туннеля: {exc}")

    if vnc_socket_dir is not None:
        try:
            vnc_socket_dir.close()
        except Exception as exc:
            if log_fn:
                log_fn("session", f"Предупреждение при удалении каталога VNC-сокета: {exc}")


def resolve_security_mode(
    base_dir: Path,
    security: str,
    apparmor_loaded: bool,
    *,
    unprivileged_userns_disabled: bool = False,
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
    if unprivileged_userns_disabled:
        return "seccomp"
    return "unconfined" if has_browser_seccomp else "seccomp"


_FORWARDED_SHELL_ENV_VARS = (
    "QWEN_SHELL_TIMEOUT",
    "QWEN_SHELL_MAX_OUTPUT_BYTES",
    "QWEN_SHELL_RLIMIT_AS",
    "QWEN_SHELL_RLIMIT_FSIZE",
    "QWEN_SHELL_RLIMIT_NOFILE",
    "QWEN_SHELL_RLIMIT_NPROC",
)


def build_shell_container_cmd(
    *,
    shell_name: str,
    ipc_vol: str,
    net_mode: str,
    shell_image: str,
    base_dir: Path | None = None,
) -> list[str]:
    """Build `docker run -d --rm` command for the serve-shell container."""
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
        "--rm",
        "--name",
        shell_name,
        *COMMON_DOCKER_FLAGS,
        *resolve_shell_resource_flags(),
        "--network",
        net_mode,
        *sec_opts,
        *[arg for var in _FORWARDED_SHELL_ENV_VARS for arg in ("-e", var)],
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


def _effective_http_port(parsed: urllib.parse.SplitResult) -> int | None:
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None:
        return port
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _rewrite_loopback_url(
    raw_url: str,
    *,
    target_host: str,
    target_port: int | None = None,
    listen_port: int | None = None,
) -> tuple[str, bool]:
    """Rewrite a loopback HTTP/HTTPS URL's host (and optionally port) cleanly."""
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
    if target_port is not None and _effective_http_port(parsed) != target_port:
        return cleaned, False
    auth = ""
    if parsed.username is not None:
        auth = parsed.username
        if parsed.password is not None:
            auth = f"{auth}:{parsed.password}"
        auth = f"{auth}@"
    try:
        explicit_port = parsed.port
    except ValueError:
        explicit_port = None
    out_port = listen_port if listen_port is not None else explicit_port
    netloc = (
        f"{auth}{target_host}:{out_port}"
        if out_port is not None
        else f"{auth}{target_host}"
    )
    rebuilt = urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )
    return rebuilt, True


def rewrite_loopback_url_for_uds(
    raw_url: str,
    *,
    target_port: int | None = None,
    listen_port: int | None = None,
) -> tuple[str, bool]:
    """Map loopback URL host to 127.0.0.1 (and optional listen_port) for UDS tunneling."""
    return _rewrite_loopback_url(
        raw_url,
        target_host="127.0.0.1",
        target_port=target_port,
        listen_port=listen_port,
    )


def resolve_ssl_cert_mount(
    raw_cert: str | None = None,
    *,
    ro_opt: str = "ro",
    log_fn: Callable[[str, str], None] | None = None,
) -> tuple[list[str], list[str]]:
    """Resolve optional SSL_CERT_FILE bind-mount and env forwarding arguments."""
    cleaned = (
        os.environ.get("SSL_CERT_FILE", "") if raw_cert is None else str(raw_cert or "")
    ).strip()
    if not cleaned:
        return [], ["-e", "SSL_CERT_FILE"]
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        if log_fn:
            log_fn("session", "Некорректный путь SSL_CERT_FILE проигнорирован.")
        return [], []
    cert_path = Path(cleaned)
    if not cert_path.is_absolute():
        if log_fn:
            log_fn(
                "session",
                f"SSL_CERT_FILE ({cleaned}) должен быть абсолютным путём — монтирование пропущено.",
            )
        return [], []
    if cert_path.is_dir():
        if log_fn:
            log_fn(
                "session",
                f"SSL_CERT_FILE ({cleaned}) указывает на директорию — монтирование пропущено.",
            )
        return [], []
    if cert_path.is_file():
        try:
            resolved = cert_path.resolve()
            st = resolved.stat()
            readable, _ = is_container_readable(
                resolved, mode=st.st_mode, st_uid=st.st_uid, st_gid=st.st_gid
            )
        except OSError as exc:
            if log_fn:
                log_fn(
                    "session",
                    f"Не удалось проверить SSL_CERT_FILE ({cleaned}): {exc}",
                )
            return [], []
        if not os.access(resolved, os.R_OK) or not readable:
            if log_fn:
                log_fn(
                    "session",
                    f"Файл SSL_CERT_FILE ({cleaned}) недоступен для чтения UID 10001 — монтирование пропущено (setfacl -m u:10001:r или chmod a+r).",
                )
            return [], []
        container_cert = "/etc/ssl/certs/qwen-custom-ca.pem"
        return (
            ["-v", f"{resolved}:{container_cert}:{ro_opt}"],
            ["-e", f"SSL_CERT_FILE={container_cert}"],
        )
    return [], ["-e", "SSL_CERT_FILE"]


def rewrite_loopback_url_for_bridge(raw_url: str) -> tuple[str, bool]:
    """Map loopback URL host to host.docker.internal for bridge containers."""
    return _rewrite_loopback_url(raw_url, target_host="host.docker.internal")


def apply_bridge_network_urls(
    env: dict[str, str],
    *,
    client_network: str,
    include_llm_bases: bool = True,
    active_provider: str = "",
    uds_target_port: int | None = None,
    uds_listen_port: int | None = None,
) -> list[str]:
    """Rewrite loopback LLM service URLs in container env when using bridge networking."""
    if client_network != "bridge":
        return []
    warnings: list[str] = []

    if include_llm_bases:
        for var_name in ("LLM_BASE_URL", "AIMLAPI_BASE_URL", "OPENAI_BASE_URL"):
            raw_val = (env.get(var_name) or "").strip()
            if not raw_val:
                continue
            if uds_listen_port is not None:
                uds_port_match = uds_target_port if uds_target_port is not None else uds_listen_port
                uds_val, uds_changed = rewrite_loopback_url_for_uds(
                    raw_val, target_port=uds_port_match, listen_port=uds_listen_port
                )
                if uds_changed:
                    env[var_name] = uds_val
                    continue
            rewritten_val, changed_val = rewrite_loopback_url_for_bridge(raw_val)
            if changed_val:
                env[var_name] = rewritten_val
                if (
                    var_name == "LLM_BASE_URL"
                    and raw_val.lower().startswith("http://")
                    and active_provider in VALID_PROVIDERS
                ):
                    warnings.append(
                        f"Внимание: {var_name} ({raw_val}) перенаправлен на {rewritten_val}; "
                        "передача API-ключа по открытому HTTP на host.docker.internal ограничена — "
                        "используйте HTTPS или QWEN_CLIENT_NETWORK=host (--host-network)."
                    )

    return warnings


_FORWARDED_LLM_ENV_VARS = (
    "LLM_PROVIDER",
    "LLM_MODEL",
    "LLM_BASE_URL",
    "AIMLAPI_BASE_URL",
    "OPENAI_BASE_URL",
    "LLM_HISTORY_LIMIT",
    "LLM_MAX_STEPS",
    "LLM_MAX_TOKENS",
    "LLM_TIMEOUT",
    "LLM_READ_TIMEOUT",
    "LLM_TEMPERATURE",
    "LLM_TOKEN_LIMIT",
    "QWEN_TOOL_CALL_TIMEOUT",
    "QWEN_TOOL_OUTPUT_MAX_CHARS",
    "QWEN_MAX_ASSESSMENT_RUNS",
)


def build_client_container_cmd(
    *,
    base_dir: Path,
    scope_path: Path,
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
    uds_socket_dir: str | Path | None = None,
    uds_target_port: int | None = None,
    uds_listen_port: int | None = None,
    vnc_socket_dir: str | Path | None = None,
    blocked_ui_port: int | None = None,
    unprivileged_userns_disabled: bool = False,
    log_fn: Callable[[str, str], None] | None = None,
) -> list[str]:
    """Build `docker run` command for the RPC client container."""
    ro_opt = "ro,z" if selinux_enforcing else "ro"
    rw_opt = "rw,z" if selinux_enforcing else "rw"
    eff_net = resolve_client_network(
        "host" if flags.get("host_network") is True else client_network
    )
    req_sec = str(flags.get("security", "auto") or "auto").strip().lower()
    eff_sec = resolve_security_mode(
        base_dir,
        req_sec,
        apparmor_loaded,
        unprivileged_userns_disabled=bool(unprivileged_userns_disabled),
    )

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
        if req_sec == "auto" and unprivileged_userns_disabled and log_fn:
            log_fn(
                "session",
                "Внимание: kernel.unprivileged_userns_clone=0 — режим auto использует seccomp.json с --no-sandbox для Chromium.",
            )

    if client_image == IMAGE_NAME and log_fn:
        log_fn(
            "session",
            f"Внимание: используется устаревший fallback-образ {IMAGE_NAME} вместо раздельных образов client/shell.",
        )

    raw_prov = str(flags.get("provider") or "").strip().lower()
    provider = raw_prov or "aimlapi"
    if provider not in VALID_PROVIDERS:
        raise ValueError(f"Неизвестный провайдер: {provider}")

    use_login = bool(flags.get("login"))
    if use_login:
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

    ssl_mounts, ssl_envs = resolve_ssl_cert_mount(ro_opt=ro_opt, log_fn=log_fn)

    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        client_name,
        *COMMON_DOCKER_FLAGS,
        *resolve_client_resource_flags(),
        *_client_network_flags(eff_net),
        *sec_opts,
        "-v",
        f"{ipc_vol}:/ipc:ro",
        *state_mounts,
        "-v",
        f"{scope_path}:/app/SCOPE.md:{ro_opt}",
        *ssl_mounts,
        *[arg for var in _FORWARDED_LLM_ENV_VARS for arg in ("-e", var)],
        *ssl_envs,
        "-e",
        "PYTHONUNBUFFERED=1",
        "-e",
        f"QWEN_SECURITY={eff_sec}",
    ]

    if eff_net == "bridge" and uds_socket_dir and uds_listen_port:
        cmd += [
            "-v",
            f"{uds_socket_dir}:/llm-uds:{ro_opt}",
            "-e",
            "QWEN_LLM_UDS_SOCKET=/llm-uds/llm.sock",
            "-e",
            f"QWEN_LLM_UDS_PORT={int(uds_listen_port)}",
        ]

    if pass_api_key_via_env:
        key_env = provider_env_key_name(provider)
        if key_env:
            cmd += ["-e", key_env]

    if enable_assessment_tool:
        cmd += ["-e", "QWEN_ASSESSMENT_RPC=1", "-e", "QWEN_ASSESSMENT_RPC_TIMEOUT"]

    if blocked_ui_port is not None and not isinstance(blocked_ui_port, bool):
        cmd += ["-e", f"QWEN_UI_PORT={int(blocked_ui_port)}"]

    embedded_vnc_active = vnc_socket_dir is not None and eff_sec != "seccomp"
    if embedded_vnc_active:
        cmd += [
            "-v",
            f"{vnc_socket_dir}:/vnc:{rw_opt}",
            "-e",
            "DISPLAY=:99",
            "-e",
            "QWEN_VNC_SOCKET=/vnc/vnc.sock",
        ]
    else:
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
    for flag in ("network", "login"):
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
        rewrote_uds = False
        if uds_listen_port is not None:
            uds_port_match = uds_target_port if uds_target_port is not None else uds_listen_port
            cli_base_url, rewrote_uds = rewrite_loopback_url_for_uds(
                cli_base_url,
                target_port=uds_port_match,
                listen_port=uds_listen_port,
            )
        if not rewrote_uds:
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
    uds_target_port: int | None = None,
    uds_listen_port: int | None = None,
    warnings_out: list[str] | None = None,
    flags: Mapping[str, Any] | None = None,
    max_steps: int | None = None,
    read_timeout: float | None = None,
    max_tokens: int | None = None,
    history_limit: int | None = None,
    token_limit: int | None = None,
    temperature: float | None = None,
    local_llm_uds: bool | None = None,
) -> dict[str, str]:
    """Prepare child environment forwarding LLM config (and key only when explicitly enabled)."""
    norm_provider = str(provider or "").strip().lower()
    if norm_provider not in VALID_PROVIDERS:
        raise ValueError(f"Неизвестный провайдер: {norm_provider}")
    eff_net = resolve_client_network(client_network)
    child_env = os.environ.copy()
    child_env["LLM_PROVIDER"] = norm_provider
    child_env["LLM_MODEL"] = model.strip()
    cleaned_url = base_url.strip()
    child_env["LLM_BASE_URL"] = (
        sanitize_cli_base_url(cleaned_url) if cleaned_url else ""
    )

    flag_map = flags if isinstance(flags, Mapping) else {}
    eff_max_steps = max_steps if max_steps is not None else flag_map.get("max_steps")
    eff_read_timeout = (
        read_timeout if read_timeout is not None else flag_map.get("read_timeout")
    )
    eff_max_tokens = (
        max_tokens if max_tokens is not None else flag_map.get("max_tokens")
    )
    eff_history_limit = (
        history_limit if history_limit is not None else flag_map.get("history_limit")
    )
    eff_token_limit = (
        token_limit if token_limit is not None else flag_map.get("token_limit")
    )
    eff_temperature = (
        temperature if temperature is not None else flag_map.get("temperature")
    )
    eff_local_llm_uds = (
        bool(local_llm_uds)
        if local_llm_uds is not None
        else bool(flag_map.get("local_llm_uds"))
    )

    if eff_max_steps is not None and not isinstance(eff_max_steps, bool):
        child_env["LLM_MAX_STEPS"] = str(int(eff_max_steps))
    if eff_read_timeout is not None and not isinstance(eff_read_timeout, bool):
        child_env["LLM_READ_TIMEOUT"] = str(float(eff_read_timeout))
    if eff_max_tokens is not None and not isinstance(eff_max_tokens, bool):
        child_env["LLM_MAX_TOKENS"] = str(int(eff_max_tokens))
    if eff_history_limit is not None and not isinstance(eff_history_limit, bool):
        child_env["LLM_HISTORY_LIMIT"] = str(int(eff_history_limit))
    else:
        explicit_hist = (os.getenv("LLM_HISTORY_LIMIT") or "").strip()
        if explicit_hist:
            child_env["LLM_HISTORY_LIMIT"] = explicit_hist
        else:
            child_env["LLM_HISTORY_LIMIT"] = str(
                history_limit_for_provider(norm_provider)
            )
    if eff_token_limit is not None and not isinstance(eff_token_limit, bool):
        child_env["LLM_TOKEN_LIMIT"] = str(int(eff_token_limit))
    if eff_temperature is not None and not isinstance(eff_temperature, bool):
        child_env["LLM_TEMPERATURE"] = str(float(eff_temperature))
    if eff_local_llm_uds:
        child_env["QWEN_LOCAL_LLM_UDS"] = "1"

    # Strip provider keys, removed Ollama/Caido vars, and assessment/UDS internal env vars from host copy.
    active_key_var = provider_env_key_name(norm_provider)
    for env_name in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY"):
        if not pass_api_key_via_env or env_name != active_key_var:
            child_env.pop(env_name, None)
    for env_name in (
        "CAIDO_URL",
        "CAIDO_AUTH_HOME",
        "OLLAMA_URL",
        "LLM_NUM_CTX",
        "LLM_NUM_PREDICT",
        "QWEN_ASSESSMENT_TOKEN",
        "QWEN_ASSESSMENT_PORT",
        "QWEN_ASSESSMENT_RPC",
        "QWEN_LLM_UDS_SOCKET",
        "QWEN_LLM_UDS_PORT",
        "QWEN_VNC_SOCKET",
        "QWEN_VNC_GEOMETRY",
        "QWEN_UI_PORT",
        "QWEN_SECURITY",
    ):
        child_env.pop(env_name, None)

    if pass_api_key_via_env and active_key_var:
        eff_key, _ = resolve_api_key(
            norm_provider, session_override=api_key_override or "", env=os.environ
        )
        if eff_key:
            child_env[active_key_var] = eff_key

    net_warnings = apply_bridge_network_urls(
        child_env,
        client_network=eff_net,
        include_llm_bases=True,
        active_provider=norm_provider,
        uds_target_port=uds_target_port,
        uds_listen_port=uds_listen_port,
    )
    if warnings_out is not None:
        warnings_out.extend(net_warnings)

    return child_env
