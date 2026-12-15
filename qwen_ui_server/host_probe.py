"""Host LSM/AppArmor/SELinux probing, SCOPE.md I/O, image resolution, and X11 checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

from .constants import (
    CLIENT_IMAGE_NAME,
    IMAGE_NAME,
    SHELL_IMAGE_NAME,
    normalize_watch_sha256,
)

_DISPLAY_NUM_RE = re.compile(r"^(?::|unix/?:)(\d+)(?:\.\d+)?$")


def read_sysctl_text(path: str) -> str:
    """Read and strip a procfs/sysfs file, returning empty string on OSError."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def read_apparmor_profile_names() -> set[str] | None:
    """Return loaded enforcing/kill AppArmor profile names, or None if unavailable."""
    profiles_path = Path("/sys/kernel/security/apparmor/profiles")
    try:
        text = profiles_path.read_text(encoding="utf-8", errors="replace")
        names: set[str] = set()
        for line in text.splitlines():
            mode_match = re.search(r"\(([^)]+)\)\s*$", line)
            if mode_match and mode_match.group(1).strip().lower() not in (
                "enforce",
                "kill",
            ):
                continue
            name = line.split(" ", 1)[0].split("\t", 1)[0].strip()
            if name:
                names.add(name)
        return names
    except OSError:
        pass

    aa_candidates: list[str] = []
    which_aa = shutil.which("aa-status")
    if which_aa:
        aa_candidates.append(which_aa)
    if "/usr/sbin/aa-status" not in aa_candidates and os.access(
        "/usr/sbin/aa-status", os.X_OK
    ):
        aa_candidates.append("/usr/sbin/aa-status")

    for aa_bin in aa_candidates:
        try:
            res = subprocess.run(
                [aa_bin, "--json"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if res.returncode == 0:
                data = json.loads(res.stdout or "{}")
                profiles = data.get("profiles") if isinstance(data, dict) else None
                if isinstance(profiles, dict):
                    return {
                        str(k)
                        for k, v in profiles.items()
                        if str(v or "").strip().lower() in ("", "enforce", "kill")
                    }
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        try:
            res = subprocess.run(
                [aa_bin],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if res.returncode == 0:
                names = set()
                in_enforce = True
                for raw_line in (res.stdout or "").splitlines():
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    low = stripped.lower()
                    if (
                        "profiles are in enforce mode" in low
                        or "profiles are in kill mode" in low
                    ):
                        in_enforce = True
                        continue
                    if "profiles are in" in low or "processes are" in low:
                        in_enforce = False
                        continue
                    if not in_enforce:
                        continue
                    mode_match = re.search(r"\(([^)]+)\)\s*$", stripped)
                    if mode_match and mode_match.group(1).strip().lower() not in (
                        "enforce",
                        "kill",
                    ):
                        continue
                    m = re.match(r"^\s*([^\s(]+)", raw_line)
                    if m and not m.group(1)[0].isdigit():
                        names.add(m.group(1))
                return names
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def detect_apparmor_loaded() -> bool:
    """Return True if the qwen-browser AppArmor profile is currently loaded."""
    profiles = read_apparmor_profile_names()
    return bool(profiles and "qwen-browser" in profiles)


def detect_host_capabilities(
    docker_sec_opts: list[str] | None = None,
) -> dict[str, bool]:
    """Detect Linux LSM, userns, and Docker runtime capabilities."""
    aa_param = read_sysctl_text("/sys/module/apparmor/parameters/enabled")
    if docker_sec_opts is not None:
        opts = {str(x).lower() for x in docker_sec_opts}
        aa_enabled = any("name=apparmor" in opt for opt in opts)
    else:
        opts = set()
        aa_enabled = (
            aa_param == "Y"
            or Path("/sys/kernel/security/apparmor/profiles").exists()
        )

    selinux_sys = read_sysctl_text("/sys/fs/selinux/enforce") == "1"
    selinux_enforcing = (
        any("name=selinux" in opt for opt in opts)
        and (selinux_sys or not Path("/sys/fs/selinux/enforce").exists())
    ) or selinux_sys

    return {
        "apparmor_enabled": aa_enabled,
        "selinux_enforcing": selinux_enforcing,
        "rootless": any("name=rootless" in opt for opt in opts),
        "apparmor_restrict_userns": read_sysctl_text(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        )
        == "1",
        "unprivileged_userns_disabled": read_sysctl_text(
            "/proc/sys/kernel/unprivileged_userns_clone"
        )
        == "0",
    }


def detect_runtime_env_hint(docker_sec_opts: list[str] | None = None) -> str:
    """Classify host/daemon runtime environment: 'wsl2', 'docker-desktop', or 'linux'."""
    if sys.platform != "linux":
        return "docker-desktop"
    rel = platform.release().lower()
    if (
        "microsoft" in rel
        or "wsl" in rel
        or os.getenv("WSL_DISTRO_NAME")
        or os.getenv("WSL_INTEROP")
        or Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
    ):
        return "wsl2"
    if docker_sec_opts is not None:
        opts = {str(x).lower() for x in docker_sec_opts}
        host_has_aa = (
            read_sysctl_text("/sys/module/apparmor/parameters/enabled") == "Y"
            or Path("/sys/kernel/security/apparmor/profiles").exists()
        )
        if host_has_aa and not any("name=apparmor" in opt for opt in opts):
            return "docker-desktop"
    return "linux"


def probe_apparmor_via_docker(image_name: str = IMAGE_NAME) -> bool:
    """Return True if Docker can launch a container under apparmor=qwen-browser."""
    try:
        res = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--security-opt",
                "apparmor=qwen-browser",
                "--entrypoint",
                "true",
                image_name,
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def resolve_apparmor_status(
    client_img: str,
    host_caps: dict[str, bool],
    *,
    cached_apparmor_ok: bool = False,
) -> tuple[bool, bool]:
    """Resolve (apparmor_loaded, updated_cached_ok) via host profiles or Docker fallback."""
    profile_names = read_apparmor_profile_names()
    apparmor_loaded = bool(profile_names and "qwen-browser" in profile_names)
    new_cached_aa = cached_apparmor_ok
    if not host_caps.get("apparmor_enabled", True):
        return False, new_cached_aa
    if not apparmor_loaded and profile_names is None:
        if new_cached_aa:
            apparmor_loaded = True
        elif probe_apparmor_via_docker(client_img):
            apparmor_loaded = True
            new_cached_aa = True
    return apparmor_loaded, new_cached_aa


def build_host_cap_fields(
    host_caps: dict[str, bool], apparmor_loaded: bool
) -> dict[str, bool]:
    """Build normalized LSM and userns capability flags for Docker health payloads."""
    return {
        "apparmor_loaded": apparmor_loaded,
        "apparmor_enabled": host_caps["apparmor_enabled"],
        "apparmor_restrict_userns": host_caps["apparmor_restrict_userns"],
        "unprivileged_userns_disabled": host_caps["unprivileged_userns_disabled"],
        "selinux": host_caps["selinux_enforcing"],
        "rootless": host_caps["rootless"],
    }


def read_scope_safe(scope_path: Path) -> str:
    """Read SCOPE.md safely, returning empty string if missing or unreadable."""
    try:
        return scope_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _grant_uid_acl_read(path: Path, uid: int = 10001) -> bool:
    """Attempt to grant POSIX read ACL to container uid without making path world-readable."""
    setfacl_bin = shutil.which("setfacl")
    if not setfacl_bin:
        return False
    try:
        res = subprocess.run(
            [setfacl_bin, "-m", f"u:{uid}:r", str(path)],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def write_scope_inplace(scope_path: Path, content: str) -> None:
    """Write SCOPE.md in-place so existing Docker file bind mounts see updates."""
    if "\x00" in content:
        raise ValueError("SCOPE.md не должен содержать нулевые байты")
    if scope_path.is_symlink():
        raise OSError(f"{scope_path.name} является символьной ссылкой — удалите её и повторите запуск")
    created = not scope_path.exists()
    if created:
        scope_path.touch(mode=0o600)
    with open(scope_path, "w", encoding="utf-8") as f:
        f.write(content)
    if created and not _grant_uid_acl_read(scope_path, uid=10001):
        os.chmod(scope_path, 0o644)


def _acl_grants_uid_read(path: Path, uid: int = 10001) -> bool:
    """Return True if POSIX ACL grants read access to uid (considering mask)."""
    getfacl_bin = shutil.which("getfacl")
    if not getfacl_bin:
        return False
    try:
        res = subprocess.run(
            [getfacl_bin, "-p", "-n", str(path)],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False

    user_prefix = f"user:{uid}:"
    group_prefix = f"group:{uid}:"
    entries: list[tuple[str, str | None]] = []
    mask_perms: str | None = None
    for raw_line in (res.stdout or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("mask::"):
            mask_perms = line[len("mask::") :].split("#", 1)[0].strip()
        elif line.startswith(user_prefix) or line.startswith(group_prefix):
            rest = (
                line[len(user_prefix) :]
                if line.startswith(user_prefix)
                else line[len(group_prefix) :]
            )
            if "#effective:" in rest:
                perm_part, eff_part = rest.split("#effective:", 1)
                entries.append((perm_part.strip(), eff_part.strip()))
            else:
                entries.append((rest.split("#", 1)[0].strip(), None))
    for base_perms, eff_perms in entries:
        if eff_perms is not None:
            if "r" in eff_perms:
                return True
        elif mask_perms is not None:
            if ("r" in base_perms) and ("r" in mask_perms):
                return True
        elif "r" in base_perms:
            return True
    return False


def is_container_readable(
    path: Path,
    *,
    mode: int | None = None,
    uid: int = 10001,
    st_uid: int | None = None,
    st_gid: int | None = None,
) -> tuple[bool, bool]:
    """Check if path is readable by container UID via o+r, owner/group UID, or POSIX ACL.

    Returns (is_readable, is_world_readable).
    """
    if mode is None or st_uid is None or st_gid is None:
        st = path.stat()
        if mode is None:
            mode = st.st_mode
        if st_uid is None:
            st_uid = st.st_uid
        if st_gid is None:
            st_gid = st.st_gid
    world_read = (mode & 0o004) != 0
    if world_read:
        return True, True
    if st_uid == uid and (mode & 0o400) != 0:
        return True, False
    if st_gid == uid and (mode & 0o040) != 0:
        return True, False
    return _acl_grants_uid_read(path, uid=uid), False


def ensure_scope_file(scope_path: Path, example_path: Path | None = None) -> bool:
    """Ensure SCOPE.md exists as a regular file readable by container UID 10001.

    Returns True if SCOPE.md was newly created.
    """
    if scope_path.is_symlink():
        raise OSError(
            f"{scope_path.name} является символьной ссылкой — удалите её и повторите запуск"
        )
    if scope_path.is_dir():
        raise OSError(
            f"{scope_path.name} является директорией, а не файлом — удалите её и повторите запуск"
        )
    created = False
    if not scope_path.exists():
        seed = ""
        if example_path is not None and example_path.is_file():
            seed = read_scope_safe(example_path)
        write_scope_inplace(scope_path, seed)
        created = True
    try:
        st = scope_path.stat()
        mode = st.st_mode & 0o777
        readable, _ = is_container_readable(
            scope_path, mode=mode, st_uid=st.st_uid, st_gid=st.st_gid
        )
        if not readable and not _grant_uid_acl_read(scope_path, uid=10001):
            os.chmod(scope_path, mode | 0o644)
    except OSError:
        pass
    return created


def docker_image_created(image_name: str) -> str | None:
    """Return the Docker image Created timestamp string, or None if missing."""
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", "-f", "{{.Created}}", image_name],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


_DEFAULT_DOCKER_IMAGE_CREATED = docker_image_created


def docker_image_watch_label(image_name: str) -> str:
    """Return normalized qwen.watch_sha256 label from Docker image config, or empty string."""
    try:
        res = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                "-f",
                '{{if .Config}}{{if .Config.Labels}}{{index .Config.Labels "qwen.watch_sha256"}}{{end}}{{end}}',
                image_name,
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            return normalize_watch_sha256(res.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


_DEFAULT_DOCKER_IMAGE_WATCH_LABEL = docker_image_watch_label


def _inspect_images_metadata_batch_raw(
    unique_names: list[str],
) -> dict[str, tuple[str | None, str]] | None:
    if not unique_names:
        return {}
    results: dict[str, tuple[str | None, str]] = {name: (None, "") for name in unique_names}
    try:
        res = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                '{{json .RepoTags}}\t{{.Created}}\t{{if .Config}}{{if .Config.Labels}}{{index .Config.Labels "qwen.watch_sha256"}}{{end}}{{end}}',
                *unique_names,
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return results
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        return results
    parsed_rows: list[tuple[list[str], str, str]] = []
    for line in lines:
        if "\t" not in line:
            # Unexpected non-batch output (e.g. test subprocess mock): caller falls back per image.
            return None
        parts = line.split("\t")
        raw_tags = parts[0]
        created_clean = parts[1].strip() if len(parts) >= 2 else ""
        label_clean = normalize_watch_sha256(parts[2] if len(parts) >= 3 else "")
        try:
            tags = json.loads(raw_tags)
        except ValueError:
            tags = []
        tag_list = [str(t) for t in tags] if isinstance(tags, list) else []
        parsed_rows.append((tag_list, created_clean, label_clean))
    if res.returncode == 0 and len(parsed_rows) == len(unique_names):
        for name, (_, created_clean, label_clean) in zip(unique_names, parsed_rows):
            if created_clean:
                results[name] = (created_clean, label_clean)
        return results
    for name in unique_names:
        candidates = {name}
        if ":" not in name and "@" not in name:
            candidates.add(f"{name}:latest")
        for tag_list, created_clean, label_clean in parsed_rows:
            if created_clean and any(t in candidates for t in tag_list):
                results[name] = (created_clean, label_clean)
                break
    return results


def _inspect_images_batch_raw(unique_names: list[str]) -> dict[str, str | None] | None:
    meta = _inspect_images_metadata_batch_raw(unique_names)
    if meta is None:
        return None
    return {name: created for name, (created, _) in meta.items()}


def docker_images_metadata_batch(
    image_names: tuple[str, ...] | list[str],
) -> tuple[dict[str, str | None], dict[str, str]]:
    """Query Created timestamps and qwen.watch_sha256 labels in a single inspect call."""
    unique_names = list(
        dict.fromkeys(str(n).strip() for n in image_names if str(n).strip())
    )
    if not unique_names:
        return {}, {}
    custom_created = docker_image_created is not _DEFAULT_DOCKER_IMAGE_CREATED
    custom_label = docker_image_watch_label is not _DEFAULT_DOCKER_IMAGE_WATCH_LABEL
    if not custom_created and not custom_label:
        batch = _inspect_images_metadata_batch_raw(unique_names)
        if batch is not None:
            return (
                {name: created for name, (created, _) in batch.items()},
                {name: label for name, (_, label) in batch.items() if label},
            )
    created_map = {name: docker_image_created(name) for name in unique_names}
    labels_map: dict[str, str] = {}
    if custom_label or not custom_created:
        for name in unique_names:
            lbl = docker_image_watch_label(name) if created_map.get(name) else ""
            if lbl:
                labels_map[name] = lbl
    return created_map, labels_map


def docker_images_created_batch(
    image_names: tuple[str, ...] | list[str],
) -> dict[str, str | None]:
    """Query Created timestamps for multiple Docker images in a single inspect call."""
    created_map, _ = docker_images_metadata_batch(image_names)
    return created_map


def resolve_runtime_images_with_metadata() -> (
    tuple[str, str, dict[str, str | None], dict[str, str]]
):
    """Resolve (client_image, shell_image, created_by_image, labels_by_image) with a single inspect batch."""
    explicit_all = (os.getenv("QWEN_IMAGE") or "").strip()
    if explicit_all:
        created_map, labels_map = docker_images_metadata_batch((explicit_all,))
        return explicit_all, explicit_all, created_map, labels_map

    explicit_client = (os.getenv("QWEN_CLIENT_IMAGE") or "").strip()
    explicit_shell = (os.getenv("QWEN_SHELL_IMAGE") or "").strip()

    probe_names: list[str] = []
    if explicit_client:
        probe_names.append(explicit_client)
    else:
        probe_names.append(CLIENT_IMAGE_NAME)
    if explicit_shell:
        probe_names.append(explicit_shell)
    else:
        probe_names.append(SHELL_IMAGE_NAME)
    if not explicit_client or not explicit_shell:
        probe_names.append(IMAGE_NAME)

    created_map, labels_map = docker_images_metadata_batch(probe_names)
    client_img = explicit_client or (
        CLIENT_IMAGE_NAME if created_map.get(CLIENT_IMAGE_NAME) else IMAGE_NAME
    )
    shell_img = explicit_shell or (
        SHELL_IMAGE_NAME if created_map.get(SHELL_IMAGE_NAME) else IMAGE_NAME
    )
    return client_img, shell_img, created_map, labels_map


def resolve_runtime_images_with_timestamps() -> (
    tuple[str, str, dict[str, str | None]]
):
    """Resolve (client_image, shell_image, created_by_image) with a single inspect batch."""
    client_img, shell_img, created_map, _ = resolve_runtime_images_with_metadata()
    return client_img, shell_img, created_map


def resolve_runtime_images() -> tuple[str, str]:
    """Resolve (client_image, shell_image) with split-image + qwen-caido:1 fallback."""
    client_img, shell_img, _ = resolve_runtime_images_with_timestamps()
    return client_img, shell_img


def validate_xauth_env(
    xauth_raw: str,
    display_raw: str,
    *,
    home_dir: str | None = None,
    x11_dir: Path = Path("/tmp/.X11-unix"),
) -> tuple[str | None, str | None, list[str]]:
    """Validate QWEN_XAUTH and DISPLAY for safe X11 bind mounting.

    Returns (validated_xauth_path, specific_socket_path_or_None, warnings).
    """
    warnings: list[str] = []
    raw_xauth = (xauth_raw or "").strip()
    raw_display = (display_raw or "").strip()
    if not raw_xauth:
        return None, None, warnings

    if not raw_display:
        warnings.append(
            "QWEN_XAUTH задан, но DISPLAY пустой — X11 не будет проброшен в контейнер."
        )
        return None, None, warnings

    xauth_path = Path(raw_xauth)
    if not xauth_path.is_absolute():
        warnings.append(
            f"QWEN_XAUTH ({raw_xauth}) должен быть абсолютным путём — X11 mount пропущен."
        )
        return None, None, warnings

    if xauth_path.is_dir():
        warnings.append(
            f"QWEN_XAUTH ({raw_xauth}) указывает на директорию вместо файла — X11 mount пропущен."
        )
        return None, None, warnings

    if not xauth_path.is_file():
        warnings.append(
            f"Файл QWEN_XAUTH ({raw_xauth}) не найден — X11 mount пропущен."
        )
        return None, None, warnings

    try:
        st = xauth_path.stat()
    except OSError as exc:
        warnings.append(
            f"Не удалось проверить QWEN_XAUTH ({raw_xauth}): {exc} — X11 mount пропущен."
        )
        return None, None, warnings

    readable, world_read = is_container_readable(
        xauth_path, mode=st.st_mode, st_uid=st.st_uid, st_gid=st.st_gid
    )
    if not os.access(xauth_path, os.R_OK) or not readable:
        warnings.append(
            f"Файл QWEN_XAUTH ({raw_xauth}) недоступен для чтения UID 10001 — X11 mount пропущен."
        )
        return None, None, warnings
    if world_read:
        warnings.append(
            f"Внимание: QWEN_XAUTH ({raw_xauth}) доступен всем локальным пользователям (o+r); рекомендуется setfacl -m u:10001:r и chmod o-r."
        )

    home_val = home_dir if home_dir is not None else os.environ.get("HOME", "")
    if home_val:
        try:
            if xauth_path.resolve() == (Path(home_val) / ".Xauthority").resolve():
                warnings.append(
                    "Внимание: QWEN_XAUTH указывает на ~/.Xauthority; рекомендуется отдельный одноразовый файл xauth."
                )
        except OSError:
            pass

    socket_path: str | None = None
    m = _DISPLAY_NUM_RE.match(raw_display)
    if m:
        candidate = x11_dir / f"X{m.group(1)}"
        try:
            cst = candidate.stat()
            if stat.S_ISSOCK(cst.st_mode):
                socket_path = str(candidate)
        except OSError:
            socket_path = None
    else:
        warnings.append(
            f"DISPLAY ({raw_display}) не является локальным X11-дисплеем (:N или unix:N) — сокет X11 не будет проброшен."
        )

    warnings.append(
        "Внимание: проброс хостового X11 (DISPLAY/xauth) позволяет перехват ввода и скриншоты окон хоста; для изоляции используйте Xephyr/Xvfb/Xwayland."
    )

    return str(xauth_path), socket_path, warnings
