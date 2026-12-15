"""Docker daemon and container image health probes."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from .constants import (
    CLIENT_WATCH_FILES,
    SHELL_WATCH_FILES,
    WATCH_FILES,
    compute_watch_sha256,
    discover_watch_files_for_target,
    normalize_watch_sha256,
    parse_iso_ts,
)
from . import host_probe as _host_probe
from .host_probe import (
    _DEFAULT_DOCKER_IMAGE_CREATED,
    _DEFAULT_DOCKER_IMAGE_WATCH_LABEL,
    build_host_cap_fields,
    detect_apparmor_loaded,
    detect_host_capabilities,
    detect_runtime_env_hint,
    docker_image_created,
    docker_image_watch_label,
    resolve_apparmor_status,
    resolve_runtime_images,
    resolve_runtime_images_with_metadata,
)

_DEFAULT_RESOLVE_RUNTIME_IMAGES = resolve_runtime_images


def _iter_watch_entries(
    base_dir: Path,
    watch_files: tuple[str, ...],
    *,
    include_qwen_client: bool,
) -> list[tuple[str, Path]]:
    seen: set[str] = set()
    items: list[tuple[str, Path]] = []
    for rel in watch_files:
        p = base_dir / rel
        if p.is_file():
            seen.add(rel)
            items.append((rel, p))
    if include_qwen_client:
        qwen_client_dir = base_dir / "qwen_client"
        if qwen_client_dir.is_dir():
            for p in sorted(qwen_client_dir.rglob("*")):
                if (
                    "__pycache__" in p.parts
                    or p.suffix in (".pyc", ".pyo")
                    or not p.is_file()
                ):
                    continue
                rel = p.relative_to(base_dir).as_posix()
                if rel not in seen:
                    seen.add(rel)
                    items.append((rel, p))
    return items


def _iter_client_watch_paths(base_dir: Path) -> list[tuple[str, Path]]:
    return _iter_watch_entries(base_dir, CLIENT_WATCH_FILES, include_qwen_client=True)


def _iter_shell_watch_paths(base_dir: Path) -> list[tuple[str, Path]]:
    return _iter_watch_entries(base_dir, SHELL_WATCH_FILES, include_qwen_client=False)


def _iter_watch_paths(base_dir: Path) -> list[tuple[str, Path]]:
    return _iter_watch_entries(base_dir, WATCH_FILES, include_qwen_client=True)


def probe_docker(
    base_dir: Path,
    *,
    building: bool,
    cached_apparmor_ok: bool,
) -> tuple[dict, dict[str, bool], bool]:
    """Probe Docker daemon, split/fallback images, staleness, and AppArmor status."""
    use_batched_inspect = (
        docker_image_created is _DEFAULT_DOCKER_IMAGE_CREATED
        and _host_probe.docker_image_created is _DEFAULT_DOCKER_IMAGE_CREATED
        and docker_image_watch_label is _DEFAULT_DOCKER_IMAGE_WATCH_LABEL
        and _host_probe.docker_image_watch_label is _DEFAULT_DOCKER_IMAGE_WATCH_LABEL
        and resolve_runtime_images is _DEFAULT_RESOLVE_RUNTIME_IMAGES
    )
    batched_created_map: dict[str, str | None] | None = None
    batched_labels_map: dict[str, str] = {}
    if use_batched_inspect:
        client_img, shell_img, batched_created_map, batched_labels_map = (
            resolve_runtime_images_with_metadata()
        )
    else:
        client_img, shell_img = resolve_runtime_images()
    display_image = (
        f"{client_img} + {shell_img}" if client_img != shell_img else client_img
    )

    try:
        info_res = subprocess.run(
            ["docker", "info", "--format", "{{json .SecurityOptions}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except Exception as exc:
        host_caps = detect_host_capabilities()
        apparmor_loaded = (
            detect_apparmor_loaded() if host_caps["apparmor_enabled"] else False
        )
        return (
            {
                "ok": False,
                "image": display_image,
                "client_image": client_img,
                "shell_image": shell_img,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Docker недоступен: {exc}",
                **build_host_cap_fields(host_caps, apparmor_loaded),
            },
            host_caps,
            cached_apparmor_ok,
        )

    if info_res.returncode != 0:
        host_caps = detect_host_capabilities()
        apparmor_loaded = (
            detect_apparmor_loaded() if host_caps["apparmor_enabled"] else False
        )
        err = (info_res.stderr or info_res.stdout or "docker info error").strip().splitlines()
        return (
            {
                "ok": False,
                "image": display_image,
                "client_image": client_img,
                "shell_image": shell_img,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Нет доступа к Docker: {err[0] if err else info_res.returncode}",
                **build_host_cap_fields(host_caps, apparmor_loaded),
            },
            host_caps,
            cached_apparmor_ok,
        )

    sec_opts: list[str] | None = None
    try:
        parsed = json.loads((info_res.stdout or "").strip() or "null")
        if isinstance(parsed, list):
            sec_opts = [str(x) for x in parsed]
    except ValueError:
        sec_opts = None
    host_caps = detect_host_capabilities(sec_opts)

    runtime_env = detect_runtime_env_hint(sec_opts)

    created_ts_by_img: dict[str, int] = {}
    missing_images: list[str] = []
    for img in dict.fromkeys((client_img, shell_img)):
        created_raw = (
            batched_created_map.get(img)
            if batched_created_map is not None
            else docker_image_created(img)
        )
        if not created_raw:
            missing_images.append(img)
        else:
            try:
                created_ts_by_img[img] = parse_iso_ts(created_raw)
            except ValueError:
                pass

    if missing_images:
        apparmor_loaded = (
            detect_apparmor_loaded() if host_caps["apparmor_enabled"] else False
        )
        return (
            {
                "ok": False,
                "image": display_image,
                "client_image": client_img,
                "shell_image": shell_img,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Образ {', '.join(missing_images)} не найден",
                **build_host_cap_fields(host_caps, apparmor_loaded),
            },
            host_caps,
            cached_apparmor_ok,
        )

    image_stale = False
    newer_files: list[str] = []
    seen_newer: set[str] = set()
    hash_stale_images: list[str] = []
    custom_label_hook = (
        docker_image_watch_label is not _DEFAULT_DOCKER_IMAGE_WATCH_LABEL
        or _host_probe.docker_image_watch_label is not _DEFAULT_DOCKER_IMAGE_WATCH_LABEL
    )

    def _collect_newer(watch_items: list[tuple[str, Path]], img_ts: int) -> None:
        nonlocal image_stale
        for rel, fpath in watch_items:
            try:
                if int(fpath.stat().st_mtime) > img_ts:
                    image_stale = True
                    if rel not in seen_newer:
                        seen_newer.add(rel)
                        newer_files.append(rel)
            except OSError:
                pass

    def _assess_image_freshness(
        img_name: str, target_kind: str | None, legacy_watch_items: list[tuple[str, Path]]
    ) -> None:
        nonlocal image_stale
        if img_name not in created_ts_by_img:
            return
        img_label = ""
        if batched_created_map is not None:
            img_label = normalize_watch_sha256(batched_labels_map.get(img_name, ""))
        elif docker_image_watch_label is not _DEFAULT_DOCKER_IMAGE_WATCH_LABEL:
            img_label = normalize_watch_sha256(docker_image_watch_label(img_name))
        elif _host_probe.docker_image_watch_label is not _DEFAULT_DOCKER_IMAGE_WATCH_LABEL:
            img_label = normalize_watch_sha256(_host_probe.docker_image_watch_label(img_name))
        elif (
            docker_image_created is _DEFAULT_DOCKER_IMAGE_CREATED
            and _host_probe.docker_image_created is _DEFAULT_DOCKER_IMAGE_CREATED
            and not custom_label_hook
        ):
            img_label = normalize_watch_sha256(docker_image_watch_label(img_name))

        watch_files = discover_watch_files_for_target(base_dir, target_kind)
        expected_sha = compute_watch_sha256(base_dir, watch_files)
        if expected_sha and img_label:
            if img_label == expected_sha:
                return
            image_stale = True
            hash_stale_images.append(img_name)
            return

        _collect_newer(legacy_watch_items, created_ts_by_img[img_name])

    if client_img == shell_img:
        _assess_image_freshness(client_img, None, _iter_watch_paths(base_dir))
    else:
        _assess_image_freshness(shell_img, "shell", _iter_shell_watch_paths(base_dir))
        _assess_image_freshness(client_img, "client", _iter_client_watch_paths(base_dir))

    apparmor_loaded, new_cached_aa = resolve_apparmor_status(
        client_img,
        host_caps,
        cached_apparmor_ok=cached_apparmor_ok,
    )

    if not image_stale:
        base_detail = "Образ актуален"
    else:
        detail_parts: list[str] = []
        if hash_stale_images:
            detail_parts.append(
                f"изменился SHA-256 исходных файлов для {', '.join(hash_stale_images)}"
            )
        if newer_files:
            detail_parts.append(f"изменены: {', '.join(newer_files)}")
        base_detail = (
            f"Образ устарел ({'; '.join(detail_parts)})"
            if detail_parts
            else "Образ устарел"
        )
    notes: list[str] = []
    if host_caps["unprivileged_userns_disabled"]:
        notes.append(
            "kernel.unprivileged_userns_clone=0 — Chromium sandbox заблокирован"
        )
    elif not host_caps["apparmor_enabled"]:
        if (base_dir / "browser-seccomp.json").is_file():
            if runtime_env == "wsl2":
                notes.append("WSL2 без AppArmor — используется browser-seccomp")
            elif runtime_env == "docker-desktop":
                notes.append(
                    "Docker Desktop без AppArmor — используется browser-seccomp"
                )
            else:
                notes.append(
                    "AppArmor на Linux-хосте не активен — используется browser-seccomp"
                )
        elif runtime_env == "wsl2":
            notes.append("WSL2: AppArmor недоступен")
        elif runtime_env == "docker-desktop":
            notes.append("Docker Desktop: AppArmor недоступен")
    elif not apparmor_loaded:
        if host_caps["apparmor_restrict_userns"]:
            notes.append(
                "ядро ограничивает userns — для Chromium выполните: sudo apparmor_parser -r -W qwen-browser.apparmor"
            )
        elif (base_dir / "browser-seccomp.json").is_file():
            notes.append(
                "AppArmor qwen-browser не загружен — в auto используется browser-seccomp без sudo"
            )
        elif (base_dir / "qwen-browser.apparmor").is_file():
            notes.append(
                "профиль AppArmor qwen-browser не загружен (sudo apparmor_parser -r -W qwen-browser.apparmor)"
            )
    detail = f"{base_detail} ({'; '.join(notes)})" if notes else base_detail

    return (
        {
            "ok": True,
            "image": display_image,
            "client_image": client_img,
            "shell_image": shell_img,
            "image_exists": True,
            "image_stale": image_stale,
            "building": building,
            "detail": detail,
            **build_host_cap_fields(host_caps, apparmor_loaded),
        },
        host_caps,
        new_cached_aa,
    )
