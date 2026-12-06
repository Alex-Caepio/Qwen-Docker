"""Docker daemon/image health probes and Caido proxy/token probes."""

from __future__ import annotations

import json
from pathlib import Path
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from .constants import (
    WATCH_FILES,
    normalize_caido_url,
    parse_iso_ts,
    redact_secret,
    redact_url_credentials,
    validate_base_url,
)
from .host_probe import (
    build_host_cap_fields,
    check_caido_cert_readable,
    detect_apparmor_loaded,
    detect_host_capabilities,
    docker_image_created,
    resolve_apparmor_status,
    resolve_runtime_images,
)
from .http_client import build_safe_opener

_UNSET_TOKEN_STATE = object()


def check_caido_token_exists(
    docker_info: dict | None = None,
    *,
    image_name: str | None = None,
) -> bool | None:
    """Return True/False if token.json exists in qwen-state, or None if Docker unavailable."""
    if docker_info is not None and (
        not docker_info.get("ok") or not docker_info.get("image_exists")
    ):
        return None
    target_img = image_name or resolve_runtime_images()[0]
    try:
        vol = subprocess.run(
            ["docker", "volume", "inspect", "qwen-state"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if vol.returncode != 0:
            err_txt = (vol.stderr or "").lower()
            if "no such volume" in err_txt:
                return False
            return None
        test_res = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--entrypoint",
                "test",
                "-v",
                "qwen-state:/state:ro",
                target_img,
                "-f",
                "/state/auth/.caido-mcp/token.json",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if test_res.returncode == 0:
            return True
        if (
            test_res.returncode == 1
            and "docker:" not in (test_res.stderr or "").lower()
        ):
            return False
        return None
    except (OSError, subprocess.SubprocessError):
        return None


def probe_caido_http(caido_cert_path: Path) -> dict:
    """Check Caido HTTP/HTTPS reachability and CA cert readability without touching Docker."""
    caido_url = normalize_caido_url()
    cert_exists, cert_warn = check_caido_cert_readable(caido_cert_path)
    safe_caido_url = redact_url_credentials(caido_url)
    if not validate_base_url(caido_url):
        return {
            "valid": False,
            "ok": False,
            "url": safe_caido_url,
            "cert_exists": cert_exists,
            "cert_warn": cert_warn,
            "detail": f"Некорректный CAIDO_URL (ожидается http:// или https://){cert_warn}",
        }

    reachable = False
    reach_err = ""
    try:
        extra_handlers: list[urllib.request.BaseHandler] = []
        if caido_url.lower().startswith("https://"):
            if cert_exists:
                ssl_ctx = ssl.create_default_context(cafile=str(caido_cert_path))
            else:
                ssl_ctx = ssl.create_default_context()
            extra_handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = build_safe_opener(*extra_handlers)
        req = urllib.request.Request(f"{caido_url}/", method="GET")
        with opener.open(req, timeout=2.0) as resp:
            _ = resp.read(256)
            reachable = True
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        reachable = True
    except Exception as exc:
        parsed_caido = urllib.parse.urlsplit(caido_url)
        extra_secrets = (parsed_caido.password,) if parsed_caido.password else ()
        reach_err = redact_secret(
            redact_url_credentials(str(exc)),
            extra_secrets=extra_secrets,
        )

    return {
        "valid": True,
        "reachable": reachable,
        "reach_err": reach_err,
        "url": safe_caido_url,
        "cert_exists": cert_exists,
        "cert_warn": cert_warn,
    }


def build_caido_status(http_info: dict, token_state: bool | None) -> dict:
    """Combine Caido HTTP probe result and MCP token state into a health status dict."""
    if not http_info.get("valid"):
        return {
            "ok": False,
            "url": str(http_info.get("url") or ""),
            "token_exists": False,
            "cert_exists": bool(http_info.get("cert_exists")),
            "detail": str(http_info.get("detail") or "Некорректный CAIDO_URL"),
        }

    reachable = bool(http_info.get("reachable"))
    reach_err = str(http_info.get("reach_err") or "")
    safe_caido_url = str(http_info.get("url") or "")
    cert_warn = str(http_info.get("cert_warn") or "")
    cert_exists = bool(http_info.get("cert_exists"))
    token_exists = bool(token_state)

    if reachable and token_exists:
        ok = True
        detail = f"Caido доступен, токен MCP найден{cert_warn}"
    elif reachable and token_state is False:
        ok = True
        detail = f"Caido доступен, токен MCP отсутствует{cert_warn}"
    elif reachable and token_state is None:
        ok = True
        detail = f"Caido доступен, статус токена не проверен (нет доступа к Docker){cert_warn}"
    else:
        ok = False
        detail = f"Caido недоступен ({reach_err or safe_caido_url}){cert_warn}"

    return {
        "ok": ok,
        "url": safe_caido_url,
        "token_exists": token_exists,
        "cert_exists": cert_exists,
        "detail": detail,
    }


def probe_caido(
    caido_cert_path: Path,
    docker_info: dict,
    *,
    client_image: str | None = None,
    token_state: object = _UNSET_TOKEN_STATE,
) -> dict:
    """Check Caido proxy reachability, CA certificate readability, and MCP token."""
    http_info = probe_caido_http(caido_cert_path)
    if not http_info.get("valid"):
        return build_caido_status(http_info, False)
    resolved_token_state: bool | None
    if token_state is _UNSET_TOKEN_STATE:
        resolved_token_state = check_caido_token_exists(
            docker_info, image_name=client_image
        )
    else:
        resolved_token_state = token_state  # type: ignore[assignment]
    return build_caido_status(http_info, resolved_token_state)


def _iter_watch_paths(base_dir: Path) -> list[tuple[str, Path]]:
    seen: set[str] = set()
    items: list[tuple[str, Path]] = []
    for rel in WATCH_FILES:
        p = base_dir / rel
        if p.is_file():
            seen.add(rel)
            items.append((rel, p))
    qwen_client_dir = base_dir / "qwen_client"
    if qwen_client_dir.is_dir():
        for p in sorted(qwen_client_dir.rglob("*")):
            if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo") or not p.is_file():
                continue
            rel = p.relative_to(base_dir).as_posix()
            if rel not in seen:
                seen.add(rel)
                items.append((rel, p))
    return items


def probe_docker(
    base_dir: Path,
    *,
    building: bool,
    cached_apparmor_ok: bool,
) -> tuple[dict, dict[str, bool], bool]:
    """Probe Docker daemon, split/fallback images, staleness, and AppArmor status."""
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

    created_timestamps: list[int] = []
    missing_images: list[str] = []
    for img in dict.fromkeys((client_img, shell_img)):
        created_raw = docker_image_created(img)
        if not created_raw:
            missing_images.append(img)
        else:
            try:
                created_timestamps.append(parse_iso_ts(created_raw))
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
    if created_timestamps:
        img_ts = min(created_timestamps)
        for rel, fpath in _iter_watch_paths(base_dir):
            try:
                if int(fpath.stat().st_mtime) > img_ts:
                    image_stale = True
                    newer_files.append(rel)
            except OSError:
                pass

    apparmor_loaded, new_cached_aa = resolve_apparmor_status(
        client_img,
        host_caps,
        cached_apparmor_ok=cached_apparmor_ok,
    )

    base_detail = (
        f"Образ устарел (изменены: {', '.join(newer_files)})"
        if image_stale
        else "Образ актуален"
    )
    notes: list[str] = []
    if host_caps["unprivileged_userns_disabled"]:
        notes.append(
            "kernel.unprivileged_userns_clone=0 — Chromium sandbox заблокирован"
        )
    elif not host_caps["apparmor_enabled"]:
        if (base_dir / "browser-seccomp.json").is_file():
            notes.append(
                "AppArmor на хосте не активен — используется browser-seccomp"
            )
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
    if host_caps["rootless"]:
        notes.append("Rootless Docker: проверьте доступность OLLAMA_URL/CAIDO_URL")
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
