"""LLM model discovery, Ollama/cloud/Docker/Caido health probes with redirect/SSRF guards."""

from __future__ import annotations

import json
import os
from pathlib import Path
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from .constants import (
    BASE_DIR,
    CLIENT_IMAGE_NAME,
    CURATED_AIMLAPI_MODELS,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_OPENAI_URL,
    IMAGE_NAME,
    MAX_HTTP_RESPONSE_BYTES,
    MODEL,
    SHELL_IMAGE_NAME,
    VALID_PROVIDERS,
    WATCH_FILES,
    is_loopback_host,
    normalize_caido_url,
    openai_models_url,
    parse_iso_ts,
    redact_secret,
    redact_url_credentials,
    resolve_base_url,
    resolve_model,
    validate_base_url,
)
from .host_probe import (
    check_caido_cert_readable,
    detect_host_capabilities,
    docker_image_created,
    probe_apparmor_via_docker,
    read_apparmor_profile_names,
    resolve_runtime_images,
)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 30x redirects so Authorization headers never cross origins."""

    def _block(self, req, fp, code, headers):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked",
            headers,
            None,
        )

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._block(req, fp, code, headers)

    def http_error_301(self, req, fp, code, msg, headers):
        self._block(req, fp, code, headers)

    def http_error_302(self, req, fp, code, msg, headers):
        self._block(req, fp, code, headers)

    def http_error_303(self, req, fp, code, msg, headers):
        self._block(req, fp, code, headers)

    def http_error_307(self, req, fp, code, msg, headers):
        self._block(req, fp, code, headers)

    def http_error_308(self, req, fp, code, msg, headers):
        self._block(req, fp, code, headers)


def build_safe_opener(
    *extra_handlers: urllib.request.BaseHandler,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener with proxy disabled and HTTP redirects blocked."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(),
        *extra_handlers,
    )


def should_send_api_key(url: str) -> bool:
    """Allow sending stored API keys only over HTTPS or loopback HTTP."""
    if not validate_base_url(url):
        return False
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return True
    if scheme == "http" and is_loopback_host(parsed.hostname):
        return True
    return False


def http_get_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
) -> object:
    """Perform a size-capped HTTP GET returning parsed JSON, rejecting redirects/non-HTTP."""
    if not validate_base_url(url):
        raise ValueError("Некорректный HTTP/HTTPS URL")
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Ответ сервера превышает лимит {max_bytes} байт")
    return json.loads(raw.decode("utf-8", errors="replace"))


def fallback_models_for(provider: str, resolved_url: str) -> list[str]:
    """Return curated/default fallback models for provider and URL."""
    if provider == "ollama":
        return [MODEL]
    if provider == "aimlapi" or "aimlapi.com" in resolved_url.lower():
        return list(CURATED_AIMLAPI_MODELS)
    return []


def fetch_llm_models(
    opener: urllib.request.OpenerDirector,
    *,
    provider: str,
    resolved_url: str,
    api_key: str,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[int, dict]:
    """Fetch available models for provider from resolved_url (HTTP 200 on upstream errors)."""
    fallback = fallback_models_for(provider, resolved_url)

    if not validate_base_url(resolved_url):
        return 400, {
            "ok": False,
            "provider": provider,
            "error": "Некорректный Base URL (ожидается http:// или https:// без учётных данных)",
            "models": fallback,
        }

    if provider == "ollama":
        try:
            data = http_get_json(
                opener,
                f"{resolved_url}/api/tags",
                headers={
                    "Accept": "application/json",
                    "User-Agent": "Qwen-Docker/1.0",
                },
                timeout=5.0,
            )
            models: list[str] = []
            seen: set[str] = set()
            items = data.get("models") if isinstance(data, dict) else []
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("name") or item.get("model") or "").strip()
                if mid and mid not in seen:
                    seen.add(mid)
                    models.append(mid)
            return 200, {"ok": True, "provider": provider, "models": models}
        except Exception as exc:
            safe_err = redact_secret(str(exc), api_key, extra_secrets=extra_secrets)
            return 200, {
                "ok": False,
                "provider": provider,
                "error": f"Не удалось получить модели Ollama: {safe_err}",
                "models": fallback,
            }

    default_base = (
        DEFAULT_AIMLAPI_URL if provider == "aimlapi" else DEFAULT_OPENAI_URL
    )
    models_url = openai_models_url(resolved_url, default_base=default_base)
    headers = {
        "Accept": "application/json",
        "User-Agent": "Qwen-Docker/1.0",
    }
    if api_key:
        if not should_send_api_key(models_url):
            return 400, {
                "ok": False,
                "provider": provider,
                "error": "Передача API-ключа по открытому HTTP на удалённый хост запрещена (используйте HTTPS или localhost)",
                "models": fallback,
            }
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        raw_data = http_get_json(opener, models_url, headers=headers, timeout=5.0)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        err_msg = f"HTTP {exc.code}"
        if exc.code in (401, 403):
            err_msg = f"Ошибка авторизации HTTP {exc.code}"
        elif 300 <= exc.code < 400:
            err_msg = f"HTTP-редирект ({exc.code}) заблокирован"
        return 200, {
            "ok": False,
            "provider": provider,
            "error": f"Не удалось получить список моделей: {err_msg}",
            "models": fallback,
        }
    except Exception as exc:
        safe_err = redact_secret(str(exc), api_key, extra_secrets=extra_secrets)
        return 200, {
            "ok": False,
            "provider": provider,
            "error": f"Не удалось получить список моделей: {safe_err}",
            "models": fallback,
        }

    if isinstance(raw_data, list):
        items = raw_data
    elif isinstance(raw_data, dict):
        items = raw_data.get("data")
        if not isinstance(items, list):
            items = raw_data.get("models")
        if not isinstance(items, list):
            items = []
    else:
        items = []

    chat_ids: list[str] = []
    all_ids: list[str] = []
    for item in items:
        if isinstance(item, str):
            mid = item.strip()
            if mid:
                all_ids.append(mid)
            continue
        if not isinstance(item, dict):
            continue
        mid = str(item.get("id") or item.get("name") or "").strip()
        if not mid:
            continue
        all_ids.append(mid)
        if item.get("type") == "openai/chat-completions":
            chat_ids.append(mid)

    source_ids = chat_ids if chat_ids else all_ids
    deduped: list[str] = []
    seen_ids: set[str] = set()
    for mid in source_ids:
        if mid not in seen_ids:
            seen_ids.add(mid)
            deduped.append(mid)

    curated_first = [m for m in CURATED_AIMLAPI_MODELS if m in seen_ids]
    curated_set = set(curated_first)
    rest = [m for m in deduped if m not in curated_set]
    return 200, {
        "ok": True,
        "provider": provider,
        "models": curated_first + rest,
    }


def probe_ollama(
    opener: urllib.request.OpenerDirector,
    *,
    cur_flags: dict,
    url: str | None = None,
    model: str | None = None,
) -> dict:
    """Check Ollama server reachability, installed model, and loaded status."""
    if url is not None:
        ollama_url = url.strip().rstrip("/")
    elif cur_flags.get("provider") == "ollama" and cur_flags.get("base_url"):
        ollama_url = resolve_base_url("ollama", str(cur_flags["base_url"]))
    else:
        ollama_url = resolve_base_url("ollama", "")

    if model is not None:
        target_model = model.strip() or MODEL
    elif cur_flags.get("provider") == "ollama" and cur_flags.get("model"):
        target_model = resolve_model("ollama", str(cur_flags["model"]))
    else:
        target_model = resolve_model("ollama", "")

    safe_url = redact_url_credentials(ollama_url)
    if not validate_base_url(ollama_url):
        return {
            "ok": False,
            "url": safe_url,
            "model": target_model,
            "model_installed": False,
            "model_loaded": False,
            "detail": "Некорректный URL Ollama",
        }

    target_candidates = {target_model}
    if ":" not in target_model:
        target_candidates.add(f"{target_model}:latest")

    model_installed = False
    model_loaded = False
    try:
        tags_data = http_get_json(opener, f"{ollama_url}/api/tags", timeout=2.5)
        items = tags_data.get("models") if isinstance(tags_data, dict) else []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if (
                item.get("name") in target_candidates
                or item.get("model") in target_candidates
            ):
                model_installed = True
                break
    except Exception as exc:
        return {
            "ok": False,
            "url": safe_url,
            "model": target_model,
            "model_installed": False,
            "model_loaded": False,
            "detail": f"Недоступен ({redact_secret(str(exc))})",
        }

    try:
        ps_data = http_get_json(opener, f"{ollama_url}/api/ps", timeout=2.5)
        items = ps_data.get("models") if isinstance(ps_data, dict) else []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if (
                item.get("name") in target_candidates
                or item.get("model") in target_candidates
            ):
                model_loaded = True
                break
    except Exception:
        model_loaded = False

    if model_installed:
        detail = (
            "Доступен, модель загружена в память"
            if model_loaded
            else "Доступен, модель установлена (ожидает загрузки)"
        )
    else:
        detail = f"Доступен, но модель {target_model} не установлена"

    return {
        "ok": True,
        "url": safe_url,
        "model": target_model,
        "model_installed": model_installed,
        "model_loaded": model_loaded,
        "detail": detail,
    }


def probe_llm(
    opener: urllib.request.OpenerDirector,
    *,
    provider: str,
    active_url: str,
    active_model: str,
    api_key: str,
    key_source: str,
    cur_flags: dict,
    ollama_info: dict | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> dict:
    """Check health/auth status for the configured LLM provider."""
    if provider == "ollama":
        info = (
            ollama_info
            if ollama_info is not None
            else probe_ollama(
                opener, cur_flags=cur_flags, url=active_url, model=active_model
            )
        )
        return {
            "ok": bool(info.get("ok")),
            "provider": "ollama",
            "url": str(info.get("url") or redact_url_credentials(active_url)),
            "model": str(info.get("model") or active_model),
            "api_key_set": bool(api_key),
            "key_source": key_source,
            "detail": str(info.get("detail") or ""),
        }

    safe_active_url = redact_url_credentials(active_url)

    def _cloud_result(*, ok: bool, detail: str) -> dict:
        return {
            "ok": ok,
            "provider": provider,
            "url": safe_active_url,
            "model": active_model,
            "api_key_set": bool(api_key),
            "key_source": key_source,
            "detail": redact_secret(detail, api_key, extra_secrets=extra_secrets),
        }

    if not validate_base_url(active_url):
        return _cloud_result(
            ok=False, detail="Некорректный Base URL провайдера"
        )

    default_base = (
        DEFAULT_AIMLAPI_URL if provider == "aimlapi" else DEFAULT_OPENAI_URL
    )
    models_url = openai_models_url(active_url, default_base=default_base)
    headers = {
        "Accept": "application/json",
        "User-Agent": "Qwen-Docker/1.0",
    }
    if api_key:
        if not should_send_api_key(models_url):
            return _cloud_result(
                ok=False,
                detail="Передача API-ключа по открытому HTTP на удалённый хост запрещена (используйте HTTPS)",
            )
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        req = urllib.request.Request(models_url, headers=headers, method="GET")
        with opener.open(req, timeout=5.0) as resp:
            _ = resp.read(2048)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        if exc.code in (401, 403):
            if api_key:
                detail = f"API-ключ отклонён (HTTP {exc.code})"
            elif provider == "aimlapi":
                detail = f"Не задан API-ключ AIMLAPI_API_KEY (HTTP {exc.code})"
            else:
                detail = f"Не задан или отклонён API-ключ OPENAI_API_KEY (HTTP {exc.code})"
            return _cloud_result(ok=False, detail=detail)
        if exc.code == 429:
            if provider == "aimlapi" and not api_key:
                return _cloud_result(
                    ok=False,
                    detail="API доступен (HTTP 429), но не задан API-ключ AIMLAPI_API_KEY",
                )
            return _cloud_result(
                ok=True,
                detail="API доступен, превышен лимит запросов (HTTP 429)",
            )
        if 300 <= exc.code < 400:
            return _cloud_result(
                ok=False,
                detail=f"HTTP-редирект ({exc.code}) заблокирован при проверке {models_url}",
            )
        if 500 <= exc.code < 600:
            detail = f"Ошибка сервера HTTP {exc.code} при проверке {models_url}"
        else:
            detail = f"HTTP {exc.code} при проверке {models_url}"
        return _cloud_result(ok=False, detail=detail)
    except Exception as exc:
        safe_err = redact_secret(str(exc), api_key, extra_secrets=extra_secrets)
        if provider == "aimlapi" and not api_key:
            detail = f"Не задан API-ключ AIMLAPI_API_KEY; API недоступен ({safe_err})"
        else:
            detail = f"Недоступен ({safe_err})"
        return _cloud_result(ok=False, detail=detail)

    if provider == "aimlapi" and not api_key:
        return _cloud_result(
            ok=False, detail="API доступен, но не задан API-ключ AIMLAPI_API_KEY"
        )

    if api_key:
        src_label = "в памяти сессии" if key_source == "session" else "из env"
        detail = f"Доступен (ключ {src_label})"
    else:
        detail = "Доступен (без API-ключа)"

    return _cloud_result(ok=True, detail=detail)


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
        return test_res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None


def probe_caido(
    caido_cert_path: Path,
    docker_info: dict,
    *,
    client_image: str | None = None,
) -> dict:
    """Check Caido proxy reachability, CA certificate readability, and MCP token."""
    caido_url = normalize_caido_url()
    cert_exists, cert_warn = check_caido_cert_readable(caido_cert_path)

    if not validate_base_url(caido_url):
        return {
            "ok": False,
            "url": redact_url_credentials(caido_url),
            "token_exists": False,
            "cert_exists": cert_exists,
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
        reach_err = str(exc)

    token_state = check_caido_token_exists(docker_info, image_name=client_image)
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
        detail = f"Caido недоступен ({reach_err or caido_url}){cert_warn}"

    return {
        "ok": ok,
        "url": redact_url_credentials(caido_url),
        "token_exists": token_exists,
        "cert_exists": cert_exists,
        "detail": detail,
    }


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
        for p in sorted(qwen_client_dir.glob("*.py")):
            rel = f"qwen_client/{p.name}"
            if rel not in seen and p.is_file():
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
    profile_names = read_apparmor_profile_names()
    apparmor_loaded = bool(profile_names and "qwen-browser" in profile_names)
    host_caps = detect_host_capabilities()

    client_img, shell_img = resolve_runtime_images()
    display_image = (
        f"{client_img} + {shell_img}" if client_img != shell_img else client_img
    )

    def _cap_fields() -> dict:
        return {
            "apparmor_loaded": apparmor_loaded,
            "apparmor_enabled": host_caps["apparmor_enabled"],
            "apparmor_restrict_userns": host_caps["apparmor_restrict_userns"],
            "unprivileged_userns_disabled": host_caps[
                "unprivileged_userns_disabled"
            ],
            "selinux": host_caps["selinux_enforcing"],
            "rootless": host_caps["rootless"],
        }

    try:
        info_res = subprocess.run(
            ["docker", "info", "--format", "{{json .SecurityOptions}}"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except Exception as exc:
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
                **_cap_fields(),
            },
            host_caps,
            cached_apparmor_ok,
        )

    if info_res.returncode != 0:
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
                **_cap_fields(),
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
                **_cap_fields(),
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

    new_cached_aa = cached_apparmor_ok
    if (
        host_caps["apparmor_enabled"]
        and not apparmor_loaded
        and profile_names is None
    ):
        if new_cached_aa:
            apparmor_loaded = True
        elif probe_apparmor_via_docker(client_img):
            apparmor_loaded = True
            new_cached_aa = True
    elif not host_caps["apparmor_enabled"]:
        apparmor_loaded = False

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
            **_cap_fields(),
        },
        host_caps,
        new_cached_aa,
    )
