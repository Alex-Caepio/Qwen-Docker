"""LLM model discovery and Ollama/cloud health probes with redirect/SSRF guards."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .constants import (
    CURATED_AIMLAPI_MODELS,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_OPENAI_URL,
    MAX_HTTP_RESPONSE_BYTES,
    MODEL,
    is_loopback_host,
    openai_models_url,
    redact_secret,
    redact_url_credentials,
    resolve_base_url,
    resolve_model,
    validate_base_url,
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

    if provider == "aimlapi":
        curated_first = [m for m in CURATED_AIMLAPI_MODELS if m in seen_ids]
        curated_set = set(curated_first)
        ordered = curated_first + [m for m in deduped if m not in curated_set]
    else:
        ordered = deduped
    return 200, {
        "ok": True,
        "provider": provider,
        "models": ordered,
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


# Backwards-compatible re-exports moved to qwen_ui_server.docker_probe.
from .docker_probe import (  # noqa: E402, F401
    _iter_watch_paths,
    build_caido_status,
    check_caido_token_exists,
    probe_caido,
    probe_caido_http,
    probe_docker,
)
