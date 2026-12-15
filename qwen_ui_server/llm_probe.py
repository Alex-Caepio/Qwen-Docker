"""LLM model discovery and cloud health probes with redirect/SSRF guards."""

from __future__ import annotations

import errno
import json
import urllib.error
import urllib.parse
import urllib.request

from .constants import (
    CURATED_AIMLAPI_MODELS,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_OPENAI_URL,
    MAX_HTTP_RESPONSE_BYTES,
    VALID_PROVIDERS,
    openai_models_url,
    provider_env_key_name,
    redact_secret,
    redact_url_credentials,
    validate_base_url,
)
from .http_client import (  # noqa: F401
    NoRedirectHandler,
    build_safe_opener,
    is_loopback_host,
    should_send_api_key,
    strip_host_brackets_and_zone,
)

DEFAULT_LLM_PROBE_TIMEOUT = 10.0
ACTIVE_SESSION_PHASES = frozenset({"thinking", "streaming", "running_tool"})


def allows_empty_api_key_for_url(
    url: str, *, local_llm_uds: bool = False
) -> bool:
    """Return True when empty API keys are permitted (loopback host or local UDS tunnel)."""
    if local_llm_uds:
        return True
    cleaned = str(url or "").strip()
    if not cleaned:
        return False
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return False
    host = strip_host_brackets_and_zone((parsed.hostname or "").strip().lower().rstrip("."))
    if not host:
        return False
    return is_loopback_host(host) or host.endswith(".localhost")


def _is_timeout_error(exc: BaseException) -> bool:
    """Return True when exc represents a socket/urllib/OS timeout."""
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, TimeoutError):
            return True
        if isinstance(reason, OSError) and getattr(reason, "errno", None) == errno.ETIMEDOUT:
            return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.ETIMEDOUT:
        return True
    return False


def http_get_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_LLM_PROBE_TIMEOUT,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
) -> object:
    """Perform a size-capped HTTP GET returning parsed JSON, rejecting redirects/non-HTTP."""
    if not validate_base_url(url):
        raise ValueError("Некорректный HTTP/HTTPS URL")
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        raise
    if len(raw) > max_bytes:
        raise ValueError(f"Ответ сервера превышает лимит {max_bytes} байт")
    return json.loads(raw.decode("utf-8", errors="replace"))


def fallback_models_for(provider: str, resolved_url: str) -> list[str]:
    """Return curated/default fallback models for provider and URL."""
    if provider == "aimlapi" or "aimlapi.com" in resolved_url.lower():
        return list(CURATED_AIMLAPI_MODELS)
    return []


def fetch_llm_models(
    opener: urllib.request.OpenerDirector,
    *,
    provider: str,
    resolved_url: str,
    api_key: str,
    local_llm_uds: bool = False,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[int, dict]:
    """Fetch available models for provider from resolved_url (HTTP 200 on upstream errors)."""
    if provider not in VALID_PROVIDERS:
        return 400, {
            "ok": False,
            "provider": provider,
            "error": f"Неизвестный провайдер: {provider}",
            "models": [],
        }

    fallback = fallback_models_for(provider, resolved_url)

    if not validate_base_url(resolved_url):
        return 400, {
            "ok": False,
            "provider": provider,
            "error": "Некорректный Base URL (ожидается http:// или https:// без учётных данных)",
            "models": fallback,
        }

    cleaned_key = str(api_key or "").strip()
    loopback_no_key = not cleaned_key and allows_empty_api_key_for_url(
        resolved_url, local_llm_uds=local_llm_uds
    )
    if not cleaned_key and not loopback_no_key:
        return 200, {
            "ok": False,
            "provider": provider,
            "error": f"Не задан API-ключ {provider_env_key_name(provider)}",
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
    if cleaned_key:
        if not should_send_api_key(models_url):
            return 400, {
                "ok": False,
                "provider": provider,
                "error": "Передача API-ключа по открытому HTTP на удалённый хост запрещена (используйте HTTPS или localhost)",
                "models": fallback,
            }
        headers["Authorization"] = f"Bearer {cleaned_key}"

    try:
        raw_data = http_get_json(
            opener, models_url, headers=headers, timeout=DEFAULT_LLM_PROBE_TIMEOUT
        )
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


def probe_llm(
    opener: urllib.request.OpenerDirector,
    *,
    provider: str,
    active_url: str,
    active_model: str,
    api_key: str,
    key_source: str,
    cur_flags: dict | None = None,
    session_phase: str | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> dict:
    """Check health/auth status for the configured LLM provider."""
    _ = cur_flags
    phase_active = str(session_phase or "").strip().lower() in ACTIVE_SESSION_PHASES
    cleaned_key = str(api_key or "").strip()
    safe_active_url = redact_url_credentials(active_url)

    def _cloud_result(*, ok: bool, detail: str) -> dict:
        return {
            "ok": ok,
            "provider": provider,
            "url": safe_active_url,
            "model": active_model,
            "api_key_set": bool(cleaned_key),
            "key_source": key_source if cleaned_key else "none",
            "detail": redact_secret(detail, cleaned_key, extra_secrets=extra_secrets),
        }

    if provider not in VALID_PROVIDERS:
        return _cloud_result(
            ok=False, detail=f"Неизвестный провайдер: {provider}"
        )

    if not validate_base_url(active_url):
        return _cloud_result(
            ok=False, detail="Некорректный Base URL провайдера"
        )

    local_uds = bool((cur_flags or {}).get("local_llm_uds"))
    loopback_no_key = not cleaned_key and allows_empty_api_key_for_url(
        active_url, local_llm_uds=local_uds
    )
    if not cleaned_key and not loopback_no_key:
        return _cloud_result(
            ok=False,
            detail=f"Не задан API-ключ {provider_env_key_name(provider)}",
        )

    default_base = (
        DEFAULT_AIMLAPI_URL if provider == "aimlapi" else DEFAULT_OPENAI_URL
    )
    models_url = openai_models_url(active_url, default_base=default_base)
    headers = {
        "Accept": "application/json",
        "User-Agent": "Qwen-Docker/1.0",
    }
    if cleaned_key:
        if not should_send_api_key(models_url):
            return _cloud_result(
                ok=False,
                detail="Передача API-ключа по открытому HTTP на удалённый хост запрещена (используйте HTTPS)",
            )
        headers["Authorization"] = f"Bearer {cleaned_key}"

    try:
        req = urllib.request.Request(models_url, headers=headers, method="GET")
        with opener.open(req, timeout=DEFAULT_LLM_PROBE_TIMEOUT) as resp:
            _ = resp.read(2048)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        if exc.code in (401, 403):
            return _cloud_result(
                ok=False,
                detail=f"API-ключ отклонён (HTTP {exc.code})",
            )
        if exc.code == 429:
            return _cloud_result(
                ok=True,
                detail="API доступен, превышен лимит запросов (HTTP 429)",
            )
        if exc.code == 503 and phase_active:
            return _cloud_result(
                ok=True,
                detail="Сервер LLM занят или загружает модель (HTTP 503)",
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
        if phase_active and _is_timeout_error(exc):
            return _cloud_result(
                ok=True,
                detail="Сервер LLM занят активным запросом (таймаут /models)",
            )
        safe_err = redact_secret(str(exc), cleaned_key, extra_secrets=extra_secrets)
        return _cloud_result(ok=False, detail=f"Недоступен ({safe_err})")

    if not cleaned_key:
        return _cloud_result(ok=True, detail="Доступен (локальный loopback без API-ключа)")
    src_label = {"session": "в памяти сессии", "saved": "из системного хранилища"}.get(key_source, "из env")
    return _cloud_result(ok=True, detail=f"Доступен (ключ {src_label})")


# Backwards-compatible re-exports moved to qwen_ui_server.docker_probe.
from .docker_probe import (  # noqa: E402, F401
    _iter_watch_paths,
    probe_docker,
)
