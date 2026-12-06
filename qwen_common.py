"""Shared zero-dependency configuration, provider resolution, and redaction helpers."""

from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
from pathlib import Path
from typing import Iterable, Mapping

VALID_PROVIDERS = ("ollama", "aimlapi", "openai")

MODEL = "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M"
MODEL_NAME = MODEL
DEFAULT_AIMLAPI_MODEL = "aimlapi/qwen4-35b-a3b-uncensored"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"

CURATED_AIMLAPI_MODELS = (
    "aimlapi/qwen4-35b-a3b-uncensored",
    "alibaba/qwen4-35b-a3b",
    "alibaba/qwen4-max",
    "alibaba/qwen3.8-flash",
    "alibaba/qwen3.8-max",
    "openai/gpt-4o-mini",
)

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_AIMLAPI_URL = "https://api.aimlapi.com/v1"
DEFAULT_OPENAI_URL = "https://api.openai.com/v1"
DEFAULT_CAIDO_URL = "http://127.0.0.1:8080"

DEFAULT_OLLAMA_NUM_CTX = 16384
DEFAULT_OLLAMA_NUM_PREDICT = 1800
DEFAULT_CLOUD_HISTORY_LIMIT = 240000
MAX_TOOL_STEPS = 12
DEFAULT_CLOUD_MAX_TOOL_STEPS = 40
DEFAULT_CLOUD_MAX_TOKENS = 8192

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "token",
        "access_token",
        "auth",
        "auth_token",
        "refresh_token",
        "id_token",
        "oauth_token",
        "jwt",
        "session",
        "session_id",
        "authorization",
        "secret",
        "password",
        "passwd",
        "pwd",
        "sig",
        "signature",
        "client_secret",
    }
)
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-api-token",
        "x-access-token",
        "x-secret-key",
        "x-csrf-token",
        "x-xsrf-token",
        "private-token",
        "x-gitlab-token",
        "x-github-token",
        "x-caido-token",
        "api-secret",
        "cookie",
        "set-cookie",
    }
)
_SENSITIVE_KEY_HEADER_PATTERN = (
    "x-api-key|api-key|x-auth-token|x-api-token|x-access-token|"
    "x-secret-key|x-csrf-token|x-xsrf-token|private-token|"
    "x-gitlab-token|x-github-token|x-caido-token|api-secret"
)
_BEARER_RE = re.compile(r"(Bearer\s+)[^\s\"',;}\]]+", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    r"((?:['\"]?(?:proxy-)?authorization['\"]?\s*[:=]\s*['\"]?\s*)(?:Bearer|Basic|Token)\s+)"
    r"([^\s\"',;}{\r\n]+)",
    re.IGNORECASE,
)
_AUTH_HEADER_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    r"(['\"]?(?:proxy-)?authorization['\"]?\s*[:=]\s*(['\"]))"
    r"(?!\s*(?:Bearer|Basic|Token)\s)"
    r"((?:\\.|(?!\2)[^\r\n])+?)(?=\2)",
    re.IGNORECASE,
)
_AUTH_HEADER_UNQUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    r"((?:proxy-)?authorization\s*[:=]\s*)"
    r"(?!(?:Bearer|Basic|Token)\s)"
    r"(?!['\"])"
    r"(?:(?:Digest|AWS4-HMAC-SHA256|OAuth|HOBA|Mutual|SCRAM-[A-Z0-9-]+)\s+[^\r\n;}\]]+|"
    r"(?:[A-Za-z0-9_.-]+\s+)?[^\s\"',;}{\r\n]+)",
    re.IGNORECASE,
)
_KEY_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    rf"((?:['\"]?(?:{_SENSITIVE_KEY_HEADER_PATTERN})['\"]?\s*[:=]\s*['\"]?))"
    r"([^\s\"',;}{\r\n]+)",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    r"((?:['\"]?(?:set-)?cookie['\"]?\s*[:=]\s*['\"]?))"
    r"([^\"'\r\n}]+)",
    re.IGNORECASE,
)
_JSON_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_?&.=/-])"
    r"(['\"]?(?:accessToken|refreshToken|access_token|refresh_token|id_token|"
    r"client_secret|clientSecret|api_key|apiKey|apiSecret|secret_key|password)['\"]?"
    r"\s*[:=]\s*(['\"]))"
    r"((?:\\.|(?!\2)[^\r\n])+?)(?=\2)",
    re.IGNORECASE,
)
_EMBEDDED_URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s<>\"'\)\]}\`]+")


def default_ollama_history_limit(
    num_ctx: int = DEFAULT_OLLAMA_NUM_CTX,
    num_predict: int = DEFAULT_OLLAMA_NUM_PREDICT,
) -> int:
    """Compute a conservative UTF-8 byte history budget for Ollama num_ctx/num_predict."""
    ctx = max(2048, int(num_ctx))
    predict = max(256, min(int(num_predict), ctx // 2))
    tools_reserve = min(2048, max(512, ctx // 4))
    available_tokens = max(1024, ctx - predict - tools_reserve)
    # Account for ~1.5-2x Cyrillic/JSON token density so scopes are not evicted.
    return max(1024, (available_tokens * 14000) // 12536)


HISTORY_LIMIT = default_ollama_history_limit(
    DEFAULT_OLLAMA_NUM_CTX, DEFAULT_OLLAMA_NUM_PREDICT
)


def parse_positive_int_env(
    name: str,
    default: int,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    """Parse an optional positive integer environment variable, or return default."""
    source = os.environ if env is None else env
    raw = str(source.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def normalize_provider(raw: str | None = None, *, default: str = "ollama") -> str:
    """Normalize provider name, falling back to default if unknown."""
    prov = str(raw or "").strip().lower()
    return prov if prov in VALID_PROVIDERS else default


def parse_provider(
    raw: str | None = None,
    *,
    default: str = "ollama",
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve provider from explicit value or LLM_PROVIDER, raising ValueError if invalid."""
    source = os.environ if env is None else env
    explicit = str(raw).strip() if raw is not None else ""
    chosen = explicit if explicit else str(source.get("LLM_PROVIDER") or "")
    provider = (chosen or default).strip().lower() or default
    if provider not in VALID_PROVIDERS:
        raise ValueError(
            f"Unsupported LLM provider: {provider!r} "
            f"(expected one of {', '.join(VALID_PROVIDERS)})"
        )
    return provider


def normalize_base_url(url: str | None) -> str:
    """Strip whitespace and trailing slashes from a URL string."""
    if url is None:
        return ""
    return str(url).strip().rstrip("/")


def validate_base_url(url: str, *, allow_userinfo: bool = False) -> bool:
    """Validate an http/https URL with non-empty hostname and no control/whitespace chars."""
    if not isinstance(url, str) or not url:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if not parsed.netloc or not parsed.hostname:
        return False
    if not allow_userinfo and (
        parsed.username is not None or parsed.password is not None
    ):
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    return True


def is_loopback_host(hostname: str | None) -> bool:
    """Return True if hostname is localhost or a loopback IP address."""
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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


def normalize_caido_url(
    raw: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve CAIDO_URL treating empty/whitespace values as DEFAULT_CAIDO_URL."""
    source = os.environ if env is None else env
    candidate = raw if raw is not None else source.get("CAIDO_URL", "")
    cleaned = normalize_base_url(candidate)
    return cleaned or DEFAULT_CAIDO_URL


def resolve_model(
    provider: str,
    explicit_model: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve model for provider without leaking Ollama GGUF defaults to cloud providers."""
    source = os.environ if env is None else env
    prov = normalize_provider(provider)
    cleaned = str(explicit_model or "").strip()
    if cleaned:
        return cleaned
    env_model = str(source.get("LLM_MODEL") or "").strip()
    if env_model:
        return env_model
    if prov == "aimlapi":
        return DEFAULT_AIMLAPI_MODEL
    if prov == "openai":
        return DEFAULT_OPENAI_MODEL
    return MODEL


def resolve_base_url(
    provider: str,
    explicit_url: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve base URL per provider without cross-provider fallback."""
    source = os.environ if env is None else env
    prov = normalize_provider(provider)
    cleaned = normalize_base_url(explicit_url)
    if cleaned:
        return cleaned
    env_llm_url = normalize_base_url(source.get("LLM_BASE_URL"))
    if env_llm_url:
        return env_llm_url
    if prov == "ollama":
        return normalize_base_url(source.get("OLLAMA_URL")) or DEFAULT_OLLAMA_URL
    if prov == "aimlapi":
        return (
            normalize_base_url(source.get("AIMLAPI_BASE_URL")) or DEFAULT_AIMLAPI_URL
        )
    return normalize_base_url(source.get("OPENAI_BASE_URL")) or DEFAULT_OPENAI_URL


def provider_env_key_name(provider: str) -> str:
    """Return the environment variable name holding the API key for provider."""
    prov = normalize_provider(provider)
    if prov == "aimlapi":
        return "AIMLAPI_API_KEY"
    if prov == "openai":
        return "OPENAI_API_KEY"
    return ""


def resolve_api_key(
    provider: str,
    *,
    session_override: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Return (api_key, source) strictly for the given provider without cross-fallback."""
    source = os.environ if env is None else env
    prov = normalize_provider(provider)
    if prov == "ollama":
        return "", "none"
    override = str(session_override or "").strip()
    if override:
        return override, "session"
    env_name = provider_env_key_name(prov)
    key = str(source.get(env_name) or "").strip() if env_name else ""
    if key:
        return key, "env"
    return "", "none"


def history_limit_for_provider(
    provider: str,
    *,
    env: Mapping[str, str] | None = None,
    num_ctx: int | None = None,
    num_predict: int | None = None,
    strict: bool = False,
) -> int:
    """Resolve LLM history limit, honoring LLM_HISTORY_LIMIT for all providers."""
    source = os.environ if env is None else env
    raw = str(source.get("LLM_HISTORY_LIMIT") or "").strip()
    if raw:
        if strict:
            return parse_positive_int_env("LLM_HISTORY_LIMIT", HISTORY_LIMIT, env=source)
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass

    prov = normalize_provider(provider)
    if prov == "ollama":
        if strict:
            ctx = (
                num_ctx
                if num_ctx is not None
                else parse_positive_int_env(
                    "LLM_NUM_CTX", DEFAULT_OLLAMA_NUM_CTX, env=source
                )
            )
            pred = (
                num_predict
                if num_predict is not None
                else parse_positive_int_env(
                    "LLM_NUM_PREDICT", DEFAULT_OLLAMA_NUM_PREDICT, env=source
                )
            )
        else:
            try:
                ctx = (
                    num_ctx
                    if num_ctx is not None
                    else parse_positive_int_env(
                        "LLM_NUM_CTX", DEFAULT_OLLAMA_NUM_CTX, env=source
                    )
                )
            except ValueError:
                ctx = DEFAULT_OLLAMA_NUM_CTX
            try:
                pred = (
                    num_predict
                    if num_predict is not None
                    else parse_positive_int_env(
                        "LLM_NUM_PREDICT", DEFAULT_OLLAMA_NUM_PREDICT, env=source
                    )
                )
            except ValueError:
                pred = DEFAULT_OLLAMA_NUM_PREDICT
        return default_ollama_history_limit(ctx, pred)
    return DEFAULT_CLOUD_HISTORY_LIMIT


resolve_history_limit = history_limit_for_provider


def resolve_llm_config(
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    session_api_key: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict:
    """Resolve the complete LLM runtime config from CLI overrides and environment."""
    source = os.environ if env is None else env
    prov = parse_provider(provider, env=source)
    num_ctx = parse_positive_int_env("LLM_NUM_CTX", DEFAULT_OLLAMA_NUM_CTX, env=source)
    num_predict = parse_positive_int_env(
        "LLM_NUM_PREDICT", DEFAULT_OLLAMA_NUM_PREDICT, env=source
    )
    max_tokens = parse_positive_int_env(
        "LLM_MAX_TOKENS", DEFAULT_CLOUD_MAX_TOKENS, env=source
    )
    default_steps = MAX_TOOL_STEPS if prov == "ollama" else DEFAULT_CLOUD_MAX_TOOL_STEPS
    max_steps = parse_positive_int_env("LLM_MAX_STEPS", default_steps, env=source)
    history_limit = history_limit_for_provider(
        prov, env=source, num_ctx=num_ctx, num_predict=num_predict, strict=True
    )
    active_model = resolve_model(prov, model, env=source)
    active_base_url = resolve_base_url(prov, base_url, env=source)
    if not validate_base_url(active_base_url):
        raise ValueError(
            "Invalid LLM base URL (expected http:// or https:// without userinfo)"
        )
    api_key, key_source = resolve_api_key(
        prov, session_override=session_api_key, env=source
    )
    return {
        "provider": prov,
        "model": active_model,
        "base_url": active_base_url,
        "api_key": api_key,
        "api_key_source": key_source,
        "history_limit": history_limit,
        "max_steps": max_steps,
        "max_tokens": max_tokens,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
    }


def _openai_endpoint_url(
    base_url: str | None,
    suffix: str,
    *,
    default_base: str = DEFAULT_OPENAI_URL,
) -> str:
    """Construct an OpenAI-compatible endpoint URL cleanly handling versioned/openai paths."""
    clean = normalize_base_url(base_url) or default_base
    if not clean:
        clean = default_base
    try:
        parts = urllib.parse.urlsplit(clean)
    except ValueError:
        parts = None

    if parts is not None and (parts.scheme or parts.netloc):
        path = parts.path.rstrip("/")
        if path.endswith(suffix):
            new_path = path
        elif not path:
            new_path = f"/v1{suffix}"
        elif re.search(r"(?:/v\d+(?:[a-z0-9_-]*)?|/openai)$", path, re.IGNORECASE):
            new_path = f"{path}{suffix}"
        else:
            new_path = f"{path}/v1{suffix}"
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, new_path, parts.query, parts.fragment)
        )

    if clean.endswith(suffix):
        return clean
    if re.search(r"(?:/v\d+(?:[a-z0-9_-]*)?|/openai)$", clean, re.IGNORECASE):
        return f"{clean}{suffix}"
    return f"{clean}/v1{suffix}"


def openai_chat_url(base_url: str | None, *, default_base: str = DEFAULT_OPENAI_URL) -> str:
    """Build an OpenAI-compatible /chat/completions endpoint URL."""
    return _openai_endpoint_url(base_url, "/chat/completions", default_base=default_base)


def openai_models_url(
    base_url: str | None, *, default_base: str = DEFAULT_OPENAI_URL
) -> str:
    """Build an OpenAI-compatible /models endpoint URL."""
    return _openai_endpoint_url(base_url, "/models", default_base=default_base)


def _redact_kv_params(raw_params: str) -> str:
    """Mask values of sensitive key=value parameters in a URL query or fragment."""
    if not raw_params or "=" not in raw_params:
        return raw_params
    redacted_pairs = []
    changed = False
    for item in raw_params.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            k_dec = urllib.parse.unquote_plus(k).strip().lower()
            if k_dec in _SENSITIVE_QUERY_KEYS and v:
                redacted_pairs.append(f"{k}=***")
                changed = True
                continue
        redacted_pairs.append(item)
    return "&".join(redacted_pairs) if changed else raw_params


def _redact_malformed_url(url: str) -> str:
    """Best-effort redaction when urlsplit raises ValueError on a malformed URL."""
    scrubbed = re.sub(
        r"^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@#?]+@",
        r"\1***@",
        url,
    )
    if "#" in scrubbed:
        before_frag, frag = scrubbed.split("#", 1)
        frag = _redact_kv_params(frag)
        scrubbed = f"{before_frag}#{frag}"
    if "?" in scrubbed:
        base_part, rest = scrubbed.split("?", 1)
        if "#" in rest:
            q_part, frag_part = rest.split("#", 1)
            scrubbed = f"{base_part}?{_redact_kv_params(q_part)}#{frag_part}"
        else:
            scrubbed = f"{base_part}?{_redact_kv_params(rest)}"
    return scrubbed


def _redact_embedded_url(match: re.Match[str]) -> str:
    """Redact an embedded URL while preserving trailing comma/semicolon delimiters."""
    raw_url = match.group(0)
    stripped = raw_url.rstrip(",;")
    suffix = raw_url[len(stripped) :]
    return redact_url_credentials(stripped) + suffix


def redact_url_credentials(url: str) -> str:
    """Scrub userinfo credentials and sensitive query/fragment parameters from a URL string."""
    if not url or not isinstance(url, str):
        return "" if url is None else str(url)
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return _redact_malformed_url(url)

    netloc = parts.netloc
    if "@" in netloc and (parts.username is not None or parts.password is not None):
        _, hostpart = netloc.rsplit("@", 1)
        netloc = f"***@{hostpart}"

    query = _redact_kv_params(parts.query)
    fragment = _redact_kv_params(parts.fragment)

    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, query, fragment)
    )


def sanitize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive authorization/API-key/cookie headers masked."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = str(k).lower()
        if kl in _SENSITIVE_HEADER_NAMES:
            if kl in ("authorization", "proxy-authorization"):
                parts = str(v).strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token"):
                    out[str(k)] = f"{parts[0].capitalize()} ***"
                else:
                    out[str(k)] = "***"
            else:
                out[str(k)] = "***"
        else:
            out[str(k)] = str(v)
    return out


def redact_secret(
    text: object,
    secret: str | None = None,
    *,
    extra_secrets: Iterable[str] = (),
    min_secret_len: int = 4,
) -> str:
    """Redact auth tokens/headers, cookies, JSON secrets, URL creds, and explicit keys."""
    s = "" if text is None else str(text)
    if not s:
        return s

    s = _EMBEDDED_URL_RE.sub(_redact_embedded_url, s)
    s = _BEARER_RE.sub(r"\1***", s)
    s = _AUTH_HEADER_RE.sub(r"\1***", s)
    s = _AUTH_HEADER_QUOTED_RE.sub(r"\1***", s)
    s = _AUTH_HEADER_UNQUOTED_RE.sub(r"\1***", s)
    s = _KEY_HEADER_RE.sub(r"\1***", s)
    s = _COOKIE_HEADER_RE.sub(r"\1***", s)
    s = _JSON_SECRET_RE.sub(r"\1***", s)

    candidates: list[str] = []
    if secret:
        candidates.append(str(secret))
    for item in extra_secrets:
        if item:
            candidates.append(str(item))
    for sec in sorted(set(candidates), key=len, reverse=True):
        if len(sec) >= min_secret_len:
            s = s.replace(sec, "***")
    return s


def decode_utf8_bounded(data: bytes, *, truncated: bool = False) -> str:
    """Decode UTF-8 bytes without splitting an incomplete trailing multi-byte char."""
    if not data:
        return ""
    buf = data
    if truncated:
        n = len(buf)
        idx = n - 1
        cont = 0
        while idx >= 0 and cont < 3 and (buf[idx] & 0xC0) == 0x80:
            idx -= 1
            cont += 1
        if idx >= 0:
            lead = buf[idx]
            expected = 1
            if 0xC2 <= lead <= 0xDF:
                expected = 2
            elif 0xE0 <= lead <= 0xEF:
                expected = 3
            elif 0xF0 <= lead <= 0xF4:
                expected = 4
            if expected > 1 and (n - idx) < expected:
                buf = buf[:idx]
    return buf.decode("utf-8", errors="replace")


def default_auth_home(
    app_dir: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    state_auth_dir: str | Path = "/state/auth",
) -> str:
    """Return auth state directory honoring CAIDO_AUTH_HOME, /state/auth, or <app_dir>/.auth."""
    environ = os.environ if env is None else env
    env_home = (environ.get("CAIDO_AUTH_HOME") or "").strip()
    if env_home:
        return env_home
    if Path(state_auth_dir).exists():
        return str(state_auth_dir)
    base_dir = Path(app_dir) if app_dir is not None else Path(__file__).resolve().parent
    return str((base_dir / ".auth").resolve())
