"""Shared zero-dependency configuration, provider resolution, and redaction helpers."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import urllib.parse
from typing import Iterable, Mapping

VALID_PROVIDERS = ("aimlapi", "openai")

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

DEFAULT_AIMLAPI_URL = "https://api.aimlapi.com/v1"
DEFAULT_OPENAI_URL = "https://api.openai.com/v1"

DEFAULT_CLOUD_HISTORY_LIMIT = 768000
HISTORY_LIMIT = DEFAULT_CLOUD_HISTORY_LIMIT
DEFAULT_CLOUD_MAX_TOOL_STEPS = 300
MAX_TOOL_STEPS = DEFAULT_CLOUD_MAX_TOOL_STEPS
DEFAULT_CLOUD_MAX_TOKENS = 16384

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
        "api-secret",
        "cookie",
        "set-cookie",
    }
)
_SENSITIVE_KEY_HEADER_PATTERN = (
    "x-api-key|api-key|x-auth-token|x-api-token|x-access-token|"
    "x-secret-key|x-csrf-token|x-xsrf-token|private-token|"
    "x-gitlab-token|x-github-token|api-secret"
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
    r"((?:\\.|(?!\2)[^\\\r\n])+?)(?=\2)",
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
    r"((?:\\.|(?!\2)[^\\\r\n])+?)(?=\2)",
    re.IGNORECASE,
)
_EMBEDDED_URL_RE = re.compile(
    r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^\s<>\"'\)\]}\`]+"
)

_QUERY_KEY_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|\d+")
_CUSTOM_HEADER_WORD_RE = re.compile(r"[A-Za-z0-9]+")
SECRET_QUERY_WORDS = frozenset(
    {
        "token",
        "key",
        "secret",
        "auth",
        "authorization",
        "password",
        "passwd",
        "pwd",
        "sig",
        "signature",
        "jwt",
        "session",
        "apikey",
        "csrf",
        "xsrf",
        "cred",
        "creds",
        "credential",
        "credentials",
    }
)
SECRET_HEADER_WORDS = frozenset(
    {
        "auth",
        "authorization",
        "token",
        "key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "cookie",
        "session",
        "jwt",
        "csrf",
        "xsrf",
        "bearer",
        "signature",
        "credential",
    }
)
SENSITIVE_HEADER_MARKERS = (
    "api-key",
    "apikey",
    "api_key",
    "auth",
    "token",
    "secret",
    "cookie",
    "session",
    "passwd",
    "password",
    "passphrase",
    "csrf",
    "xsrf",
    "credential",
)

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "169.254.169.250",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
    }
)
SSRF_BLOCKED_CATEGORIES = frozenset(
    {"link_local", "multicast", "unspecified", "reserved"}
)
_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_UNSPECIFIED_V4_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_RESERVED_NETWORKS = (
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2002::/16"),
)

_SCOPE_HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")
_SCOPE_NEG_SECTION_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing|es)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bden(?:y|ied)\b"
    r"|\brestrict(?:ed|ions)?\b"
    r"|\bblock(?:ed)?\b"
    r"|\bdo\s+not\s+(?:test|access|touch|scan|hit)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_SCOPE_NEG_CLAUSE_RE = re.compile(
    r"(?:"
    r"\bout[\s_-]*of[\s_-]*scope\b"
    r"|\bnot[\s_-]+in[\s_-]*scope\b"
    r"|\bexclud(?:e|ed|ing)\b"
    r"|\bforbid(?:den)?\b"
    r"|\bdisallow(?:ed)?\b"
    r"|\bprohibit(?:ed)?\b"
    r"|\bdeny\b"
    r"|\bdo\s+not\b"
    r"|\bdon't\b"
    r"|\bnever\s+(?:access|test|touch|scan|hit|request)\b"
    r"|вне\s+(?:скоупа|области)"
    r"|исключ(?:ено|ить|ения)"
    r"|запрещ(?:ено|ается)"
    r"|нельзя"
    r"|не\s+(?:тестировать|обращаться)"
    r")",
    re.IGNORECASE,
)
_SCOPE_ORDERED_BULLET_RE = re.compile(r"^\d+[.)]\s")
_SCOPE_PRIVATE_HOST_RE = re.compile(r"[a-z0-9._-]+")
_ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})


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


def parse_optional_positive_int_env(
    name: str,
    *,
    env: Mapping[str, str] | None = None,
) -> int | None:
    """Parse an optional positive integer environment variable, returning None if unset."""
    source = os.environ if env is None else env
    raw = str(source.get(name) or "").strip()
    if not raw:
        return None
    return parse_positive_int_env(name, 1, env=source)


def normalize_provider(raw: str | None = None, *, default: str = "aimlapi") -> str:
    """Normalize provider name, falling back to default if unknown."""
    prov = str(raw or "").strip().lower()
    return prov if prov in VALID_PROVIDERS else default


def parse_provider(
    raw: str | None = None,
    *,
    default: str = "aimlapi",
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


def resolve_model(
    provider: str = "aimlapi",
    explicit_model: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve model name for the active provider."""
    source = os.environ if env is None else env
    prov = normalize_provider(provider)
    cleaned = str(explicit_model or "").strip()
    if cleaned:
        return cleaned
    env_model = str(source.get("LLM_MODEL") or "").strip()
    if env_model:
        return env_model
    if prov == "openai":
        return DEFAULT_OPENAI_MODEL
    return DEFAULT_AIMLAPI_MODEL


def resolve_base_url(
    provider: str = "aimlapi",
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
    if prov == "openai":
        return normalize_base_url(source.get("OPENAI_BASE_URL")) or DEFAULT_OPENAI_URL
    return normalize_base_url(source.get("AIMLAPI_BASE_URL")) or DEFAULT_AIMLAPI_URL


def provider_env_key_name(provider: str = "aimlapi") -> str:
    """Return the environment variable name holding the API key for provider."""
    prov = normalize_provider(provider)
    if prov == "openai":
        return "OPENAI_API_KEY"
    return "AIMLAPI_API_KEY"


def resolve_api_key(
    provider: str = "aimlapi",
    *,
    session_override: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Return (api_key, source) strictly for the given provider without cross-fallback."""
    source = os.environ if env is None else env
    prov = normalize_provider(provider)
    override = str(session_override or "").strip()
    if override:
        return override, "session"
    env_name = provider_env_key_name(prov)
    key = str(source.get(env_name) or "").strip() if env_name else ""
    if key:
        return key, "env"
    return "", "none"


def history_limit_for_provider(
    provider: str = "aimlapi",
    *,
    env: Mapping[str, str] | None = None,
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

    _ = normalize_provider(provider)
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
    max_tokens = parse_positive_int_env(
        "LLM_MAX_TOKENS", DEFAULT_CLOUD_MAX_TOKENS, env=source
    )
    max_steps = parse_positive_int_env(
        "LLM_MAX_STEPS", DEFAULT_CLOUD_MAX_TOOL_STEPS, env=source
    )
    history_limit = history_limit_for_provider(prov, env=source, strict=True)
    token_limit = parse_optional_positive_int_env("LLM_TOKEN_LIMIT", env=source)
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
        "token_limit": token_limit,
        "max_steps": max_steps,
        "max_tokens": max_tokens,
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
    parts: urllib.parse.SplitResult | None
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


def cached_token_count(usage: dict) -> int | None:
    """Prefer the nested cache count, including zero, then try the provider's flat field."""
    details = usage.get("prompt_tokens_details")
    for source in (details, usage):
        if isinstance(source, dict):
            count = source.get("cached_tokens")
            if type(count) is int and count >= 0:
                return count
    return None


def _redact_kv_params(raw_params: str) -> str:
    """Mask values of sensitive key=value parameters in a URL query or fragment."""
    if not raw_params or "=" not in raw_params:
        return raw_params
    redacted_pairs = []
    changed = False
    for item in raw_params.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            if is_sensitive_query_key(k) and v:
                redacted_pairs.append(f"{k}=***")
                changed = True
                continue
        redacted_pairs.append(item)
    return "&".join(redacted_pairs) if changed else raw_params


def is_sensitive_query_key(raw_key: object) -> bool:
    """Return True if a query parameter name denotes secrets, tokens, passwords, or keys."""
    if raw_key is None:
        return False
    unquoted = urllib.parse.unquote_plus(str(raw_key)).strip()
    if not unquoted:
        return False
    if unquoted.lower() in _SENSITIVE_QUERY_KEYS:
        return True
    words = [w.lower() for w in _QUERY_KEY_WORD_RE.findall(unquoted)]
    return any(w in SECRET_QUERY_WORDS for w in words)


def is_sensitive_header_name(raw_name: object) -> bool:
    """Return True if an HTTP header name denotes credentials, tokens, cookies, or session keys."""
    if not isinstance(raw_name, str):
        return False
    cleaned = raw_name.strip()
    if not cleaned:
        return False
    low = cleaned.lower()
    if low in _SENSITIVE_HEADER_NAMES:
        return True
    if any(w in SECRET_HEADER_WORDS for w in _CUSTOM_HEADER_WORD_RE.findall(low)):
        return True
    return any(w.lower() in SECRET_HEADER_WORDS for w in _QUERY_KEY_WORD_RE.findall(cleaned))


def strip_host_brackets_and_zone(raw_host: object) -> str:
    """Normalize a hostname or IPv6 literal, stripping brackets, trailing dot, and zone ID."""
    host = str(raw_host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host = host.split("%", 1)[0]
    return host


def unwrap_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses to their underlying IPv4Address."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def parse_ip_literal(
    raw_host: str,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, bool] | None:
    """Parse canonical or obfuscated (inet_aton) IP literal -> (ip_obj, is_canonical) or None."""
    cleaned = strip_host_brackets_and_zone(raw_host)
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned), True
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(cleaned)
        return ipaddress.IPv4Address(packed), False
    except OSError:
        return None


def parse_ip_candidates(raw_host: str) -> tuple[set[str], bool]:
    """Return (canonical_host_candidates, is_ip_literal) including unwrapped and inet_aton forms."""
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return set(), False
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host_no_zone = host.split("%", 1)[0] if "%" in host else host
    candidates = {host}
    if host_no_zone:
        candidates.add(host_no_zone)
    for cand in (host_no_zone, host):
        if not cand:
            continue
        try:
            ip_obj = ipaddress.ip_address(cand)
            candidates.add(str(ip_obj))
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                candidates.add(str(ip_obj.ipv4_mapped))
            return candidates, True
        except ValueError:
            pass
    try:
        packed = socket.inet_aton(host)
        candidates.add(str(ipaddress.IPv4Address(packed)))
        return candidates, True
    except OSError:
        return candidates, False


def classify_ip_address(
    ip_str: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Classify an IP address into SSRF categories (raises ValueError on invalid IP)."""
    cleaned = strip_host_brackets_and_zone(ip_str)
    ip_obj = unwrap_ip_address(ipaddress.ip_address(cleaned))
    if any(ip_obj in net for net in _METADATA_NETWORKS):
        return "link_local", ip_obj
    if ip_obj.is_multicast:
        return "multicast", ip_obj
    if ip_obj.is_unspecified or (ip_obj.version == 4 and ip_obj in _UNSPECIFIED_V4_NETWORK):
        return "unspecified", ip_obj
    if any(ip_obj in net for net in _LOOPBACK_NETWORKS):
        return "loopback", ip_obj
    if any(ip_obj in net for net in _PRIVATE_NETWORKS):
        return "private", ip_obj
    if (
        getattr(ip_obj, "is_site_local", False)
        or ip_obj.is_reserved
        or any(ip_obj in net for net in _RESERVED_NETWORKS)
        or not ip_obj.is_global
    ):
        return "reserved", ip_obj
    return "public", ip_obj


def try_classify_ip_address(
    ip_str: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    """Like classify_ip_address, returning None instead of raising ValueError on non-IP inputs."""
    try:
        return classify_ip_address(ip_str)
    except ValueError:
        return None


def is_metadata_host_or_ip(raw_host: str) -> bool:
    """Return True if host/IP matches metadata endpoints or link_local/multicast/unspecified/reserved IPs."""
    if not raw_host:
        return False
    norm = strip_host_brackets_and_zone(raw_host)
    if norm in BLOCKED_METADATA_HOSTS:
        return True
    if norm.endswith((".metadata.google.internal", ".metadata.goog")):
        return True
    lit = parse_ip_literal(norm)
    if lit is not None:
        ip_obj = unwrap_ip_address(lit[0])
        classified = try_classify_ip_address(str(ip_obj))
        if classified is not None:
            return classified[0] in SSRF_BLOCKED_CATEGORIES
        return False
    classified = try_classify_ip_address(norm)
    if classified is not None:
        return classified[0] in SSRF_BLOCKED_CATEGORIES
    return False


def strip_host_port(raw_host: str) -> str:
    """Extract normalized hostname from host[:port] or URL authority strings."""
    cleaned = raw_host.strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        try:
            parsed = urllib.parse.urlsplit(cleaned)
            if parsed.hostname:
                return parsed.hostname
        except ValueError:
            pass
    try:
        parsed = urllib.parse.urlsplit(f"//{cleaned}")
        if parsed.hostname:
            return parsed.hostname
    except ValueError:
        pass
    host_only = cleaned.rsplit("@", 1)[-1].strip()
    if host_only.startswith("[") and "]" in host_only:
        return host_only[1 : host_only.index("]")]
    if host_only.count(":") == 1:
        return host_only.split(":", 1)[0]
    return host_only


def safe_url_path(path: str) -> bool:
    """Reject traversal, backslash, matrix dot-segments, and NUL bytes across URL decode passes."""
    decoded = path or ""
    for _ in range(4):
        if (
            "\\" in decoded
            or "\x00" in decoded
            or any(part.split(";", 1)[0] in (".", "..") for part in decoded.split("/"))
        ):
            return False
        next_path = urllib.parse.unquote(decoded)
        if next_path == decoded:
            return True
        decoded = next_path
    return (
        "%" not in decoded
        and "\\" not in decoded
        and "\x00" not in decoded
        and not any(part.split(";", 1)[0] in (".", "..") for part in decoded.split("/"))
    )


def normalized_url_origin(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    """Return normalized (scheme, host, default-resolved-port) tuple for an HTTP(S) SplitResult."""
    scheme = (parsed.scheme or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    raw_host = strip_host_brackets_and_zone(parsed.hostname or "")
    lit = parse_ip_literal(raw_host)
    host = str(unwrap_ip_address(lit[0])) if lit is not None else raw_host
    return scheme, host, port


def query_matches_scope(target_query: str, entry_query: str) -> bool:
    """Return True if target_query preserves the multiset of fixed query parameters in entry_query."""
    if not entry_query:
        return True
    entry_pairs = urllib.parse.parse_qsl(entry_query, keep_blank_values=True)
    target_pairs = urllib.parse.parse_qsl(target_query, keep_blank_values=True)
    remaining = list(target_pairs)
    for pair in entry_pairs:
        try:
            remaining.remove(pair)
        except ValueError:
            return False
    return True


def split_http_url(
    raw_url: str,
    *,
    allow_about_blank: bool = False,
    allow_userinfo: bool = False,
    allow_fragment: bool = False,
    require_safe_path: bool = True,
    max_length: int = 0,
) -> tuple[urllib.parse.SplitResult | None, str | None, str]:
    """Parse and validate an HTTP(S) URL, returning (parsed, err_code, detail).

    err_code is one of None, 'about_blank', 'empty', 'too_long', 'whitespace',
    'fragment', 'parse_error', 'scheme', 'invalid', or 'unsafe_path'.
    """
    if not isinstance(raw_url, str):
        return None, "invalid", ""
    cleaned = raw_url.strip()
    if not cleaned:
        return None, "empty", ""
    if allow_about_blank and cleaned.lower() == "about:blank":
        return None, "about_blank", ""
    if max_length > 0 and len(cleaned) > max_length:
        return None, "too_long", ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None, "whitespace", ""
    if not allow_fragment and "#" in cleaned:
        return None, "fragment", ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None, "parse_error", ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_HTTP_SCHEMES:
        return None, "scheme", scheme
    if (
        not parsed.hostname
        or (not allow_userinfo and (parsed.username is not None or parsed.password is not None))
        or (not allow_fragment and bool(parsed.fragment))
        or (port is not None and port < 1)
    ):
        return None, "invalid", ""
    if require_safe_path and not safe_url_path(parsed.path):
        return None, "unsafe_path", ""
    return parsed, None, ""


def extract_allowed_scope_text(scope_text: str) -> str:
    """Extract only allowed/in-scope lines from SCOPE.md, dropping negative/excluded blocks."""
    if not scope_text:
        return ""
    kept: list[str] = []
    excluded_heading_level: int | None = None
    in_neg_list = False

    for line in scope_text.splitlines():
        heading_match = _SCOPE_HEADING_RE.match(line)
        if heading_match:
            lvl = len(heading_match.group(1))
            title = heading_match.group(2)
            in_neg_list = False
            if _SCOPE_NEG_SECTION_RE.search(title):
                if excluded_heading_level is None or lvl <= excluded_heading_level:
                    excluded_heading_level = lvl
                continue
            if excluded_heading_level is not None and lvl <= excluded_heading_level:
                excluded_heading_level = None
            kept.append(line)
            continue

        if excluded_heading_level is not None:
            continue

        stripped = line.strip()
        if not stripped:
            continue

        if in_neg_list:
            if stripped.startswith(("-", "*", "+")) or _SCOPE_ORDERED_BULLET_RE.match(stripped):
                continue
            in_neg_list = False

        if stripped.endswith(":") and _SCOPE_NEG_SECTION_RE.search(stripped):
            in_neg_list = True
            continue

        if _SCOPE_NEG_CLAUSE_RE.search(line):
            continue

        kept.append(line)

    return "\n".join(kept)


def scope_allows_host(scope_text: str, host: str) -> bool:
    """Return True if host is mentioned outside negative/excluded sections of SCOPE.md."""
    allowed_text = extract_allowed_scope_text(scope_text)
    if not allowed_text or not host:
        return False
    pattern = rf"(?<![0-9a-zA-Z._-]){re.escape(host)}(?![0-9a-zA-Z._-])"
    return re.search(pattern, allowed_text, re.IGNORECASE) is not None


def _normalize_scope_heading(line: str) -> str:
    return " ".join(line.strip().lower().split())


def scope_has_section(scope_text: str, section_headers: Iterable[str]) -> bool:
    """Return True if SCOPE.md contains any exact matching Markdown H2 section heading."""
    wanted = {_normalize_scope_heading(h) for h in section_headers}
    for line in (scope_text or "").splitlines():
        if _normalize_scope_heading(line) in wanted:
            return True
    return False


_SCOPE_COMMENT_LINE_RE = re.compile(
    r"^#(?:\s*$|\s*(?:[-*+]|##|https?://))", re.IGNORECASE
)


def _is_scope_comment_line(stripped: str) -> bool:
    """Return True if a line inside a SCOPE.md section is a comment rather than content or a heading."""
    if not stripped:
        return True
    if stripped.startswith("<!--") and stripped.endswith("-->"):
        return True
    if stripped.startswith("##"):
        return False
    if stripped.startswith("#"):
        return (not stripped.startswith("# ")) or bool(
            _SCOPE_COMMENT_LINE_RE.match(stripped)
        )
    return False


def _update_scope_section_state(
    stripped: str, wanted: set[str], in_section: bool
) -> tuple[bool, bool]:
    """Handle Markdown H1/H2/H3+ headings inside SCOPE.md sections.

    Returns (new_in_section, is_heading_line). Top-level H1 headings (# ...)
    terminate any open H2 section while H3+ subheadings stay inside it.
    """
    heading_match = _SCOPE_HEADING_RE.match(stripped)
    if heading_match and not _is_scope_comment_line(stripped):
        lvl = len(heading_match.group(1))
        if lvl == 2:
            return (_normalize_scope_heading(stripped) in wanted), True
        if lvl == 1:
            return False, True
        return in_section, True
    return in_section, False


def parse_scope_private_ip_opt_ins(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = (
        "## разрешённые локальные адреса",
        "## allow private ips",
    ),
) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Parse explicit `- ` bullets under local/private IP opt-in sections of SCOPE.md."""
    wanted = {_normalize_scope_heading(h) for h in section_headers}
    allowed_hosts: set[str] = set()
    allowed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    in_section = False
    for line in (scope_text or "").splitlines():
        stripped = line.strip()
        in_section, is_heading = _update_scope_section_state(
            stripped, wanted, in_section
        )
        if is_heading or not in_section or _is_scope_comment_line(stripped):
            continue
        if not stripped.startswith("- "):
            continue
        item = stripped[2:].strip()
        if not item:
            continue
        if "://" in item:
            try:
                entry = urllib.parse.urlsplit(item)
                entry_port = entry.port
            except ValueError:
                continue
            if entry.scheme.lower() not in _ALLOWED_HTTP_SCHEMES or (
                entry_port is not None and entry_port < 1
            ):
                continue
            host = (entry.hostname or "").lower().rstrip(".")
            if host:
                lit = parse_ip_literal(host)
                if lit is not None and lit[1]:
                    ip_obj = unwrap_ip_address(lit[0])
                    allowed_nets.append(
                        ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}")
                    )
                else:
                    allowed_hosts.add(host)
            continue
        cleaned = item[1:-1] if item.startswith("[") and item.endswith("]") else item
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            host = cleaned.lower().rstrip(".")
            if (
                host
                and _SCOPE_PRIVATE_HOST_RE.fullmatch(host)
                and any(ch.isalpha() for ch in host)
            ):
                allowed_hosts.add(host)
            continue
        if net.prefixlen <= 0:
            continue
        resolved_net: ipaddress.IPv4Network | ipaddress.IPv6Network = net
        if (
            isinstance(net, ipaddress.IPv6Network)
            and net.prefixlen == 128
            and net.network_address.ipv4_mapped is not None
        ):
            mapped = net.network_address.ipv4_mapped
            resolved_net = ipaddress.ip_network(f"{mapped}/{mapped.max_prefixlen}")
        allowed_nets.append(resolved_net)
    return allowed_hosts, allowed_nets


def _parse_scope_target_entries_and_status(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = (
        "## разрешённые цели",
        "## allowed targets",
    ),
) -> tuple[list[urllib.parse.SplitResult], bool, bool]:
    """Parse target bullets and report (entries, has_section, has_non_comment_content)."""
    wanted = {_normalize_scope_heading(h) for h in section_headers}
    entries: list[urllib.parse.SplitResult] = []
    has_section = False
    has_non_comment_content = False
    in_section = False
    for line in (scope_text or "").splitlines():
        stripped = line.strip()
        in_section, is_heading = _update_scope_section_state(
            stripped, wanted, in_section
        )
        if is_heading:
            if in_section:
                has_section = True
            continue
        if not in_section or _is_scope_comment_line(stripped):
            continue
        has_non_comment_content = True
        if not stripped.startswith("- "):
            continue
        candidate = stripped[2:].strip()
        try:
            entry = urllib.parse.urlsplit(candidate)
            entry_port = entry.port
        except ValueError:
            continue
        if (
            entry.scheme.lower() not in _ALLOWED_HTTP_SCHEMES
            or not entry.hostname
            or (entry_port is not None and entry_port < 1)
            or not safe_url_path(entry.path)
        ):
            continue
        entries.append(entry)
    return entries, has_section, has_non_comment_content


def scope_target_section_is_active(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = (
        "## разрешённые цели",
        "## allowed targets",
    ),
) -> bool:
    """Return True if target allowlist has valid entries or non-comment unparseable lines (fail-closed)."""
    entries, has_section, has_non_comment_content = (
        _parse_scope_target_entries_and_status(
            scope_text, section_headers=section_headers
        )
    )
    if entries:
        return True
    return has_section and has_non_comment_content


def parse_scope_target_entries(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = (
        "## разрешённые цели",
        "## allowed targets",
    ),
) -> list[urllib.parse.SplitResult]:
    """Parse valid HTTP(S) target URL bullets under the specified SCOPE.md sections."""
    entries, _has_section, _has_content = _parse_scope_target_entries_and_status(
        scope_text, section_headers=section_headers
    )
    return entries


def url_in_scope_targets(
    parsed: urllib.parse.SplitResult,
    entries: Iterable[urllib.parse.SplitResult],
    *,
    check_query: bool = True,
) -> bool:
    """Return True if parsed URL falls under any parsed SCOPE.md target entry."""
    if not safe_url_path(parsed.path):
        return False
    target_origin = normalized_url_origin(parsed)
    target_path = parsed.path or "/"
    for entry in entries:
        base = entry.path or "/"
        if target_origin != normalized_url_origin(entry):
            continue
        if not (
            target_path == base
            or base == "/"
            or target_path.startswith(base.rstrip("/") + "/")
        ):
            continue
        if check_query and not query_matches_scope(parsed.query, entry.query):
            continue
        return True
    return False


_EXCLUDE_SECTION_HEADERS = (
    "## исключённые цели",
    "## out of scope",
)


def scope_excluded_section_is_active(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = _EXCLUDE_SECTION_HEADERS,
) -> bool:
    """Return True if Out-of-Scope section has entries or unparseable non-comment lines (fail closed)."""
    return scope_target_section_is_active(scope_text, section_headers=section_headers)


def parse_scope_excluded_entries(
    scope_text: str,
    *,
    section_headers: tuple[str, ...] = _EXCLUDE_SECTION_HEADERS,
) -> list[urllib.parse.SplitResult]:
    """Parse valid HTTP(S) target URL bullets under Out-of-Scope sections."""
    return parse_scope_target_entries(scope_text, section_headers=section_headers)


def url_excluded_by_scope(
    parsed: urllib.parse.SplitResult,
    excluded_entries: Iterable[urllib.parse.SplitResult],
    *,
    active_section: bool = False,
) -> bool:
    """Return True if parsed URL is excluded (or section is active with no valid entries)."""
    entries_list = list(excluded_entries)
    if active_section and not entries_list:
        return True
    if not entries_list:
        return False
    return url_in_scope_targets(parsed, entries_list, check_query=True)


def connect_excluded_by_scope(
    connect_host: str,
    connect_port: int | None,
    excluded_entries: Iterable[urllib.parse.SplitResult],
    *,
    active_section: bool = False,
) -> bool:
    """Return True if TLS CONNECT host[:port] matches an origin-wide (root path, no query) exclusion."""
    entries_list = list(excluded_entries)
    if active_section and not entries_list:
        return True
    if not entries_list:
        return False
    raw = strip_host_brackets_and_zone(connect_host)
    lit = parse_ip_literal(raw)
    canon_target = str(unwrap_ip_address(lit[0])) if lit is not None else raw
    for entry in entries_list:
        if entry.path not in ("", "/") or entry.query:
            continue
        _, entry_host, entry_port = normalized_url_origin(entry)
        if canon_target == entry_host and (
            connect_port is None or int(connect_port) == entry_port
        ):
            return True
    return False


_RAW_HTTP_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def _split_raw_http_lines(head_text: str) -> list[str]:
    """Split HTTP head strictly on CRLF or LF without treating CR/VT/Unicode line breaks as delimiters."""
    return head_text.replace("\r\n", "\n").split("\n")


def parse_raw_http_head(
    raw_http: object,
    *,
    allow_leading_empty_lines: bool = True,
    strict: bool = False,
) -> tuple[str, str, str, list[tuple[str, str]], str] | None:
    """Parse a raw HTTP request into (request_line, method, target, headers, body) or None."""
    if not isinstance(raw_http, str) or not raw_http:
        return None
    idx_crlf = raw_http.find("\r\n\r\n")
    idx_lf = raw_http.find("\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
        head, _, body = raw_http.partition("\r\n\r\n")
    elif idx_lf != -1:
        head, _, body = raw_http.partition("\n\n")
    else:
        head, body = raw_http, ""

    if strict and any(
        ch in head for ch in ("\x00", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
    ):
        return None

    head_text = head.lstrip("\r\n") if allow_leading_empty_lines else head
    if strict and head_text.startswith((" ", "\t", "\r", "\n")):
        return None
    lines = _split_raw_http_lines(head_text)
    if not lines or not lines[0].strip():
        return None
    request_line = lines[0]
    if strict:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in request_line):
            return None
        parts = request_line.split(" ")
        if len(parts) not in (2, 3) or any(not p for p in parts):
            return None
        if not _RAW_HTTP_TOKEN_RE.fullmatch(parts[0]):
            return None
        if len(parts) == 3 and not parts[2].upper().startswith("HTTP/"):
            return None
    else:
        parts = request_line.strip().split()
    method = parts[0].upper() if parts else ""
    target = parts[1] if len(parts) >= 2 else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if line == "":
            break
        if ":" not in line:
            if strict:
                return None
            continue
        hdr_name, hdr_val = line.split(":", 1)
        if strict:
            if (
                not hdr_name
                or not _RAW_HTTP_TOKEN_RE.fullmatch(hdr_name)
                or any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in hdr_val)
            ):
                return None
        headers.append((hdr_name, hdr_val))
    return request_line, method, target, headers, body


def _redact_malformed_url(url: str) -> str:
    """Best-effort redaction when urlsplit raises ValueError on a malformed URL."""
    scrubbed = (
        re.sub(
            r"^([a-zA-Z][a-zA-Z0-9+.-]{0,31}://)[^/\s@#?]+@",
            r"\1***@",
            url,
        )
        if "://" in url
        else url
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

    if "://" in s:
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


DEFAULT_MAX_CUSTOM_HEADERS = 16
DEFAULT_MAX_CUSTOM_HEADER_BYTES = 8192
DEFAULT_MAX_HEADER_VALUE_LEN = 2048
HOP_BY_HOP_HEADER_NAMES = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
DISALLOWED_TRANSPORT_HEADER_NAMES = HOP_BY_HOP_HEADER_NAMES | frozenset({"content-length"})


def is_disallowed_transport_header(
    hdr_lower: str,
    *,
    disallowed_names: frozenset[str] = DISALLOWED_TRANSPORT_HEADER_NAMES,
    disallowed_prefixes: tuple[str, ...] = ("proxy-", "x-qwen-"),
) -> bool:
    """Return True if lower-cased header name is blocked by transport smuggling or prefix rules."""
    return hdr_lower in disallowed_names or any(
        hdr_lower.startswith(pfx) for pfx in disallowed_prefixes
    )


def validate_custom_headers_core(
    raw_headers: object,
    *,
    max_headers: int = DEFAULT_MAX_CUSTOM_HEADERS,
    max_total_bytes: int = DEFAULT_MAX_CUSTOM_HEADER_BYTES,
    max_value_len: int = DEFAULT_MAX_HEADER_VALUE_LEN,
    max_name_len: int = 128,
    disallowed_names: frozenset[str] = DISALLOWED_TRANSPORT_HEADER_NAMES,
    disallowed_prefixes: tuple[str, ...] = ("proxy-", "x-qwen-"),
    ascii_names_only: bool = False,
    ascii_values_only: bool = False,
) -> tuple[dict[str, str] | None, str | None, str]:
    """Validate optional custom_headers structure, token syntax, size bounds, and smuggling headers.

    Returns (cleaned_lower_dict, err_code, detail).
    """
    if raw_headers is None:
        return {}, None, ""
    if not isinstance(raw_headers, dict):
        return None, "not_dict", ""
    if len(raw_headers) > max_headers:
        return None, "too_many", str(max_headers)
    cleaned: dict[str, str] = {}
    total_bytes = 0
    for raw_name, raw_value in raw_headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            return None, "invalid_type", ""
        if (
            not raw_name
            or len(raw_name) > max_name_len
            or not _RAW_HTTP_TOKEN_RE.fullmatch(raw_name)
            or (ascii_names_only and any(not (ch.isalnum() or ch == "-") for ch in raw_name))
        ):
            return None, "invalid_name", raw_name.strip()[:64]
        if len(raw_value) > max_value_len or any(
            ord(ch) < 32
            or ord(ch) == 127
            or (ascii_values_only and ord(ch) > 126)
            for ch in raw_value
        ):
            return None, "invalid_value", raw_name
        hdr_lower = raw_name.lower()
        if hdr_lower in cleaned:
            return None, "duplicate", raw_name
        if is_disallowed_transport_header(
            hdr_lower,
            disallowed_names=disallowed_names,
            disallowed_prefixes=disallowed_prefixes,
        ):
            return None, "disallowed", raw_name
        total_bytes += len(raw_name.encode("utf-8")) + len(raw_value.encode("utf-8"))
        if total_bytes > max_total_bytes:
            return None, "too_large", str(max_total_bytes)
        cleaned[hdr_lower] = raw_value
    return cleaned, None, ""
