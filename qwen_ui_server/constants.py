"""Shared constants, security headers, validation, and formatting helpers for ui_server."""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path
import re

from qwen_common import (  # noqa: F401
    CURATED_AIMLAPI_MODELS,
    DEFAULT_AIMLAPI_MODEL,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_CLOUD_HISTORY_LIMIT,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENAI_URL,
    HISTORY_LIMIT,
    VALID_PROVIDERS,
    history_limit_for_provider,
    is_loopback_host,
    normalize_base_url,
    normalize_provider,
    openai_models_url,
    provider_env_key_name,
    redact_secret,
    redact_url_credentials,
    resolve_api_key,
    resolve_base_url,
    resolve_model,
    validate_base_url,
)

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = BASE_DIR / "web"
SCOPE_PATH = BASE_DIR / "SCOPE.md"

IMAGE_NAME = "qwen-caido:1"
CLIENT_IMAGE_NAME = "qwen-caido-client:1"
SHELL_IMAGE_NAME = "qwen-caido-shell:1"

DEFAULT_PORT = 8765
MAX_LOGS = 4000
MAX_MESSAGES = 2000
MAX_SAVED_SESSIONS = 0
MAX_TOOL_OUTPUT_CHARS = 65536
MAX_SSE_SUBSCRIBERS = 32
MAX_BROWSER_WS_CLIENTS = 4
MAX_WS_FRAME_BYTES = 16 * 1024 * 1024
WS_TICKET_TTL_SECONDS = 30.0
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024
MAX_OPENAPI_SPEC_BYTES = 512 * 1024
MAX_SCAN_INGEST_BYTES = 512 * 1024
DEFAULT_CHAT_ASSESSMENT_RPM = 12
CHAT_ASSESSMENT_WINDOW_SECONDS = 60.0

SHELL_WATCH_FILES = (
    "Dockerfile",
    "requirements-shell.txt",
    "qwen_common.py",
    "shell.py",
    "start",
)

_STATIC_CLIENT_WATCH_FILES = (
    "Dockerfile",
    "requirements-shell.txt",
    "requirements.txt",
    "qwen_common.py",
    "client.py",
    "start",
    "package.json",
    "package-lock.json",
)


_WATCH_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _discover_client_watch_files(base_dir: Path = BASE_DIR) -> tuple[str, ...]:
    """Build client watch file list, dynamically discovering qwen_client source files."""
    entries = list(_STATIC_CLIENT_WATCH_FILES)
    client_dir = base_dir / "qwen_client"
    if client_dir.is_dir():
        discovered = []
        for fpath in client_dir.rglob("*"):
            if (
                "__pycache__" in fpath.parts
                or fpath.suffix in (".pyc", ".pyo", ".pyd")
                or not fpath.is_file()
            ):
                continue
            rel = fpath.relative_to(base_dir).as_posix()
            if rel not in entries:
                discovered.append(rel)
        entries.extend(sorted(discovered))
    return tuple(entries)


CLIENT_WATCH_FILES = _discover_client_watch_files()

WATCH_FILES = tuple(dict.fromkeys((*SHELL_WATCH_FILES, *CLIENT_WATCH_FILES)))


def discover_watch_files_for_target(
    base_dir: Path, target: str | None = None
) -> tuple[str, ...]:
    """Return ordered relative watch paths matching qwen-ui for shell, client, or single image."""
    if target == "shell":
        return SHELL_WATCH_FILES
    if target == "client":
        return _discover_client_watch_files(base_dir)
    return tuple(dict.fromkeys((*SHELL_WATCH_FILES, *_discover_client_watch_files(base_dir))))


def normalize_watch_sha256(raw: object) -> str:
    """Normalize a 64-hex SHA-256 label value, returning empty string if invalid."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    return cleaned if _WATCH_SHA256_RE.fullmatch(cleaned) else ""


def _sha256_file_hex(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_watch_sha256(
    base_dir: Path, watch_files: tuple[str, ...] | list[str]
) -> str:
    """Compute deterministic manifest SHA-256 matching qwen-ui:compute_watch_sha256()."""
    manifest_lines: list[str] = []
    for rel in watch_files:
        fpath = base_dir / rel
        if not fpath.is_file():
            continue
        try:
            digest = _sha256_file_hex(fpath)
        except OSError:
            continue
        manifest_lines.append(f"{digest} {rel}\n")
    if not manifest_lines:
        return hashlib.sha256(b"\n").hexdigest()
    return hashlib.sha256("".join(manifest_lines).encode("utf-8")).hexdigest()

COMMON_DOCKER_FLAGS = (
    "--init",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--read-only",
    "--pids-limit",
    "512",
)
CLIENT_RESOURCE_FLAGS = (
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,mode=1777,size=1g",
    "--memory",
    "4g",
    "--memory-swap",
    "4g",
    "--cpus",
    "2",
    "--shm-size",
    "1g",
)
SHELL_RESOURCE_FLAGS = (
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,mode=1777,size=512m",
    "--memory",
    "2g",
    "--memory-swap",
    "2g",
    "--cpus",
    "2",
)
LOGIN_RESOURCE_FLAGS = (
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,mode=1777,size=512m",
    "--memory",
    "1g",
    "--cpus",
    "1",
)

VALID_SECURITY_MODES = ("auto", "apparmor", "unconfined", "seccomp")
VALID_CLIENT_NETWORKS = ("bridge", "host")
# Security flags such as bypass_permissions are intentionally excluded so they never auto-restore.
SAFE_PERSISTED_FLAG_KEYS: tuple[str, ...] = (
    "network",
    "login",
    "security",
    "require_apparmor",
    "host_network",
    "local_llm_uds",
    "provider",
    "model",
    "base_url",
    "max_steps",
    "read_timeout",
    "max_tokens",
    "history_limit",
    "token_limit",
    "temperature",
)

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP_POLICY,
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}

STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/assessment": ("assessment.html", "text/html; charset=utf-8"),
    "/assessment.js": ("assessment.js", "application/javascript; charset=utf-8"),
    "/assessment_exports.js": ("assessment_exports.js", "application/javascript; charset=utf-8"),
    "/assessment_checks.js": ("assessment_checks.js", "application/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/web/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/web/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

ALLOWED_MODULE_RE = re.compile(r"^[A-Za-z0-9_.-]+\.js$")
ALLOWED_STYLE_RE = re.compile(r"^[a-z0-9_]+\.css$")

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def now_iso() -> str:
    """Return local wall-clock HH:MM:SS timestamp for UI logs and messages."""
    return datetime.datetime.now().strftime("%H:%M:%S")


def now_utc_iso() -> str:
    """Return 24-character UTC ISO-8601 timestamp with millisecond precision."""
    return (
        datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[
            :-3
        ]
        + "Z"
    )


def strip_ansi(text: str) -> str:
    """Strip ANSI escape sequences from subprocess output."""
    return ANSI_RE.sub("", text)


def parse_iso_ts(raw: str) -> int:
    """Parse an ISO-8601 timestamp from `docker image inspect` into Unix seconds."""
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "." in s:
        head, rest = s.split(".", 1)
        tz_idx = max(rest.find("+"), rest.find("-"))
        if tz_idx != -1:
            frac, tz = rest[:tz_idx], rest[tz_idx:]
        else:
            frac, tz = rest, ""
        s = f"{head}.{frac[:6]:0<6}{tz}"
    return int(datetime.datetime.fromisoformat(s).timestamp())


def validate_model_name(model: str) -> bool:
    """Return True if model string is empty or safe to pass as a CLI argument."""
    if not isinstance(model, str):
        return False
    cleaned = model.strip()
    if not cleaned:
        return True
    if cleaned.startswith("-"):
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return False
    return True


def validate_api_key(key: str) -> bool:
    """Return True if API key is empty or printable ASCII without whitespace/control chars."""
    if not isinstance(key, str):
        return False
    cleaned = key.strip()
    if not cleaned:
        return True
    return all(33 <= ord(ch) <= 126 for ch in cleaned)


SCENARIOS = ("headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace")
PARAMETER_SCENARIO_ORDER = ("reflection", "redirect", "sql_error", "header_injection", "template")
PARAMETER_SCENARIOS = frozenset(PARAMETER_SCENARIO_ORDER)
GET_ONLY_SCENARIOS = ("headers", "cors", "trace")
SUPPORTED_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
MUTATING_METHOD_SET = frozenset(MUTATING_METHODS)
PARAMETER_LOCATIONS = ("query", "json", "form")
ACCESS_KINDS = ("object", "function")
MAX_HTTP_REQUESTS = 8
MAX_ACCESS_REQUESTS = 7
MAX_API_REQUESTS = 16
MAX_OPENAPI_BYTES = MAX_OPENAPI_SPEC_BYTES
MAX_CUSTOM_HEADERS = 16
MAX_RESPONSE_BYTES = 128 * 1024
MAX_URL_LENGTH = 2048
MAX_REQUEST_BYTES = 16 * 1024
DEFAULT_REQUEST_DEADLINE_SECONDS = 10.0
DEFAULT_ASSESSMENT_DEADLINE_SECONDS = 60.0

API_CHECKS = (
    "json_exposure",
    "graphql_schema",
    "jwt_none",
    "nosql_operator",
    "mass_assignment",
    "rate_limit",
    "ssrf_probe",
    "openapi_inventory",
)
API_MUTATING_CHECKS = ("nosql_operator", "mass_assignment")
API_CHECK_LABELS = {
    "json_exposure": "Чувствительные поля JSON и ошибки",
    "graphql_schema": "GraphQL schema, suggestions и batching",
    "jwt_none": "JWT alg=none",
    "nosql_operator": "NoSQL-оператор",
    "mass_assignment": "Массовое назначение (BOPLA)",
    "rate_limit": "Ограничение частоты (Rate Limit)",
    "ssrf_probe": "Безопасная проверка SSRF-параметра",
    "openapi_inventory": "OpenAPI инвентаризация и схема",
}
API_CHECK_RULES = {
    "json_exposure": ("api.sensitive-fields", "api.debug-error"),
    "graphql_schema": (
        "api.graphql-introspection",
        "api.graphql-suggestions",
        "api.graphql-batching",
    ),
    "jwt_none": ("api.jwt-none",),
    "nosql_operator": ("api.nosql-operator",),
    "mass_assignment": ("api.mass-assignment",),
    "rate_limit": ("api.rate-limit-missing",),
    "ssrf_probe": ("api.ssrf-surface",),
    "openapi_inventory": (
        "api.openapi-exposed",
        "api.openapi-drift",
        "api.undocumented-fields",
    ),
}
API_CHECK_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "json_exposure": ("API3:2023", "CWE-200"),
    "graphql_schema": ("API8:2023", "CWE-200"),
    "jwt_none": ("API2:2023", "CWE-287"),
    "nosql_operator": ("API8:2023", "CWE-943"),
    "mass_assignment": ("API3:2023", "CWE-915"),
    "rate_limit": ("API4:2023", "CWE-770"),
    "ssrf_probe": ("API7:2023", "CWE-918"),
    "openapi_inventory": ("API9:2023", "CWE-1059"),
}
RULE_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "active.csp": ("API8:2023", "CWE-693"),
    "active.frame": ("API8:2023", "CWE-1021"),
    "active.nosniff": ("API8:2023", "CWE-693"),
    "active.cors": ("API8:2023", "CWE-942"),
    "active.reflection": ("API8:2023", "CWE-79"),
    "active.redirect": ("API8:2023", "CWE-601"),
    "active.sql-error": ("API8:2023", "CWE-89"),
    "active.header-injection": ("API8:2023", "CWE-113"),
    "active.template": ("API8:2023", "CWE-1336"),
    "active.trace": ("API8:2023", "CWE-693"),
    "active.access-comparison": ("API1:2023", "CWE-639"),
    "active.function-access": ("API5:2023", "CWE-285"),
    "api.sensitive-fields": ("API3:2023", "CWE-200"),
    "api.debug-error": ("API8:2023", "CWE-209"),
    "api.graphql-introspection": ("API8:2023", "CWE-200"),
    "api.graphql-suggestions": ("API8:2023", "CWE-209"),
    "api.graphql-batching": ("API4:2023", "CWE-770"),
    "api.jwt-none": ("API2:2023", "CWE-287"),
    "api.nosql-operator": ("API8:2023", "CWE-943"),
    "api.mass-assignment": ("API3:2023", "CWE-915"),
    "api.rate-limit-missing": ("API4:2023", "CWE-770"),
    "api.ssrf-surface": ("API7:2023", "CWE-918"),
    "api.openapi-exposed": ("API9:2023", "CWE-200"),
    "api.openapi-drift": ("API9:2023", "CWE-1059"),
    "api.undocumented-fields": ("API3:2023", "CWE-200"),
}
EXTRA_RULE_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "active.hsts": ("API8:2023", "CWE-319"),
    "active.cookie-flags": ("API8:2023", "CWE-614"),
    "active.referrer-policy": ("API8:2023", "CWE-116"),
    "scanner.nuclei": ("API8:2023", "CWE-200"),
    "scanner.ffuf": ("API9:2023", "CWE-538"),
    "scanner.httpx": ("API9:2023", "CWE-200"),
}
SCENARIO_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "headers": ("API8:2023", "CWE-693"),
    "cors": ("API8:2023", "CWE-942"),
    "reflection": ("API8:2023", "CWE-79"),
    "redirect": ("API8:2023", "CWE-601"),
    "sql_error": ("API8:2023", "CWE-89"),
    "header_injection": ("API8:2023", "CWE-113"),
    "template": ("API8:2023", "CWE-1336"),
    "trace": ("API8:2023", "CWE-693"),
}
JSON_ENVELOPE_KEYS = ("data", "item", "result", "results", "items", "user")
