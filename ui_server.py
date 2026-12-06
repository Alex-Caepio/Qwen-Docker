#!/usr/bin/env python3
"""Local Web UI server and Docker container supervisor for Qwen + Caido."""

from __future__ import annotations

import argparse
import atexit
import collections
import concurrent.futures
import datetime
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
SCOPE_PATH = BASE_DIR / "SCOPE.md"
CAIDO_CERT_PATH = BASE_DIR / "caido.crt"

IMAGE_NAME = "qwen-caido:1"
MODEL_NAME = "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M"
DEFAULT_AIMLAPI_URL = "https://api.aimlapi.com/v1"
DEFAULT_AIMLAPI_MODEL = "aimlapi/qwen4-35b-a3b-uncensored"
VALID_PROVIDERS = ("ollama", "aimlapi", "openai")
CURATED_AIMLAPI_MODELS = (
    "aimlapi/qwen4-35b-a3b-uncensored",
    "alibaba/qwen4-35b-a3b",
    "alibaba/qwen4-max",
    "alibaba/qwen3.8-flash",
    "alibaba/qwen3.8-max",
    "openai/gpt-4o-mini",
)
HISTORY_LIMIT = 22000
DEFAULT_CLOUD_HISTORY_LIMIT = 240000
DEFAULT_PORT = 8765
MAX_LOGS = 500
WATCH_FILES = (
    "Dockerfile",
    "client.py",
    "shell.py",
    "start",
    "caido.patch",
    "package.json",
    "package-lock.json",
)
COMMON_DOCKER_FLAGS = (
    "--init",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,mode=1777",
    "--pids-limit",
    "512",
)
VALID_SECURITY_MODES = ("auto", "apparmor", "unconfined", "seccomp")

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")
_CODE_LABELED_RE = re.compile(
    r"(?:code|код)\s*[:=#]\s*([A-Za-z0-9]{3,16}(?:-[A-Za-z0-9]{3,16})*)",
    re.IGNORECASE,
)
_CODE_IS_RE = re.compile(
    r"(?:code|код)(?:\s+is)?\s+([A-Z0-9]{4,12}(?:-[A-Z0-9]{3,12})*)\b"
)
_CODE_HYPHEN_RE = re.compile(r"\b([A-Z0-9]{4}-[A-Z0-9]{4})\b")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _now_iso() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _parse_iso_ts(raw: str) -> int:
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


def _history_limit_for_provider(provider: str) -> int:
    if provider == "ollama":
        return HISTORY_LIMIT
    raw = os.getenv("LLM_HISTORY_LIMIT", "").strip()
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return DEFAULT_CLOUD_HISTORY_LIMIT


def _validate_base_url(url: str) -> bool:
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return False
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _resolve_base_url(provider: str, explicit_url: str = "") -> str:
    cleaned = explicit_url.strip().rstrip("/")
    if cleaned:
        return cleaned
    if provider == "ollama":
        return (os.getenv("OLLAMA_URL") or "http://127.0.0.1:11434").strip().rstrip("/")
    if provider == "aimlapi":
        return (
            os.getenv("AIMLAPI_BASE_URL")
            or os.getenv("OPENAI_BASE_URL")
            or DEFAULT_AIMLAPI_URL
        ).strip().rstrip("/")
    return (os.getenv("OPENAI_BASE_URL") or DEFAULT_AIMLAPI_URL).strip().rstrip("/")


def _resolve_model(provider: str, explicit_model: str = "") -> str:
    cleaned = explicit_model.strip()
    if cleaned:
        return cleaned
    if provider == "aimlapi":
        return DEFAULT_AIMLAPI_MODEL
    return MODEL_NAME


def _openai_models_url(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    if url.endswith("/models"):
        return url
    if re.search(r"/v\d+$", url):
        return f"{url}/models"
    return f"{url}/v1/models"


def _redact_secret(text: str, secret: str | None = None) -> str:
    if not text:
        return text
    redacted = re.sub(r"(Bearer\s+)\S+", r"\1***", text, flags=re.IGNORECASE)
    if secret and len(secret) >= 4:
        redacted = redacted.replace(secret, "***")
    return redacted


def _read_sysctl_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_apparmor_profile_names() -> set[str] | None:
    """Return loaded AppArmor profile names, or None if unavailable."""
    profiles_path = Path("/sys/kernel/security/apparmor/profiles")
    try:
        text = profiles_path.read_text(encoding="utf-8", errors="replace")
        names: set[str] = set()
        for line in text.splitlines():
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
                profiles = data.get("profiles") or {}
                if isinstance(profiles, dict):
                    return {str(k) for k in profiles.keys()}
        except Exception:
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
                for m in re.finditer(r"(?m)^\s*([^\s(]+)", res.stdout or ""):
                    names.add(m.group(1))
                return names
        except Exception:
            pass
    return None


def detect_apparmor_loaded() -> bool:
    """Return True if the qwen-browser AppArmor profile is currently loaded."""
    profiles = _read_apparmor_profile_names()
    return bool(profiles and "qwen-browser" in profiles)


def detect_host_capabilities(docker_sec_opts: list[str] | None = None) -> dict[str, bool]:
    """Detect Linux LSM, userns, and Docker runtime capabilities."""
    opts = {str(x).lower() for x in (docker_sec_opts or [])}
    aa_param = _read_sysctl_text("/sys/module/apparmor/parameters/enabled")
    if opts:
        aa_enabled = any("name=apparmor" in opt for opt in opts)
    else:
        aa_enabled = aa_param == "Y" or Path("/sys/kernel/security/apparmor/profiles").exists()

    selinux_sys = _read_sysctl_text("/sys/fs/selinux/enforce") == "1"
    selinux_enforcing = (
        any("name=selinux" in opt for opt in opts) and (selinux_sys or not Path("/sys/fs/selinux/enforce").exists())
    ) or selinux_sys

    return {
        "apparmor_enabled": aa_enabled,
        "selinux_enforcing": selinux_enforcing,
        "rootless": any("name=rootless" in opt for opt in opts),
        "apparmor_restrict_userns": _read_sysctl_text(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        )
        == "1",
        "unprivileged_userns_disabled": _read_sysctl_text(
            "/proc/sys/kernel/unprivileged_userns_clone"
        )
        == "0",
    }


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
    except Exception:
        return False


def _read_scope_safe(scope_path: Path) -> str:
    try:
        return scope_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _write_scope_inplace(scope_path: Path, content: str) -> None:
    """Write SCOPE.md in-place so existing Docker file bind mounts see updates."""
    if not scope_path.exists():
        scope_path.touch(mode=0o644)
    with open(scope_path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(scope_path, 0o644)


def _ensure_scope_file(scope_path: Path, example_path: Path | None = None) -> bool:
    """Ensure SCOPE.md exists as a regular file readable by container UID 10001.

    Returns True if SCOPE.md was newly created.
    """
    if scope_path.is_dir():
        raise OSError(
            f"{scope_path.name} является директорией, а не файлом — удалите её и повторите запуск"
        )
    created = False
    if not scope_path.exists():
        seed = ""
        if example_path is not None and example_path.is_file():
            seed = _read_scope_safe(example_path)
        _write_scope_inplace(scope_path, seed)
        created = True
    try:
        mode = scope_path.stat().st_mode & 0o777
        if (mode & 0o004) == 0:
            os.chmod(scope_path, mode | 0o644)
    except OSError:
        pass
    return created


class AppController:
    """Manages session state, Docker containers, health checks, SCOPE.md, and SSE."""

    def __init__(
        self,
        *,
        base_dir: Path = BASE_DIR,
        initial_flags: dict | None = None,
        token: str | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.web_dir = base_dir / "web"
        self.scope_path = base_dir / "SCOPE.md"
        self.caido_cert_path = base_dir / "caido.crt"
        self.token = token or secrets.token_urlsafe(24)
        self.port: int = DEFAULT_PORT

        self._lock = threading.RLock()
        self._sub_lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()
        self._shutdown_event = threading.Event()
        self._api_key_override: str | None = None

        env_provider = (os.getenv("LLM_PROVIDER") or "ollama").strip().lower()
        if env_provider not in VALID_PROVIDERS:
            env_provider = "ollama"

        flags = {
            "caido": False,
            "network": False,
            "proxy": False,
            "login": False,
            "security": "auto",
            "bypass_permissions": True,
            "provider": env_provider,
            "model": (os.getenv("LLM_MODEL") or "").strip(),
            "base_url": (os.getenv("LLM_BASE_URL") or "").strip(),
        }
        if initial_flags:
            for k, v in initial_flags.items():
                if k in ("provider", "model", "base_url") and v is None:
                    continue
                flags[k] = v
        flags["bypass_permissions"] = bool(flags.get("bypass_permissions", True))
        if flags.get("security") not in VALID_SECURITY_MODES:
            flags["security"] = "auto"
        provider = str(flags.get("provider") or "ollama").strip().lower()
        if provider not in VALID_PROVIDERS:
            provider = "ollama"
        flags["provider"] = provider
        flags["model"] = str(flags.get("model") or "").strip()
        flags["base_url"] = str(flags.get("base_url") or "").strip().rstrip("/")

        ollama_url = _resolve_base_url(
            "ollama", flags["base_url"] if provider == "ollama" else ""
        )
        ollama_model = _resolve_model(
            "ollama", flags["model"] if provider == "ollama" else ""
        )
        active_url = _resolve_base_url(provider, flags["base_url"])
        active_model = _resolve_model(provider, flags["model"])
        eff_key, key_source = self._effective_api_key_unlocked()
        caido_url = os.getenv("CAIDO_URL", "http://127.0.0.1:8080").rstrip("/")

        self._session = {
            "status": "stopped",
            "phase": "idle",
            "flags": flags,
            "effective_security": None,
            "tools": [],
            "mcp_servers": {},
            "history_bytes": 0,
            "history_limit": _history_limit_for_provider(provider),
            "last_error": None,
        }
        self._host_caps = detect_host_capabilities()
        self._health = {
            "ollama": {
                "ok": False,
                "url": ollama_url,
                "model": ollama_model,
                "model_installed": False,
                "model_loaded": False,
                "detail": "Проверка не выполнялась",
            },
            "llm": {
                "ok": False,
                "provider": provider,
                "url": active_url,
                "model": active_model,
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "detail": "Проверка не выполнялась",
            },
            "caido": {
                "ok": False,
                "url": caido_url,
                "token_exists": False,
                "cert_exists": self.caido_cert_path.is_file(),
                "detail": "Проверка не выполнялась",
            },
            "docker": {
                "ok": False,
                "image": IMAGE_NAME,
                "image_exists": False,
                "image_stale": False,
                "apparmor_loaded": detect_apparmor_loaded(),
                "apparmor_enabled": self._host_caps["apparmor_enabled"],
                "apparmor_restrict_userns": self._host_caps["apparmor_restrict_userns"],
                "unprivileged_userns_disabled": self._host_caps[
                    "unprivileged_userns_disabled"
                ],
                "selinux": self._host_caps["selinux_enforcing"],
                "rootless": self._host_caps["rootless"],
                "building": False,
                "detail": "Проверка не выполнялась",
            },
        }
        self._scope = {
            "content": _read_scope_safe(self.scope_path),
            "dirty_since_session": False,
        }
        self._messages: list[dict] = []
        self._pending_approval: dict | None = None
        self._pending_args_by_id: dict[str, dict] = {}
        self._caido_login = {
            "running": False,
            "url": None,
            "code": None,
        }
        self._logs: collections.deque[dict] = collections.deque(maxlen=MAX_LOGS)

        self._session_gen = 0
        self._client_proc: subprocess.Popen | None = None
        self._client_name: str | None = None
        self._shell_cid: str | None = None
        self._ipc_volume: str | None = None

        self._login_proc: subprocess.Popen | None = None
        self._login_name: str | None = None
        self._build_proc: subprocess.Popen | None = None
        self._docker_apparmor_ok: bool = False

        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # ------------------------------------------------------------------
    # State snapshot & SSE pub/sub
    # ------------------------------------------------------------------
    def get_state(self) -> dict:
        with self._lock:
            self._scope["content"] = _read_scope_safe(self.scope_path)
            return json.loads(
                json.dumps(
                    {
                        "session": self._session,
                        "health": self._health,
                        "scope": self._scope,
                        "messages": self._messages,
                        "pending_approval": self._pending_approval,
                        "caido_login": self._caido_login,
                        "logs": list(self._logs),
                    },
                    ensure_ascii=False,
                )
            )

    def add_subscriber(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=4096)
        with self._sub_lock:
            self._subscribers.add(q)
        return q

    def remove_subscriber(self, q: queue.Queue) -> None:
        with self._sub_lock:
            self._subscribers.discard(q)

    def _publish(self, event_name: str, payload_json: str) -> None:
        dead: list[queue.Queue] = []
        item = (event_name, payload_json)
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(item)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(item)
                except queue.Full:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        pass
                    try:
                        q.put_nowait(None)
                    except queue.Full:
                        pass
                    dead.append(q)
        if dead:
            with self._sub_lock:
                for q in dead:
                    self._subscribers.discard(q)

    def _broadcast_state(self) -> None:
        if self._shutdown_event.is_set():
            return
        payload = json.dumps(self.get_state(), ensure_ascii=False)
        self._publish("state", payload)

    def append_log(self, source: str, text: str) -> None:
        clean = _strip_ansi(text).rstrip("\r\n")
        if not clean:
            return
        entry = {"ts": _now_iso(), "source": source, "text": clean}
        with self._lock:
            self._logs.append(entry)
        if not self._shutdown_event.is_set():
            self._publish("log", json.dumps(entry, ensure_ascii=False))

    # ------------------------------------------------------------------
    # API Key & Model Discovery
    # ------------------------------------------------------------------
    def _effective_api_key_unlocked(self) -> tuple[str, str]:
        if self._api_key_override:
            return self._api_key_override, "session"
        env_key = (
            os.getenv("AIMLAPI_API_KEY", "").strip()
            or os.getenv("OPENAI_API_KEY", "").strip()
        )
        if env_key:
            return env_key, "env"
        return "", "none"

    def _effective_api_key(self) -> tuple[str, str]:
        with self._lock:
            return self._effective_api_key_unlocked()

    def set_api_key(self, raw_key: str) -> tuple[int, dict]:
        if not isinstance(raw_key, str):
            return 400, {"error": "Поле api_key должно быть строкой"}
        key = raw_key.strip()
        if any(ord(c) < 32 for c in key):
            return 400, {"error": "API-ключ содержит недопустимые управляющие символы"}

        with self._lock:
            if not key:
                self._api_key_override = None
                log_msg = "API-ключ сессии сброшен."
            else:
                self._api_key_override = key
                log_msg = "API-ключ задан в памяти сессии."

            eff_key, key_source = self._effective_api_key_unlocked()
            llm_health = dict(self._health.get("llm") or {})
            provider = str(
                llm_health.get("provider")
                or self._session["flags"].get("provider")
                or "ollama"
            )
            llm_health["api_key_set"] = bool(eff_key)
            llm_health["key_source"] = key_source
            if provider == "aimlapi" and not eff_key:
                llm_health["ok"] = False
                llm_health["detail"] = "Не задан API-ключ AIMLAPI_API_KEY"
            elif provider in ("aimlapi", "openai") and eff_key:
                if not llm_health.get("ok") and (
                    "ключ" in str(llm_health.get("detail") or "").lower()
                ):
                    llm_health["detail"] = (
                        "API-ключ задан; обновите статус или запустите сессию"
                    )
            self._health["llm"] = llm_health

        self.append_log("session", log_msg)
        self._broadcast_state()
        return 200, {"ok": True, "state": self.get_state()}

    def fetch_llm_models(
        self, provider: str | None = None, base_url: str | None = None
    ) -> tuple[int, dict]:
        with self._lock:
            cur_flags = dict(self._session["flags"])
            eff_key, _ = self._effective_api_key_unlocked()

        prov = (
            str(provider).strip().lower()
            if provider is not None and str(provider).strip()
            else str(cur_flags.get("provider") or "ollama").strip().lower()
        )
        if prov not in VALID_PROVIDERS:
            return 400, {
                "ok": False,
                "provider": prov,
                "error": f"Неизвестный провайдер: {prov}",
                "models": [],
            }

        if base_url is not None:
            explicit_url = str(base_url).strip()
        elif prov == cur_flags.get("provider"):
            explicit_url = str(cur_flags.get("base_url") or "").strip()
        else:
            explicit_url = ""

        resolved_url = _resolve_base_url(prov, explicit_url)
        if prov == "ollama":
            fallback_models: list[str] = [MODEL_NAME]
        elif prov == "aimlapi" or "aimlapi.com" in resolved_url:
            fallback_models = list(CURATED_AIMLAPI_MODELS)
        else:
            fallback_models = []

        if not _validate_base_url(resolved_url):
            return 400, {
                "ok": False,
                "provider": prov,
                "error": "Некорректный Base URL (ожидается http:// или https://)",
                "models": fallback_models,
            }

        if prov == "ollama":
            try:
                req = urllib.request.Request(
                    f"{resolved_url}/api/tags",
                    headers={
                        "Accept": "application/json",
                        "User-Agent": "Qwen-Docker/1.0",
                    },
                    method="GET",
                )
                with self._opener.open(req, timeout=5.0) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models: list[str] = []
                seen: set[str] = set()
                for item in data.get("models") or []:
                    if not isinstance(item, dict):
                        continue
                    mid = str(item.get("name") or item.get("model") or "").strip()
                    if mid and mid not in seen:
                        seen.add(mid)
                        models.append(mid)
                return 200, {"ok": True, "provider": prov, "models": models}
            except Exception as exc:
                safe_err = _redact_secret(str(exc), eff_key)
                return 502, {
                    "ok": False,
                    "provider": prov,
                    "error": f"Не удалось получить модели Ollama: {safe_err}",
                    "models": fallback_models,
                }

        models_url = _openai_models_url(resolved_url)
        headers = {
            "Accept": "application/json",
            "User-Agent": "Qwen-Docker/1.0",
        }
        if eff_key:
            headers["Authorization"] = f"Bearer {eff_key}"

        try:
            req = urllib.request.Request(models_url, headers=headers, method="GET")
            with self._opener.open(req, timeout=5.0) as resp:
                raw_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            err_msg = f"HTTP {exc.code}"
            if exc.code in (401, 403):
                err_msg = f"Ошибка авторизации HTTP {exc.code}"
            return 502, {
                "ok": False,
                "provider": prov,
                "error": f"Не удалось получить список моделей: {err_msg}",
                "models": fallback_models,
            }
        except Exception as exc:
            safe_err = _redact_secret(str(exc), eff_key)
            return 502, {
                "ok": False,
                "provider": prov,
                "error": f"Не удалось получить список моделей: {safe_err}",
                "models": fallback_models,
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
        ordered_models = curated_first + rest

        return 200, {"ok": True, "provider": prov, "models": ordered_models}

    # ------------------------------------------------------------------
    # Health checks
    # ------------------------------------------------------------------
    def _probe_ollama(
        self, url: str | None = None, model: str | None = None
    ) -> dict:
        with self._lock:
            cur_flags = dict(self._session["flags"])
        if url is not None:
            ollama_url = url.strip().rstrip("/")
        elif cur_flags.get("provider") == "ollama" and cur_flags.get("base_url"):
            ollama_url = _resolve_base_url("ollama", str(cur_flags["base_url"]))
        else:
            ollama_url = _resolve_base_url("ollama", "")

        if model is not None:
            target_model = model.strip() or MODEL_NAME
        elif cur_flags.get("provider") == "ollama" and cur_flags.get("model"):
            target_model = _resolve_model("ollama", str(cur_flags["model"]))
        else:
            target_model = MODEL_NAME

        if not _validate_base_url(ollama_url):
            return {
                "ok": False,
                "url": ollama_url,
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
            req = urllib.request.Request(f"{ollama_url}/api/tags", method="GET")
            with self._opener.open(req, timeout=2.5) as resp:
                tags_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for item in tags_data.get("models") or []:
                if (
                    item.get("name") in target_candidates
                    or item.get("model") in target_candidates
                ):
                    model_installed = True
                    break
        except Exception as exc:
            return {
                "ok": False,
                "url": ollama_url,
                "model": target_model,
                "model_installed": False,
                "model_loaded": False,
                "detail": f"Недоступен ({exc})",
            }

        try:
            req = urllib.request.Request(f"{ollama_url}/api/ps", method="GET")
            with self._opener.open(req, timeout=2.5) as resp:
                ps_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for item in ps_data.get("models") or []:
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
            "url": ollama_url,
            "model": target_model,
            "model_installed": model_installed,
            "model_loaded": model_loaded,
            "detail": detail,
        }

    def _probe_llm(
        self,
        *,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        ollama_info: dict | None = None,
    ) -> dict:
        with self._lock:
            cur_flags = dict(self._session["flags"])
            eff_key, key_source = self._effective_api_key_unlocked()

        prov = (
            str(provider or cur_flags.get("provider") or "ollama").strip().lower()
        )
        if prov not in VALID_PROVIDERS:
            prov = "ollama"

        explicit_url = (
            str(base_url).strip()
            if base_url is not None
            else str(cur_flags.get("base_url") or "").strip()
        )
        explicit_model = (
            str(model).strip()
            if model is not None
            else str(cur_flags.get("model") or "").strip()
        )
        active_url = _resolve_base_url(prov, explicit_url)
        active_model = _resolve_model(prov, explicit_model)

        if prov == "ollama":
            info = (
                ollama_info
                if ollama_info is not None
                else self._probe_ollama(url=active_url, model=active_model)
            )
            return {
                "ok": bool(info.get("ok")),
                "provider": "ollama",
                "url": str(info.get("url") or active_url),
                "model": str(info.get("model") or active_model),
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "detail": str(info.get("detail") or ""),
            }

        def _cloud_probe_result(*, ok: bool, detail: str) -> dict:
            return {
                "ok": ok,
                "provider": prov,
                "url": active_url,
                "model": active_model,
                "api_key_set": bool(eff_key),
                "key_source": key_source,
                "detail": _redact_secret(detail, eff_key),
            }

        if not _validate_base_url(active_url):
            return _cloud_probe_result(
                ok=False, detail="Некорректный Base URL провайдера"
            )

        models_url = _openai_models_url(active_url)
        headers = {
            "Accept": "application/json",
            "User-Agent": "Qwen-Docker/1.0",
        }
        if eff_key:
            headers["Authorization"] = f"Bearer {eff_key}"

        try:
            req = urllib.request.Request(models_url, headers=headers, method="GET")
            with self._opener.open(req, timeout=5.0) as resp:
                _ = resp.read(2048)
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            if exc.code in (401, 403):
                if eff_key:
                    detail = f"API-ключ отклонён (HTTP {exc.code})"
                elif prov == "aimlapi":
                    detail = f"Не задан API-ключ AIMLAPI_API_KEY (HTTP {exc.code})"
                else:
                    detail = f"Не задан или отклонён API-ключ (HTTP {exc.code})"
                return _cloud_probe_result(ok=False, detail=detail)
            if exc.code == 429:
                if prov == "aimlapi" and not eff_key:
                    return _cloud_probe_result(
                        ok=False,
                        detail="API доступен (HTTP 429), но не задан API-ключ AIMLAPI_API_KEY",
                    )
                return _cloud_probe_result(
                    ok=True,
                    detail="API доступен, превышен лимит запросов (HTTP 429)",
                )
            safe_url = _redact_secret(models_url, eff_key)
            if 500 <= exc.code < 600:
                detail = f"Ошибка сервера HTTP {exc.code} при проверке {safe_url}"
            else:
                detail = f"HTTP {exc.code} при проверке {safe_url}"
            return _cloud_probe_result(ok=False, detail=detail)
        except Exception as exc:
            safe_err = _redact_secret(str(exc), eff_key)
            if prov == "aimlapi" and not eff_key:
                detail = (
                    f"Не задан API-ключ AIMLAPI_API_KEY; API недоступен ({safe_err})"
                )
            else:
                detail = f"Недоступен ({safe_err})"
            return _cloud_probe_result(ok=False, detail=detail)

        if prov == "aimlapi" and not eff_key:
            return _cloud_probe_result(
                ok=False, detail="API доступен, но не задан API-ключ AIMLAPI_API_KEY"
            )

        if eff_key:
            src_label = "в памяти сессии" if key_source == "session" else "из env"
            detail = f"Доступен (ключ {src_label})"
        else:
            detail = "Доступен (без API-ключа)"

        return _cloud_probe_result(ok=True, detail=detail)

    def _probe_docker(self) -> dict:
        profile_names = _read_apparmor_profile_names()
        apparmor_loaded = bool(profile_names and "qwen-browser" in profile_names)
        host_caps = detect_host_capabilities()
        with self._lock:
            building = bool(self._health["docker"].get("building"))

        def _cap_fields() -> dict:
            return {
                "apparmor_loaded": apparmor_loaded,
                "apparmor_enabled": host_caps["apparmor_enabled"],
                "apparmor_restrict_userns": host_caps["apparmor_restrict_userns"],
                "unprivileged_userns_disabled": host_caps["unprivileged_userns_disabled"],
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
            return {
                "ok": False,
                "image": IMAGE_NAME,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Docker недоступен: {exc}",
                **_cap_fields(),
            }

        if info_res.returncode != 0:
            err = (info_res.stderr or info_res.stdout or "docker info error").strip().splitlines()
            return {
                "ok": False,
                "image": IMAGE_NAME,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Нет доступа к Docker: {err[0] if err else info_res.returncode}",
                **_cap_fields(),
            }

        sec_opts: list[str] | None = None
        try:
            parsed = json.loads((info_res.stdout or "").strip() or "null")
            if isinstance(parsed, list):
                sec_opts = [str(x) for x in parsed]
        except ValueError:
            sec_opts = None
        host_caps = detect_host_capabilities(sec_opts)
        with self._lock:
            self._host_caps = dict(host_caps)

        try:
            insp = subprocess.run(
                ["docker", "image", "inspect", "-f", "{{.Created}}", IMAGE_NAME],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except Exception as exc:
            return {
                "ok": False,
                "image": IMAGE_NAME,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Ошибка проверки образа: {exc}",
                **_cap_fields(),
            }

        if insp.returncode != 0 or not insp.stdout.strip():
            return {
                "ok": False,
                "image": IMAGE_NAME,
                "image_exists": False,
                "image_stale": False,
                "building": building,
                "detail": f"Образ {IMAGE_NAME} не найден",
                **_cap_fields(),
            }

        image_stale = False
        newer_files: list[str] = []
        try:
            img_ts = _parse_iso_ts(insp.stdout.strip())
            for fname in WATCH_FILES:
                fpath = self.base_dir / fname
                if fpath.is_file() and int(fpath.stat().st_mtime) > img_ts:
                    image_stale = True
                    newer_files.append(fname)
        except Exception:
            pass

        # Probe via Docker only when AppArmor is active and sysfs/aa-status couldn't list profiles.
        if host_caps["apparmor_enabled"] and not apparmor_loaded and profile_names is None:
            with self._lock:
                cached_aa = self._docker_apparmor_ok
            if cached_aa:
                apparmor_loaded = True
            elif probe_apparmor_via_docker(IMAGE_NAME):
                apparmor_loaded = True
                with self._lock:
                    self._docker_apparmor_ok = True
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
            if (self.base_dir / "browser-seccomp.json").is_file():
                notes.append("AppArmor на хосте не активен — используется browser-seccomp")
        elif not apparmor_loaded:
            if host_caps["apparmor_restrict_userns"]:
                notes.append(
                    "ядро ограничивает userns — для Chromium выполните: sudo apparmor_parser -r -W qwen-browser.apparmor"
                )
            elif (self.base_dir / "browser-seccomp.json").is_file():
                notes.append(
                    "AppArmor qwen-browser не загружен — в auto используется browser-seccomp без sudo"
                )
            elif (self.base_dir / "qwen-browser.apparmor").is_file():
                notes.append(
                    "профиль AppArmor qwen-browser не загружен (sudo apparmor_parser -r -W qwen-browser.apparmor)"
                )
        if host_caps["rootless"]:
            notes.append("Rootless Docker: проверьте доступность OLLAMA_URL/CAIDO_URL")
        detail = f"{base_detail} ({'; '.join(notes)})" if notes else base_detail
        return {
            "ok": True,
            "image": IMAGE_NAME,
            "image_exists": True,
            "image_stale": image_stale,
            "building": building,
            "detail": detail,
            **_cap_fields(),
        }

    def check_caido_token_exists(self, docker_info: dict | None = None) -> bool | None:
        """Return True/False if token.json exists in qwen-state, or None if Docker unavailable."""
        if docker_info is not None and (
            not docker_info.get("ok") or not docker_info.get("image_exists")
        ):
            return None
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
                    IMAGE_NAME,
                    "-f",
                    "/state/auth/.caido-mcp/token.json",
                ],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            return test_res.returncode == 0
        except Exception:
            return None

    def _probe_caido(self, docker_info: dict) -> dict:
        caido_url = os.getenv("CAIDO_URL", "http://127.0.0.1:8080").rstrip("/")
        cert_exists = self.caido_cert_path.is_file() and os.access(
            self.caido_cert_path, os.R_OK
        )
        cert_warn = ""
        if self.caido_cert_path.is_file():
            try:
                mode = self.caido_cert_path.stat().st_mode
                if not (mode & 0o004):
                    cert_warn = " (caido.crt недоступен UID 10001)"
                    cert_exists = False
            except OSError:
                cert_exists = False

        reachable = False
        reach_err = ""
        handlers: list[urllib.request.BaseHandler] = [urllib.request.ProxyHandler({})]
        if caido_url.startswith("https://"):
            if cert_exists:
                ssl_ctx = ssl.create_default_context(cafile=str(self.caido_cert_path))
            else:
                ssl_ctx = ssl.create_default_context()
            handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            req = urllib.request.Request(f"{caido_url}/", method="GET")
            with opener.open(req, timeout=2.0):
                reachable = True
        except urllib.error.HTTPError:
            reachable = True
        except Exception as exc:
            reach_err = str(exc)

        token_state = self.check_caido_token_exists(docker_info)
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
            "url": caido_url,
            "token_exists": token_exists,
            "cert_exists": cert_exists,
            "detail": detail,
        }

    def refresh_health(self) -> dict:
        with self._lock:
            provider = str(self._session["flags"].get("provider") or "ollama")
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            fut_ollama = pool.submit(self._probe_ollama)
            fut_docker = pool.submit(self._probe_docker)
            fut_llm = pool.submit(self._probe_llm) if provider != "ollama" else None
            ollama = fut_ollama.result()
            docker = fut_docker.result()
            llm = (
                fut_llm.result()
                if fut_llm is not None
                else self._probe_llm(provider="ollama", ollama_info=ollama)
            )
        caido = self._probe_caido(docker)

        with self._lock:
            docker["building"] = bool(self._health["docker"].get("building"))
            self._health["ollama"] = ollama
            self._health["llm"] = llm
            self._health["docker"] = docker
            self._health["caido"] = caido
        self._broadcast_state()
        return self.get_state()["health"]

    # ------------------------------------------------------------------
    # SCOPE.md API
    # ------------------------------------------------------------------
    def get_scope(self) -> dict:
        with self._lock:
            self._scope["content"] = _read_scope_safe(self.scope_path)
            return dict(self._scope)

    def set_scope(self, content: str) -> dict:
        with self._lock:
            old_content = _read_scope_safe(self.scope_path)
            _write_scope_inplace(self.scope_path, content)
            has_messages = bool(self._messages) or self._session["history_bytes"] > 0
            if content != old_content and has_messages:
                self._scope["dirty_since_session"] = True
            self._scope["content"] = content
            scope_copy = dict(self._scope)
        self.append_log("scope", "Файл SCOPE.md обновлён на хосте.")
        self._broadcast_state()
        return scope_copy

    # ------------------------------------------------------------------
    # Container command building & supervision
    # ------------------------------------------------------------------
    def _resolve_security_mode(self, security: str, apparmor_loaded: bool) -> str:
        """Resolve requested security mode into effective mode (apparmor/unconfined/seccomp)."""
        mode = str(security or "auto").strip().lower()
        has_browser_seccomp = (self.base_dir / "browser-seccomp.json").is_file()
        if mode == "apparmor":
            return "apparmor"
        if mode == "unconfined":
            return "unconfined" if has_browser_seccomp else "seccomp"
        if mode == "seccomp":
            return "seccomp"
        if apparmor_loaded:
            return "apparmor"
        return "unconfined" if has_browser_seccomp else "seccomp"

    def _sandbox_recovery_hint(self, eff_sec: str | None = None) -> str:
        with self._lock:
            caps = dict(self._host_caps)
        if caps.get("unprivileged_userns_disabled"):
            return "Ядро хоста запрещает user namespaces (kernel.unprivileged_userns_clone=0)"
        if not caps.get("apparmor_enabled", True):
            return (
                "AppArmor на хосте не активен — используйте режим auto или unconfined "
                "(browser-seccomp) и проверьте поддержку user namespaces в ядре"
            )
        if eff_sec == "seccomp" and (self.base_dir / "browser-seccomp.json").is_file():
            return (
                "Переключитесь на режим изоляции auto или unconfined (browser-seccomp без sudo) "
                "либо загрузите профиль AppArmor: sudo apparmor_parser -r -W qwen-browser.apparmor"
            )
        return "Загрузите профиль AppArmor: sudo apparmor_parser -r -W qwen-browser.apparmor"

    def build_client_container_cmd(
        self,
        *,
        client_name: str,
        ipc_vol: str,
        flags: dict,
        apparmor_loaded: bool,
        apparmor_enabled: bool | None = None,
        selinux_enforcing: bool | None = None,
    ) -> list[str]:
        with self._lock:
            caps = dict(self._host_caps)
        aa_enabled = caps["apparmor_enabled"] if apparmor_enabled is None else bool(apparmor_enabled)
        selinux = caps["selinux_enforcing"] if selinux_enforcing is None else bool(selinux_enforcing)
        ro_opt = "ro,z" if selinux else "ro"

        eff_sec = self._resolve_security_mode(
            str(flags.get("security", "auto")), apparmor_loaded
        )
        if eff_sec == "apparmor":
            sec_opts = [
                "--security-opt",
                f"seccomp={self.base_dir / 'browser-seccomp.json'}",
                "--security-opt",
                "apparmor=qwen-browser",
            ]
        elif eff_sec == "unconfined":
            sec_opts = [
                "--security-opt",
                f"seccomp={self.base_dir / 'browser-seccomp.json'}",
            ]
            if aa_enabled:
                sec_opts += ["--security-opt", "apparmor=unconfined"]
        else:
            sec_opts = [
                "--security-opt",
                f"seccomp={self.base_dir / 'seccomp.json'}",
            ]

        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--name",
            client_name,
            *COMMON_DOCKER_FLAGS,
            "--network",
            "host",
            "--shm-size",
            "1g",
            *sec_opts,
            "-v",
            f"{ipc_vol}:/ipc:ro",
            "-v",
            "qwen-state:/state",
            "-v",
            f"{self.scope_path}:/app/SCOPE.md:{ro_opt}",
            "-e",
            "OLLAMA_URL",
            "-e",
            "CAIDO_URL",
            "-e",
            "LLM_PROVIDER",
            "-e",
            "LLM_MODEL",
            "-e",
            "LLM_BASE_URL",
            "-e",
            "AIMLAPI_API_KEY",
            "-e",
            "OPENAI_API_KEY",
            "-e",
            "LLM_HISTORY_LIMIT",
            "-e",
            "PYTHONUNBUFFERED=1",
        ]
        if self.caido_cert_path.is_file():
            cmd += ["-v", f"{self.caido_cert_path}:/ca.crt:{ro_opt}"]
        qwen_xauth = os.environ.get("QWEN_XAUTH", "")
        if qwen_xauth:
            cmd += [
                "-e",
                "DISPLAY",
                "-e",
                "XAUTHORITY=/xauth",
                "-v",
                f"{qwen_xauth}:/xauth:ro",
                "-v",
                "/tmp/.X11-unix:/tmp/.X11-unix:ro",
            ]
        cmd += [IMAGE_NAME, "--rpc"]
        for flag in ("caido", "network", "proxy", "login"):
            if flags.get(flag):
                cmd.append(f"--{flag}")
        if flags.get("bypass_permissions", True):
            cmd.append("--bypass-permissions")
        else:
            cmd.append("--no-bypass")
        provider = str(flags.get("provider") or "ollama").strip().lower()
        if provider not in VALID_PROVIDERS:
            provider = "ollama"
        cmd += ["--provider", provider]
        model = str(flags.get("model") or "").strip()
        if model:
            cmd += ["--model", model]
        base_url = str(flags.get("base_url") or "").strip()
        if base_url:
            cmd += ["--base-url", base_url]
        return cmd

    def _cleanup_resources(
        self,
        client_proc: subprocess.Popen | None,
        client_name: str | None,
        shell_cid: str | None,
        ipc_vol: str | None,
    ) -> None:
        if client_proc is not None:
            try:
                if client_proc.stdin and not client_proc.stdin.closed:
                    try:
                        client_proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                        client_proc.stdin.flush()
                    except OSError:
                        pass
                    try:
                        client_proc.stdin.close()
                    except OSError:
                        pass
                try:
                    client_proc.wait(timeout=2.5)
                except subprocess.TimeoutExpired:
                    if client_name:
                        subprocess.run(
                            ["docker", "rm", "-f", client_name],
                            capture_output=True,
                            timeout=5,
                            check=False,
                        )
                    client_proc.terminate()
                    try:
                        client_proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        client_proc.kill()
            except Exception:
                pass
        elif client_name:
            subprocess.run(
                ["docker", "rm", "-f", client_name],
                capture_output=True,
                timeout=5,
                check=False,
            )

        if shell_cid:
            try:
                subprocess.run(
                    ["docker", "rm", "-f", shell_cid],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass

        if ipc_vol:
            try:
                subprocess.run(
                    ["docker", "volume", "rm", ipc_vol],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass

    def _stop_session_unlocked(self, *, reset_status: bool = True) -> None:
        with self._lock:
            self._session_gen += 1
            client_proc = self._client_proc
            client_name = self._client_name
            shell_cid = self._shell_cid
            ipc_vol = self._ipc_volume
            self._client_proc = None
            self._client_name = None
            self._shell_cid = None
            self._ipc_volume = None
            if reset_status:
                self._session["status"] = "stopped"
                self._session["phase"] = "idle"
                self._session["effective_security"] = None
                self._session["tools"] = []
                self._session["mcp_servers"] = {}
                self._session["history_bytes"] = 0
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._finalize_streaming_messages_unlocked()

        self._cleanup_resources(client_proc, client_name, shell_cid, ipc_vol)
        if reset_status:
            self._broadcast_state()

    def stop_session(self) -> dict:
        self.append_log("session", "Остановка сессии...")
        self._stop_session_unlocked(reset_status=True)
        return self.get_state()

    def start_session(self, req_flags: dict | None = None) -> tuple[bool, str | None]:
        with self._lock:
            if self._health["docker"].get("building"):
                return False, "Дождитесь завершения сборки образа"
            new_flags = dict(self._session["flags"])
            if req_flags:
                for key in ("caido", "network", "proxy", "login"):
                    if key in req_flags:
                        new_flags[key] = bool(req_flags[key])
                if req_flags.get("bypass_permissions") is not None:
                    new_flags["bypass_permissions"] = bool(
                        req_flags["bypass_permissions"]
                    )
                if "security" in req_flags:
                    sec = str(req_flags["security"])
                    if sec not in VALID_SECURITY_MODES:
                        return False, f"Неизвестный режим изоляции: {sec}"
                    new_flags["security"] = sec
                if "provider" in req_flags and req_flags["provider"] is not None:
                    prov = str(req_flags["provider"]).strip().lower()
                    if prov not in VALID_PROVIDERS:
                        return False, f"Неизвестный провайдер: {prov}"
                    new_flags["provider"] = prov
                if "model" in req_flags:
                    raw_model = (
                        "" if req_flags["model"] is None else str(req_flags["model"])
                    )
                    model_val = raw_model.strip()
                    if model_val.startswith("-") or any(ord(c) < 32 for c in model_val):
                        return False, "Некорректное имя модели"
                    new_flags["model"] = model_val
                if "base_url" in req_flags:
                    raw_url = (
                        ""
                        if req_flags["base_url"] is None
                        else str(req_flags["base_url"])
                    )
                    url_val = raw_url.strip()
                    if url_val and not _validate_base_url(url_val):
                        return (
                            False,
                            "Некорректный Base URL (ожидается http:// или https://)",
                        )
                    new_flags["base_url"] = url_val.rstrip("/") if url_val else ""

            if new_flags.get("provider") not in VALID_PROVIDERS:
                return False, f"Неизвестный провайдер: {new_flags.get('provider')}"
            if new_flags.get("base_url") and not _validate_base_url(
                str(new_flags["base_url"])
            ):
                return (
                    False,
                    "Некорректный Base URL (ожидается http:// или https://)",
                )

        self._stop_session_unlocked(reset_status=False)

        with self._lock:
            self._session_gen += 1
            gen = self._session_gen
            self._session["status"] = "starting"
            self._session["phase"] = "idle"
            self._session["flags"] = dict(new_flags)
            self._session["effective_security"] = None
            self._session["history_limit"] = _history_limit_for_provider(
                str(new_flags.get("provider") or "ollama")
            )
            self._session["tools"] = []
            self._session["mcp_servers"] = {}
            self._session["history_bytes"] = 0
            self._session["last_error"] = None
            self._messages = []
            self._pending_approval = None
            self._pending_args_by_id.clear()
            self._scope["dirty_since_session"] = False

            eff_key, key_source = self._effective_api_key_unlocked()
            prov = str(new_flags.get("provider") or "ollama")
            resolved_url = _resolve_base_url(prov, str(new_flags.get("base_url") or ""))
            resolved_model = _resolve_model(prov, str(new_flags.get("model") or ""))
            prev_llm = dict(self._health.get("llm") or {})
            changed_target = (
                prev_llm.get("provider") != prov
                or prev_llm.get("url") != resolved_url
            )
            prev_llm.update(
                {
                    "provider": prov,
                    "url": resolved_url,
                    "model": resolved_model,
                    "api_key_set": bool(eff_key),
                    "key_source": key_source,
                }
            )
            if changed_target:
                prev_llm["ok"] = False
                prev_llm["detail"] = "Проверка не выполнялась"
            if prov == "aimlapi" and not eff_key:
                prev_llm["ok"] = False
                prev_llm["detail"] = "Не задан API-ключ AIMLAPI_API_KEY"
            self._health["llm"] = prev_llm

        self._broadcast_state()
        t = threading.Thread(
            target=self._run_session_thread,
            args=(gen, dict(new_flags)),
            daemon=True,
        )
        t.start()
        return True, None

    def _fail_session(self, gen: int, message: str) -> None:
        self.append_log("session", f"Ошибка: {message}")
        with self._lock:
            if gen != self._session_gen:
                return
            self._session["status"] = "error"
            self._session["phase"] = "idle"
            self._session["last_error"] = message
            self._pending_approval = None
            self._pending_args_by_id.clear()
            self._finalize_streaming_messages_unlocked()
        self._broadcast_state()

    def _run_session_thread(self, gen: int, flags: dict) -> None:
        shell_cid: str | None = None
        client_name: str | None = None
        ipc_vol: str | None = None
        client_proc: subprocess.Popen | None = None
        stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        eff_key = ""

        try:
            provider = str(flags.get("provider") or "ollama").strip().lower()
            if provider not in VALID_PROVIDERS:
                self._fail_session(gen, f"Неизвестный провайдер: {provider}")
                return
            eff_key, key_source = self._effective_api_key()
            if provider == "aimlapi" and key_source == "none":
                self._fail_session(
                    gen,
                    "Не задан API-ключ AIMLAPI_API_KEY. Укажите ключ в панели «Провайдер и модель» или через переменную окружения AIMLAPI_API_KEY.",
                )
                return

            try:
                created_scope = _ensure_scope_file(
                    self.scope_path, self.base_dir / "SCOPE.md.example"
                )
            except OSError as exc:
                self._fail_session(gen, str(exc))
                return
            if created_scope:
                with self._lock:
                    self._scope["content"] = _read_scope_safe(self.scope_path)

            docker_probe = self._probe_docker()
            with self._lock:
                self._health["docker"] = docker_probe
            if not docker_probe.get("ok"):
                self._fail_session(gen, docker_probe.get("detail") or "Docker недоступен")
                return

            if flags.get("caido"):
                token_exists = self.check_caido_token_exists(docker_probe)
                if token_exists is False:
                    self._fail_session(
                        gen,
                        "Токен Caido не найден в томе qwen-state. Выполните «Авторизация Caido» перед запуском с --caido.",
                    )
                    return

            vol_res = subprocess.run(
                ["docker", "volume", "create"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if vol_res.returncode != 0:
                err = (vol_res.stderr or vol_res.stdout or "volume create failed").strip()
                self._fail_session(gen, f"Не удалось создать IPC том: {err}")
                return
            ipc_vol = vol_res.stdout.strip()

            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._ipc_volume = ipc_vol

            net_mode = "bridge" if flags.get("network") else "none"
            shell_name = f"qwen-ui-shell-{os.getpid()}-{gen}"
            shell_cmd = [
                "docker",
                "run",
                "-d",
                "--name",
                shell_name,
                *COMMON_DOCKER_FLAGS,
                "--network",
                net_mode,
                "-v",
                f"{ipc_vol}:/ipc",
                "-v",
                "qwen-data:/data",
                IMAGE_NAME,
                "serve-shell",
            ]
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._shell_cid = shell_name
            shell_res = subprocess.run(
                shell_cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if shell_res.returncode != 0:
                err = (shell_res.stderr or shell_res.stdout or "serve-shell failed").strip()
                self._fail_session(gen, f"Ошибка запуска serve-shell: {err}")
                return
            shell_cid = shell_res.stdout.strip() or shell_name

            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._shell_cid = shell_cid

            apparmor_loaded = bool(docker_probe.get("apparmor_loaded"))
            client_name = f"qwen-ui-client-{os.getpid()}-{gen}"
            client_cmd = self.build_client_container_cmd(
                client_name=client_name,
                ipc_vol=ipc_vol,
                flags=flags,
                apparmor_loaded=apparmor_loaded,
                apparmor_enabled=bool(docker_probe.get("apparmor_enabled", True)),
                selinux_enforcing=bool(docker_probe.get("selinux", False)),
            )

            eff_sec = self._resolve_security_mode(
                str(flags.get("security", "auto")), apparmor_loaded
            )
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._session["effective_security"] = eff_sec
            self._broadcast_state()

            eff_model = _resolve_model(provider, str(flags.get("model") or ""))
            self.append_log(
                "session",
                f"Запуск контейнеров (провайдер={provider}, модель={eff_model}, изоляция={eff_sec}, сеть_bash={net_mode}, caido={flags.get('caido')}, proxy={flags.get('proxy')}, login={flags.get('login')})",
            )

            child_env = os.environ.copy()
            child_env["LLM_PROVIDER"] = provider
            child_env["LLM_MODEL"] = str(flags.get("model") or "").strip()
            child_env["LLM_BASE_URL"] = str(flags.get("base_url") or "").strip()
            child_env["LLM_HISTORY_LIMIT"] = str(_history_limit_for_provider(provider))
            with self._lock:
                key_override = self._api_key_override
            if key_override:
                child_env["AIMLAPI_API_KEY"] = key_override
                child_env["OPENAI_API_KEY"] = key_override

            client_proc = subprocess.Popen(
                client_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                if gen != self._session_gen or self._shutdown_event.is_set():
                    return
                self._client_proc = client_proc
                self._client_name = client_name

            sandbox_hint_logged = False

            def _read_stderr() -> None:
                nonlocal sandbox_hint_logged
                assert client_proc.stderr is not None
                for raw in client_proc.stderr:
                    line = _redact_secret(
                        _strip_ansi(raw).rstrip("\r\n"), eff_key
                    )
                    if line:
                        stderr_tail.append(line)
                        self.append_log("client", line)
                        low = line.lower()
                        if (
                            not sandbox_hint_logged
                            and "credentials.cc" in low
                            and "permission denied" in low
                            and (self.base_dir / "qwen-browser.apparmor").is_file()
                        ):
                            sandbox_hint_logged = True
                            self.append_log(
                                "session",
                                f"Chromium: ошибка песочницы (credentials.cc Permission denied). {self._sandbox_recovery_hint(eff_sec)}",
                            )

            err_thread = threading.Thread(target=_read_stderr, daemon=True)
            err_thread.start()

            assert client_proc.stdout is not None
            for raw_line in client_proc.stdout:
                with self._lock:
                    if gen != self._session_gen:
                        break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    self.append_log("client", _redact_secret(line, eff_key))
                    continue
                if isinstance(event, dict) and "event" in event:
                    self._handle_rpc_event(gen, event)
                else:
                    self.append_log("client", _redact_secret(line, eff_key))

            rc = client_proc.wait()
            err_thread.join(timeout=1.5)

            with self._lock:
                still_current = gen == self._session_gen and not self._shutdown_event.is_set()
                was_starting = self._session["status"] == "starting"
            if still_current:
                if rc != 0 or was_starting:
                    tail_list = list(stderr_tail)
                    tail_txt = "; ".join(tail_list[-3:])
                    tail_lower = "\n".join(tail_list).lower()
                    if eff_sec == "apparmor" and "apparmor" in tail_lower:
                        with self._lock:
                            self._docker_apparmor_ok = False
                    msg = f"Контейнер клиента завершился (код {rc})"
                    if tail_txt:
                        msg = f"{msg}: {tail_txt}"
                    if (
                        (
                            "apparmor" in tail_lower
                            or (
                                "credentials.cc" in tail_lower
                                and "permission denied" in tail_lower
                            )
                        )
                        and (self.base_dir / "qwen-browser.apparmor").is_file()
                    ):
                        msg = f"{msg} ({self._sandbox_recovery_hint(eff_sec)})"
                    self._fail_session(gen, msg)
                else:
                    with self._lock:
                        if gen == self._session_gen:
                            self._session["status"] = "stopped"
                            self._session["phase"] = "idle"
                            self._session["effective_security"] = None
                            self._pending_approval = None
                            self._finalize_streaming_messages_unlocked()
                    self.append_log("session", "Контейнер клиента завершил работу.")
                    self._broadcast_state()
        except Exception as exc:
            self._fail_session(
                gen, f"Сбой супервизора: {_redact_secret(str(exc), eff_key)}"
            )
        finally:
            with self._lock:
                if self._client_proc is client_proc:
                    self._client_proc = None
                if self._client_name == client_name:
                    self._client_name = None
                if self._shell_cid == shell_cid:
                    self._shell_cid = None
                if self._ipc_volume == ipc_vol:
                    self._ipc_volume = None
            self._cleanup_resources(client_proc, client_name, shell_cid, ipc_vol)

    @staticmethod
    def _new_assistant_message(
        msg_id: str,
        *,
        content: str = "",
        tool_calls: list | None = None,
        streaming: bool = False,
    ) -> dict:
        """Build a JSON-serializable assistant chat message dict."""
        return {
            "id": msg_id,
            "role": "assistant",
            "content": content,
            "tool_calls": list(tool_calls or []),
            "streaming": streaming,
            "ts": _now_iso(),
        }

    def _find_message_unlocked(
        self, msg_id: str, *, streaming_only_if_empty: bool = False
    ) -> dict | None:
        """Return the message matching msg_id under self._lock, or None."""
        for msg in self._messages:
            if msg.get("id") != msg_id:
                continue
            if msg_id == "" and streaming_only_if_empty and msg.get("streaming") is not True:
                continue
            return msg
        return None

    def _finalize_streaming_messages_unlocked(self) -> None:
        """Clear streaming flag on any partial messages when session stops or fails."""
        for msg in self._messages:
            if msg.get("streaming"):
                msg["streaming"] = False

    def _sync_history_limit_unlocked(self, ev: dict) -> None:
        """Sync session history_limit from an RPC event when positive integer."""
        raw_limit = ev.get("history_limit")
        if raw_limit is None or isinstance(raw_limit, bool):
            return
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            return
        if limit > 0:
            self._session["history_limit"] = limit

    def _sync_history_bytes_unlocked(
        self, ev: dict, *, default_zero: bool = False
    ) -> None:
        """Sync session history_bytes from an RPC event when non-negative integer."""
        raw_bytes = ev.get("history_bytes")
        if raw_bytes is None:
            if default_zero:
                self._session["history_bytes"] = 0
            return
        if isinstance(raw_bytes, bool):
            return
        try:
            val = int(raw_bytes)
        except (TypeError, ValueError):
            return
        if val >= 0:
            self._session["history_bytes"] = val

    def _handle_rpc_event(self, gen: int, ev: dict) -> None:
        etype = ev.get("event")
        delta_payload: str | None = None
        should_broadcast = True

        with self._lock:
            if gen != self._session_gen:
                return

            if etype == "mcp_ready":
                label = str(ev.get("label") or "MCP")
                tools = list(ev.get("tools") or [])
                self._session["mcp_servers"][label] = tools
                merged: list[str] = []
                for tlist in self._session["mcp_servers"].values():
                    for tname in tlist:
                        if tname not in merged:
                            merged.append(tname)
                self._session["tools"] = merged
                self.append_log("mcp", f"{label}: {', '.join(tools)}")

            elif etype == "ready":
                self._session["status"] = "running"
                self._session["phase"] = "idle"
                self._session["last_error"] = None
                if isinstance(ev.get("tools"), list):
                    self._session["tools"] = list(ev["tools"])
                if "bypass_permissions" in ev:
                    self._session["flags"]["bypass_permissions"] = bool(
                        ev["bypass_permissions"]
                    )
                self._sync_history_limit_unlocked(ev)
                self._scope["dirty_since_session"] = False
                self.append_log("session", "Сессия готова к работе.")

            elif etype == "bypass_changed":
                self._session["flags"]["bypass_permissions"] = bool(ev.get("enabled"))

            elif etype == "tool_start":
                call_id = ev.get("id")
                args = ev.get("arguments")
                if call_id is not None and isinstance(args, dict):
                    self._pending_args_by_id[str(call_id)] = args
                self._session["phase"] = "running_tool"
                if ev.get("auto_approved"):
                    self.append_log("tool", f"Запуск {ev.get('name')} (Bypass)")

            elif etype == "status":
                state = str(ev.get("state") or "idle")
                self._session["phase"] = state

            elif etype == "assistant_start":
                msg_id = str(ev.get("id") or uuid.uuid4())
                existing = self._find_message_unlocked(msg_id)
                if existing is None:
                    self._messages.append(
                        self._new_assistant_message(msg_id, streaming=True)
                    )
                else:
                    existing["streaming"] = True
                self._session["phase"] = "streaming"

            elif etype == "assistant_delta":
                msg_id = str(ev.get("id") or "")
                raw_delta = ev.get("delta")
                delta = "" if raw_delta is None else str(raw_delta)
                msg = self._find_message_unlocked(msg_id, streaming_only_if_empty=True)
                if msg is None:
                    msg = self._new_assistant_message(msg_id, streaming=True)
                    self._messages.append(msg)
                msg["content"] = (msg.get("content") or "") + delta
                msg["streaming"] = True
                self._session["phase"] = "streaming"
                delta_payload = json.dumps(
                    {"id": msg_id, "delta": delta}, ensure_ascii=False
                )
                should_broadcast = False

            elif etype == "assistant":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                msg_id = str(ev.get("id") or "")
                content = str(ev.get("content") or "")
                tool_calls = list(ev.get("tool_calls") or [])
                existing = self._find_message_unlocked(
                    msg_id, streaming_only_if_empty=True
                )
                if existing is not None:
                    existing["content"] = content
                    existing["tool_calls"] = tool_calls
                    existing["streaming"] = False
                    existing["ts"] = _now_iso()
                else:
                    self._messages.append(
                        self._new_assistant_message(
                            msg_id or str(uuid.uuid4()),
                            content=content,
                            tool_calls=tool_calls,
                            streaming=False,
                        )
                    )

            elif etype == "approval_request":
                call_id = str(ev.get("id") or uuid.uuid4())
                name = str(ev.get("name") or "")
                args = ev.get("arguments")
                if not isinstance(args, dict):
                    args = {}
                self._session["phase"] = "waiting_approval"
                self._pending_approval = {
                    "id": call_id,
                    "name": name,
                    "arguments": args,
                }
                self._pending_args_by_id[call_id] = args

            elif etype == "tool_result":
                call_id = str(ev.get("id") or uuid.uuid4())
                name = str(ev.get("name") or "")
                approved = bool(ev.get("approved"))
                auto_approved = bool(ev.get("auto_approved"))
                output = str(ev.get("output") or "")
                args = self._pending_args_by_id.pop(call_id, None)
                if (
                    self._pending_approval is not None
                    and self._pending_approval.get("id") == call_id
                ):
                    if args is None:
                        args = self._pending_approval.get("arguments")
                    self._pending_approval = None
                msg: dict = {
                    "id": call_id,
                    "role": "tool",
                    "name": name,
                    "approved": approved,
                    "auto_approved": auto_approved,
                    "content": output,
                    "ts": _now_iso(),
                }
                if args is not None:
                    msg["arguments"] = args
                self._messages.append(msg)
                if name.startswith("browser_") and (
                    "credentials.cc" in output
                    or (
                        "Permission denied" in output
                        and "Target page, context or browser has been closed" in output
                    )
                ):
                    eff_sec_cur = self._session.get("effective_security")
                    sandbox_err = (
                        f"Chromium sandbox заблокирован. "
                        f"{self._sandbox_recovery_hint(eff_sec_cur)} и перезапустите сессию."
                    )
                    self._session["last_error"] = sandbox_err
                    if eff_sec_cur == "apparmor":
                        self._docker_apparmor_ok = False
                        if isinstance(self._health.get("docker"), dict):
                            self._health["docker"]["apparmor_loaded"] = False
                    self.append_log("error", sandbox_err)

            elif etype == "history_limit":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                notice = str(ev.get("message") or "Лимит истории. Начни заново через /new.")
                self._session["last_error"] = notice
                self._messages.append(
                    {
                        "id": str(uuid.uuid4()),
                        "role": "error",
                        "content": notice,
                        "ts": _now_iso(),
                    }
                )

            elif etype == "history_cleared":
                self._messages = []
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._sync_history_bytes_unlocked(ev, default_zero=True)
                self._sync_history_limit_unlocked(ev)
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False
                self.append_log("session", "История чата очищена (/new).")

            elif etype == "error":
                self._sync_history_bytes_unlocked(ev)
                self._sync_history_limit_unlocked(ev)
                raw_err_id = ev.get("id")
                if raw_err_id is not None:
                    err_id = str(raw_err_id)
                    self._messages = [
                        m
                        for m in self._messages
                        if not (m.get("id") == err_id and m.get("streaming") is True)
                    ]
                if self._session["phase"] in ("thinking", "streaming", "running_tool"):
                    self._session["phase"] = "idle"
                    self._finalize_streaming_messages_unlocked()
                eff_key, _ = self._effective_api_key_unlocked()
                err_msg = _redact_secret(
                    str(ev.get("message") or "Неизвестная ошибка"), eff_key
                )
                self._session["last_error"] = err_msg
                self._messages.append(
                    {
                        "id": str(uuid.uuid4()),
                        "role": "error",
                        "content": err_msg,
                        "ts": _now_iso(),
                    }
                )
                self.append_log("error", err_msg)

        if delta_payload is not None:
            if not self._shutdown_event.is_set():
                self._publish("assistant_delta", delta_payload)
        elif should_broadcast:
            self._broadcast_state()

    # ------------------------------------------------------------------
    # Chat actions
    # ------------------------------------------------------------------
    def _send_rpc_cmd(self, payload: dict) -> tuple[bool, str | None]:
        with self._lock:
            proc = self._client_proc
            if proc is None or proc.stdin is None or proc.stdin.closed:
                return False, "Контейнер сессии не подключён"
            try:
                proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                return True, None
            except OSError as exc:
                return False, f"Ошибка записи в stdin контейнера: {exc}"

    def send_prompt(self, text: str) -> tuple[int, dict]:
        if not isinstance(text, str) or not text.strip():
            return 400, {"error": "Текст запроса не должен быть пустым"}
        if text.strip() == "/new":
            return self.new_chat()

        with self._lock:
            if self._session["status"] != "running":
                return 409, {"error": "Сессия не запущена"}
            if self._session["phase"] != "idle" or self._pending_approval is not None:
                return 409, {"error": "Дождитесь завершения текущего шага"}
            user_msg = {
                "id": str(uuid.uuid4()),
                "role": "user",
                "content": text,
                "ts": _now_iso(),
            }
            self._messages.append(user_msg)
            self._session["phase"] = "thinking"
            self._session["last_error"] = None

        self._broadcast_state()
        ok, err = self._send_rpc_cmd({"cmd": "prompt", "text": text})
        if not ok:
            with self._lock:
                self._session["phase"] = "idle"
                self._session["last_error"] = err
            self._broadcast_state()
            return 500, {"error": err or "Ошибка отправки команды"}
        return 200, {"ok": True}

    def send_approval(self, call_id: str, allow: bool) -> tuple[int, dict]:
        if not isinstance(call_id, str) or not call_id or not isinstance(allow, bool):
            return 400, {"error": "Требуются поля id (str) и allow (bool)"}

        with self._lock:
            pa = self._pending_approval
            if pa is None or pa.get("id") != call_id:
                return 409, {"error": "Нет ожидающего подтверждения с таким id"}
            self._pending_args_by_id[call_id] = pa.get("arguments") or {}
            self._pending_approval = None
            if allow:
                self._session["phase"] = "running_tool"

        self._broadcast_state()
        ok, err = self._send_rpc_cmd({"cmd": "approval", "id": call_id, "allow": allow})
        if not ok:
            return 500, {"error": err or "Ошибка отправки подтверждения"}
        return 200, {"ok": True}

    def set_bypass_permissions(self, enabled: bool) -> tuple[int, dict]:
        """Toggle Bypass Permissions immediately and sync with a running RPC client."""
        if not isinstance(enabled, bool):
            return 400, {"error": "Поле enabled должно быть булевым"}

        with self._lock:
            self._session["flags"]["bypass_permissions"] = enabled
            is_running = self._session["status"] == "running"
            if is_running:
                if enabled and self._pending_approval is not None:
                    pa = self._pending_approval
                    call_id = pa.get("id")
                    if call_id:
                        self._pending_args_by_id[str(call_id)] = pa.get("arguments") or {}
                    self._pending_approval = None
                    self._session["phase"] = "running_tool"
                has_proc = self._client_proc is not None
                ok, err = self._send_rpc_cmd({"cmd": "set_bypass", "enabled": enabled})
                if not ok and has_proc and err:
                    self.append_log("error", err)

        self.append_log(
            "session",
            "Bypass Permissions включён." if enabled else "Bypass Permissions выключен.",
        )
        self._broadcast_state()
        return 200, self.get_state()

    def new_chat(self) -> tuple[int, dict]:
        with self._lock:
            status = self._session["status"]
            phase = self._session["phase"]
            if status == "running":
                if phase != "idle" or self._pending_approval is not None:
                    return 409, {"error": "Нельзя очистить чат во время выполнения запроса"}
                send_to_container = True
            else:
                send_to_container = False
                self._messages = []
                self._pending_approval = None
                self._pending_args_by_id.clear()
                self._session["history_bytes"] = 0
                self._session["last_error"] = None
                self._scope["dirty_since_session"] = False

        if send_to_container:
            ok, err = self._send_rpc_cmd({"cmd": "new"})
            if not ok:
                return 500, {"error": err or "Ошибка отправки /new"}
        else:
            self._broadcast_state()
        return 200, {"ok": True}

    # ------------------------------------------------------------------
    # Background docker build & caido-login
    # ------------------------------------------------------------------
    def start_build(self) -> tuple[int, dict]:
        with self._lock:
            if self._health["docker"].get("building"):
                return 409, {"error": "Сборка образа уже выполняется"}
            self._health["docker"]["building"] = True

        self.append_log("build", f"Запуск сборки образа {IMAGE_NAME}...")
        self._broadcast_state()
        threading.Thread(target=self._run_build_thread, daemon=True).start()
        return 200, {"ok": True, "building": True}

    def _run_build_thread(self) -> None:
        proc: subprocess.Popen | None = None
        try:
            proc = subprocess.Popen(
                ["docker", "build", "-t", IMAGE_NAME, "."],
                cwd=str(self.base_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                self._build_proc = proc
            assert proc.stdout is not None
            for line in proc.stdout:
                self.append_log("build", line)
            rc = proc.wait()
            if rc == 0:
                self.append_log("build", f"Образ {IMAGE_NAME} успешно собран.")
            else:
                self.append_log("build", f"Ошибка сборки образа (код {rc}).")
        except Exception as exc:
            self.append_log("build", f"Ошибка запуска сборки: {exc}")
        finally:
            with self._lock:
                self._build_proc = None
                self._health["docker"]["building"] = False
            self.refresh_health()

    def _parse_caido_login_text(self, text: str) -> None:
        clean = _strip_ansi(text)
        url_match = _URL_RE.search(clean)
        code_match = (
            _CODE_LABELED_RE.search(clean)
            or _CODE_IS_RE.search(clean)
            or _CODE_HYPHEN_RE.search(clean)
        )
        changed = False
        with self._lock:
            if url_match and not self._caido_login["url"]:
                found_url = url_match.group(0).rstrip(".,;:")
                self._caido_login["url"] = found_url
                changed = True
                if not self._caido_login["code"]:
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(found_url).query)
                    for qk in ("user_code", "code"):
                        if qs.get(qk):
                            self._caido_login["code"] = qs[qk][0]
                            break
            if code_match:
                candidate = code_match.group(1)
                if candidate != self._caido_login["code"]:
                    self._caido_login["code"] = candidate
                    changed = True
        if changed:
            self._broadcast_state()

    def start_caido_login(self) -> tuple[int, dict]:
        with self._lock:
            if self._caido_login["running"]:
                return 409, {"error": "Авторизация Caido уже выполняется"}
            self._caido_login = {"running": True, "url": None, "code": None}

        self.append_log("caido-login", "Запуск авторизации Caido MCP (--caido-login)...")
        self._broadcast_state()
        threading.Thread(target=self._run_caido_login_thread, daemon=True).start()
        return 200, {"ok": True}

    def _run_caido_login_thread(self) -> None:
        name = f"qwen-ui-caido-login-{os.getpid()}"
        proc: subprocess.Popen | None = None
        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--name",
            name,
            *COMMON_DOCKER_FLAGS,
            "--network",
            "host",
            "--security-opt",
            f"seccomp={self.base_dir / 'seccomp.json'}",
            "-v",
            "qwen-state:/state",
            "-e",
            "CAIDO_URL",
        ]
        if self.caido_cert_path.is_file():
            with self._lock:
                ro_opt = "ro,z" if self._host_caps.get("selinux_enforcing") else "ro"
            cmd += ["-v", f"{self.caido_cert_path}:/ca.crt:{ro_opt}"]
        cmd += [IMAGE_NAME, "--caido-login"]

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
            with self._lock:
                self._login_proc = proc
                self._login_name = name

            assert proc.stdout is not None
            buf = ""
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                buf += text
                while "\n" in buf or "\r" in buf:
                    n_idx = buf.find("\n")
                    r_idx = buf.find("\r")
                    idxs = [i for i in (n_idx, r_idx) if i != -1]
                    cut = min(idxs)
                    line = buf[:cut]
                    buf = buf[cut + 1 :]
                    if line.strip():
                        self.append_log("caido-login", line)
                        self._parse_caido_login_text(line)
                if buf.strip():
                    self._parse_caido_login_text(buf)

            if buf.strip():
                self.append_log("caido-login", buf)
                self._parse_caido_login_text(buf)

            rc = proc.wait()
            if rc == 0:
                self.append_log("caido-login", "Авторизация Caido завершена успешно.")
            else:
                self.append_log("caido-login", f"Авторизация Caido завершена с кодом {rc}.")
        except Exception as exc:
            self.append_log("caido-login", f"Ошибка запуска авторизации Caido: {exc}")
        finally:
            with self._lock:
                self._login_proc = None
                self._login_name = None
                self._caido_login["running"] = False
            self.refresh_health()

    def stop_caido_login(self) -> tuple[int, dict]:
        with self._lock:
            proc = self._login_proc
            name = self._login_name
            was_running = self._caido_login["running"]
            self._caido_login["running"] = False

        if name:
            try:
                subprocess.run(
                    ["docker", "rm", "-f", name],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if was_running:
            self.append_log("caido-login", "Авторизация Caido остановлена пользователем.")
            self._broadcast_state()
        return 200, {"ok": True}

    def shutdown(self) -> None:
        if self._shutdown_event.is_set():
            return
        self._shutdown_event.set()
        self.stop_caido_login()
        with self._lock:
            bproc = self._build_proc
        if bproc is not None:
            try:
                bproc.terminate()
            except Exception:
                pass
        self._stop_session_unlocked(reset_status=False)
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass


# ----------------------------------------------------------------------
# HTTP Handler & Server
# ----------------------------------------------------------------------
class QwenUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "QwenUIHTTPServer"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    @property
    def controller(self) -> AppController:
        return self.server.controller

    def _get_cookie_token(self) -> str:
        raw = self.headers.get("Cookie")
        if not raw:
            return ""
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(raw)
        except http.cookies.CookieError:
            return ""
        morsel = cookie.get("qwen_ui_token")
        return morsel.value if morsel else ""

    def _get_header_token(self) -> str:
        hdr = self.headers.get("X-Qwen-Token")
        if hdr:
            return hdr.strip()
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _token_ok(self, candidate: str) -> bool:
        if not candidate:
            return False
        return secrets.compare_digest(candidate, self.controller.token)

    def _is_api_authorized(self, query_token: str = "") -> bool:
        return (
            self._token_ok(self._get_cookie_token())
            or self._token_ok(self._get_header_token())
            or self._token_ok(query_token)
        )

    def _is_same_origin_post(self) -> bool:
        port = self.controller.port
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        for hdr in ("Origin", "Referer"):
            val = self.headers.get(hdr)
            if val is None:
                continue
            val = val.strip()
            if not val or val == "null":
                return False
            parsed = urllib.parse.urlsplit(val)
            if parsed.scheme != "http" or parsed.netloc not in allowed:
                return False
        return True

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
        close_conn: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if close_conn or status >= 400:
            self.close_connection = True
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            data,
            extra_headers=extra_headers,
        )

    def _read_json_body(self) -> tuple[dict | None, str | None]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}, None
        try:
            length = int(raw_len)
        except ValueError:
            return None, "Некорректный заголовок Content-Length"
        if length < 0 or length > 2 * 1024 * 1024:
            return None, "Размер тела запроса превышает лимит"
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, "Некорректный JSON"
        if not isinstance(obj, dict):
            return None, "Ожидается JSON-объект"
        return obj, None

    def _serve_web_file(
        self, filename: str, content_type: str, *, set_cookie: bool = False
    ) -> None:
        target = (self.controller.web_dir / filename).resolve()
        web_root = self.controller.web_dir.resolve()
        if web_root not in target.parents or not target.is_file():
            self._send_json(404, {"error": f"Файл {filename} не найден"})
            return
        data = target.read_bytes()
        headers = {}
        if set_cookie:
            headers["Set-Cookie"] = (
                f"qwen_ui_token={self.controller.token}; HttpOnly; SameSite=Strict; Path=/"
            )
        self._send_bytes(200, content_type, data, extra_headers=headers)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        query_token = (params.get("token") or [""])[0]

        if path in ("/", "/index.html"):
            if query_token:
                if not self._token_ok(query_token):
                    self._send_bytes(
                        403,
                        "text/plain; charset=utf-8",
                        b"Forbidden: invalid session token\n",
                    )
                    return
                self._serve_web_file(
                    "index.html", "text/html; charset=utf-8", set_cookie=True
                )
                return
            if self._is_api_authorized():
                self._serve_web_file("index.html", "text/html; charset=utf-8")
                return
            self._send_bytes(
                403,
                "text/plain; charset=utf-8",
                b"Forbidden: open the URL with ?token=... printed in terminal\n",
            )
            return

        if path == "/favicon.ico":
            self._send_bytes(204, "image/x-icon", b"")
            return

        static_map = {
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/web/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "application/javascript; charset=utf-8"),
            "/web/app.js": ("app.js", "application/javascript; charset=utf-8"),
        }
        if path in static_map:
            if not self._is_api_authorized(query_token):
                self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden\n")
                return
            fname, ctype = static_map[path]
            self._serve_web_file(fname, ctype)
            return

        if path.startswith("/api/"):
            allow_query_token = path in ("/api/events", "/api/state")
            if not self._is_api_authorized(query_token if allow_query_token else ""):
                self._send_json(403, {"error": "Forbidden"})
                return
            if path == "/api/state":
                self._send_json(200, self.controller.get_state())
                return
            if path == "/api/scope":
                self._send_json(200, self.controller.get_scope())
                return
            if path == "/api/llm/models":
                req_provider = (params.get("provider") or [None])[0]
                req_base_url = (params.get("base_url") or [None])[0]
                status, payload = self.controller.fetch_llm_models(
                    provider=req_provider, base_url=req_base_url
                )
                self._send_json(status, payload)
                return
            if path == "/api/events":
                self._handle_sse()
                return
            self._send_json(404, {"error": "Not found"})
            return

        self._send_json(404, {"error": "Not found"})

    def _handle_sse(self) -> None:
        self.close_connection = True
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        q = self.controller.add_subscriber()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

            self.wfile.write(b": connected\n\n")
            self.wfile.flush()

            snapshot = json.dumps(self.controller.get_state(), ensure_ascii=False)
            self.wfile.write(f"event: snapshot\ndata: {snapshot}\n\n".encode("utf-8"))
            self.wfile.flush()

            while not self.controller._shutdown_event.is_set():
                try:
                    item = q.get(timeout=10.0)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if item is None:
                    break
                ev_name, payload_json = item
                frame = f"event: {ev_name}\ndata: {payload_json}\n\n".encode("utf-8")
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.controller.remove_subscriber(q)

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith("/api/"):
            self._send_json(404, {"error": "Not found"})
            return
        if not self._is_api_authorized():
            self._send_json(403, {"error": "Forbidden"})
            return
        if not self._is_same_origin_post():
            self._send_json(403, {"error": "Cross-origin POST rejected"})
            return

        body, err = self._read_json_body()
        if err is not None or body is None:
            self._send_json(400, {"error": err or "Bad request"})
            return

        if path == "/api/session/start":
            ok, msg = self.controller.start_session(body)
            if not ok:
                self._send_json(400, {"error": msg})
                return
            self._send_json(200, {"ok": True, "state": self.controller.get_state()})
            return

        if path == "/api/session/stop":
            state = self.controller.stop_session()
            self._send_json(200, {"ok": True, "state": state})
            return

        if path == "/api/session/bypass":
            status, payload = self.controller.set_bypass_permissions(
                body.get("enabled")
            )
            self._send_json(status, payload)
            return

        if path == "/api/llm/key":
            status, payload = self.controller.set_api_key(body.get("api_key", ""))
            self._send_json(status, payload)
            return

        if path == "/api/chat/prompt":
            status, payload = self.controller.send_prompt(body.get("text", ""))
            self._send_json(status, payload)
            return

        if path == "/api/chat/approve":
            status, payload = self.controller.send_approval(
                body.get("id", ""), body.get("allow")
            )
            self._send_json(status, payload)
            return

        if path == "/api/chat/new":
            status, payload = self.controller.new_chat()
            self._send_json(status, payload)
            return

        if path == "/api/scope":
            content = body.get("content")
            if not isinstance(content, str):
                self._send_json(400, {"error": "Поле content должно быть строкой"})
                return
            scope = self.controller.set_scope(content)
            self._send_json(200, scope)
            return

        if path == "/api/health/refresh":
            health = self.controller.refresh_health()
            self._send_json(200, {"ok": True, "health": health})
            return

        if path == "/api/build":
            status, payload = self.controller.start_build()
            self._send_json(status, payload)
            return

        if path == "/api/caido-login":
            status, payload = self.controller.start_caido_login()
            self._send_json(status, payload)
            return

        if path == "/api/caido-login/stop":
            status, payload = self.controller.stop_caido_login()
            self._send_json(status, payload)
            return

        self._send_json(404, {"error": "Not found"})


class QwenUIHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, controller: AppController):
        self.controller = controller
        super().__init__(server_address, RequestHandlerClass)
        self.controller.port = self.server_address[1]

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def create_http_server(
    controller: AppController, port: int | None = None
) -> QwenUIHTTPServer:
    """Bind strictly to 127.0.0.1. Auto-picks free port if default 8765 is busy."""
    if port is not None:
        return QwenUIHTTPServer(("127.0.0.1", port), QwenUIHandler, controller)
    try:
        return QwenUIHTTPServer(("127.0.0.1", DEFAULT_PORT), QwenUIHandler, controller)
    except OSError:
        return QwenUIHTTPServer(("127.0.0.1", 0), QwenUIHandler, controller)


def _open_browser_async(url: str) -> None:
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return

    def _worker() -> None:
        time.sleep(0.25)
        try:
            if shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", url],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            else:
                webbrowser.open(url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Локальный Web UI сервер для Qwen + Caido Docker"
    )
    parser.add_argument("--caido", action="store_true", help="Включить MCP Caido")
    parser.add_argument("--network", action="store_true", help="Включить сеть Bash")
    parser.add_argument("--proxy", action="store_true", help="Включить прокси браузера")
    parser.add_argument("--login", action="store_true", help="Постоянный профиль браузера")
    parser.add_argument(
        "--bypass-permissions",
        action="store_true",
        help="Авто-подтверждение вызовов инструментов (включено по умолчанию)",
    )
    parser.add_argument(
        "--no-bypass",
        action="store_true",
        help="Отключить Bypass Permissions и запрашивать подтверждение инструментов",
    )
    parser.add_argument(
        "--security",
        choices=VALID_SECURITY_MODES,
        default="auto",
        help="Режим изоляции (auto, apparmor, unconfined, seccomp)",
    )
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default=None,
        help="Провайдер LLM (ollama, aimlapi, openai)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="ID модели LLM (по умолчанию зависит от провайдера)",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Base URL OpenAI-compatible/Ollama API",
    )
    parser.add_argument("--no-open", action="store_true", help="Не открывать браузер")
    parser.add_argument(
        "--no-start", action="store_true", help="Не запускать контейнеры автоматически"
    )
    parser.add_argument(
        "--rebuild", action="store_true", help="Флаг совместимости с лаунчером qwen-ui"
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Флаг совместимости с лаунчером qwen-ui",
    )
    parser.add_argument(
        "--port", type=int, default=None, help="Порт локального сервера (по умолч. 8765)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.port is not None and not (0 <= args.port <= 65535):
        print(f"Ошибка: некорректный порт: {args.port}", file=sys.stderr)
        return 2
    if args.model is not None:
        m_val = args.model.strip()
        if m_val.startswith("-") or any(ord(c) < 32 for c in m_val):
            print("Ошибка: некорректное имя модели", file=sys.stderr)
            return 2
    if args.base_url is not None and args.base_url.strip():
        if not _validate_base_url(args.base_url.strip()):
            print(
                "Ошибка: некорректный Base URL (ожидается http:// или https://)",
                file=sys.stderr,
            )
            return 2

    initial_flags: dict = {
        "caido": args.caido,
        "network": args.network,
        "proxy": args.proxy,
        "login": args.login,
        "security": args.security,
        "bypass_permissions": not args.no_bypass,
    }
    if args.provider is not None:
        initial_flags["provider"] = args.provider
    if args.model is not None:
        initial_flags["model"] = args.model
    if args.base_url is not None:
        initial_flags["base_url"] = args.base_url

    controller = AppController(
        base_dir=BASE_DIR,
        initial_flags=initial_flags,
    )

    try:
        httpd = create_http_server(controller, args.port)
    except OSError as exc:
        print(
            f"Ошибка: не удалось запустить сервер на 127.0.0.1:{args.port}: {exc}",
            file=sys.stderr,
        )
        return 1

    atexit.register(controller.shutdown)

    def _on_signal(signum, _frame) -> None:
        controller.shutdown()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    url = f"http://127.0.0.1:{controller.port}/?token={controller.token}"
    print(f"Qwen Web UI: {url}", flush=True)

    threading.Thread(target=controller.refresh_health, daemon=True).start()
    if not args.no_start:
        controller.start_session(controller.get_state()["session"]["flags"])
    if not args.no_open:
        _open_browser_async(url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        controller.shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
