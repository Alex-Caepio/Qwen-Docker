"""Per-user API keys for the Web UI, separate from chat storage."""

from __future__ import annotations

import hashlib
import json
import sys
from typing import Protocol

from .constants import validate_api_key


_SERVICE = "Qwen-Docker Web UI"


class KeyStoreError(Exception):
    """A credential operation failed. Never expose a backend exception to the UI."""


class PasswordBackend(Protocol):
    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


class _LibSecret:
    """Use the desktop's Secret Service via the system Python bindings."""

    def __init__(self):
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import Secret

        self.secret = Secret
        self.schema = Secret.Schema.new(
            "org.freedesktop.Secret.Generic", Secret.SchemaFlags.DONT_MATCH_NAME,
            {"service": Secret.SchemaAttributeType.STRING, "username": Secret.SchemaAttributeType.STRING},
        )

    def get_password(self, service, username):
        return self.secret.password_lookup_sync(self.schema, {"service": service, "username": username}, None)

    def set_password(self, service, username, password):
        if not self.secret.password_store_sync(
            self.schema, {"service": service, "username": username}, self.secret.COLLECTION_DEFAULT,
            f"{service} ({username})", password, None,
        ):
            raise KeyStoreError()

    def delete_password(self, service, username):
        if not self.secret.password_clear_sync(self.schema, {"service": service, "username": username}, None):
            raise KeyStoreError()


def system_key_store() -> KeyStore | None:
    # Select only OS backends, never an arbitrary configured file or plaintext backend.
    try:
        if sys.platform.startswith("linux"):
            try:
                return KeyStore(_LibSecret())
            except (ImportError, ValueError, OSError):
                from keyring.backends.SecretService import Keyring
        elif sys.platform == "darwin":
            from keyring.backends.macOS import Keyring
        else:
            return None
        return KeyStore(Keyring())
    except (ImportError, RuntimeError, OSError):
        return None


def endpoint_id(url: str) -> str:
    return hashlib.sha256(url.rstrip("/").encode("utf-8")).hexdigest()


class KeyStore:
    """Each provider has one saved key, bound to its resolved API address."""

    def __init__(self, backend: PasswordBackend):
        self.backend = backend

    def load(self, provider: str) -> tuple[str, str] | None:
        try:
            raw = self.backend.get_password(_SERVICE, provider)
            if raw is None:
                return None
            data = json.loads(raw)
            key, endpoint = data["key"], data["endpoint"]
            if not key or not validate_api_key(key) or not isinstance(endpoint, str) or len(endpoint) != 64:
                raise KeyStoreError()
            return key, endpoint
        except Exception:
            raise KeyStoreError() from None

    def save(self, provider: str, key: str, endpoint: str) -> None:
        try:
            entry = json.dumps({"key": key, "endpoint": endpoint})
            self.backend.set_password(_SERVICE, provider, entry)
        except Exception:
            raise KeyStoreError() from None

    def clear(self, provider: str) -> None:
        try:
            if self.backend.get_password(_SERVICE, provider) is not None:
                self.backend.delete_password(_SERVICE, provider)
        except Exception:
            raise KeyStoreError() from None
