"""API key persistence using an isolated password backend. Never access a real keychain."""

import json

import pytest

from qwen_ui_server import AppController
from qwen_ui_server.key_store import KeyStore
from tests.ui_http import post_json


class MemoryPasswords:
    def __init__(self):
        self.items = {}

    def get_password(self, service, username):
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        self.items[service, username] = password

    def delete_password(self, service, username):
        del self.items[service, username]


@pytest.fixture
def passwords(monkeypatch):
    for name in ("OPENAI_API_KEY", "AIMLAPI_API_KEY", "OPENAI_BASE_URL", "AIMLAPI_BASE_URL", "LLM_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    return MemoryPasswords()


def start(path, passwords, url=""):
    return AppController(
        base_dir=path.parent, state_file=path, key_store=KeyStore(passwords),
        initial_flags={"provider": "openai", "base_url": url},
    )


def change(ctrl, key, **options):
    body = {"api_key": key, "remember": True, "provider": "openai", **options}
    return post_json(ctrl, "/api/llm/key", body)


@pytest.mark.parametrize("filename", ["chat.sqlite3", "chat.json"])
def test_keys_survive_restart_rotation_and_reset_without_chat_storage(tmp_path, passwords, filename):
    path = tmp_path / filename
    ctrl = start(path, passwords)
    assert change(ctrl, "unit-first-value")[0] == 200
    assert change(ctrl, "unit-second-value")[0] == 200
    assert change(ctrl, "unit-other-value", provider="aimlapi")[0] == 200
    assert len(passwords.items) == 2
    ctrl._messages.append({"role": "user", "content": "unit-first-value unit-second-value unit-other-value"})
    ctrl._dirty = True
    assert ctrl.persist_state()
    restored = start(path, passwords)
    assert restored._effective_api_key("openai") == ("unit-second-value", "saved")
    assert restored._effective_api_key("aimlapi") == ("unit-other-value", "saved")
    llm = restored.get_state()["health"]["llm"]
    assert llm["key_storage"] == "available" and llm["key_source"] == "saved" and llm["api_key_set"]
    assert llm["key_sources"] == {"openai": "saved", "aimlapi": "saved"}
    public = json.dumps([restored.get_state(), restored.export_chat()]).encode()
    on_disk = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    for marker in (b"unit-first-value", b"unit-second-value", b"unit-other-value"):
        assert marker not in public and marker not in on_disk
    assert change(restored, "")[0] == 200
    assert change(restored, "")[0] == 200
    restarted = start(path, passwords)
    assert restarted._effective_api_key("openai") == ("", "none")
    assert restarted._effective_api_key("aimlapi") == ("unit-other-value", "saved")


def test_saved_key_bound_to_address_and_provider(tmp_path, passwords, monkeypatch):
    path = tmp_path / "chat.db"
    ctrl = start(path, passwords)
    url = "https://example.invalid/v1"
    assert change(ctrl, "unit-url-specific", base_url=url + "/")[0] == 200
    assert ctrl._effective_api_key("openai") == ("", "none")
    assert ctrl.get_state()["health"]["llm"]["key_sources"]["openai"] == "other_url"
    assert start(path, passwords, url)._effective_api_key() == ("unit-url-specific", "saved")
    assert start(path, passwords, url + "/alt")._effective_api_key() == ("", "none")
    assert ctrl._effective_api_key("aimlapi") == ("", "none")
    monkeypatch.setattr(ctrl._opener, "open", lambda *a, **k: pytest.fail("unexpected network request"))
    assert not ctrl._probe_llm(provider="openai", base_url="https://other.invalid/v1")["api_key_set"]
    assert not ctrl.fetch_llm_models("openai", "https://other.invalid/v1",
                                     allow_custom_url=True, confirm_base_url=True)[1]["ok"]


def test_explicit_session_key_and_environment_fallback(tmp_path, passwords, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unit-environment")
    path = tmp_path / "chat.db"
    ctrl = start(path, passwords)
    assert change(ctrl, "unit-remembered")[0] == 200
    assert change(ctrl, "unit-once", remember=False)[0] == 200
    assert ctrl._effective_api_key() == ("unit-once", "session")
    restored = start(path, passwords)
    assert restored._effective_api_key() == ("unit-remembered", "saved")
    assert change(restored, "")[0] == 200
    assert restored._effective_api_key() == ("unit-environment", "env")
    assert not passwords.items


def test_no_keychain_access_in_temporary_mode(tmp_path, passwords, monkeypatch):
    monkeypatch.setattr(passwords, "get_password", lambda *a: pytest.fail("unexpected keychain access"))
    ctrl = AppController(base_dir=tmp_path, state_file=None, key_store=KeyStore(passwords))
    assert ctrl.get_state()["health"]["llm"]["key_storage"] == "temporary"
    assert change(ctrl, "unit-temporary")[0] == 409
    assert change(ctrl, "unit-temporary", remember=False)[0] == 200
    assert not passwords.items and not list(tmp_path.iterdir())


def test_failed_save_and_clear_do_not_replace_key_or_echo_backend_errors(tmp_path, passwords, monkeypatch):
    path = tmp_path / "chat.db"
    ctrl = start(path, passwords)
    assert change(ctrl, "unit-original")[0] == 200

    def locked(*args):
        raise RuntimeError("unit-private-info")

    monkeypatch.setattr(passwords, "set_password", locked)
    monkeypatch.setattr(passwords, "delete_password", locked)
    for value in ("unit-replacement", ""):
        status, response = change(ctrl, value)
        assert status == 503 and "unit-" not in str(response)
        assert ctrl._effective_api_key() == ("unit-original", "saved")
    assert start(path, passwords)._effective_api_key() == ("unit-original", "saved")
    monkeypatch.setattr(passwords, "get_password", locked)
    state = start(path, passwords).get_state()
    assert state["health"]["llm"]["key_storage"] == "locked"
    assert not state["health"]["llm"]["api_key_set"]
    assert "unit-private-info" not in str(state)


def test_persistence_requires_explicit_boolean_and_valid_input(tmp_path, passwords):
    ctrl = start(tmp_path / "chat.db", passwords)
    assert ctrl.set_api_key("unit-once", "openai")[0] == 200
    assert not passwords.items
    assert change(ctrl, "unit-once", remember="true")[0] == 400
    assert change(ctrl, "unit-once", base_url="not a URL")[0] == 400
    assert change(ctrl, "not valid")[0] == 400
    assert post_json(ctrl, "/api/llm/key", {"remember": True})[0] == 400
    assert not passwords.items


def test_cli_restores_saved_key_and_avoids_keychain_in_temporary_mode(tmp_path, passwords, monkeypatch):
    from qwen_ui_server import cli

    path = tmp_path / "chat.db"
    monkeypatch.setenv("QWEN_UI_STATE_FILE", str(path))
    monkeypatch.setattr(cli, "system_key_store", lambda: KeyStore(passwords))
    assert change(start(path, passwords), "unit-stored")[0] == 200
    sources = []

    def observe_startup(ctrl, port):
        sources.append(ctrl.get_state()["health"]["llm"]["key_source"])
        raise OSError("stop before binding a socket")

    monkeypatch.setattr(cli, "create_http_server", observe_startup)
    assert cli.main(["--provider", "openai"]) == 1
    monkeypatch.setattr(cli, "system_key_store", lambda: pytest.fail("unexpected system keychain access"))
    assert cli.main(["--provider", "openai", "--temporary"]) == 1
    assert sources == ["saved", "none"]


def test_key_store_unavailable_dbus_or_glib_reports_unavailable_not_locked(tmp_path, monkeypatch):
    """D-Bus / GLib.GError backend unavailability maps cleanly to unavailable instead of locked."""
    from qwen_ui_server import key_store as ks_mod

    class GError(Exception):
        domain = "g-dbus-error-quark"

    GError.__module__ = "gi.repository.GLib"

    class _UnavailableBackend:
        def get_password(self, _service, _username):
            raise GError("Cannot autolaunch D-Bus without X11 $DISPLAY")

        def set_password(self, _service, _username, _password):
            raise GError("org.freedesktop.DBus.Error.ServiceUnknown")

        def delete_password(self, _service, _username):
            raise GError("org.freedesktop.DBus.Error.ServiceUnknown")

    path = tmp_path / "chat.db"
    ctrl = AppController(
        base_dir=tmp_path,
        state_file=path,
        key_store=KeyStore(_UnavailableBackend()),
    )
    try:
        st = ctrl.get_state()
        assert st["health"]["llm"]["key_storage"] == "unavailable"
        status_code, payload = ctrl.set_api_key("sk-session-only", "openai", remember=True)
        assert status_code == 409
        assert "недоступно" in payload["error"].lower()
    finally:
        ctrl.shutdown()

    # system_key_store() returns None cleanly when _LibSecret probe raises GLib.GError
    class _BrokenLibSecret:
        def __init__(self):
            pass

        def probe(self):
            raise GError("Cannot autolaunch D-Bus without X11 $DISPLAY")

    monkeypatch.setattr(ks_mod.sys, "platform", "linux")
    monkeypatch.setattr(ks_mod, "_LibSecret", _BrokenLibSecret)
    assert ks_mod.system_key_store() is None
