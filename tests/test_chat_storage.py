"""Local chat storage regression tests. No containers or live services required."""

import os
from pathlib import Path

import pytest

from qwen_ui_server import AppController


def make_chat(path):
    ctrl = AppController(base_dir=path.parent, state_file=path)
    ctrl._messages = [{"role": "user", "content": "пример диалога"}]
    return ctrl


@pytest.mark.parametrize("failure", ["state", "archive", "both"])
def test_failed_manual_save_reports_error_and_allows_retry(tmp_path, monkeypatch, failure):
    path = tmp_path / "ui_state.json"
    ctrl = make_chat(path)
    replace = os.replace

    def simulate_full_disk(src, dst):
        if failure == "both" or (failure == "state") == (Path(dst) == path):
            raise OSError(28, "No space left on device")
        return replace(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", simulate_full_disk)
        status, response = ctrl.save_current_session("Первая беседа")
        assert status == 500 and response.get("error")
        assert ctrl._dirty and ctrl._persisted_seq == 0
        assert ctrl.get_state()["session"]["save_status"] == "error"
        assert not list(tmp_path.rglob("*.tmp"))
        assert ctrl.new_chat()[0] == 500
        assert ctrl._messages

    assert ctrl.persist_state()
    assert not ctrl._dirty
    assert ctrl.get_state()["session"]["save_status"] == "saved"
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert restored._messages[0]["content"] == "пример диалога"
    assert restored.list_sessions()["sessions"][0]["title"] == "Первая беседа"
    assert (tmp_path / "sessions" / f"{ctrl._active_session_id}.json").is_file()


def test_failed_rename_does_not_change_archive(tmp_path, monkeypatch):
    ctrl = make_chat(tmp_path / "ui_state.json")
    sid = ctrl._active_session_id
    assert ctrl.save_current_session("Original")[0] == 200
    assert ctrl.new_chat()[0] == 200
    def disk_full(*_):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", disk_full)
    assert ctrl.rename_session(sid, "Other")[0] == 500
    assert ctrl.list_sessions()["sessions"][0]["title"] == "Original"


def test_default_and_legacy_migration_are_non_destructive(tmp_path, monkeypatch):
    from qwen_ui_server.cli import resolve_ui_state_file

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("QWEN_UI_STATE_FILE", raising=False)
    path = resolve_ui_state_file()
    assert path.name == "ui_state.sqlite3"
    path.parent.mkdir(parents=True)
    old = make_chat(path.with_suffix(".json"))
    assert old.save_current_session("First")[0] == 200
    sid = old._active_session_id
    assert old.new_chat()[0] == 200
    old._messages = [{"role": "user", "content": "Second"}]
    assert old.save_current_session("Second")[0] == 200
    json_files = {p: p.read_bytes() for p in path.parent.rglob("*.json")}
    migrated = AppController(base_dir=tmp_path, state_file=path)
    assert migrated._messages[0]["content"] == "Second"
    assert len(migrated.list_sessions()["sessions"]) == 2
    assert migrated.delete_session(sid)[0] == 200
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert len(restored.list_sessions()["sessions"]) == 1
    assert all(p.read_bytes() == raw for p, raw in json_files.items())
    assert path.stat().st_mode & 0o777 == 0o600


def test_sqlite_rollback_retry_and_restart(tmp_path):
    import sqlite3

    path = tmp_path / "chat.sqlite3"
    ctrl = make_chat(path)
    assert ctrl.save_current_session("First")[0] == 200
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TRIGGER simulate_error BEFORE INSERT ON ui_state
                    BEGIN SELECT RAISE(ABORT, 'disk full'); END""")
    db.close()
    ctrl._messages.append({"role": "assistant", "content": "reply"})
    assert ctrl.save_current_session("Edited")[0] == 500
    assert ctrl._dirty
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert len(restored._messages) == 1
    assert restored._history.get(ctrl._active_session_id)["title"] == "First"
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER simulate_error")
    db.close()
    assert ctrl.persist_state()
    assert ctrl.new_chat()[0] == 200
    saved = ctrl.list_sessions()["sessions"][0]
    assert saved["title"] == "Edited"
    assert ctrl.load_session(saved["id"])[0] == 200
    assert len(ctrl._messages) == 2
    assert ctrl.delete_session(saved["id"])[0] == 200
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert restored.list_sessions()["sessions"] == []
    assert not restored._messages


def test_sqlite_writes_and_list_do_not_read_json_files(tmp_path, monkeypatch):
    ctrl = make_chat(tmp_path / "chat.sqlite3")
    for n in range(99):
        ctrl._history.put({"id": f"example{n:04}", "title": f"Chat {n}", "messages": []}, ())

    def guard(path, *args, **kwargs):
        pytest.fail(f"unexpected file read: {path}")

    monkeypatch.setattr(Path, "read_text", guard)
    assert ctrl.save_current_session()[0] == 200
    assert len(ctrl.list_sessions()["sessions"]) == 100
    assert not (tmp_path / "sessions").exists()


def test_full_message_search_labels_and_restart(tmp_path):
    path = tmp_path / "chat.db"
    ctrl = make_chat(path)
    sid = ctrl._active_session_id
    ctrl._messages.append({"role": "assistant", "content": "x" * 300 + " Прогулка по Варшаве"})
    assert ctrl.save_current_session("First")[0] == 200
    assert ctrl.chat_settings.search_sessions("ВАРШАВЕ") == (200, {"ids": [sid]})
    assert ctrl.chat_settings.search_sessions("   ")[0] == 400
    assert ctrl.chat_settings.organize_session({"id": sid, "pinned": "false"})[0] == 400
    fields = {"pinned": True, "tags": "зима, парк", "folder": "Отпуск", "archived": True}
    assert ctrl.chat_settings.organize_session({"id": sid, **fields})[0] == 200
    ctrl.save_current_session("Revised")
    ctrl.new_chat()
    restored = AppController(base_dir=tmp_path, state_file=path)
    item = restored.list_sessions()["sessions"][0]
    assert all(item[key] == value for key, value in fields.items())
    assert restored.delete_session(sid)[0] == 200
    assert restored.chat_settings.search_sessions("Варшаве")[1]["ids"] == []


def test_retention_and_clear_preserve_user_control(tmp_path):
    path = tmp_path / "chat.sqlite"
    ctrl = make_chat(path)
    assert ctrl.save_current_session("Active")[0] == 200
    for name in ("pinned01", "expired1"):
        ctrl._history.put({"id": name, "updated_at": "2000-01-01T10:00:00Z", "messages": []}, ())
    assert ctrl.chat_settings.organize_session({"id": "pinned01", "pinned": True})[0] == 200
    assert ctrl.chat_settings.set_retention(-1)[0] == 400
    assert ctrl.chat_settings.set_retention(7)[1]["removed"] == 1
    assert ctrl.chat_settings.usage_report()["retention"] == 7
    assert len(ctrl.list_sessions()["sessions"]) == 2
    assert ctrl.chat_settings.clear_chat_history("true")[0] == 400
    ctrl._session["status"] = "running"
    assert ctrl.chat_settings.clear_chat_history(True)[0] == 409
    ctrl._session["status"] = "stopped"
    assert ctrl.chat_settings.clear_chat_history(True)[0] == 200
    assert not ctrl.get_state()["messages"]
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert restored.list_sessions()["sessions"] == []
    assert not restored._messages


def test_temporary_no_disk(tmp_path):
    from qwen_ui_server.cli import build_arg_parser

    assert build_arg_parser().parse_args(["--temporary"]).temporary
    ctrl = AppController(base_dir=tmp_path, state_file=None)
    ctrl._messages = [{"role": "user", "content": "Temporary text"}]
    assert ctrl.save_current_session()[1]["persisted"] is False
    assert ctrl.get_state()["session"]["save_status"] == "disabled"
    assert not list(tmp_path.iterdir())


def test_failed_new_archive_can_be_retried_without_a_new_message(tmp_path, monkeypatch):
    ctrl = make_chat(tmp_path / "chat.db")
    sid = ctrl._active_session_id
    with monkeypatch.context() as patch:
        def fail(*args):
            raise OSError("disk full")
        patch.setattr(ctrl._history, "commit", fail)
        assert ctrl.new_chat()[0] == 500
        assert ctrl._dirty
    assert ctrl.save_current_session()[0] == 200
    assert ctrl._history.get(sid)["messages"][0]["content"] == "пример диалога"


def test_invalid_sqlite_files_are_not_replaced(tmp_path):
    from qwen_ui_server.chat_history import HistoryError

    path = tmp_path / "chat.sqlite"
    path.write_text("invalid")
    with pytest.raises(HistoryError):
        make_chat(path)
    assert path.read_text() == "invalid"


def test_chat_http_handlers_without_socket(tmp_path, monkeypatch):
    from io import BytesIO
    from types import SimpleNamespace
    import json
    from qwen_ui_server.http_server import QwenUIHandler

    ctrl = make_chat(tmp_path / "chat.db")

    def request(endpoint, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        method = "POST" if body is not None else "GET"
        head = (f"{method} /api/{endpoint} HTTP/1.1\r\nHost: 127.0.0.1:{ctrl.port}\r\n"
                f"X-Qwen-Token: {ctrl.token}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n")
        response = BytesIO()
        handler = QwenUIHandler.__new__(QwenUIHandler)
        handler.server = SimpleNamespace(controller=ctrl, server_port=ctrl.port)
        handler.client_address = ("127.0.0.1", 1)
        handler.rfile = BytesIO(head.encode() + data)
        handler.wfile = response
        handler.handle_one_request()
        header, payload = response.getvalue().split(b"\r\n\r\n", 1)
        return int(header.split()[1]), json.loads(payload)

    with monkeypatch.context() as patch:
        def disk_full(*args):
            raise OSError("disk full")
        patch.setattr(ctrl._history, "commit", disk_full)
        assert request("sessions/save", {})[0] == 500
    status, data = request("sessions/save", {"title": "First"})
    assert status == 200 and data["persisted"]
    sid = data["session"]["id"]
    assert request("sessions/organize", {"id": sid, "pinned": True})[0] == 200
    assert request("sessions/search", {"query": "пример"}) == (200, {"ids": [sid]})
    assert request("sessions")[1]["sessions"][0]["pinned"]
    usage = request("chat/usage")[1]
    assert request("chat/rates", {"model": usage["model"], "input": 1, "output": 2})[0] == 200
    assert request("sessions/retention", {"days": 0})[0] == 200
    assert request("sessions/clear", {"confirm": True})[0] == 200
    assert request("sessions")[1]["sessions"] == []


def test_branch_is_an_independent_text_copy_without_billing_or_logs(tmp_path):
    ctrl = make_chat(tmp_path / "chat.db")
    ctrl._messages.extend([
        {"role": "assistant", "content": "Answer", "usage": {"prompt_tokens": 1, "completion_tokens": 2}},
        {"role": "user", "content": "Original", "id": "second"},
        {"role": "assistant", "content": "Later"},
    ])
    sid = ctrl._active_session_id
    ctrl.save_current_session("First")
    edit = {"id": sid, "index": 2, "message_id": "second", "text": "Revised"}
    status, result = ctrl.chat_settings.branch_text(edit)
    assert status == 200 and result["id"] != sid
    clone = ctrl._history.get(result["id"])
    assert [m["content"] for m in clone["messages"]] == ["пример диалога", "Answer", "Revised"]
    assert not clone["logs"] and "usage" not in clone["messages"][1]
    assert ctrl._messages[2]["content"] == "Original"
    assert ctrl._active_session_id == sid
    assert ctrl.chat_settings.branch_text({**edit, "id": result["id"]})[0] == 409
    ctrl._messages[1]["tool_calls"] = [{}]
    assert ctrl.chat_settings.branch_text(edit)[0] == 400


def test_full_pinned_archive_reserves_room_for_the_last_chat(tmp_path, monkeypatch):
    from qwen_ui_server import sqlite_history

    monkeypatch.setattr(sqlite_history, "MAX_SAVED_SESSIONS", 3)
    ctrl = make_chat(tmp_path / "chat.db")
    for i in range(4):
        ctrl._messages = [{"role": "user", "content": f"Chat {i}"}]
        assert ctrl.save_current_session()[0] == 200
        if i < 3:
            status, _ = ctrl.chat_settings.organize_session({"id": ctrl._active_session_id, "pinned": True})
            assert status == (200 if i < 2 else 409)
        assert ctrl.new_chat()[0] == 200
        names = {item["title"] for item in ctrl.list_sessions()["sessions"]}
        assert len(names) <= 3 and f"Chat {i}" in names
    assert names == {"Chat 0", "Chat 1", "Chat 3"}


def test_changes_during_write_remain_pending_and_durable(tmp_path, monkeypatch):
    from threading import Event, Thread

    path = tmp_path / "chat.db"
    ctrl = make_chat(path)
    started, release = Event(), Event()
    commit = ctrl._history.commit
    result = []

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return commit(*args)

    monkeypatch.setattr(ctrl._history, "commit", delayed)
    writer = Thread(target=lambda: result.append(ctrl.persist_state(force=True)))
    writer.start()
    try:
        assert started.wait(5)
        with ctrl._lock:
            ctrl._messages.append({"role": "user", "content": "Later"})
            ctrl._dirty = True
    finally:
        release.set()
        writer.join(5)
    assert result == [True] and ctrl._dirty
    assert ctrl._session["save_status"] == "pending"
    assert ctrl.persist_state()
    assert AppController(base_dir=tmp_path, state_file=path)._messages[-1]["content"] == "Later"


def test_sqlite_uses_only_redacted_chat_text_and_metadata(tmp_path):
    ctrl = make_chat(tmp_path / "chat.db")
    marker = "demo-value-for-local-storage-test"
    ctrl._retired_secrets.append(marker)
    ctrl._messages[0]["content"] = f"hello {marker}"
    sid = ctrl._active_session_id
    assert ctrl.save_current_session("Title " + marker)[0] == 200
    assert ctrl.chat_settings.organize_session({"id": sid, "tags": marker})[0] == 200
    assert ctrl.chat_settings.search_sessions(marker)[1]["ids"] == []
    assert marker.encode() not in (tmp_path / "chat.db").read_bytes()
    assert ctrl.new_chat()[0] == 200
    code, data = ctrl.export_session(sid)
    assert code == 200
    assert marker not in str(data) and "hello" in data["markdown"]
