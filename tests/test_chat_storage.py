"""Local chat storage regression tests. No containers or live services required."""

import json
import os
from pathlib import Path

import pytest

from qwen_ui_server import AppController
from qwen_ui_server.chat_history import HistoryError, JsonHistory


def make_chat(path):
    ctrl = AppController(base_dir=path.parent, state_file=path)
    ctrl._messages = [{"role": "user", "content": "пример диалога"}]
    return ctrl


def test_json_history_rejects_non_object_state_and_linked_snapshot(tmp_path):
    history = JsonHistory(tmp_path / "ui_state.json")
    history.path.write_text("[]", encoding="utf-8")
    with pytest.raises(HistoryError):
        history.read_state()
    history.path.unlink()
    other = tmp_path / "other.json"
    other.write_text('{"title":"Another chat"}', encoding="utf-8")
    history.path.symlink_to(other)
    with pytest.raises(HistoryError):
        history.read_state()


def test_json_history_distinguishes_missing_invalid_and_undeletable_records(tmp_path):
    history = JsonHistory(tmp_path / "ui_state.json")
    history.put({"id": "keep_001", "title": "Keep"}, ())
    history.put({"id": "drop_001", "title": "Drop"}, ())
    history.commit({"active_session_id": "keep_001"}, [], (), {"drop_001"})
    assert history.delete("drop_001") is False
    with pytest.raises(HistoryError):
        history.delete("bad")
    (history.directory / "folder01.json").mkdir()
    with pytest.raises(HistoryError):
        history.delete("folder01")
    assert [row["id"] for row in history.summaries()] == ["keep_001"]
    assert history.get("keep_001")["title"] == "Keep"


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


def test_migration_keeps_saved_chat_when_same_id_snapshot_is_empty(tmp_path):
    path = tmp_path / "ui_state.json"
    ctrl = make_chat(path)
    assert ctrl.save_current_session("Saved")[0] == 200
    state = json.loads(path.read_text())
    state.update(messages=[], llm_history=[], saved_at="2099-01-01T00:00:00Z")
    path.write_text(json.dumps(state))
    restored = AppController(base_dir=tmp_path, state_file=path.with_suffix(".sqlite3"))
    assert restored._messages == ctrl._messages
    assert restored._messages == restored._history.get(ctrl._active_session_id)["messages"]
    assert len(restored._history.summaries()) == 1


def test_migration_recovers_newer_archive_after_failed_json_state_write(tmp_path, monkeypatch):
    path = tmp_path / "ui_state.json"
    legacy = make_chat(path)
    sid = legacy._active_session_id
    monkeypatch.setattr("qwen_ui_server.session_state_ops.now_utc_iso", lambda: "2026-02-02T12:00:00+02:00")
    assert legacy.save_current_session("First")[0] == 200
    legacy._messages.append({"role": "assistant", "content": "Recovered answer"})
    with monkeypatch.context() as patch:
        patch.setattr("qwen_ui_server.session_state_ops.now_utc_iso", lambda: "2026-02-02T10:01:00Z")
        patch.setattr("qwen_ui_server.chat_history.atomic_write_json", lambda *a, **kw: False)
        assert legacy.save_current_session("Latest")[0] == 500
    originals = {p: p.read_bytes() for p in tmp_path.rglob("*.json")}
    assert len(json.loads(originals[path])["messages"]) == 1
    db = path.with_suffix(".sqlite3")
    for _ in range(2):
        restored = AppController(base_dir=tmp_path, state_file=db)
        assert restored._active_session_id == sid
        assert restored._messages == legacy._messages
        assert restored._history.get(sid)["messages"] == legacy._messages
        assert restored._history.read_state()["active_session_title"] == "Latest"
        assert restored._history.search("Recovered") == [sid]
        assert len(restored._history.summaries()) == 1
    assert all(p.read_bytes() == raw for p, raw in originals.items())


@pytest.mark.parametrize(("state_date", "archive_date", "ambiguous"), [
    ("2026-02-02T11:00:00Z", "2026-02-02T12:00:00+02:00", False),
    ("2026-02-02T10:00:00Z", "2026-02-02T12:00:00+02:00", True),
    ("invalid", "2026-02-02T10:00:00Z", True),
    ("2026-02-02T10:00:00Z", None, True),
])
def test_migration_resolves_conflicts_without_double_billing(tmp_path, state_date, archive_date, ambiguous):
    path = tmp_path / "ui_state.json"
    ctrl = make_chat(path)
    sid = ctrl._active_session_id
    ctrl._messages.append({"role": "assistant", "content": "Shared reply",
                           "usage": {"prompt_tokens": 7, "completion_tokens": 2}})
    assert ctrl.save_current_session("First")[0] == 200
    archive_path = tmp_path / "sessions" / f"{sid}.json"
    for source, field, content, timestamp in (
        (path, "saved_at", "Snapshot", state_date), (archive_path, "updated_at", "Archive", archive_date)
    ):
        record = json.loads(source.read_text())
        record[field] = timestamp
        record["messages"].append({"role": "user", "content": content})
        source.write_text(json.dumps(record))
    restored = AppController(base_dir=tmp_path, state_file=path.with_suffix(".sqlite3"))
    history = restored._history
    assert restored._active_session_id == sid
    assert restored._messages == history.get(sid)["messages"]
    versions = {history.get(s["id"])["messages"][-1]["content"] for s in history.summaries()}
    assert versions == ({"Snapshot", "Archive"} if ambiguous else {"Snapshot"})
    assert bool(history.init_warnings) is ambiguous
    rows, _ = history.usage("")
    assert sum(r["requests"] for r in rows) == 1


@pytest.mark.parametrize("existing_index", ["absent", "empty", "partial"])
def test_v2_search_recovers_when_fts_becomes_available(tmp_path, monkeypatch, existing_index):
    from qwen_ui_server.sqlite_history import SQLiteHistory

    path = tmp_path / "chat.db"
    with monkeypatch.context() as patch:
        patch.setattr(SQLiteHistory, "_ensure_fts_table", staticmethod(lambda _db: "none"))
        legacy = SQLiteHistory(path)
        legacy.put({"id": "session_1", "messages": [{"role": "user", "content": "welcome again"}]}, ())
        assert legacy.search("welcome") == ["session_1"]
    if existing_index != "absent":
        # A previous release created the virtual table without indexing older sessions.
        with legacy._connection(write=True) as db:
            legacy._fts_mode = legacy._ensure_fts_table(db)
        if existing_index == "partial":
            legacy.put({"id": "session_2", "messages": [{"role": "user", "content": "recent note"}]}, ())
    restored = SQLiteHistory(path)
    assert restored._fts_mode != "none"
    assert restored.search("welcome") == ["session_1"]
    if existing_index == "partial":
        assert restored.search("recent") == ["session_2"]
    monkeypatch.setattr(SQLiteHistory, "_backfill_fts", lambda *_: pytest.fail("unnecessary reindex"))
    assert SQLiteHistory(path).search("welcome") == ["session_1"]


@pytest.mark.parametrize("reason", ["no such module: fts5", "no such tokenizer: trigram"])
def test_search_round_trip_through_sqlite_without_fts(tmp_path, monkeypatch, reason):
    import sqlite3
    from qwen_ui_server.sqlite_history import SQLiteHistory

    path = tmp_path / "chat.db"
    history = SQLiteHistory(path)
    sid = "session_1"
    history.put({"id": sid, "messages": [{"role": "user", "content": "yesterday"}]}, ())

    class NoFts(sqlite3.Connection):
        def execute(self, sql, *args):
            if "FROM sessions_fts" in sql:
                raise sqlite3.OperationalError(reason)
            return super().execute(sql, *args)

    connect = sqlite3.connect
    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, factory=NoFts, **kw))
        fallback = SQLiteHistory(path)
        assert fallback._fts_mode == "none"
        assert fallback.search("yesterday") == [sid]
        fallback.put({"id": sid, "messages": [{"role": "user", "content": "today"}]}, ())
        assert fallback.search("today") == [sid]
    restored = SQLiteHistory(path)
    assert restored._fts_mode != "none"
    assert restored.search("today") == [sid]
    assert restored.search("yesterday") == []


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


def test_prompt_from_stale_tab_cannot_reach_another_chat(tmp_path, monkeypatch):
    from tests.ui_http import post_json

    monkeypatch.setenv("LLM_PROVIDER", "aimlapi")
    monkeypatch.setenv("AIMLAPI_API_KEY", "unit-test-placeholder")
    ctrl = make_chat(tmp_path / "chat.db")
    first = ctrl._active_session_id
    assert ctrl.new_chat()[0] == 200
    second = ctrl._active_session_id
    assert first != second
    ctrl._session.update(status="running", phase="idle")
    commands = []

    def send(payload, **_):
        commands.append(payload)
        return True, None

    monkeypatch.setattr(ctrl, "_send_rpc_cmd", send)
    endpoint = "/api/chat/prompt"
    for sid, text in ((first, "Для первого чата"), (first, "/new"), ("", "Пустой ID"), (None, "Нет ID")):
        status, data = post_json(ctrl, endpoint, {"session_id": sid, "text": text})
        assert status == 409 and data.get("error")
    assert commands == []
    assert ctrl._active_session_id == second
    assert ctrl._messages == [] and ctrl._session["phase"] == "idle"
    assert [m["content"] for m in ctrl._history.get(first)["messages"]] == ["пример диалога"]

    assert post_json(ctrl, endpoint, {"session_id": second, "text": "Для второго чата"})[0] == 200
    assert commands == [{"cmd": "prompt", "text": "Для второго чата"}]
    assert [m["content"] for m in ctrl._messages] == ["Для второго чата"]


def test_legacy_prompt_without_session_field_remains_accepted(tmp_path, monkeypatch):
    from tests.ui_http import post_json

    monkeypatch.setenv("LLM_PROVIDER", "aimlapi")
    monkeypatch.setenv("AIMLAPI_API_KEY", "unit-test-placeholder")
    ctrl = make_chat(tmp_path / "chat.db")
    ctrl._session.update(status="running", phase="idle")
    monkeypatch.setattr(ctrl, "_send_rpc_cmd", lambda *_a, **_kw: (True, None))
    assert post_json(ctrl, "/api/chat/prompt", {"text": "Привет"})[0] == 200
    assert ctrl._messages[-1]["content"] == "Привет"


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


def test_unlimited_sessions_pins_branching_and_cache_skip(tmp_path, monkeypatch):
    from io import BytesIO
    import json
    from types import SimpleNamespace
    from qwen_ui_server.http_server import QwenUIHandler

    path = tmp_path / "unlimited.db"
    ctrl = make_chat(path)
    for i in range(106):
        sid = f"unlim_{i:05d}"
        ctrl._history.put(
            {
                "id": sid,
                "title": f"Unlimited {i}",
                "updated_at": f"2026-12-01T{i // 60:02d}:{i % 60:02d}:00.000Z",
                "messages": [{"id": f"m{i}", "role": "user", "content": f"msg {i}"}],
            },
            (),
        )
    # Pin > 100 sessions (exceeds old 99-pin limit)
    for i in range(102):
        assert ctrl.chat_settings.organize_session({"id": f"unlim_{i:05d}", "pinned": True})[0] == 200

    ctrl._messages = [
        {"id": "u1", "role": "user", "content": "Branch source"},
        {"id": "a1", "role": "assistant", "content": "Reply"},
    ]
    active_sid = ctrl._active_session_id
    assert ctrl.save_current_session("Active beyond 100")[0] == 200
    # Branching works even with > 100 saved sessions
    st_branch, branch_res = ctrl.chat_settings.branch_text(
        {"id": active_sid, "index": 0, "message_id": "u1", "text": "Branched copy"}
    )
    assert st_branch == 200
    assert branch_res["id"] != active_sid

    listed = ctrl.list_sessions()
    assert len(listed["sessions"]) == 108
    pinned_count = sum(1 for s in listed["sessions"] if s.get("pinned"))
    assert pinned_count == 102

    # Unchanged DB revision skips full summaries() reload in list_sessions()
    orig_summaries = ctrl._history.summaries
    calls = {"n": 0}

    def counted_summaries():
        calls["n"] += 1
        return orig_summaries()

    monkeypatch.setattr(ctrl._history, "summaries", counted_summaries)
    assert len(ctrl.list_sessions()["sessions"]) == 108
    assert calls["n"] == 0

    # HTTP GET /api/sessions supports optional limit/offset while remaining backward compatible
    def get_req(query_str=""):
        target = f"/api/sessions{query_str}"
        head = (
            f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{ctrl.port}\r\n"
            f"X-Qwen-Token: {ctrl.token}\r\nConnection: close\r\n\r\n"
        )
        response = BytesIO()
        handler = QwenUIHandler.__new__(QwenUIHandler)
        handler.server = SimpleNamespace(controller=ctrl, server_port=ctrl.port)
        handler.client_address = ("127.0.0.1", 1)
        handler.rfile = BytesIO(head.encode())
        handler.wfile = response
        handler.handle_one_request()
        header, payload = response.getvalue().split(b"\r\n\r\n", 1)
        return int(header.split()[1]), json.loads(payload)

    st_all, body_all = get_req()
    assert st_all == 200 and len(body_all["sessions"]) == 108
    assert "total" not in body_all

    st_page, body_page = get_req("?limit=10&offset=5")
    assert st_page == 200
    assert len(body_page["sessions"]) == 10
    assert body_page["total"] == 108
    assert body_page["limit"] == 10 and body_page["offset"] == 5
    assert body_page["sessions"] == body_all["sessions"][5:15]
    assert get_req("?limit=0")[0] == 400
    assert get_req("?offset=bad")[0] == 400


def test_retention_utc_z_vs_offset_cutoff_and_clear_vacuum(tmp_path):
    from datetime import datetime, timedelta, timezone

    path = tmp_path / "retention.sqlite3"
    ctrl = make_chat(path)
    now = datetime.now(timezone.utc)

    # Just inside 7-day retention window with different ISO formats (Z, +00:00, -05:00)
    keep_z = (now - timedelta(days=6, hours=23)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    keep_off = (now - timedelta(days=6, hours=22)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    keep_tz = (now - timedelta(days=6, hours=21)).astimezone(timezone(timedelta(hours=-5))).isoformat()

    # Just outside 7-day retention window with Z, +00:00 (no micros), and +05:00
    drop_z = (now - timedelta(days=7, minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    drop_off = (now - timedelta(days=7, minutes=10)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    drop_tz = (now - timedelta(days=7, minutes=15)).astimezone(timezone(timedelta(hours=5))).isoformat()

    # Pinned old session must survive even with old +00:00 timestamp
    pinned_old = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S+00:00")

    ctrl._messages = [{"id": "a1", "role": "user", "content": "Active"}]
    assert ctrl.save_current_session("Active")[0] == 200
    for sid, ts in (
        ("keep_z001", keep_z),
        ("keep_off1", keep_off),
        ("keep_tz01", keep_tz),
        ("drop_z001", drop_z),
        ("drop_off1", drop_off),
        ("drop_tz01", drop_tz),
        ("pin_old01", pinned_old),
    ):
        ctrl._history.put({"id": sid, "updated_at": ts, "messages": [{"role": "user", "content": "x" * 2048}]}, ())
    assert ctrl.chat_settings.organize_session({"id": "pin_old01", "pinned": True})[0] == 200

    status, res = ctrl.chat_settings.set_retention(7)
    assert status == 200 and res["removed"] == 3
    surviving = {s["id"] for s in ctrl.list_sessions()["sessions"]}
    assert surviving == {ctrl._active_session_id, "keep_z001", "keep_off1", "keep_tz01", "pin_old01"}

    # Add substantial data and verify clear_chat_history() VACUUMs so file size shrinks
    for i in range(25):
        ctrl._history.put(
            {"id": f"bulk_{i:04d}", "messages": [{"role": "user", "content": f"bulk-{i}-" + ("Z" * 8000)}]},
            (),
        )
    size_before = path.stat().st_size
    assert size_before > 100_000
    assert ctrl.chat_settings.clear_chat_history(True)[0] == 200
    size_after = path.stat().st_size
    assert size_after < size_before


def test_search_snippets_default_compat_ordering_cap_and_redaction(tmp_path):
    from io import BytesIO
    import json
    from types import SimpleNamespace
    from qwen_ui_server.http_server import QwenUIHandler

    ctrl = make_chat(tmp_path / "search.db")
    secret_val = "sk-snippet-secret-must-not-leak"
    ctrl._retired_secrets.append(secret_val)

    long_prefix = "Introductory words " * 15
    long_suffix = " trailing context words" * 15
    # Create 155 matching sessions ordered chronologically to verify ordering + 150 snippet cap
    for i in range(155):
        sid = f"srch_{i:04d}"
        content = f"{long_prefix} NeedleToken_{i} with {secret_val} {long_suffix}"
        ctrl._history.put(
            {
                "id": sid,
                "updated_at": f"2026-12-01T{i // 60:02d}:{i % 60:02d}:00.000Z",
                "messages": [
                    {"role": "user", "content": f"Header\n\n{content}"},
                    {"role": "assistant", "content": "Ack"},
                ],
            },
            (secret_val,),
        )

    def post_search(payload):
        raw = json.dumps(payload).encode()
        head = (
            f"POST /api/sessions/search HTTP/1.1\r\nHost: 127.0.0.1:{ctrl.port}\r\n"
            f"X-Qwen-Token: {ctrl.token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n"
        )
        response = BytesIO()
        handler = QwenUIHandler.__new__(QwenUIHandler)
        handler.server = SimpleNamespace(controller=ctrl, server_port=ctrl.port)
        handler.client_address = ("127.0.0.1", 1)
        handler.rfile = BytesIO(head.encode() + raw)
        handler.wfile = response
        handler.handle_one_request()
        header, body_bytes = response.getvalue().split(b"\r\n\r\n", 1)
        return int(header.split()[1]), json.loads(body_bytes)

    # Default search (without include_snippets) returns exact {"ids": [...]} shape
    st_plain, res_plain = post_search({"query": "needletoken_"})
    assert st_plain == 200
    assert set(res_plain.keys()) == {"ids"}
    assert len(res_plain["ids"]) == 155
    assert res_plain["ids"][0] == "srch_0154"
    assert res_plain["ids"][-1] == "srch_0000"

    # With include_snippets=True returns ids + snippets for top 150 most recent matches
    st_snip, res_snip = post_search({"query": "needletoken_", "include_snippets": True})
    assert st_snip == 200
    assert res_snip["ids"] == res_plain["ids"]
    snippets = res_snip["snippets"]
    assert len(snippets) == 150
    assert "srch_0154" in snippets
    assert "srch_0005" in snippets
    assert "srch_0000" not in snippets

    sample = snippets["srch_0154"]
    assert "\n" not in sample
    assert len(sample) <= 155
    assert "NeedleToken_154" in sample  # preserves original case
    assert secret_val not in sample

    # Secret itself is not matched and never leaks
    st_sec, res_sec = post_search({"query": secret_val, "include_snippets": True})
    assert st_sec == 200
    assert res_sec == {"ids": [], "snippets": {}}


def test_sqlite_usage_cache_hit_and_invalidation(tmp_path, monkeypatch):
    import json
    import sqlite3
    import threading
    from qwen_ui_server.constants import now_utc_iso

    path = tmp_path / "usage_cache.db"
    ctrl = make_chat(path)
    today = now_utc_iso()[:10]
    ctrl._history.put(
        {
            "id": "u_sess_01",
            "flags": {"provider": "openai", "model": "gpt-4o-mini"},
            "messages": [
                {
                    "role": "assistant",
                    "content": "hi",
                    "usage_date": today,
                    "usage_model": "openai/gpt-4o-mini",
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                }
            ],
        },
        (),
    )

    # First read populates cache
    prior1, settings1 = ctrl._history.usage(ctrl._active_session_id)
    assert len(prior1) == 1 and prior1[0]["input"] == 100

    # Subsequent reads hit cache without parsing JSON or querying SQLite
    orig_loads = json.loads
    loads_calls = {"n": 0}

    def tracked_loads(*args, **kwargs):
        loads_calls["n"] += 1
        return orig_loads(*args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(json, "loads", tracked_loads)
        prior2, settings2 = ctrl._history.usage(ctrl._active_session_id)
        assert prior2 == prior1 and settings2 == settings1
        assert loads_calls["n"] == 0

    # Invalidate on put()
    ctrl._history.put(
        {
            "id": "u_sess_02",
            "flags": {"provider": "openai", "model": "gpt-4o-mini"},
            "messages": [
                {
                    "role": "assistant",
                    "content": "hi2",
                    "usage_date": today,
                    "usage_model": "openai/gpt-4o-mini",
                    "usage": {"prompt_tokens": 250, "completion_tokens": 25},
                }
            ],
        },
        (),
    )
    prior3, _ = ctrl._history.usage(ctrl._active_session_id)
    assert sum(r["input"] for r in prior3) == 350

    # Invalidate on save_rates()
    ctrl._history.save_rates("openai/gpt-4o-mini", {"input": 1.0, "output": 2.0, "cached": None, "daily": 10, "monthly": 50})
    _, settings3 = ctrl._history.usage(ctrl._active_session_id)
    assert settings3["daily"] == 10 and "openai/gpt-4o-mini" in settings3["rates"]

    # Invalidate on external direct sqlite3 update (even same-length JSON within same ms)
    new_usage_json = json.dumps(
        [{"model": "openai/gpt-4o-mini", "day": today, "requests": 1, "missing": 0, "input": 999, "output": 50, "cached": 0, "cache_reports": 0}],
        separators=(",", ":"),
    )
    with sqlite3.connect(path) as db:
        db.execute("UPDATE sessions SET usage = ? WHERE id = ?", (new_usage_json, "u_sess_01"))
    prior4, _ = ctrl._history.usage(ctrl._active_session_id)
    assert sum(r["input"] for r in prior4) == 999 + 250

    # Invalidate on delete()
    assert ctrl._history.delete("u_sess_02") is True
    prior5, _ = ctrl._history.usage(ctrl._active_session_id)
    assert sum(r["input"] for r in prior5) == 999

    # Concurrent put/usage reads stay safe and consistent
    errors = []

    def reader():
        try:
            for _ in range(25):
                p, _ = ctrl._history.usage(ctrl._active_session_id)
                assert isinstance(p, list)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    def writer():
        try:
            for i in range(10):
                ctrl._history.put({"id": f"conc_{i:04d}", "messages": []}, ())
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=reader), threading.Thread(target=writer), threading.Thread(target=reader)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert not errors

    # Invalidate on clear_history()
    ctrl._history.clear_history()
    prior6, _ = ctrl._history.usage(ctrl._active_session_id)
    assert prior6 == []


def test_sqlite_wal_normal_sync_corrupt_json_import_and_vacuum_resilience(tmp_path, monkeypatch):
    """SQLiteHistory uses WAL/NORMAL sync, skips corrupt JSON imports, and handles VACUUM failure."""
    import sqlite3
    from contextlib import contextmanager
    from qwen_ui_server.chat_history import HistoryError
    from qwen_ui_server.sqlite_history import SQLiteHistory

    db_path = tmp_path / "ui_state.sqlite3"
    json_path = tmp_path / "ui_state.json"
    json_path.write_text("{corrupt json state", encoding="utf-8")
    sess_dir = tmp_path / "sessions"
    sess_dir.mkdir(parents=True)
    (sess_dir / "bad_sess_01.json").write_text("{corrupt session", encoding="utf-8")

    ctrl = AppController(base_dir=tmp_path, state_file=db_path)
    try:
        assert isinstance(ctrl._history, SQLiteHistory)
        assert any("ui_state.json" in w for w in ctrl._history.init_warnings)
        with sqlite3.connect(db_path) as raw_db:
            jm = raw_db.execute("PRAGMA journal_mode").fetchone()[0]
            assert str(jm).lower() == "wal"
        with ctrl._history._connection(write=False) as conn:
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL

        ctrl._history.put(
            {"id": "vac_sess_01", "messages": [{"role": "user", "content": "Hello"}]},
            (),
        )
        orig_conn = ctrl._history._connection

        @contextmanager
        def fail_on_vacuum(*, write: bool = False):
            with orig_conn(write=write) as db:
                if not write:
                    class _ProxyConn:
                        def __getattr__(self, item):
                            return getattr(db, item)

                        def execute(self, sql, *args, **kwargs):
                            if "VACUUM" in str(sql).upper():
                                raise HistoryError("Simulated VACUUM disk full")
                            return db.execute(sql, *args, **kwargs)

                    yield _ProxyConn()
                else:
                    yield db

        monkeypatch.setattr(ctrl._history, "_connection", fail_on_vacuum)
        st, res = ctrl.chat_settings.clear_chat_history(True)
        assert st == 200
        assert "warning" in res
        assert ctrl.list_sessions()["sessions"] == []
    finally:
        ctrl.shutdown()


def test_sqlite_fts5_search_tool_outputs_metadata_migration_and_fallback(tmp_path):
    """SQLite FTS5 schema v2 migrates v1 rows, indexes title/folder/tags/messages/tool outputs, and falls back safely."""
    import json
    import sqlite3
    from qwen_ui_server.sqlite_history import SQLiteHistory

    db_path = tmp_path / "ui_state.sqlite3"
    # Build a legacy user_version=1 SQLite database without sessions_fts
    legacy_payload_a = json.dumps({
        "version": 1,
        "id": "legacy_sess_a",
        "title": "Recon Alpha",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
        "flags": {},
        "messages": [
            {"id": "u1", "role": "user", "content": "Inspect staging header"},
            {"id": "a1", "role": "assistant", "content": "Checking endpoint."},
            {"id": "t1", "role": "tool", "name": "run_shell", "content": "FOUND_NEEDLE_IN_TOOL_OUT_77"},
        ],
        "llm_history": [],
        "session_state": {},
        "history_bytes": 0,
        "history_limit": 0,
        "logs": [],
    })
    legacy_summary_a = json.dumps({
        "id": "legacy_sess_a",
        "title": "Recon Alpha",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
        "message_count": 2,
        "user_message_count": 1,
        "provider": "aimlapi",
        "model": "",
        "preview": "Inspect staging header",
    })
    with sqlite3.connect(db_path) as raw:
        raw.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        raw.execute("CREATE TABLE preferences(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
        raw.execute("CREATE TABLE ui_state(id INTEGER PRIMARY KEY CHECK(id=1),payload TEXT NOT NULL)")
        raw.execute(
            "CREATE TABLE sessions(id TEXT PRIMARY KEY,updated TEXT NOT NULL,summary TEXT NOT NULL,"
            "pinned INTEGER NOT NULL DEFAULT 0,archived INTEGER NOT NULL DEFAULT 0,"
            "folder TEXT NOT NULL DEFAULT '',tags TEXT NOT NULL DEFAULT '',usage TEXT NOT NULL DEFAULT '{}')"
        )
        raw.execute(
            "CREATE TABLE bodies(id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,"
            "payload TEXT NOT NULL,search_text TEXT NOT NULL DEFAULT '')"
        )
        raw.execute(
            "INSERT INTO sessions(id,updated,summary,folder,tags) VALUES (?,?,?,?,?)",
            ("legacy_sess_a", "2026-01-02T00:00:00Z", legacy_summary_a, "AuditFolder", "critical,idor"),
        )
        raw.execute(
            "INSERT INTO bodies(id,payload,search_text) VALUES (?,?,?)",
            ("legacy_sess_a", legacy_payload_a, "recon alpha inspect staging header"),
        )
        raw.execute("PRAGMA application_id=0x5157454E")
        raw.execute("PRAGMA user_version=1")
        raw.commit()

    ctrl = AppController(base_dir=tmp_path, state_file=db_path)
    try:
        assert isinstance(ctrl._history, SQLiteHistory)
        assert ctrl._history._fts_mode in ("trigram", "unicode61")
        with ctrl._history._connection(write=False) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 2
            fts_count = db.execute("SELECT COUNT(*) FROM sessions_fts").fetchone()[0]
            assert fts_count == 1

        # Searches across title, folder, tags, messages, AND tool output via FTS5 backfill
        for query_str in ("Recon Alpha", "AuditFolder", "idor", "staging header", "TOOL_OUT_77"):
            st, res = ctrl.chat_settings.search_sessions(query_str, include_snippets=True)
            assert st == 200
            assert "legacy_sess_a" in res["ids"], f"Missing match for {query_str!r}"
            assert res["snippets"].get("legacy_sess_a"), f"Missing snippet for {query_str!r}"

        # Reorganizing folder/tags updates FTS5 index immediately
        st_org, _ = ctrl.chat_settings.organize_session(
            {"id": "legacy_sess_a", "folder": "RenamedFolder", "tags": "resolved,xss"}
        )
        assert st_org == 200
        assert "legacy_sess_a" in ctrl._history.search("RenamedFolder")
        assert "legacy_sess_a" in ctrl._history.search("xss")
        assert "legacy_sess_a" not in ctrl._history.search("AuditFolder")
        assert "legacy_sess_a" not in ctrl._history.search("idor")

        # Non-FTS fallback search still finds tool outputs and metadata cleanly
        saved_mode = ctrl._history._fts_mode
        try:
            ctrl._history._fts_mode = "none"
            ids_fb, snips_fb = ctrl._history.search_with_snippets("TOOL_OUT_77")
            assert ids_fb == ["legacy_sess_a"]
            assert "TOOL_OUT_77" in snips_fb["legacy_sess_a"]
        finally:
            ctrl._history._fts_mode = saved_mode

        # Deleting / clearing history removes FTS5 entries
        assert ctrl._history.delete("legacy_sess_a") is True
        with ctrl._history._connection(write=False) as db:
            assert db.execute("SELECT COUNT(*) FROM sessions_fts").fetchone()[0] == 0
    finally:
        ctrl.shutdown()


def test_wave8_sqlite_hot_backup_and_controller_export_cleanup(tmp_path):
    """SQLiteHistory.backup_to creates consistent 0o600 backups and AppController.export_sqlite_backup cleans temp files."""
    import sqlite3
    import stat
    from qwen_ui_server.sqlite_history import HistoryError, SQLiteHistory

    # Non-SQLite backend returns 409 cleanly
    json_ctrl = AppController(base_dir=tmp_path / "json_mode", state_file=tmp_path / "json_mode" / "ui_state.json")
    try:
        st_json, raw_json, err_json = json_ctrl.export_sqlite_backup()
        assert st_json == 409 and raw_json is None and "SQLite" in err_json
    finally:
        json_ctrl.shutdown()

    db_dir = tmp_path / "sqlite_mode"
    db_path = db_dir / "ui_state.sqlite3"
    ctrl = AppController(base_dir=db_dir, state_file=db_path)
    try:
        assert ctrl.is_sqlite_history() is True
        ctrl._messages = [{"id": "m-1", "role": "user", "content": "hot backup message", "ts": "2026-12-14T19:50:00"}]
        ctrl._dirty = True
        assert ctrl.save_current_session("Backup Check")[0] == 200
        sid = ctrl._active_session_id

        direct_dest = tmp_path / "direct" / "hot.sqlite3"
        out_path = ctrl._history.backup_to(direct_dest)
        assert out_path == direct_dest
        assert (stat.S_IMODE(direct_dest.stat().st_mode) & 0o077) == 0
        with sqlite3.connect(direct_dest) as check_db:
            assert check_db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            row = check_db.execute("SELECT payload FROM bodies WHERE id=?", (sid,)).fetchone()
            assert row is not None and "hot backup message" in row[0]

        sym_dest = tmp_path / "link.sqlite3"
        sym_dest.symlink_to(direct_dest)
        with pytest.raises(HistoryError, match="символической ссылке"):
            ctrl._history.backup_to(sym_dest)

        # Controller export_sqlite_backup flushes & returns clean snapshot bytes without leaving temp dirs
        ctrl._messages.append({"id": "m-2", "role": "assistant", "content": "flushed before backup", "ts": "2026-12-14T19:51:00"})
        ctrl._dirty = True
        st_exp, raw_bytes, err_exp = ctrl.export_sqlite_backup()
        assert st_exp == 200 and err_exp == ""
        assert raw_bytes is not None and raw_bytes.startswith(b"SQLite format 3\x00")
        verify_path = tmp_path / "verify_export.sqlite3"
        verify_path.write_bytes(raw_bytes)
        with sqlite3.connect(verify_path) as exp_db:
            row2 = exp_db.execute("SELECT payload FROM bodies WHERE id=?", (sid,)).fetchone()
            assert row2 is not None and "flushed before backup" in row2[0]
        assert isinstance(ctrl._history, SQLiteHistory)
    finally:
        ctrl.shutdown()

    st_down, raw_down, _ = ctrl.export_sqlite_backup()
    assert st_down == 503 and raw_down is None
