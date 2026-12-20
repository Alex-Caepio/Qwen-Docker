"""Chat settings must not change the active conversation when a request fails."""

from qwen_ui_server import AppController


def saved_chat(path):
    ctrl = AppController(base_dir=path.parent, state_file=path)
    ctrl._messages = [{"id": "m1", "role": "user", "content": "Original"}]
    assert ctrl.save_current_session("First")[0] == 200
    return ctrl


def assert_changes_rejected(ctrl, model, expected):
    settings = ctrl.chat_settings
    sid = ctrl._active_session_id
    edit = {"id": sid, "index": 0, "message_id": "m1", "text": "Edited"}
    assert settings.set_rates({"model": model, "input": 1, "output": 2})[0] == expected
    assert settings.set_retention(7)[0] == expected
    assert settings.organize_session({"id": sid, "pinned": True})[0] == expected
    assert settings.branch_text(edit)[0] == expected
    assert settings.clear_chat_history(True)[0] == expected
    assert ctrl._messages[0]["content"] == "Original"


def test_json_history_disables_sqlite_settings_and_returns_empty_search(tmp_path):
    ctrl = saved_chat(tmp_path / "ui_state.json")
    before = ctrl.list_sessions()
    settings = ctrl.chat_settings
    usage = settings.usage_report()
    assert not usage["editable"]
    assert settings.search_sessions("Original") == (200, {"ids": []})
    assert settings.search_sessions("Original", include_snippets=True) == (200, {"ids": [], "snippets": {}})
    assert_changes_rejected(ctrl, usage["model"], 409)
    assert ctrl.list_sessions() == before


def test_offline_database_is_not_recreated_and_chat_recovers_on_reconnect(tmp_path):
    path = tmp_path / "chat.db"
    ctrl = saved_chat(path)
    before = ctrl.list_sessions()
    settings = ctrl.chat_settings
    usage = settings.usage_report()
    moved = path.rename(tmp_path / "offline.db")
    status, response = settings.search_sessions("Original", include_snippets=True)
    assert status == 500 and response["error"]
    assert_changes_rejected(ctrl, usage["model"], 500)
    assert not path.exists()

    moved.rename(path)
    assert settings.search_sessions("Original") == (200, {"ids": [ctrl._active_session_id]})
    assert ctrl.list_sessions() == before
    assert settings.usage_report()["rate"] == usage["rate"]


def test_invalid_labels_and_missing_session_leave_saved_metadata_intact(tmp_path):
    ctrl = saved_chat(tmp_path / "chat.db")
    before = ctrl.list_sessions()
    organize = ctrl.chat_settings.organize_session
    for fields in ({}, {"title": "Changed"}, {"folder": "a" * 121}, {"tags": ["work"]}):
        assert organize({"id": ctrl._active_session_id, **fields})[0] == 400
    assert organize({"id": "missing01", "pinned": True})[0] == 404
    assert ctrl.list_sessions() == before


def test_branch_rejects_bad_edits_and_never_evicts_the_source_at_capacity(tmp_path, monkeypatch):
    ctrl = saved_chat(tmp_path / "chat.db")
    before = ctrl.list_sessions()
    edit = {"id": ctrl._active_session_id, "index": 0, "message_id": "m1", "text": "Edited"}
    branch = ctrl.chat_settings.branch_text
    for invalid in ({"index": False}, {"text": "  "}, {"text": "a" * 32_001}):
        assert branch({**edit, **invalid})[0] == 400

    monkeypatch.setattr("qwen_ui_server.chat_settings.MAX_SAVED_SESSIONS", 1)
    assert branch(edit)[0] == 409
    assert ctrl.list_sessions() == before
    assert ctrl._history.get(edit["id"])["messages"][0]["content"] == "Original"
