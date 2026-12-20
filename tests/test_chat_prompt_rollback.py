"""The visible history limit must not make a failed send destructive."""

from qwen_ui_server import AppController
from qwen_ui_server.constants import MAX_MESSAGES, now_utc_iso
from tests.conftest import seed_running_session


def test_failed_prompt_at_capacity_preserves_history_and_usage(tmp_path, monkeypatch):
    path = tmp_path / "chat.db"
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-value")
    ctrl = AppController(base_dir=tmp_path, state_file=path, initial_flags={"provider": "openai"})
    seed_running_session(ctrl)
    ctrl._messages = [
        {"id": str(i), "role": "assistant" if i % 2 == 0 else "user", "content": f"message {i}"}
        for i in range(MAX_MESSAGES)
    ]
    ctrl._messages[0].update(usage_date=now_utc_iso()[:10], usage={"prompt_tokens": 10, "completion_tokens": 3})
    assert ctrl.persist_state(force=True)
    expected = [msg["id"] for msg in ctrl._messages]

    monkeypatch.setattr(ctrl, "_send_rpc_cmd", lambda *_a, **_kw: (False, "broken pipe"))
    assert ctrl.send_prompt("retry me")[0] == 500
    assert [msg["id"] for msg in ctrl._messages] == expected
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert [msg["id"] for msg in restored._messages] == expected
    assert restored.chat_settings.usage_report()["input"] == 10

    monkeypatch.setattr(ctrl, "_send_rpc_cmd", lambda *_a, **_kw: (True, None))
    assert ctrl.send_prompt("retry me")[0] == 200
    assert [msg["id"] for msg in ctrl._messages[:-1]] == expected[1:]
    assert ctrl._messages[-1]["content"] == "retry me"
    assert ctrl.chat_settings.usage_report()["input"] == 10


def test_rollback_keeps_messages_arriving_during_the_failed_write(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-value")
    monkeypatch.setattr("qwen_ui_server.rpc_reducer.MAX_MESSAGES", 3)
    ctrl = AppController(base_dir=tmp_path, initial_flags={"provider": "openai"})
    seed_running_session(ctrl)
    ctrl._messages = [
        {"id": str(i), "role": "assistant", "usage": {"prompt_tokens": i, "completion_tokens": 1}}
        for i in (1, 2, 3)
    ]

    def failed_write(*_args, **_kwargs):
        with ctrl._lock:
            ctrl._append_message_unlocked({"id": "late", "role": "error", "content": "connection closed"})
        return False, "broken pipe"

    monkeypatch.setattr(ctrl, "_send_rpc_cmd", failed_write)
    assert ctrl.send_prompt("unsent")[0] == 500
    assert [msg["id"] for msg in ctrl._messages] == ["2", "3", "late"]
    assert ctrl.chat_settings.usage_report()["input"] == 6
