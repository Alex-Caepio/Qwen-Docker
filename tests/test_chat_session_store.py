"""Recovery of legacy JSON chat archives and persisted conversations."""

import json
import os
from pathlib import Path

import pytest

from qwen_ui_server import session_store as store


def test_restore_interrupted_reply_and_filter_invalid_log_entries(tmp_path):
    partial = {"role": "assistant", "streaming": True, "reasoning": "draft"}
    record = {
        "id": "chat_001",
        "messages": [None, partial, {"role": "assistant", "streaming": True}],
        "logs": [None, {"text": ""}, {"text": "saved", "ts": "10:00", "seq": True}],
        "session_state": {"learned_token_limit": None, "token_scale": False},
    }
    assert store.save_session_record(tmp_path, record)
    restored = store.load_session_record(tmp_path, record["id"])
    assert restored["messages"] == [
        {**partial, "streaming": False, "interrupted": True},
        {"role": "assistant", "streaming": False},
    ]
    assert partial["streaming"] and "interrupted" not in partial
    assert restored["logs"] == [{"text": "saved", "ts": "10:00", "source": "session"}]
    assert restored["session_state"] == {"learned_token_limit": None}


def test_restore_damaged_history_keeps_only_paired_calls_and_preserves_reply_text():
    calls = [
        None, {}, {"function": {"name": " "}},
        {"id": "a", "function": {"name": "lookup", "arguments": '{"term":"private"}'}},
        {"id": "b", "function": {"name": "count"}},
        {"id": "c", "function": {"name": "round", "arguments": 12}},
    ]
    results = [{"role": "tool", "tool_call_id": key, "content": "ok"} for key in ("a", "b", "c")]
    history = [
        None, {"role": "unknown"}, {"role": "user", "content": 42},
        {"role": "assistant", "tool_calls": calls},
        *results,
        {"role": "assistant", "content": "unfinished", "tool_calls": [calls[-1]]},
    ]
    clean = store.sanitize_llm_history(history, extra_secrets=("private",))
    assert clean[0] == {"role": "user", "content": "42"}
    assert [call["id"] for call in clean[1]["tool_calls"]] == ["a", "b", "c"]
    assert [call["function"]["arguments"] for call in clean[1]["tool_calls"]] == ['{"term":"***"}', {}, "12"]
    assert clean[2:] == [*results, {"role": "assistant", "content": "unfinished"}]


def test_history_and_preview_ignore_malformed_message_collections():
    assert store.sanitize_llm_history({}) == []
    assert store.build_llm_history_from_ui_messages(None) == []
    assert store.normalize_persisted_messages("invalid") == []
    assert store.derive_session_preview(None) == ""
    message = {"role": "user", "content": "Привет"}
    assert store.build_llm_history_from_ui_messages([message, None]) == [message]
    assert store.derive_session_preview([message, None], max_len=3) == "При"


def test_summary_recovers_utf8_history_bytes_without_trusting_invalid_counts():
    history = [{"role": "user", "content": "Привет"}]
    summary = store.build_session_summary({"history_bytes": True, "llm_history": history}, active_session_id="")
    assert summary["history_bytes"] == len('[{"role": "user", "content": "Привет"}]'.encode())
    assert store.compute_history_bytes([]) == 0
    assert store.compute_history_bytes([{"content": b"invalid"}]) == 0


def test_disabled_and_obstructed_sessions_directory(tmp_path):
    assert store.sessions_dir_for_state_file(None) is None
    assert not store.save_session_record(None, {"id": "chat_001"})
    assert store.list_session_records(None) == []

    directory = store.sessions_dir_for_state_file(tmp_path / "ui_state.json")
    assert directory == tmp_path / "sessions"
    directory.write_bytes(b"existing file")
    assert not store.save_session_record(directory, {"id": "chat_001"})
    assert directory.read_bytes() == b"existing file"


def test_invalid_records_are_not_counted_towards_archive_limit(tmp_path):
    assert store.save_session_record(tmp_path, {"id": "chat_001"})
    invalid = {
        "chat_002": b"{",
        "chat_003": b"[]",
        "chat_004": b'{"id":"chat_001"}',
        "short": b"{}",
    }
    for sid, raw in invalid.items():
        (tmp_path / f"{sid}.json").write_bytes(raw)
        assert store.load_session_record(tmp_path, sid) is None
    assert store.prune_old_sessions(tmp_path, active_session_id="", max_sessions=1) == []
    assert [r["id"] for r in store.list_session_records(tmp_path)] == ["chat_001"]


@pytest.mark.parametrize("operation", ["resolve", "iterdir", "unlink"])
def test_inaccessible_archive_leaves_saved_record_intact(tmp_path, monkeypatch, operation):
    assert store.save_session_record(tmp_path, {"id": "chat_001", "title": "Original"})
    assert not store.delete_session_record(tmp_path, "absent_1")

    def deny(*args, **kwargs):
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(Path, operation, deny)
        if operation == "iterdir":
            assert store.list_session_records(tmp_path) == []
        else:
            assert not store.delete_session_record(tmp_path, "chat_001")
    assert store.load_session_record(tmp_path, "chat_001")["title"] == "Original"


def test_atomic_write_survives_unsupported_chmod(tmp_path, monkeypatch):
    def unsupported(*args):
        raise OSError("filesystem does not support chmod")

    target = tmp_path / "state.json"
    with monkeypatch.context() as patch:
        patch.setattr(os, "chmod", unsupported)
        assert store.atomic_write_json(target, {"title": "Привет"})
    assert json.loads(target.read_text(encoding="utf-8")) == {"title": "Привет"}
    assert list(tmp_path.iterdir()) == [target]
