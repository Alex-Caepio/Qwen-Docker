"""Tests for multi-session history persistence, auto-archiving, RPC sync, and session APIs."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import queue
import threading
import types

import httpx
import pytest

from qwen_ui_server import AppController, create_http_server
from qwen_ui_server.constants import MAX_SAVED_SESSIONS
from qwen_ui_server.session_store import (
    DEFAULT_SESSION_TITLE,
    atomic_write_json,
    build_llm_history_from_ui_messages,
    build_session_summary,
    delete_session_record,
    derive_session_title,
    list_session_records,
    load_session_record,
    prune_old_sessions,
    resolve_session_path,
    save_session_record,
    validate_session_id,
)
from tests.conftest import REPO_ROOT


class _RecordingPipe:
    """In-memory stdin pipe recording JSON Lines sent to containerized client."""

    def __init__(self, *, fail_on_cmd: str | None = None) -> None:
        self.closed = False
        self.fail_on_cmd = fail_on_cmd
        self.cmds: list[dict] = []

    def write(self, data: str) -> int:
        parsed = json.loads(data)
        if self.fail_on_cmd and parsed.get("cmd") == self.fail_on_cmd:
            raise BrokenPipeError(f"Simulated pipe error on {self.fail_on_cmd}")
        self.cmds.append(parsed)
        return len(data)

    def flush(self) -> None:
        pass


def _make_controller(
    tmp_path: Path,
    *,
    state_file: Path | None,
    token: str = "test-session-token",
    monkeypatch=None,
) -> AppController:
    ctrl = AppController(base_dir=tmp_path, token=token, state_file=state_file)
    ctrl.web_dir = REPO_ROOT / "web"
    if monkeypatch is not None:
        monkeypatch.setattr(
            ctrl, "_stop_session_under_lifecycle_lock", lambda **_kw: None
        )
        monkeypatch.setattr(ctrl, "_run_session_thread", lambda *_a, **_kw: None)
    return ctrl


def _drain_sse_events(q: queue.Queue) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    while not q.empty():
        item = q.get_nowait()
        if item is None:
            continue
        ev_name, payload_json = item
        events.append((ev_name, json.loads(payload_json)))
    return events


def _seed_turn(
    ctrl: AppController,
    *,
    gen: int,
    user_text: str,
    assistant_text: str,
    llm_history: list[dict] | None = None,
    session_state: dict | None = None,
    history_bytes: int | None = None,
) -> None:
    pipe = _RecordingPipe()
    with ctrl._lock:
        ctrl._session_gen = gen
        ctrl._session["status"] = "running"
        ctrl._session["phase"] = "idle"
        ctrl._client_proc = types.SimpleNamespace(stdin=pipe)
    st, err = ctrl.send_prompt(user_text)
    assert st == 200, err
    ctrl._handle_rpc_event(
        gen,
        {
            "event": "assistant",
            "id": f"ast-{gen}-{len(ctrl._messages)}",
            "content": assistant_text,
            "tool_calls": [],
            "history_bytes": history_bytes or 128,
            "history_limit": 768000,
        },
    )
    default_history = [
        {"role": "user", "content": user_text},
        {"role": "assistant", "content": assistant_text},
    ]
    ctrl._handle_rpc_event(
        gen,
        {
            "event": "history_state",
            "history": default_history if llm_history is None else llm_history,
            "history_bytes": history_bytes or 128,
            "history_limit": 768000,
            "session_state": session_state
            if session_state is not None
            else {"learned_token_limit": 32000, "token_scale": 1.15},
        },
    )
    ctrl._handle_rpc_event(gen, {"event": "status", "state": "idle"})


# ----------------------------------------------------------------------
# 1. session_store unit tests (validation, symlinks, fallback, pruning)
# ----------------------------------------------------------------------


def test_session_store_validation_symlinks_and_corrupted_files(tmp_path):
    assert validate_session_id("abcDEF12_34-56") == "abcDEF12_34-56"
    for bad_id in (
        None,
        12345678,
        "",
        "short7",
        "x" * 65,
        "../escape12",
        "sub/dir1234",
        "sub\\dir1234",
        "bad.dot123",
        "space id123",
        "nul\x00id123",
    ):
        assert validate_session_id(bad_id) is None

    sdir = tmp_path / "sessions"
    assert resolve_session_path(sdir, "../evil1234") is None
    assert resolve_session_path(sdir, "valid_id_1234") == sdir / "valid_id_1234.json"

    # Save valid session -> 0o700 dir & 0o600 file
    ok = save_session_record(
        sdir,
        {
            "id": "valid_id_1234",
            "title": "  Audit\n  Session  ",
            "created_at": "2026-12-01T10:00:00.000Z",
            "updated_at": "2026-12-01T10:05:00.000Z",
            "flags": {
                "provider": "openai",
                "model": "gpt-4o",
                "base_url": "https://user:topsecret@api.example/v1",
            },
            "messages": [
                {"id": "u1", "role": "user", "content": "scan target"},
                {"id": "a1", "role": "assistant", "content": "done"},
            ],
            "llm_history": [
                {"role": "user", "content": "scan target"},
                {"role": "assistant", "content": "done"},
            ],
            "session_state": {"learned_token_limit": 16000, "token_scale": 1.2},
            "history_bytes": 96,
            "history_limit": 768000,
            "logs": [{"ts": "10:00:00", "source": "session", "text": "started"}],
        },
    )
    assert ok is True
    saved_file = sdir / "valid_id_1234.json"
    assert (sdir.stat().st_mode & 0o777) == 0o700
    assert (saved_file.stat().st_mode & 0o777) == 0o600
    assert "topsecret" not in saved_file.read_text(encoding="utf-8")

    # Corrupted JSON & binary garbage in sessions/ are skipped safely
    (sdir / "corrupt_json_1").with_suffix(".json").write_text(
        "{broken", encoding="utf-8"
    )
    (sdir / "bad_utf8_123.json").write_bytes(b"\xff\xfe\xfd")
    (sdir / "not_dict_123.json").write_text("[1, 2, 3]", encoding="utf-8")

    # Symlink file in sessions/ is refused on load/save/delete and skipped in list
    secret_target = tmp_path / "outside_secret.json"
    secret_target.write_text('{"id": "symlink_id_1"}', encoding="utf-8")
    symlink_path = sdir / "symlink_id_1.json"
    symlink_path.symlink_to(secret_target)

    assert resolve_session_path(sdir, "symlink_id_1") is None
    assert load_session_record(sdir, "symlink_id_1") is None
    assert save_session_record(sdir, {"id": "symlink_id_1", "messages": []}) is False
    assert delete_session_record(sdir, "symlink_id_1") is False

    recs = list_session_records(sdir)
    assert [r["id"] for r in recs] == ["valid_id_1234"]

    # Symlinked sessions_dir is also refused
    link_dir = tmp_path / "linked_sessions"
    link_dir.symlink_to(sdir)
    assert resolve_session_path(link_dir, "valid_id_1234") is None
    assert list_session_records(link_dir) == []


def test_build_llm_history_fallback_and_derive_title():
    assert derive_session_title([]) == DEFAULT_SESSION_TITLE
    assert (
        derive_session_title([{"role": "error", "content": "boom"}])
        == DEFAULT_SESSION_TITLE
    )
    long_prompt = "  Check\n\thttps://example.com  " + ("a" * 120)
    derived = derive_session_title([{"role": "user", "content": long_prompt}])
    assert "\n" not in derived
    assert len(derived) <= 80
    assert derived.endswith("...")
    assert derive_session_title([], "  Custom\nTitle  ") == "Custom Title"

    ui_messages = [
        # Orphaned tool at start must be skipped
        {"id": "t-orphan", "role": "tool", "name": "bash", "content": "orphan"},
        {"id": "u1", "role": "user", "content": "Inspect app"},
        {"id": "e1", "role": "error", "content": "transient error"},
        # Streaming assistant message must be skipped
        {"id": "a-stream", "role": "assistant", "content": "partial...", "streaming": True},
        # Assistant with 1 resolved tool_call + 1 dangling tool_call
        {
            "id": "a1",
            "role": "assistant",
            "content": "Running check",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "bash", "arguments": {"command": "id"}},
                },
                {
                    "id": "call_dangling",
                    "type": "function",
                    "function": {"name": "bash", "arguments": {"command": "uname"}},
                },
            ],
            "streaming": False,
        },
        {
            "id": "call_1",
            "role": "tool",
            "name": "bash",
            "content": "uid=1000",
        },
        # Unmatched extra tool after matched run must be skipped
        {"id": "call_unknown", "role": "tool", "name": "bash", "content": "extra"},
        {"id": "a2", "role": "assistant", "content": "All good", "streaming": False},
        # Assistant with ONLY dangling tool_call and empty content must be dropped
        {
            "id": "a-empty-dangle",
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_never_ran",
                    "type": "function",
                    "function": {"name": "bash", "arguments": {}},
                }
            ],
            "streaming": False,
        },
    ]

    hist = build_llm_history_from_ui_messages(ui_messages)
    assert hist == [
        {"role": "user", "content": "Inspect app"},
        {
            "role": "assistant",
            "content": "Running check",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "bash", "arguments": {"command": "id"}},
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call_1",
            "tool_name": "bash",
            "content": "uid=1000",
        },
        {"role": "assistant", "content": "All good"},
    ]

    summary = build_session_summary(
        {
            "id": "sess_12345678",
            "created_at": "2026-12-01T10:00:00.000Z",
            "updated_at": "2026-12-01T10:10:00.000Z",
            "flags": {"provider": "openai", "model": "gpt-4o"},
            "messages": ui_messages,
            "llm_history": hist,
            "history_bytes": 250,
            "history_limit": 768000,
        },
        active_session_id="sess_12345678",
    )
    assert set(summary.keys()) == {
        "id",
        "title",
        "created_at",
        "updated_at",
        "provider",
        "model",
        "message_count",
        "user_message_count",
        "history_bytes",
        "history_limit",
        "preview",
        "is_active",
    }
    assert summary["title"] == "Inspect app"
    assert summary["preview"] == "All good"
    assert summary["user_message_count"] == 1
    assert summary["is_active"] is True


def test_pruning_oldest_inactive_sessions_beyond_max(tmp_path):
    from qwen_ui_server.chat_history import JsonHistory
    from qwen_ui_server.sqlite_history import SQLiteHistory

    assert MAX_SAVED_SESSIONS == 0
    sdir = tmp_path / "sessions"
    active_id = "active_00000000"
    for i in range(5):
        sid = active_id if i == 0 else f"sess_{i:08d}"
        assert save_session_record(
            sdir,
            {
                "id": sid,
                "title": f"Session {i}",
                "created_at": f"2026-12-01T00:0{i}:00.000Z",
                "updated_at": f"2026-12-01T00:0{i}:00.000Z",
                "messages": [{"id": f"m{i}", "role": "user", "content": f"q{i}"}],
            },
        )
    # Default max_sessions=0 keeps all sessions without pruning
    assert prune_old_sessions(sdir, active_session_id=active_id) == []
    assert len(list_session_records(sdir)) == 5

    # Explicit positive max_sessions still prunes oldest inactive sessions
    removed = prune_old_sessions(sdir, active_session_id=active_id, max_sessions=3)
    # Active session (i=0) is oldest timestamp, so it must survive and i=1, i=2 get pruned!
    assert set(removed) == {"sess_00000001", "sess_00000002"}
    remaining_ids = {r["id"] for r in list_session_records(sdir)}
    assert remaining_ids == {active_id, "sess_00000003", "sess_00000004"}

    # Verify >105 sessions survive without pruning in JsonHistory
    json_hist = JsonHistory(tmp_path / "json_unlimited" / "ui_state.json")
    for i in range(106):
        json_hist.put(
            {
                "id": f"jsess_{i:05d}",
                "title": f"JSON {i}",
                "updated_at": f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}.000Z",
                "messages": [{"id": f"m{i}", "role": "user", "content": f"json q{i}"}],
            },
            (),
        )
    json_pruned = json_hist.commit(
        {"version": 1, "active_session_id": "jsess_00105"},
        [
            {
                "id": "jsess_00106",
                "title": "JSON 106",
                "updated_at": "2026-12-01T02:00:00.000Z",
                "messages": [{"id": "m106", "role": "user", "content": "json q106"}],
            }
        ],
        (),
        set(),
    )
    assert json_pruned == []
    assert len(json_hist.summaries()) == 107

    # Verify >105 sessions survive without pruning in SQLiteHistory when retention=0
    sqlite_hist = SQLiteHistory(tmp_path / "sqlite_unlimited" / "ui_state.sqlite3")
    for i in range(106):
        sqlite_hist.put(
            {
                "id": f"ssess_{i:05d}",
                "title": f"SQLite {i}",
                "updated_at": f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}.000Z",
                "messages": [{"id": f"m{i}", "role": "user", "content": f"sqlite q{i}"}],
            },
            (),
        )
    sqlite_pruned = sqlite_hist.commit(
        {"version": 1, "active_session_id": "ssess_00106"},
        [
            {
                "id": "ssess_00106",
                "title": "SQLite 106",
                "updated_at": "2026-12-01T02:00:00.000Z",
                "messages": [{"id": "m106", "role": "user", "content": "sqlite q106"}],
            }
        ],
        (),
        set(),
    )
    assert sqlite_pruned == []
    assert len(sqlite_hist.summaries()) == 107


# ----------------------------------------------------------------------
# 2. Controller persistence, /new auto-archive, preserve_messages restart
# ----------------------------------------------------------------------


def test_auto_save_secret_redaction_and_new_chat_auto_archive(tmp_path, monkeypatch):
    state_path = tmp_path / "persist" / "ui_state.json"
    sessions_dir = state_path.parent / "sessions"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-secret-999")

    ctrl = _make_controller(
        tmp_path,
        state_file=state_path,
        token="boot-secret-token-xyz",
        monkeypatch=monkeypatch,
    )
    try:
        ctrl.set_api_key("sk-session-secret-123", provider="openai")
        st_start, err_start = ctrl.start_session_with_status(
            {
                "provider": "openai",
                "model": "gpt-4o",
                "base_url": "https://llm.example/v1?api_key=urlsecretpass",
            },
            confirm_base_url=True,
        )
        assert st_start == 200, err_start
        sid1 = ctrl.get_state()["session"]["active_session_id"]

        # Turn 1 with secrets embedded in prompt, response, llm_history, and logs
        pipe1 = _RecordingPipe()
        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
            ctrl._client_proc = types.SimpleNamespace(stdin=pipe1)

        ctrl.send_prompt("Use sk-session-secret-123 and token=boot-secret-token-xyz")
        ctrl._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "a1",
                "content": "Answer with sk-env-secret-999",
                "tool_calls": [],
                "history_bytes": 420,
                "history_limit": 768000,
            },
        )
        ctrl._handle_rpc_event(
            1,
            {
                "event": "history_state",
                "history": [
                    {
                        "role": "user",
                        "content": "Use sk-session-secret-123 and token=boot-secret-token-xyz",
                    },
                    {"role": "assistant", "content": "Answer with sk-env-secret-999"},
                ],
                "history_bytes": 420,
                "history_limit": 768000,
                "session_state": {"learned_token_limit": 50000, "token_scale": 1.25},
            },
        )
        ctrl._handle_rpc_event(1, {"event": "status", "state": "idle"})

        # Verify disk persistence + 0600 permissions + zero secrets in ui_state & sessions/
        s1_path = sessions_dir / f"{sid1}.json"
        assert state_path.is_file()
        assert s1_path.is_file()
        assert (s1_path.stat().st_mode & 0o777) == 0o600
        raw_all = state_path.read_text(encoding="utf-8") + s1_path.read_text(
            encoding="utf-8"
        )
        for sec in (
            "sk-session-secret-123",
            "sk-env-secret-999",
            "boot-secret-token-xyz",
            ctrl.cookie_token,
            ctrl.csrf_token,
            "urlsecretpass",
        ):
            assert sec not in raw_all

        st_now = ctrl.get_state()
        assert st_now["session"]["history_bytes"] == 420
        assert "sk-session-secret-123" not in st_now["session"]["active_session_title"]
        assert "sk-session-secret-123" not in json.dumps(st_now["sessions"])

        # /new while container running -> sends {"cmd": "new"}, then history_cleared auto-archives sid1!
        st_new, _ = ctrl.new_chat()
        assert st_new == 200
        assert pipe1.cmds[-1] == {"cmd": "new"}

        ctrl._handle_rpc_event(
            1,
            {
                "event": "history_cleared",
                "history_bytes": 0,
                "history_limit": 768000,
            },
        )

        st_after_new = ctrl.get_state()
        sid2 = st_after_new["session"]["active_session_id"]
        assert sid2 != sid1
        assert st_after_new["session"]["active_session_title"] == ""
        assert st_after_new["session"]["history_bytes"] == 0
        assert st_after_new["messages"] == []
        assert ctrl._llm_history == []
        assert ctrl._llm_session_state == {}
        assert s1_path.is_file()
        assert len(st_after_new["sessions"]) == 1
        assert st_after_new["sessions"][0]["id"] == sid1
        assert st_after_new["sessions"][0]["is_active"] is False

        # /new on an ALREADY empty session does NOT create an empty archive
        with ctrl._lock:
            ctrl._session["status"] = "stopped"
        st_empty_new, _ = ctrl.new_chat()
        assert st_empty_new == 200
        assert len(list_session_records(sessions_dir)) == 1

        # Add a second session and start_session(..., preserve_messages=False) -> auto-archives sid2
        _seed_turn(
            ctrl,
            gen=2,
            user_text="Second session prompt",
            assistant_text="Second reply",
            history_bytes=310,
        )
        sid2_real = ctrl.get_state()["session"]["active_session_id"]
        with ctrl._lock:
            ctrl._session["status"] = "stopped"
        ok_start_fresh, _ = ctrl.start_session({}, preserve_messages=False)
        assert ok_start_fresh is True

        st_fresh = ctrl.get_state()
        sid3 = st_fresh["session"]["active_session_id"]
        assert sid3 not in (sid1, sid2_real)
        assert st_fresh["messages"] == []
        assert st_fresh["session"]["history_bytes"] == 0
        saved_ids = {s["id"] for s in st_fresh["sessions"]}
        assert {sid1, sid2_real}.issubset(saved_ids)
    finally:
        ctrl.shutdown()


def test_restart_preserve_messages_syncs_set_history_before_running(
    tmp_path, monkeypatch
):
    state_path = tmp_path / "persist" / "ui_state.json"
    ctrl1 = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        ctrl1.set_api_key("sk-restart-key", provider="openai")
        ctrl1.start_session_with_status({"provider": "openai", "model": "gpt-4o"})
        _seed_turn(
            ctrl1,
            gen=1,
            user_text="Remember alpha=42",
            assistant_text="Noted alpha=42.",
            llm_history=[
                {"role": "user", "content": "Remember alpha=42"},
                {"role": "assistant", "content": "Noted alpha=42."},
            ],
            session_state={"learned_token_limit": 24000, "token_scale": 1.3},
            history_bytes=512,
        )
        sid = ctrl1.get_state()["session"]["active_session_id"]
    finally:
        ctrl1.shutdown()

    # Restart controller from persisted ui_state.json
    ctrl2 = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        ctrl2.set_api_key("sk-restart-key", provider="openai")
        st_boot = ctrl2.get_state()
        assert st_boot["session"]["active_session_id"] == sid
        assert st_boot["session"]["history_bytes"] == 512
        assert len(st_boot["messages"]) == 2

        ok_pres, err_pres = ctrl2.start_session(
            st_boot["session"]["flags"], preserve_messages=True
        )
        assert ok_pres is True, err_pres
        # history_bytes must remain preserved while starting!
        assert ctrl2.get_state()["session"]["history_bytes"] == 512

        pipe = _RecordingPipe()
        observed_status_during_write: list[str] = []

        class _CheckStatusPipe(_RecordingPipe):
            def write(self, data: str) -> int:
                observed_status_during_write.append(ctrl2._session["status"])
                return super().write(data)

        check_pipe = _CheckStatusPipe()
        with ctrl2._lock:
            gen2 = ctrl2._session_gen
            ctrl2._client_proc = types.SimpleNamespace(stdin=check_pipe)

        ctrl2._handle_rpc_event(
            gen2,
            {"event": "ready", "bypass_permissions": False, "tools": ["bash"]},
        )
        assert ctrl2.get_state()["session"]["status"] == "running"
        assert observed_status_during_write
        assert all(s == "starting" for s in observed_status_during_write)
        set_hist_cmds = [c for c in check_pipe.cmds if c.get("cmd") == "set_history"]
        assert len(set_hist_cmds) == 1
        assert set_hist_cmds[0]["history"] == [
            {"role": "user", "content": "Remember alpha=42"},
            {"role": "assistant", "content": "Noted alpha=42."},
        ]
        assert set_hist_cmds[0]["session_state"] == {
            "learned_token_limit": 24000,
            "token_scale": 1.3,
        }

        # history_synced updates bytes & limit
        ctrl2._handle_rpc_event(
            gen2,
            {"event": "history_synced", "history_bytes": 777, "history_limit": 600000},
        )
        st_synced = ctrl2.get_state()
        assert st_synced["session"]["history_bytes"] == 777
        assert st_synced["session"]["history_limit"] == 600000

        # When post_lock_proc is None, _complete_ready_handoff must NOT call _send_rpc_cmd
        called_send = []
        monkeypatch.setattr(
            ctrl2,
            "_send_rpc_cmd",
            lambda payload, **_kw: called_send.append(payload) or (True, None),
        )
        with ctrl2._lock:
            ctrl2._session_gen = gen2 + 1
            ctrl2._session["status"] = "starting"
            ctrl2._client_proc = None
        ctrl2._handle_rpc_event(
            gen2 + 1,
            {"event": "ready", "bypass_permissions": False, "tools": ["bash"]},
        )
        assert called_send == []
        assert ctrl2.get_state()["session"]["status"] == "running"
    finally:
        ctrl2.shutdown()


def test_legacy_ui_state_migration_fallback(tmp_path, monkeypatch):
    state_path = tmp_path / "legacy" / "ui_state.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    legacy_payload = {
        "version": 1,
        "saved_at": "2026-11-01T12:00:00.000Z",
        "flags": {"provider": "openai", "model": "gpt-4o", "max_steps": 150},
        "messages": [
            {"id": "u1", "role": "user", "content": "Migrate legacy chat", "ts": "12:00"},
            {
                "id": "a1",
                "role": "assistant",
                "content": "Running tool",
                "tool_calls": [
                    {
                        "id": "tc-1",
                        "type": "function",
                        "function": {"name": "bash", "arguments": {"command": "ls"}},
                    }
                ],
                "streaming": False,
                "ts": "12:01",
            },
            {
                "id": "tc-1",
                "role": "tool",
                "name": "bash",
                "approved": True,
                "content": "README.md",
                "ts": "12:02",
            },
            {
                "id": "e1",
                "role": "error",
                "content": "ignored transient error",
                "ts": "12:03",
            },
        ],
        "logs": [{"ts": "12:00", "source": "session", "text": "legacy log"}],
    }
    atomic_write_json(state_path, legacy_payload)

    ctrl = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        st = ctrl.get_state()
        assert validate_session_id(st["session"]["active_session_id"]) is not None
        assert st["session"]["active_session_title"] == "Migrate legacy chat"
        assert st["session"]["history_bytes"] > 0
        assert len(st["sessions"]) == 1
        assert st["sessions"][0]["is_active"] is True

        # Start with preserve_messages=True -> fallback history sent over set_history
        ok, _ = ctrl.start_session(st["session"]["flags"], preserve_messages=True)
        assert ok is True
        pipe = _RecordingPipe()
        with ctrl._lock:
            gen = ctrl._session_gen
            ctrl._client_proc = types.SimpleNamespace(stdin=pipe)
        ctrl._handle_rpc_event(gen, {"event": "ready", "tools": ["bash"]})
        set_hist = [c for c in pipe.cmds if c.get("cmd") == "set_history"]
        assert len(set_hist) == 1
        assert [m["role"] for m in set_hist[0]["history"]] == [
            "user",
            "assistant",
            "tool",
        ]
        assert set_hist[0]["history"][2]["tool_call_id"] == "tc-1"
    finally:
        ctrl.shutdown()


# ----------------------------------------------------------------------
# 3. HTTP routes, SSE events, load/save/rename/delete/export, busy 409
# ----------------------------------------------------------------------


def test_http_session_management_apis_and_sse(tmp_path, monkeypatch):
    state_path = tmp_path / "persist" / "ui_state.json"
    ctrl = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    ctrl.set_api_key("sk-http-secret-888", provider="openai")

    srv = create_http_server(ctrl, 0)
    th = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    th.start()
    try:
        base = f"http://127.0.0.1:{ctrl.port}"
        headers = {"X-Qwen-Token": ctrl.token}

        with httpx.Client(trust_env=False) as client:
            # Auth & CSRF enforcement
            assert client.get(f"{base}/api/sessions").status_code == 403
            r_xsite = client.get(
                f"{base}/api/sessions",
                headers={
                    "Cookie": f"qwen_ui_token={ctrl.cookie_token}",
                    "Sec-Fetch-Site": "cross-site",
                },
            )
            assert r_xsite.status_code == 403
            r_no_csrf = client.post(
                f"{base}/api/sessions/save",
                json={"title": "x"},
                headers={
                    "Cookie": f"qwen_ui_token={ctrl.cookie_token}",
                    "Origin": base,
                },
            )
            assert r_no_csrf.status_code == 403

            # Save on empty session -> 400
            r_empty_save = client.post(
                f"{base}/api/sessions/save", json={}, headers=headers
            )
            assert r_empty_save.status_code == 400

            # Populate Session A
            ctrl.start_session_with_status({"provider": "openai", "model": "gpt-4o"})
            _seed_turn(
                ctrl,
                gen=1,
                user_text="Audit endpoint /users",
                assistant_text="Found IDOR in /users",
                llm_history=[
                    {"role": "user", "content": "Audit endpoint /users"},
                    {"role": "assistant", "content": "Found IDOR in /users"},
                ],
                session_state={"learned_token_limit": 20000, "token_scale": 1.1},
                history_bytes=300,
            )
            sid_a = ctrl.get_state()["session"]["active_session_id"]

            # Save with invalid title type -> 400; valid title -> 200
            assert (
                client.post(
                    f"{base}/api/sessions/save", json={"title": 123}, headers=headers
                ).status_code
                == 400
            )
            r_save = client.post(
                f"{base}/api/sessions/save",
                json={"title": "  IDOR Audit A  "},
                headers=headers,
            )
            assert r_save.status_code == 200
            saved_body = r_save.json()
            assert saved_body["ok"] is True
            assert saved_body["session"]["title"] == "IDOR Audit A"
            assert saved_body["state"]["session"]["active_session_title"] == "IDOR Audit A"

            # Start Session B (new_chat when stopped) -> auto-archives A
            with ctrl._lock:
                ctrl._session["status"] = "stopped"
            ctrl.new_chat()
            _seed_turn(
                ctrl,
                gen=2,
                user_text="Check SSRF in /fetch with sk-http-secret-888",
                assistant_text="Checked /fetch",
                llm_history=[
                    {
                        "role": "user",
                        "content": "Check SSRF in /fetch with sk-http-secret-888",
                    },
                    {"role": "assistant", "content": "Checked /fetch"},
                ],
                history_bytes=450,
            )
            sid_b = ctrl.get_state()["session"]["active_session_id"]
            assert sid_b != sid_a

            # GET /api/sessions
            r_list = client.get(f"{base}/api/sessions", headers=headers)
            assert r_list.status_code == 200
            list_data = r_list.json()
            assert list_data["ok"] is True
            assert list_data["persistence_enabled"] is True
            assert list_data["active_session_id"] == sid_b
            assert len(list_data["sessions"]) == 2
            assert list_data["sessions"][0]["id"] == sid_b
            assert list_data["sessions"][0]["is_active"] is True
            assert "sk-http-secret-888" not in json.dumps(list_data)

            # Rename Session A (archived) -> emits "sessions" SSE event
            q, _ = ctrl.subscribe_with_snapshot()
            try:
                assert (
                    client.post(
                        f"{base}/api/sessions/rename",
                        json={"id": sid_a, "title": "   "},
                        headers=headers,
                    ).status_code
                    == 400
                )
                assert (
                    client.post(
                        f"{base}/api/sessions/rename",
                        json={"id": sid_a, "title": "x" * 121},
                        headers=headers,
                    ).status_code
                    == 400
                )
                assert (
                    client.post(
                        f"{base}/api/sessions/rename",
                        json={"id": "../bad", "title": "Valid"},
                        headers=headers,
                    ).status_code
                    == 400
                )
                r_ren = client.post(
                    f"{base}/api/sessions/rename",
                    json={"id": sid_a, "title": "Renamed Audit A"},
                    headers=headers,
                )
                assert r_ren.status_code == 200
                assert r_ren.json()["session"]["title"] == "Renamed Audit A"
                sse_evs = _drain_sse_events(q)
                assert any(
                    name == "sessions"
                    and any(
                        s["id"] == sid_a and s["title"] == "Renamed Audit A"
                        for s in payload["sessions"]
                    )
                    for name, payload in sse_evs
                )
            finally:
                ctrl.remove_subscriber(q)

            # Export archived Session A via POST /api/sessions/export AND active via /api/chat/export
            r_exp_a = client.post(
                f"{base}/api/sessions/export", json={"id": sid_a}, headers=headers
            )
            assert r_exp_a.status_code == 200
            exp_a = r_exp_a.json()
            assert set(exp_a.keys()) == {
                "ok",
                "exported_at",
                "session",
                "messages",
                "logs",
                "markdown",
            }
            assert "Found IDOR in /users" in exp_a["markdown"]
            assert (
                client.post(
                    f"{base}/api/sessions/export",
                    json={"id": "missing_session_99"},
                    headers=headers,
                ).status_code
                == 404
            )
            r_exp_chat = client.post(f"{base}/api/chat/export", json={}, headers=headers)
            assert r_exp_chat.status_code == 200
            assert "sk-http-secret-888" not in json.dumps(r_exp_chat.json())

            # Load Session A while busy -> 409
            with ctrl._lock:
                ctrl._session["status"] = "running"
                ctrl._session["phase"] = "thinking"
            assert (
                client.post(
                    f"{base}/api/sessions/load", json={"id": sid_a}, headers=headers
                ).status_code
                == 409
            )
            with ctrl._lock:
                ctrl._session["phase"] = "idle"
                ctrl._pending_approval = {"id": "ap1", "name": "bash", "arguments": {}}
            assert (
                client.post(
                    f"{base}/api/sessions/load", json={"id": sid_a}, headers=headers
                ).status_code
                == 409
            )
            with ctrl._lock:
                ctrl._pending_approval = None

            # Invalid & missing load -> 400 / 404 without disturbing active Session B
            assert (
                client.post(
                    f"{base}/api/sessions/load", json={"id": "../evil"}, headers=headers
                ).status_code
                == 400
            )
            assert (
                client.post(
                    f"{base}/api/sessions/load",
                    json={"id": "does_not_exist_123"},
                    headers=headers,
                ).status_code
                == 404
            )
            assert ctrl.get_state()["session"]["active_session_id"] == sid_b

            # Load Session A while running & idle -> sends set_history over RPC & emits "state"
            live_pipe = _RecordingPipe()
            with ctrl._lock:
                ctrl._session_gen = 3
                ctrl._session["status"] = "running"
                ctrl._session["phase"] = "idle"
                ctrl._client_proc = types.SimpleNamespace(stdin=live_pipe)
            q2, _ = ctrl.subscribe_with_snapshot()
            try:
                r_load = client.post(
                    f"{base}/api/sessions/load", json={"id": sid_a}, headers=headers
                )
                assert r_load.status_code == 200
                load_body = r_load.json()
                assert load_body["ok"] is True
                assert load_body["synced_live"] is True
                assert load_body["state"]["session"]["active_session_id"] == sid_a
                assert (
                    load_body["state"]["session"]["active_session_title"]
                    == "Renamed Audit A"
                )
                assert load_body["state"]["session"]["history_bytes"] == 300
                assert any(m["content"] == "Found IDOR in /users" for m in load_body["state"]["messages"])
                assert live_pipe.cmds == [
                    {
                        "cmd": "set_history",
                        "history": [
                            {"role": "user", "content": "Audit endpoint /users"},
                            {"role": "assistant", "content": "Found IDOR in /users"},
                        ],
                        "session_state": {
                            "learned_token_limit": 20000,
                            "token_scale": 1.1,
                        },
                    }
                ]
                assert any(name == "state" for name, _ in _drain_sse_events(q2))
            finally:
                ctrl.remove_subscriber(q2)

            # Delete Session B (inactive) -> removes file, preserves A
            r_del_b = client.post(
                f"{base}/api/sessions/delete", json={"id": sid_b}, headers=headers
            )
            assert r_del_b.status_code == 200
            assert [s["id"] for s in r_del_b.json()["sessions"]] == [sid_a]
            assert not (state_path.parent / "sessions" / f"{sid_b}.json").exists()

            # Delete active Session A while running turn -> 409
            with ctrl._lock:
                ctrl._session["phase"] = "running_tool"
            assert (
                client.post(
                    f"{base}/api/sessions/delete", json={"id": sid_a}, headers=headers
                ).status_code
                == 409
            )

            # Delete active Session A while running & idle -> sends {"cmd": "new"}, clears A, removes archive
            with ctrl._lock:
                ctrl._session["phase"] = "idle"
            live_pipe.cmds.clear()
            r_del_a = client.post(
                f"{base}/api/sessions/delete", json={"id": sid_a}, headers=headers
            )
            assert r_del_a.status_code == 200
            del_a_body = r_del_a.json()
            assert del_a_body["sessions"] == []
            assert del_a_body["state"]["messages"] == []
            assert del_a_body["state"]["session"]["active_session_id"] != sid_a
            assert live_pipe.cmds == [{"cmd": "new"}]
            assert not (state_path.parent / "sessions" / f"{sid_a}.json").exists()
            # Subsequent history_cleared must NOT re-archive deleted session A
            ctrl._handle_rpc_event(
                3, {"event": "history_cleared", "history_bytes": 0, "history_limit": 768000}
            )
            assert ctrl.list_sessions()["sessions"] == []
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)
        ctrl.shutdown()


def test_persistence_disabled_creates_no_files(tmp_path, monkeypatch):
    from qwen_ui_server import cli

    monkeypatch.setenv("QWEN_UI_STATE_FILE", "")
    assert cli.resolve_ui_state_file() is None

    ctrl = _make_controller(tmp_path, state_file=None, monkeypatch=monkeypatch)
    try:
        ctrl.set_api_key("sk-disabled-mode", provider="openai")
        ctrl.start_session_with_status({"provider": "openai"})
        _seed_turn(
            ctrl,
            gen=1,
            user_text="ephemeral query",
            assistant_text="ephemeral answer",
            history_bytes=100,
        )
        listed = ctrl.list_sessions()
        assert listed["persistence_enabled"] is False
        assert listed["sessions"] == []

        st_save, save_body = ctrl.save_current_session("Ephemeral")
        assert st_save == 200
        assert save_body["sessions"] == []

        st_load, _ = ctrl.load_session(listed["active_session_id"])
        assert st_load == 404

        st_exp_other, _ = ctrl.export_session("missing_session_99")
        assert st_exp_other == 404
        st_exp_cur, exp_cur = ctrl.export_session(None)
        assert st_exp_cur == 200
        assert "ephemeral answer" in exp_cur["markdown"]

        ctrl.new_chat()
        ctrl.shutdown()
        assert list(tmp_path.iterdir()) == []
    finally:
        ctrl.shutdown()


def test_shutdown_auto_archives_and_set_history_pipe_failure(tmp_path, monkeypatch):
    state_path = tmp_path / "persist" / "ui_state.json"
    ctrl = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        ctrl.set_api_key("sk-shut-key", provider="openai")
        st, _ = ctrl.start_session_with_status(
            {"provider": "openai", "model": "gpt-4o", "max_steps": 120}
        )
        assert st == 200
        _seed_turn(
            ctrl,
            gen=1,
            user_text="Shutdown test prompt",
            assistant_text="Shutdown test reply",
            history_bytes=180,
        )
        sid = ctrl.get_state()["session"]["active_session_id"]
        # Even if _dirty was manually cleared and an active streaming message exists, shutdown archives cleanly.
        with ctrl._lock:
            ctrl._dirty = False
            ctrl._messages.append(
                {
                    "id": "partial-1",
                    "role": "assistant",
                    "content": "partial",
                    "streaming": True,
                }
            )
    finally:
        ctrl.shutdown()

    rec = load_session_record(state_path.parent / "sessions", sid)
    assert rec is not None
    assert rec["flags"]["max_steps"] == 120
    assert all(not m.get("streaming") for m in rec["messages"])
    partial_saved = next(m for m in rec["messages"] if m.get("id") == "partial-1")
    assert partial_saved.get("streaming") is False
    assert partial_saved.get("interrupted") is True

    # Fresh controller tests load_session flag sanitization & set_history pipe failure -> status=error
    save_session_record(
        state_path.parent / "sessions",
        {
            "id": "custom_flag_sess",
            "title": "Tampered flags",
            "flags": {
                "provider": "invalid-provider",
                "model": "gpt-4o-mini",
                "max_steps": 999999,
                "temperature": 0.3,
            },
            "messages": [
                {"id": "u1", "role": "user", "content": "Hello"},
                {"id": "a1", "role": "assistant", "content": "World"},
            ],
        },
    )
    ctrl2 = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        st_load, load_res = ctrl2.load_session("custom_flag_sess")
        assert st_load == 200
        loaded_flags = load_res["state"]["session"]["flags"]
        assert loaded_flags["provider"] == "aimlapi"
        assert loaded_flags["max_steps"] is None
        assert loaded_flags["temperature"] == 0.3

        ctrl2.start_session(loaded_flags, preserve_messages=True)
        failing_pipe = _RecordingPipe(fail_on_cmd="set_history")
        with ctrl2._lock:
            gen2 = ctrl2._session_gen
            ctrl2._client_proc = types.SimpleNamespace(stdin=failing_pipe)
        ctrl2._handle_rpc_event(gen2, {"event": "ready", "tools": ["bash"]})
        st_err = ctrl2.get_state()
        assert st_err["session"]["status"] == "error"
        assert st_err["session"]["last_error"]
    finally:
        ctrl2.shutdown()


def test_bypass_permissions_never_persisted_or_auto_restored(tmp_path, monkeypatch):
    """bypass_permissions defaults to False and is never auto-restored on restart or session load."""
    from qwen_ui_server.constants import SAFE_PERSISTED_FLAG_KEYS
    from qwen_ui_server.session_store import sanitize_saved_flags

    assert "bypass_permissions" not in SAFE_PERSISTED_FLAG_KEYS
    assert sanitize_saved_flags({"bypass_permissions": True, "security": "seccomp"}) == {
        "security": "seccomp"
    }

    state_path = tmp_path / "ui_state.json"
    ctrl1 = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        pipe = _RecordingPipe()
        with ctrl1._lock:
            ctrl1._session_gen = 1
            ctrl1._session["status"] = "running"
            ctrl1._client_proc = types.SimpleNamespace(stdin=pipe)
        st_byp, _ = ctrl1.set_bypass_permissions(True)
        assert st_byp == 200
        assert ctrl1.get_state()["session"]["flags"]["bypass_permissions"] is True
        assert ctrl1.persist_state(force=True) is True
    finally:
        ctrl1.shutdown()

    # Verify bypass_permissions is also not auto-restored in SQLite mode across restarts
    db_path = tmp_path / "chat_state.db"
    ctrl_db = _make_controller(tmp_path, state_file=db_path, monkeypatch=monkeypatch)
    try:
        pipe_db = _RecordingPipe()
        with ctrl_db._lock:
            ctrl_db._session_gen = 1
            ctrl_db._session["status"] = "running"
            ctrl_db._client_proc = types.SimpleNamespace(stdin=pipe_db)
        assert ctrl_db.set_bypass_permissions(True)[0] == 200
        assert ctrl_db.persist_state(force=True) is True
    finally:
        ctrl_db.shutdown()
    ctrl_db_restart = _make_controller(tmp_path, state_file=db_path, monkeypatch=monkeypatch)
    try:
        assert ctrl_db_restart.get_state()["session"]["flags"]["bypass_permissions"] is False
    finally:
        ctrl_db_restart.shutdown()

    # Poison saved session record explicitly with bypass_permissions=True (simulates legacy DB)
    save_session_record(
        state_path.parent / "sessions",
        {
            "id": "legacy_bypass_sess",
            "title": "Legacy bypass",
            "flags": {"bypass_permissions": True, "temperature": 0.4},
            "messages": [{"id": "u1", "role": "user", "content": "Hi"}],
        },
    )

    ctrl2 = _make_controller(tmp_path, state_file=state_path, monkeypatch=monkeypatch)
    try:
        assert ctrl2.get_state()["session"]["flags"]["bypass_permissions"] is False
        st_load, load_res = ctrl2.load_session("legacy_bypass_sess")
        assert st_load == 200
        loaded_flags = load_res["state"]["session"]["flags"]
        assert loaded_flags["bypass_permissions"] is False
        assert loaded_flags["temperature"] == 0.4
    finally:
        ctrl2.shutdown()

    # Explicit opt-in via initial_flags (e.g. CLI --bypass-permissions) continues to work
    ctrl3 = AppController(
        base_dir=tmp_path,
        token="explicit-bypass-tok",
        state_file=state_path,
        initial_flags={"bypass_permissions": True},
    )
    try:
        assert ctrl3.get_state()["session"]["flags"]["bypass_permissions"] is True
    finally:
        ctrl3.shutdown()


def test_debounced_persist_state_and_atomic_session_transitions(tmp_path, monkeypatch):
    """append_log/deltas debounce commits while load/delete/new_chat persist before mutating or emitting SSE."""
    from qwen_ui_server.chat_history import HistoryError

    db_path = tmp_path / "atomic_state.db"
    ctrl = _make_controller(tmp_path, state_file=db_path, monkeypatch=monkeypatch)
    try:
        ctrl._persist_debounce_seconds = 5.0
        assert ctrl.set_api_key("sk-atomic-test-key", "aimlapi", remember=False)[0] == 200
        _seed_turn(ctrl, gen=1, user_text="Turn 1", assistant_text="Reply 1")
        assert ctrl.persist_state(force=True) is True
        sid1 = ctrl.get_state()["session"]["active_session_id"]

        commit_calls = 0
        orig_commit = ctrl._history.commit

        def counting_commit(*args, **kwargs):
            nonlocal commit_calls
            commit_calls += 1
            return orig_commit(*args, **kwargs)

        monkeypatch.setattr(ctrl._history, "commit", counting_commit)
        for idx in range(5):
            ctrl.append_log("session", f"burst line {idx}")
        for idx in range(5):
            ctrl._handle_rpc_event(1, {"event": "assistant_delta", "id": "m-stream", "delta": f"c{idx}"})
        assert commit_calls == 0

        # Explicit flush / assistant turn end commits cleanly and cancels timer
        ctrl._handle_rpc_event(1, {"event": "assistant", "id": "m-stream", "content": "c0c1c2c3c4"})
        assert commit_calls == 1
        assert ctrl.new_chat()[0] == 200
        _seed_turn(ctrl, gen=1, user_text="Turn 2", assistant_text="Reply 2")
        assert ctrl.persist_state(force=True) is True
        sid2 = ctrl.get_state()["session"]["active_session_id"]

        # Failing disk commit must abort load_session, new_chat, and active delete_session atomically
        q, _ = ctrl.subscribe_with_snapshot()
        try:
            _drain_sse_events(q)

            def failing_commit(*_a, **_kw):
                raise HistoryError("Simulated disk write failure")

            monkeypatch.setattr(ctrl._history, "commit", failing_commit)

            st_load, _ = ctrl.load_session(sid1)
            assert st_load == 500
            assert ctrl.get_state()["session"]["active_session_id"] == sid2
            assert ctrl.get_state()["session"]["save_status"] == "error"
            assert [ev for ev in _drain_sse_events(q) if ev[0] == "state"] == []

            st_new, _ = ctrl.new_chat()
            assert st_new == 500
            assert ctrl.get_state()["session"]["active_session_id"] == sid2
            assert [ev for ev in _drain_sse_events(q) if ev[0] == "state"] == []

            st_del, _ = ctrl.delete_session(sid2)
            assert st_del == 500
            assert ctrl.get_state()["session"]["active_session_id"] == sid2
            assert [ev for ev in _drain_sse_events(q) if ev[0] == "state"] == []
        finally:
            ctrl.remove_subscriber(q)
    finally:
        ctrl.shutdown()


def test_live_secret_redaction_across_sse_send_prompt_and_persisted_load(tmp_path, monkeypatch):
    """Live SSE events, send_prompt, tool_result, and _load_persisted_state scrub active secrets immediately."""
    state_path = tmp_path / "live_secrets.json"
    ui_tok = "ui-live-secret-token-999"
    api_secret = "sk-live-secret-api-key-888"
    env_secret = "sk-env-secret-must-scrub-777"
    monkeypatch.setenv("OPENAI_API_KEY", env_secret)

    # Seed pre-existing unredacted state file to test _load_persisted_state redaction
    atomic_write_json(
        state_path,
        {
            "version": 1,
            "active_session_id": "seed_sess_1",
            "flags": {"provider": "openai"},
            "messages": [{"id": "u0", "role": "user", "content": f"old {env_secret} {ui_tok}"}],
            "logs": [{"seq": 1, "ts": "00:00:00", "source": "session", "text": f"log {env_secret} {ui_tok}"}],
        },
    )

    ctrl = AppController(
        base_dir=tmp_path,
        token=ui_tok,
        state_file=state_path,
        initial_flags={"provider": "openai"},
    )
    try:
        st_boot = ctrl.get_state()
        assert env_secret not in json.dumps(st_boot)
        assert ui_tok not in json.dumps(st_boot)

        assert ctrl.set_api_key(api_secret, "openai", remember=False)[0] == 200
        pipe = _RecordingPipe()
        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
            ctrl._client_proc = types.SimpleNamespace(stdin=pipe)

        q, _ = ctrl.subscribe_with_snapshot()
        try:
            _drain_sse_events(q)
            st_prompt, _ = ctrl.send_prompt(f"prompt with {api_secret} and {ui_tok}")
            assert st_prompt == 200
            ctrl._handle_rpc_event(1, {"event": "assistant_delta", "id": "a1", "delta": f"d {api_secret} "})
            ctrl._handle_rpc_event(1, {"event": "reasoning_delta", "id": "a1", "delta": f"r {ui_tok} "})
            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assistant",
                    "id": "a1",
                    "content": f"reply {api_secret} {ui_tok}",
                    "reasoning": f"thought {api_secret} {ui_tok}",
                    "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "bash", "arguments": {"command": f"echo {api_secret}"}}}],
                },
            )
            ctrl._handle_rpc_event(
                1,
                {
                    "event": "tool_result",
                    "id": "t1",
                    "name": "bash",
                    "approved": True,
                    "output": f"out {api_secret} {ui_tok}",
                },
            )
            sse_dump = json.dumps(_drain_sse_events(q), ensure_ascii=False)
            assert api_secret not in sse_dump
            assert ui_tok not in sse_dump

            live_msgs = json.dumps(ctrl.get_state()["messages"], ensure_ascii=False)
            assert api_secret not in live_msgs
            assert ui_tok not in live_msgs
        finally:
            ctrl.remove_subscriber(q)
    finally:
        ctrl.shutdown()
