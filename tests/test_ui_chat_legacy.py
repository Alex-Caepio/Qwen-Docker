"""Compatibility checks for the legacy JSON history and UI restart."""

from __future__ import annotations

import json
import threading
import types

import httpx

from qwen_ui_server import AppController, create_http_server
from tests.conftest import REPO_ROOT


def test_wave3_persistence_isolation_secrets_preserve_messages_and_export(
    tmp_path, monkeypatch
):
    """Verify state_file atomic 0600 save/restore without secrets, preserve_messages, and chat export."""
    from qwen_ui_server import cli

    state_path = tmp_path / "persist" / "ui_state.json"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-must-not-persist")

    ctrl1 = AppController(
        base_dir=tmp_path,
        token="boot-secret-tok",
        state_file=state_path,
    )
    ctrl1.web_dir = REPO_ROOT / "web"
    try:
        ctrl1.set_api_key("sk-session-must-not-persist", provider="openai")
        monkeypatch.setattr(
            ctrl1, "_stop_session_under_lifecycle_lock", lambda **_kw: None
        )
        monkeypatch.setattr(ctrl1, "_run_session_thread", lambda *_a, **_kw: None)
        st_start, _ = ctrl1.start_session_with_status(
            {
                "provider": "openai",
                "model": "gpt-4o",
                "max_steps": 420,
                "temperature": 0.4,
                "local_llm_uds": True,
            }
        )
        assert st_start == 200
        with ctrl1._lock:
            ctrl1._session_gen = 1
            ctrl1._session["status"] = "running"
            ctrl1._session["phase"] = "thinking"
        ctrl1._handle_rpc_event(
            1,
            {
                "event": "assistant_delta",
                "id": "m-stream-unfin",
                "delta": "partial secret sk-session-must-not-persist",
            },
        )
        ctrl1._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "m-done",
                "content": "hello",
                "reasoning": "thought",
            },
        )
        ctrl1.append_log("session", "log with token=boot-secret-tok and sk-env-must-not-persist")
    finally:
        ctrl1.shutdown()

    assert state_path.is_file()
    assert (state_path.stat().st_mode & 0o777) == 0o600
    raw_saved = state_path.read_text(encoding="utf-8")
    assert "sk-session-must-not-persist" not in raw_saved
    assert "sk-env-must-not-persist" not in raw_saved
    assert "boot-secret-tok" not in raw_saved
    assert ctrl1.cookie_token not in raw_saved
    assert ctrl1.csrf_token not in raw_saved

    # Fresh controller restores flags, messages (streaming cleared), and logs
    ctrl2 = AppController(base_dir=tmp_path, token="tok2", state_file=state_path)
    try:
        st2 = ctrl2.get_state()
        assert st2["session"]["flags"]["provider"] == "openai"
        assert st2["session"]["flags"]["model"] == "gpt-4o"
        assert st2["session"]["flags"]["max_steps"] == 420
        assert st2["session"]["flags"]["temperature"] == 0.4
        assert st2["session"]["flags"]["local_llm_uds"] is True
        assert any(m.get("id") == "m-done" for m in st2["messages"])
        assert all(m.get("streaming") is False for m in st2["messages"])
        assert len(st2["logs"]) >= 1

        # HTTP POST /api/session/start with preserve_messages=True keeps messages without leaking flag
        srv = create_http_server(ctrl2, 0)
        th = threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        th.start()
        try:
            base = f"http://127.0.0.1:{ctrl2.port}"
            monkeypatch.setattr(
                ctrl2, "_stop_session_under_lifecycle_lock", lambda **_kw: None
            )
            monkeypatch.setattr(ctrl2, "_run_session_thread", lambda *_a, **_kw: None)
            with httpx.Client(trust_env=False) as client:
                r_bad_pm = client.post(
                    f"{base}/api/session/start",
                    json={"preserve_messages": "yes"},
                    headers={"X-Qwen-Token": ctrl2.token},
                )
                assert r_bad_pm.status_code == 400

                r_pres = client.post(
                    f"{base}/api/session/start",
                    json={"preserve_messages": True, "max_steps": 450},
                    headers={"X-Qwen-Token": ctrl2.token},
                )
                assert r_pres.status_code == 200
                pres_state = r_pres.json()["state"]
                assert "preserve_messages" not in pres_state["session"]["flags"]
                assert any(m.get("id") == "m-done" for m in pres_state["messages"])

                # POST /api/chat/export returns redacted JSON + markdown
                r_exp = client.post(
                    f"{base}/api/chat/export",
                    json={},
                    headers={"X-Qwen-Token": ctrl2.token},
                )
                assert r_exp.status_code == 200
                exp = r_exp.json()
                assert exp["ok"] is True
                assert "hello" in exp["markdown"]
                assert "sk-session-must-not-persist" not in json.dumps(exp)
                assert ctrl2.token not in json.dumps(exp)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)
    finally:
        ctrl2.shutdown()

    # cli.main preserves saved UI flags when CLI omits them, overrides explicit CLI flags,
    # and passes preserve_messages=True on auto-start so restored messages survive restart.
    import signal

    monkeypatch.setenv("QWEN_UI_STATE_FILE", str(state_path))
    monkeypatch.setattr(cli, "system_key_store", lambda: None)
    captured_controllers: list[AppController] = []
    start_calls: list[dict] = []
    orig_start_session = AppController.start_session

    def spy_start_session(self, req_flags=None, *, confirm_base_url=False, preserve_messages=False):
        captured_controllers.append(self)
        start_calls.append(
            {
                "flags": dict(req_flags or {}),
                "preserve_messages": preserve_messages,
            }
        )
        return True, None

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(AppController, "start_session", spy_start_session)
    monkeypatch.setattr(
        cli,
        "create_http_server",
        lambda _c, _p: types.SimpleNamespace(
            serve_forever=lambda: None,
            server_close=lambda: None,
            shutdown=lambda: None,
        ),
    )
    monkeypatch.setattr(AppController, "refresh_health", lambda self: {})
    try:
        rc_cli = cli.main(["--no-open", "--port", "0", "--max-steps", "600"])
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)
        monkeypatch.setattr(AppController, "start_session", orig_start_session)
    assert rc_cli == 0
    assert len(start_calls) == 1
    assert start_calls[0]["preserve_messages"] is True
    assert start_calls[0]["flags"]["provider"] == "openai"
    assert start_calls[0]["flags"]["model"] == "gpt-4o"
    assert start_calls[0]["flags"]["max_steps"] == 600
    assert start_calls[0]["flags"]["local_llm_uds"] is True
    assert any(m.get("id") == "m-done" for m in captured_controllers[0].get_state()["messages"])

    # Default start_session without preserve_messages still clears messages
    ctrl3 = AppController(base_dir=tmp_path, token="tok-clr", state_file=state_path)
    try:
        assert any(m.get("id") == "m-done" for m in ctrl3.get_state()["messages"])
        monkeypatch.setattr(
            ctrl3, "_stop_session_under_lifecycle_lock", lambda **_kw: None
        )
        monkeypatch.setattr(ctrl3, "_run_session_thread", lambda *_a, **_kw: None)
        ok_clr, _ = ctrl3.start_session({})
        assert ok_clr is True
        assert ctrl3.get_state()["messages"] == []
    finally:
        ctrl3.shutdown()

    # Corrupted state_file never crashes startup
    bad_path = tmp_path / "bad_state.json"
    bad_path.write_text("{broken json", encoding="utf-8")
    ctrl_bad = AppController(base_dir=tmp_path, token="tok3", state_file=bad_path)
    try:
        assert ctrl_bad.get_state()["messages"] == []
    finally:
        ctrl_bad.shutdown()

    # cli.resolve_ui_state_file respects QWEN_UI_STATE_FILE
    monkeypatch.setenv("QWEN_UI_STATE_FILE", "")
    assert cli.resolve_ui_state_file() is None
    monkeypatch.setenv("QWEN_UI_STATE_FILE", str(state_path))
    assert cli.resolve_ui_state_file() == state_path
