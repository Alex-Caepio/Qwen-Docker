"""Tests for RPC conversation history persistence, sanitization, and live sync."""

from __future__ import annotations

import asyncio
import copy
import io
import json
from pathlib import Path

import httpx
import pytest

from tests.conftest import ensure_mcp_available

ensure_mcp_available()
import client  # noqa: E402
from qwen_client import config as qconfig  # noqa: E402
from qwen_client import history as qhistory  # noqa: E402
from qwen_client import rpc as qrpc  # noqa: E402
from qwen_client import rpc_protocol as qrp  # noqa: E402


class _EmitList(list):
    """Event-notifying list recorder replacing polling waits in RPC tests."""

    def __init__(self) -> None:
        super().__init__()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ev: asyncio.Event | None = None

    def _wake(self) -> None:
        ev = self._ev
        loop = self._loop
        if ev is None or loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            ev.set()
        else:
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    def append(self, item) -> None:
        super().append(item)
        self._wake()

    def clear(self) -> None:
        super().clear()
        self._wake()

    async def wait_until(self, predicate, *, timeout: float = 1.5) -> None:
        if predicate(self):
            return
        loop = asyncio.get_running_loop()
        if self._ev is None or self._loop is not loop:
            self._loop = loop
            self._ev = asyncio.Event()
        deadline = loop.time() + timeout
        while not predicate(self):
            rem = deadline - loop.time()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for event; emitted={list(self)!r}")
            self._ev.clear()
            if predicate(self):
                return
            await asyncio.wait_for(self._ev.wait(), timeout=rem)


class _PipeReader:
    """Event-driven async line reader driven by test-pushed JSON commands."""

    def __init__(self, initial: list[dict] | None = None) -> None:
        self._lines = [json.dumps(obj) + "\n" for obj in (initial or [])]
        self._closed = False
        self._wake: asyncio.Event | None = None
        self._idle: asyncio.Event | None = None
        self._idle_reads = 0

    def push(self, obj: dict) -> None:
        self._lines.append(json.dumps(obj) + "\n")
        if self._idle is not None:
            self._idle.clear()
        if self._wake is not None:
            self._wake.set()

    def close_eof(self) -> None:
        self._closed = True
        if self._idle is not None:
            self._idle.set()
        if self._wake is not None:
            self._wake.set()

    async def wait_idle(self, timeout: float = 1.5) -> None:
        target = self._idle_reads + 1
        if not self._lines and self._idle_reads >= 1:
            # Wait for the active line already popped or currently queued to cycle back to empty read
            pass
        if self._idle is None:
            self._idle = asyncio.Event()
        deadline = asyncio.get_running_loop().time() + timeout
        while self._lines or (self._idle_reads < target and not self._closed):
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                raise AssertionError("Timed out waiting for pipe reader idle")
            self._idle.clear()
            if not self._lines and (self._idle_reads >= target or self._closed):
                return
            await asyncio.wait_for(self._idle.wait(), timeout=rem)

    async def readline(self) -> str:
        if self._wake is None:
            self._wake = asyncio.Event()
        while not self._lines:
            if self._closed:
                if self._idle is not None:
                    self._idle.set()
                return ""
            self._idle_reads += 1
            if self._idle is not None:
                self._idle.set()
            self._wake.clear()
            if self._lines or self._closed:
                break
            await self._wake.wait()
        return self._lines.pop(0)

    def close(self) -> None:
        self.close_eof()


def _base_cfg(**overrides) -> dict:
    cfg = {
        "provider": "openai",
        "model": "gpt-4o-mini",
        "base_url": "https://api.openai.com/v1",
        "api_key": "sk-test-secret-12345",
        "api_key_source": "env",
        "history_limit": 240000,
        "max_steps": 4,
    }
    cfg.update(overrides)
    return cfg


async def _wait_for_event(emitted: list[dict], predicate, timeout: float = 1.5) -> None:
    if isinstance(emitted, _EmitList):
        await emitted.wait_until(predicate, timeout=timeout)
        return
    if predicate(emitted):
        return
    raise AssertionError(f"Expected _EmitList or satisfied predicate; emitted={emitted!r}")


class TestRpcHistoryHelpers:
    """Unit tests for _sanitize_rpc_history and _export_rpc_history."""

    def test_sanitize_drops_system_invalid_items_and_orphaned_tools_and_repairs_tail(self):
        raw = [
            "not-a-dict",
            None,
            {"role": "system", "content": "OLD SCOPE"},
            {"role": "developer", "content": "unsupported role"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "orphan_start", "content": "bad"},
            {"role": "user", "content": "Step 1"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "after_user", "content": "bad"},
            {
                "role": "assistant",
                "content": "Running tools",
                "tool_calls": [
                    "bad-tc",
                    {"id": "no_fn"},
                    {"id": "empty_name", "function": {"name": "   ", "arguments": {}}},
                    {"id": "tc_1", "function": {"name": "bash", "arguments": {"command": "id"}}},
                    {"id": "", "function": {"name": "bash", "arguments": '{"command":"pwd"}'}},
                ],
            },
            {"role": "tool", "tool_name": "bash", "tool_call_id": "wrong_id", "content": "orphan"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "tc_1", "content": "uid=1000"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "tc_1", "content": "dup orphan"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "", "content": "/work"},
            {"role": "tool", "tool_name": "bash", "tool_call_id": "", "content": "extra orphan"},
        ]
        snapshot = copy.deepcopy(raw)
        sanitized = qrpc._sanitize_rpc_history(raw)

        # Input must never be mutated
        assert raw == snapshot

        assert [m["role"] for m in sanitized] == [
            "user",
            "assistant",
            "tool",
            "tool",
            "assistant",
        ]
        assert sanitized[0] == {"role": "user", "content": "Step 1"}

        asst = sanitized[1]
        assert len(asst["tool_calls"]) == 2
        assert asst["tool_calls"][0]["id"] == "tc_1"
        assert asst["tool_calls"][0]["function"] == {"name": "bash", "arguments": {"command": "id"}}
        gen_id = asst["tool_calls"][1]["id"]
        assert gen_id and gen_id != "tc_1"
        assert asst["tool_calls"][1]["function"] == {"name": "bash", "arguments": '{"command": "pwd"}'}

        assert sanitized[2] == {
            "role": "tool",
            "tool_name": "bash",
            "tool_call_id": "tc_1",
            "content": "uid=1000",
        }
        assert sanitized[3] == {
            "role": "tool",
            "tool_name": "bash",
            "tool_call_id": gen_id,
            "content": "/work",
        }
        assert sanitized[4] == {
            "role": "assistant",
            "content": "[Сессия восстановлена]",
        }

    def test_sanitize_redacts_secrets_across_content_and_tool_calls(self):
        secret = "sk-super-secret-99999"
        raw = [
            {"role": "user", "content": f"Use https://alice:pw123@example.org/api?token={secret}"},
            {
                "role": "assistant",
                "content": f"Bearer {secret}",
                "tool_calls": [
                    {
                        "id": "tc_dict",
                        "function": {
                            "name": "bash",
                            "arguments": {"command": f"curl -H 'Authorization: Bearer {secret}'"},
                        },
                    },
                    {
                        "id": "tc_json",
                        "function": {
                            "name": "bash",
                            "arguments": json.dumps({"url": f"https://u:p@host.test/?api_key={secret}"}),
                        },
                    },
                    {
                        "id": "tc_assess",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {
                                "mode": "http",
                                "url": "https://example.org/app",
                                "authorization": "Bearer assess-secret-tok",
                                "cookie": "sessionid=cookie-secret-val",
                            },
                        },
                    },
                ],
            },
            {
                "role": "tool",
                "tool_name": "bash",
                "tool_call_id": "tc_dict",
                "content": f"Cookie: sid=abc; key={secret}",
            },
        ]

        sanitized = qrpc._sanitize_rpc_history(raw, secrets=(secret,))
        serialized = json.dumps(sanitized, ensure_ascii=False)
        for leaked in (secret, "pw123", "assess-secret-tok", "cookie-secret-val", "sid=abc"):
            assert leaked not in serialized
        assert sanitized[-1]["role"] == "assistant"
        assert sanitized[-1]["content"] == "[Сессия восстановлена]"

    def test_export_rpc_history_deep_copies_skips_system_and_redacts(self):
        secret = "sk-export-key-55555"
        h = [
            {"role": "system", "content": "SCOPE SECRET"},
            {"role": "user", "content": f"hello {secret}"},
            {
                "role": "assistant",
                "content": "checking",
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": {"command": f"echo {secret}", "nested": ["x"]},
                        },
                    }
                ],
            },
            {"role": "tool", "tool_name": "bash", "tool_call_id": "c1", "content": f"Bearer {secret}"},
        ]

        exported = qrpc._export_rpc_history(h, secrets=(secret,))
        assert all(m["role"] != "system" for m in exported)
        assert len(exported) == 3

        serialized = json.dumps(exported, ensure_ascii=False)
        assert secret not in serialized
        assert "SCOPE SECRET" not in serialized

        # Mutating exported copy must not affect original h
        exported[0]["content"] = "mutated"
        exported[1]["tool_calls"][0]["function"]["arguments"]["nested"].append("y")
        assert h[1]["content"] == f"hello {secret}"
        assert h[2]["tool_calls"][0]["function"]["arguments"]["nested"] == ["x"]

    def test_sanitize_and_export_edge_cases(self):
        assert qrpc._sanitize_rpc_history("not-a-list") == []  # type: ignore[arg-type]
        assert qrpc._export_rpc_history(None) == []  # type: ignore[arg-type]

        # Duplicate tool_call ids are deduplicated, None/non-str arguments normalized, tool_name optional
        sanitized = qrpc._sanitize_rpc_history(
            [
                {"role": "user", "content": None},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": "dup", "function": {"name": "bash", "arguments": None}},
                        {"id": "dup", "function": {"name": "bash", "arguments": 42}},
                    ],
                },
                {"role": "tool", "tool_call_id": "dup", "content": "r1"},
                {"role": "tool", "tool_call_id": "", "content": "r2"},
                {"role": "assistant", "content": "done"},
            ]
        )
        assert sanitized[0] == {"role": "user", "content": ""}
        tcs = sanitized[1]["tool_calls"]
        assert tcs[0]["id"] == "dup"
        assert tcs[0]["function"]["arguments"] == {}
        assert tcs[1]["id"] != "dup"
        assert tcs[1]["function"]["arguments"] == "42"
        assert sanitized[2] == {"role": "tool", "tool_call_id": "dup", "content": "r1"}
        assert sanitized[3] == {"role": "tool", "tool_call_id": tcs[1]["id"], "content": "r2"}
        assert sanitized[4] == {"role": "assistant", "content": "done"}

        # _export_rpc_history redacts raw assessment_run credentials if present
        exported = qrpc._export_rpc_history(
            [
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "a1",
                            "type": "function",
                            "function": {
                                "name": "assessment_run",
                                "arguments": {
                                    "url": "https://example.org",
                                    "authorization": "Bearer secret-tok-export",
                                },
                            },
                        }
                    ],
                }
            ]
        )
        assert "secret-tok-export" not in json.dumps(exported, ensure_ascii=False)


class TestRpcSetHistoryAndHistoryState:
    """Integration tests for set_history and history_state over _run_rpc."""

    def test_set_history_invalid_payload_emits_error_and_preserves_state(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        pipe = _PipeReader(
            [
                {"cmd": "prompt", "text": "hello"},
                {"cmd": "set_history", "history": {"not": "a-list"}},
                {"cmd": "set_history"},
                {"cmd": "prompt", "text": "follow up"},
            ]
        )
        monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)

        seen_histories: list[list[dict]] = []

        def chat_fn(h, reg, on_delta=None):
            seen_histories.append(copy.deepcopy(h))
            return {"role": "assistant", "content": f"reply {len(seen_histories)}"}

        async def _scenario():
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_fn,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(),
                )
            )
            try:
                # The dispatcher cancels an active turn immediately on quit.
                await _wait_for_event(
                    emitted, lambda events: sum(e.get("event") == "history_state" for e in events) == 2
                )
            finally:
                pipe.push({"cmd": "quit"})
                await asyncio.wait_for(rpc_task, timeout=1.5)

        asyncio.run(_scenario())

        err_evs = [
            e
            for e in emitted
            if e.get("event") == "error" and e.get("message") == "Invalid set_history: expected list"
        ]
        assert len(err_evs) == 2
        assert err_evs[0]["history_bytes"] > 0
        assert err_evs[0]["history_limit"] == 240000
        assert not any(e.get("event") == "history_synced" for e in emitted)

        # Follow-up turn still has the prior turn intact
        assert len(seen_histories) == 2
        assert [m["role"] for m in seen_histories[1]] == ["system", "user", "assistant", "user"]
        assert seen_histories[1][1]["content"] == "hello"
        assert seen_histories[1][2]["content"] == "reply 1"
        assert seen_histories[1][3]["content"] == "follow up"

    def test_set_history_restores_turns_session_state_scope_and_continues(self, monkeypatch, tmp_path: Path):
        scope_file = tmp_path / "SCOPE.md"
        scope_file.write_text("## Разрешённые цели\n- https://restored.example\n", encoding="utf-8")
        monkeypatch.setattr(qconfig, "SCOPE_PATH", scope_file)
        monkeypatch.setattr(client, "_read_scope", qconfig._read_scope)

        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        api_secret = "sk-live-restore-98765"
        seen_histories: list[list[dict]] = []

        def chat_fn(h, reg, on_delta=None):
            seen_histories.append(copy.deepcopy(h))
            return {"role": "assistant", "content": "continued ok"}

        restored_history = [
            {"role": "system", "content": "STALE_SCOPE_MUST_BE_DROPPED"},
            {"role": "tool", "tool_call_id": "orphan0", "content": "drop me"},
            {"role": "user", "content": f"Scan using {api_secret}"},
            {
                "role": "assistant",
                "content": "Checking host",
                "tool_calls": [
                    {
                        "id": "tc_1",
                        "type": "function",
                        "function": {"name": "bash", "arguments": {"command": f"echo {api_secret}"}},
                    }
                ],
            },
            {
                "role": "tool",
                "tool_name": "bash",
                "tool_call_id": "tc_1",
                "content": f"Bearer {api_secret}",
            },
        ]

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_fn,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(api_key=api_secret),
                )
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "ready" for e in evs))
            emitted.clear()

            pipe.push(
                {
                    "cmd": "set_history",
                    "history": restored_history,
                    "session_state": {
                        "learned_token_limit": 8000,
                        "token_scale": 1.75,
                        "calibration_warned_scale": 1.6,
                    },
                }
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))

            sync_idx = next(i for i, e in enumerate(emitted) if e.get("event") == "history_synced")
            state_idx = next(i for i, e in enumerate(emitted) if e.get("event") == "history_state")
            assert sync_idx < state_idx

            state_ev = emitted[state_idx]
            assert state_ev["history_bytes"] == emitted[sync_idx]["history_bytes"]
            assert state_ev["history_limit"] == 240000
            assert state_ev["session_state"] == {
                "learned_token_limit": 8000,
                "token_scale": 1.75,
                "calibration_warned_scale": 1.6,
            }
            assert [m["role"] for m in state_ev["history"]] == [
                "user",
                "assistant",
                "tool",
                "assistant",
            ]
            assert state_ev["history"][-1]["content"] == "[Сессия восстановлена]"
            assert api_secret not in json.dumps(state_ev, ensure_ascii=False)

            # Update SCOPE.md before next prompt; _prepare_turn_scope must inject fresh SCOPE.md at index 0
            scope_file.write_text("## Разрешённые цели\n- https://fresh-after-restore.example\n", encoding="utf-8")
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Next question"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))

            assert len(seen_histories) == 1
            sent = seen_histories[0]
            assert [m["role"] for m in sent] == [
                "system",
                "user",
                "assistant",
                "tool",
                "assistant",
                "user",
            ]
            assert "https://fresh-after-restore.example" in sent[0]["content"]
            assert "STALE_SCOPE_MUST_BE_DROPPED" not in sent[0]["content"]
            assert sent[-1]["content"] == "Next question"

            post_state = next(e for e in emitted if e.get("event") == "history_state")
            assert [m["role"] for m in post_state["history"]] == [
                "user",
                "assistant",
                "tool",
                "assistant",
                "user",
                "assistant",
            ]
            assert post_state["history"][-1]["content"] == "continued ok"

            # Second turn after set_history updates SCOPE.md in h[0] and appends another turn
            scope_file.write_text("## Разрешённые цели\n- https://turn2.example\n", encoding="utf-8")
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Second question"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            assert len(seen_histories) == 2
            assert "https://turn2.example" in seen_histories[1][0]["content"]
            assert [m["role"] for m in seen_histories[1]] == [
                "system",
                "user",
                "assistant",
                "tool",
                "assistant",
                "user",
                "assistant",
                "user",
            ]
            post_state2 = next(e for e in emitted if e.get("event") == "history_state")
            assert len(post_state2["history"]) == 8

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_set_history_invalid_session_state_and_restored_token_limit_compaction(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        seen_tokens: list[int] = []

        def chat_fn(h, reg, on_delta=None):
            seen_tokens.append(qhistory._estimate_tokens(h))
            return {"role": "assistant", "content": "ok"}

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_fn,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(history_limit=768000),
                )
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "ready" for e in evs))

            # First test invalid session_state values -> safely ignored / clamped >= 1.0
            emitted.clear()
            pipe.push(
                {
                    "cmd": "set_history",
                    "history": [{"role": "user", "content": "old turn"}],
                    "session_state": {
                        "learned_token_limit": -10,
                        "token_scale": 0.4,
                        "calibration_warned_scale": "bad",
                    },
                }
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            s1 = next(e for e in emitted if e.get("event") == "history_state")["session_state"]
            assert s1["learned_token_limit"] is None
            assert s1["token_scale"] == 1.0
            assert s1["calibration_warned_scale"] == 1.0

            # Also verify non-int/bool learned_token_limit & NaN token_scale ignored
            emitted.clear()
            pipe.push(
                {
                    "cmd": "set_history",
                    "history": [
                        {"role": "user", "content": "Old " + ("A" * 1800)},
                        {"role": "assistant", "content": "Reply " + ("B" * 1800)},
                    ],
                    "session_state": {
                        "learned_token_limit": 1200,
                        "token_scale": 1.5,
                        "calibration_warned_scale": 1.5,
                    },
                }
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))

            # Non-dict session_state must not wipe valid restored calibration
            emitted.clear()
            pipe.push(
                {
                    "cmd": "set_history",
                    "history": [
                        {"role": "user", "content": "Old " + ("A" * 1800)},
                        {"role": "assistant", "content": "Reply " + ("B" * 1800)},
                    ],
                    "session_state": "corrupt",
                }
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            s2 = next(e for e in emitted if e.get("event") == "history_state")["session_state"]
            assert s2 == {
                "learned_token_limit": 1200,
                "token_scale": 1.5,
                "calibration_warned_scale": 1.5,
            }

            # Next prompt must proactively compact below learned_token_limit / token_scale
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Continue"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            assert seen_tokens and seen_tokens[0] <= int(1200 / 1.5) + 10

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_step0_error_after_set_history_preserves_restored_history(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
        attempts = {"n": 0}

        def chat_err_then_ok(h, reg, on_delta=None):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise httpx.ConnectError("upstream down", request=req)
            return {"role": "assistant", "content": f"saw={len([m for m in h if m['role'] != 'system'])}"}

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_err_then_ok,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(),
                )
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "ready" for e in evs))

            pipe.push(
                {
                    "cmd": "set_history",
                    "history": [
                        {"role": "user", "content": "Turn 1"},
                        {"role": "assistant", "content": "Answer 1"},
                    ],
                }
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_synced" for e in evs))

            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Will error"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            assert any(e.get("event") == "error" for e in emitted)
            after_err = next(e for e in emitted if e.get("event") == "history_state")
            assert after_err["history"] == [
                {"role": "user", "content": "Turn 1"},
                {"role": "assistant", "content": "Answer 1"},
            ]

            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Retry"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            asst = next(e for e in emitted if e.get("event") == "assistant")
            assert asst["content"] == "saw=3"

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_history_state_on_cancel_empty_prompt_and_new_command(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        in_chat = asyncio.Event()

        async def chat_cancel_then_ok(h, reg, on_delta=None, cancel_event=None):
            last_u = next(m["content"] for m in reversed(h) if m.get("role") == "user")
            if last_u == "cancel me":
                on_delta("Partial text ")
                in_chat.set()
                await asyncio.Future()
            return {"role": "assistant", "content": "fresh ok"}

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_cancel_then_ok,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(),
                )
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "ready" for e in evs))

            # 1) Empty prompt emits error + idle + history_state
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "   "})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            assert any(e.get("event") == "error" and e.get("message") == "Empty prompt" for e in emitted)
            assert next(e for e in emitted if e.get("event") == "history_state")["history"] == []

            # 2) Mid-turn cancel emits cancelled + idle + history_state preserving partial
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "cancel me"})
            await asyncio.wait_for(in_chat.wait(), timeout=1.0)
            pipe.push({"cmd": "cancel"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            assert any(e.get("event") == "cancelled" for e in emitted)
            hs_cancel = next(e for e in emitted if e.get("event") == "history_state")
            assert hs_cancel["history"] == [
                {"role": "user", "content": "cancel me"},
                {"role": "assistant", "content": "Partial text "},
            ]

            # 3) /new emits history_cleared (NOT history_state), then next prompt emits fresh history_state
            emitted.clear()
            pipe.push({"cmd": "new"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_cleared" for e in evs))
            assert not any(e.get("event") == "history_state" for e in emitted)

            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "after new"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_state" for e in evs))
            hs_new = next(e for e in emitted if e.get("event") == "history_state")
            assert hs_new["history"] == [
                {"role": "user", "content": "after new"},
                {"role": "assistant", "content": "fresh ok"},
            ]

            # 4) Idle quit does NOT emit an extra history_state
            emitted.clear()
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)
            assert not any(e.get("event") == "history_state" for e in emitted)

        asyncio.run(_scenario())

    def test_set_history_queued_mid_turn_runs_only_between_turns(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        turn1_started = asyncio.Event()
        release_turn1 = asyncio.Event()
        seen_after_sync: list[list[dict]] = []

        async def chat_fn(h, reg, on_delta=None):
            last_u = next(m["content"] for m in reversed(h) if m.get("role") == "user")
            if last_u == "first":
                turn1_started.set()
                await release_turn1.wait()
                return {"role": "assistant", "content": "first done"}
            seen_after_sync.append(copy.deepcopy(h))
            return {"role": "assistant", "content": "second done"}

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_fn,
                    lambda n, a: ("", False),
                    llm_config=_base_cfg(),
                )
            )
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "ready" for e in evs))

            pipe.push({"cmd": "prompt", "text": "first"})
            await asyncio.wait_for(turn1_started.wait(), timeout=1.0)

            # Send set_history while turn 1 is still blocked
            pipe.push({"cmd": "set_history", "history": [{"role": "user", "content": "replaced"}]})
            await pipe.wait_idle()
            assert not any(e.get("event") == "history_synced" for e in emitted)

            release_turn1.set()
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "history_synced" for e in evs))

            events = [e.get("event") for e in emitted]
            asst_idx = events.index("assistant")
            hs1_idx = events.index("history_state")
            sync_idx = events.index("history_synced")
            assert asst_idx < hs1_idx < sync_idx

            pipe.push({"cmd": "prompt", "text": "after"})
            await _wait_for_event(
                emitted,
                lambda evs: any(e.get("event") == "assistant" and e.get("content") == "second done" for e in evs),
            )
            assert [m["content"] for m in seen_after_sync[0][1:]] == ["replaced", "after"]

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_history_state_emitted_on_non_eof_tool_quit_and_skipped_on_eof_or_quit(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}

        def chat_tool(h, reg, on_delta=None):
            return {
                "role": "assistant",
                "content": "Running bash",
                "tool_calls": [{"id": "c_q", "function": {"name": "bash", "arguments": {"command": "id"}}}],
            }

        # 1) Non-EOF should_quit from approval returning None on step 1 -> repairs tool tail and emits history_state before exit
        def chat_two_tools(h, reg, on_delta=None):
            if not any(m.get("role") == "tool" for m in h):
                return {
                    "role": "assistant",
                    "content": "Step 0 tool",
                    "tool_calls": [{"id": "c_0", "function": {"name": "bash", "arguments": {"command": "pwd"}}}],
                }
            return {
                "role": "assistant",
                "content": "Step 1 tool",
                "tool_calls": [{"id": "c_1", "function": {"name": "bash", "arguments": {"command": "id"}}}],
            }

        async def _non_eof_quit():
            pipe = _PipeReader()
            with monkeypatch.context() as mp:
                mp.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
                approval_calls = {"n": 0}

                async def fake_wait_step1_none(*_args, **_kwargs):
                    approval_calls["n"] += 1
                    return True if approval_calls["n"] == 1 else None

                mp.setattr(qrpc, "_wait_for_approval", fake_wait_step1_none)
                rpc_task = asyncio.create_task(
                    qrpc._run_rpc(
                        client.build_parser().parse_args(["--rpc"]),
                        registry,
                        chat_two_tools,
                        lambda n, a: ("uid=1000", False),
                        llm_config=_base_cfg(),
                    )
                )
                pipe.push({"cmd": "prompt", "text": "run tool"})
                await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_non_eof_quit())
        hs_evs = [e for e in emitted if e.get("event") == "history_state"]
        assert len(hs_evs) == 1
        assert [m["role"] for m in hs_evs[0]["history"]] == ["user", "assistant", "tool", "assistant"]
        assert hs_evs[0]["history"][-1]["content"] == "[Сессия завершена]"

        # 2) Mid-turn EOF -> should_quit=True with eof_event set -> NO history_state emitted
        emitted.clear()

        async def _eof_mid_turn():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    registry,
                    chat_tool,
                    lambda n, a: ("uid=1000", False),
                    llm_config=_base_cfg(),
                )
            )
            pipe.push({"cmd": "prompt", "text": "run tool"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "approval_request" for e in evs))
            pipe.close_eof()
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_eof_mid_turn())
        assert not any(e.get("event") == "history_state" for e in emitted)

        # 3) Mid-turn quit command -> should_quit=True with quit_event set -> NO history_state emitted
        emitted.clear()

        async def _quit_mid_turn():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    registry,
                    chat_tool,
                    lambda n, a: ("uid=1000", False),
                    llm_config=_base_cfg(),
                )
            )
            pipe.push({"cmd": "prompt", "text": "run tool"})
            await _wait_for_event(emitted, lambda evs: any(e.get("event") == "approval_request" for e in evs))
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_quit_mid_turn())
        assert not any(e.get("event") == "history_state" for e in emitted)

    def test_set_api_key_before_set_history_redacts_restored_messages(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitList()
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        dyn_key = "sk-dynamic-rpc-key-7777"
        stdin_lines = [
            json.dumps({"cmd": "set_api_key", "provider": "openai", "api_key": dyn_key}),
            json.dumps(
                {
                    "cmd": "set_history",
                    "history": [
                        {"role": "user", "content": f"Check key {dyn_key}"},
                        {"role": "assistant", "content": f"Saw {dyn_key}"},
                    ],
                }
            ),
            json.dumps({"cmd": "quit"}),
        ]
        monkeypatch.setattr(qrpc.sys, "stdin", io.StringIO("\n".join(stdin_lines) + "\n"))

        asyncio.run(
            qrpc._run_rpc(
                client.build_parser().parse_args(["--rpc"]),
                {},
                lambda h, reg, on_delta=None: {"role": "assistant", "content": "ok"},
                lambda n, a: ("", False),
                llm_config=_base_cfg(api_key=""),
            )
        )

        hs = next(e for e in emitted if e.get("event") == "history_state")
        assert hs["history"] == [
            {"role": "user", "content": "Check key ***"},
            {"role": "assistant", "content": "Saw ***"},
        ]
        assert dyn_key not in json.dumps(hs, ensure_ascii=False)

