"""Tests for Wave 2 history compaction, session token learning, auto-continuation, and RPC resilience."""

from __future__ import annotations

import asyncio
import json
import threading
import types

import httpx
import pytest

from tests.conftest import ensure_mcp_available

ensure_mcp_available()
import client  # noqa: E402
from qwen_client import app as qapp  # noqa: E402
from qwen_client import config as qconfig  # noqa: E402
from qwen_client import history as qhistory  # noqa: E402
from qwen_client import mcp_tools as qmcp  # noqa: E402
from qwen_client import providers as qproviders  # noqa: E402
from qwen_client import rpc as qrpc  # noqa: E402


class _PipeReader:
    """Minimal async line reader for deterministic RPC loop tests."""

    def __init__(self, initial: list[dict] | None = None) -> None:
        self._lines = [json.dumps(obj) + "\n" for obj in (initial or [])]
        self._closed = False

    def push(self, obj: dict) -> None:
        self._lines.append(json.dumps(obj) + "\n")

    async def readline(self) -> str:
        while not self._lines:
            if self._closed:
                return ""
            await asyncio.sleep(0.01)
        return self._lines.pop(0)

    def close(self) -> None:
        self._closed = True


class TestHistoryCompactionResilience:
    """Tests for tool_call argument shrinking, single-turn deadlock recovery, and think stripping."""

    def test_stage4_shrinks_oversized_tool_call_arguments_in_older_messages(self):
        """Oversized tool_calls[*].function.arguments (str & dict) in h[1:-2] shrink while keeping valid JSON."""
        huge_cmd_str = json.dumps({"command": "echo " + ("A" * 2500)})
        huge_cmd_dict = {"command": "echo " + ("B" * 2500)}
        small_cmd_str = json.dumps({"command": "id"})

        h = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "run scans"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "bash", "arguments": huge_cmd_str}},
                    {"id": "c2", "type": "function", "function": {"name": "bash", "arguments": small_cmd_str}},
                ],
            },
            {"role": "tool", "tool_call_id": "c1", "content": "ok1"},
            {"role": "tool", "tool_call_id": "c2", "content": "ok2"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "c3", "type": "function", "function": {"name": "bash", "arguments": huge_cmd_dict}},
                ],
            },
            {"role": "tool", "tool_call_id": "c3", "content": "ok3"},
            {"role": "assistant", "content": "done"},
            {"role": "user", "content": "next"},
        ]

        qhistory._compact_history_if_needed(h, history_limit=2200)
        assert qhistory._history_bytes(h) <= 2200

        # Str argument compacted to valid JSON containing HISTORY_COMPACT_PREFIX
        c1_args = h[2]["tool_calls"][0]["function"]["arguments"]
        assert isinstance(c1_args, str)
        assert len(c1_args) < len(huge_cmd_str)
        parsed_c1 = json.loads(c1_args)
        assert parsed_c1["_compacted"].startswith(qconfig.HISTORY_COMPACT_PREFIX)

        # Small argument untouched
        assert h[2]["tool_calls"][1]["function"]["arguments"] == small_cmd_str

        # Dict argument compacted in-place preserving dict type
        c3_args = h[5]["tool_calls"][0]["function"]["arguments"]
        assert isinstance(c3_args, dict)
        assert c3_args["_compacted"].startswith(qconfig.HISTORY_COMPACT_PREFIX)

        # Formatted OpenAI messages remain valid with matching tool_call_ids
        formatted = qhistory._format_openai_messages(h)
        assert json.loads(formatted[2]["tool_calls"][0]["function"]["arguments"])["_compacted"]
        assert json.loads(formatted[5]["tool_calls"][0]["function"]["arguments"])["_compacted"]

    def test_single_turn_deadlock_compacts_tail_and_assistant_before_user_last_resort(self, monkeypatch):
        """Single user + [assistant, tool...] over budget compacts tail/assistant cleanly without failing history_limit."""
        # 1) Single turn with huge h[-1] tool output: compacts h[-1], preserves h[1] user prompt & pairing
        user_prompt = "Scan target https://example.com carefully"
        h_tool = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": user_prompt},
            {
                "role": "assistant",
                "content": "Checking",
                "tool_calls": [
                    {"id": "c_big", "type": "function", "function": {"name": "bash", "arguments": {"command": "cat huge"}}}
                ],
            },
            {"role": "tool", "tool_call_id": "c_big", "content": "OUT_" + ("X" * 6000)},
        ]
        qhistory._compact_history_if_needed(h_tool, history_limit=1500)
        assert qhistory._history_bytes(h_tool) <= 1500
        assert len(h_tool) == 4
        assert h_tool[1]["content"] == user_prompt
        assert h_tool[2]["tool_calls"][0]["id"] == "c_big"
        assert h_tool[3]["tool_call_id"] == "c_big"
        assert h_tool[3]["content"].startswith(qconfig.HISTORY_COMPACT_PREFIX)

        # 2) Single turn with huge h[2] assistant content/args + small h[3] tool output (len == 4)
        h_asst = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": user_prompt},
            {
                "role": "assistant",
                "content": "Thoughtful summary " + ("Y" * 3000),
                "tool_calls": [
                    {
                        "id": "c_args",
                        "type": "function",
                        "function": {"name": "bash", "arguments": json.dumps({"command": "Z" * 3000})},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "c_args", "content": "exit=0\nok"},
        ]
        qhistory._compact_history_if_needed(h_asst, history_limit=1500)
        assert qhistory._history_bytes(h_asst) <= 1500
        assert len(h_asst) == 4
        assert h_asst[1]["content"] == user_prompt
        assert h_asst[2]["content"].startswith(qconfig.HISTORY_COMPACT_PREFIX)
        assert h_asst[3]["content"] == "exit=0\nok"

        # 3) Single turn with oversized h[1] user prompt only shrinks h[1] as last resort
        h_user_only = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "USER_BODY_" + ("U" * 5000)},
        ]
        qhistory._compact_history_if_needed(h_user_only, history_limit=1000)
        assert qhistory._history_bytes(h_user_only) <= 1000
        assert h_user_only[1]["content"].startswith(qconfig.HISTORY_COMPACT_PREFIX)

        # 4) _run_turn completes cleanly on single-turn huge tool output instead of emitting history_limit
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        calls = {"n": 0}

        def chat_fn(h, reg, on_delta=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {"command": "dump"}}}],
                }
            # Second step sees compacted tool output cleanly paired with c1
            assert any(m.get("role") == "tool" and m.get("tool_call_id") == "c1" for m in h)
            return {"role": "assistant", "content": "Final synthesis"}

        async def call_huge(name, args):
            return "DATA_" + ("D" * 5000), False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_out, quit_flag = asyncio.run(
            qrpc._run_turn(
                [],
                "Inspect output",
                registry,
                chat_fn,
                call_huge,
                is_rpc=True,
                bypass_state={"enabled": True},
                history_limit=2200,
                max_steps=4,
            )
        )
        assert not quit_flag
        assert h_out[-1] == {"role": "assistant", "content": "Final synthesis"}
        assert not any(e.get("event") == "history_limit" for e in emitted)

    def test_run_turn_strips_think_blocks_immediately_while_keeping_assistant_reasoning(self, monkeypatch):
        """Each step strips <think>...</think> from hist_msg in h while keeping reasoning on assistant RPC event."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        seen_histories: list[list[dict]] = []

        def chat_fn(h, reg, on_delta=None):
            seen_histories.append([dict(m) for m in h])
            if len(seen_histories) == 1:
                return {
                    "role": "assistant",
                    "content": "<think>huge scratchpad step 0</think>\n",
                    "reasoning": "streamed chain 0",
                    "tool_calls": [{"id": "t0", "function": {"name": "bash", "arguments": {"command": "id"}}}],
                }
            return {
                "role": "assistant",
                "content": "<think>final thought</think>\n\nClean answer.",
                "reasoning": "streamed chain 1",
            }

        async def call_ok(name, args):
            return "uid=1000", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_out, _ = asyncio.run(
            qrpc._run_turn(
                [],
                "check id",
                registry,
                chat_fn,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=4,
            )
        )

        # Step 1 already saw step 0 assistant content without <think>
        step0_asst_in_h = seen_histories[1][2]
        assert "<think>" not in step0_asst_in_h["content"]
        assert step0_asst_in_h["content"] == ""
        assert step0_asst_in_h["tool_calls"][0]["id"] == "t0"

        # Final history entry also stripped immediately
        assert h_out[-1]["content"] == "Clean answer."
        assert "<think>" not in json.dumps(h_out, ensure_ascii=False)

        # Emitted assistant RPC events retain reasoning field when non-empty
        asst_events = [e for e in emitted if e.get("event") == "assistant"]
        assert [e.get("reasoning") for e in asst_events] == ["streamed chain 0", "streamed chain 1"]


class TestSessionTokenLearningAndCalibration:
    """Tests for session-level learned token_limit persistence and usage.prompt_tokens calibration."""

    def test_learned_token_limit_persists_across_rpc_turns_and_new_command(self, monkeypatch):
        """Once Turn 1 overflows a smaller n_ctx, Turn 2 proactively compacts without overflowing again."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        req = httpx.Request("POST", "https://local.gguf/v1/chat/completions")
        overflow_count = {"n": 0}
        seen_turn_tokens: list[int] = []

        # Simulate endpoint with n_ctx = 650 estimated tokens
        def chat_nctx(h, reg, on_delta=None):
            tok = qhistory._estimate_tokens(h)
            seen_turn_tokens.append(tok)
            if tok > 650:
                overflow_count["n"] += 1
                resp = httpx.Response(400, request=req, json={"error": {"message": "exceeds n_ctx"}})
                raise httpx.HTTPStatusError("400 n_ctx", request=req, response=resp)
            return {"role": "assistant", "content": f"ok({tok})"}

        async def _scenario():
            pipe = _PipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            cfg = {
                "provider": "openai",
                "model": "qwen-gguf",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-test",
                "history_limit": 768000,
                "max_steps": 4,
            }
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_nctx,
                    lambda n, a: ("", False),
                    llm_config=cfg,
                )
            )
            # Turn 1: huge prompt triggers overflow -> compacts & learns token_limit <= 650
            pipe.push({"cmd": "prompt", "text": "Prompt1 " + ("A" * 2400)})
            for _ in range(100):
                if any(e.get("event") == "assistant" and e.get("content", "").startswith("ok(") for e in emitted):
                    break
                await asyncio.sleep(0.01)
            assert overflow_count["n"] >= 1
            overflows_after_turn1 = overflow_count["n"]

            # Turn 2 in same session: large prompt is proactively compacted before calling API -> ZERO new overflows
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "Prompt2 " + ("B" * 2400)})
            for _ in range(100):
                if any(e.get("event") == "assistant" and e.get("content", "").startswith("ok(") for e in emitted):
                    break
                await asyncio.sleep(0.01)
            assert overflow_count["n"] == overflows_after_turn1
            assert any(e.get("event") == "assistant" and e.get("content", "").startswith("ok(") for e in emitted)

            # Even after /new, learned_token_limit stays active for the same endpoint
            emitted.clear()
            pipe.push({"cmd": "new"})
            pipe.push({"cmd": "prompt", "text": "Prompt3 " + ("C" * 2400)})
            for _ in range(100):
                if any(e.get("event") == "assistant" and e.get("content", "").startswith("ok(") for e in emitted):
                    break
                await asyncio.sleep(0.01)
            assert overflow_count["n"] == overflows_after_turn1
            assert any(e.get("event") == "assistant" and e.get("content", "").startswith("ok(") for e in emitted)

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_learned_token_limit_persists_across_cli_turns(self, monkeypatch):
        """CLI loop persists learned_token_limit across turns after context overflow."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        shown: list[str] = []
        monkeypatch.setattr(qrpc, "show", shown.append)
        monkeypatch.setattr(qconfig, "show", shown.append)

        req = httpx.Request("POST", "https://local.gguf/v1/chat/completions")
        overflows = {"n": 0}

        def chat_nctx(h, reg, on_delta=None):
            if qhistory._estimate_tokens(h) > 600:
                overflows["n"] += 1
                resp = httpx.Response(400, request=req, json={"error": {"message": "too many tokens"}})
                raise httpx.HTTPStatusError("400 too many tokens", request=req, response=resp)
            return {"role": "assistant", "content": "cli-ok"}

        inputs = iter(["P1 " + ("X" * 2400), "P2 " + ("Y" * 2400), "/quit"])
        monkeypatch.setattr("builtins.input", lambda _p="": next(inputs))

        asyncio.run(
            qrpc._run_cli(
                client.build_parser().parse_args([]),
                {},
                chat_nctx,
                lambda n, a: ("", False),
                llm_config={"api_key": "sk-test", "max_steps": 3, "history_limit": 768000},
            )
        )
        # Only Turn 1 overflowed; Turn 2 compacted proactively
        assert overflows["n"] == 1
        assert shown.count("cli-ok") == 2

    def test_usage_prompt_tokens_calibration_warns_and_tightens_compaction(self, monkeypatch):
        """When API usage.prompt_tokens significantly exceeds _estimate_tokens(h), warns once and scales compaction."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        seen_est_tokens: list[int] = []
        step_num = {"n": 0}

        def chat_calibrated(h, reg, on_delta=None):
            step_num["n"] += 1
            est = qhistory._estimate_tokens(h)
            seen_est_tokens.append(est)
            # Simulate dense tokenizer reporting ~2.5x estimated tokens
            actual_pt = est * 2 + max(120, est // 2)
            if step_num["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {"command": "step1"}}}],
                    "usage": {"prompt_tokens": actual_pt, "completion_tokens": 10, "total_tokens": actual_pt + 10},
                }
            return {
                "role": "assistant",
                "content": "calibrated ok",
                "usage": {"prompt_tokens": actual_pt, "completion_tokens": 5, "total_tokens": actual_pt + 5},
            }

        async def call_big(name, args):
            # Returns ~900 estimated tokens; combined with h (~460) stays < 2000 unscaled,
            # but exceeds 2000 under ~2.5x calibrated scale -> must compact before Step 2
            return "R" * 2700, False

        turn_state: dict = {}
        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        asyncio.run(
            qrpc._run_turn(
                [],
                "go",
                registry,
                chat_calibrated,
                call_big,
                is_rpc=True,
                bypass_state={"enabled": True},
                history_limit=50000,
                token_limit=2000,
                max_steps=4,
                turn_state=turn_state,
            )
        )

        # Calibration warning emitted once for significant prompt_tokens exceedance
        cal_warnings = [
            e for e in emitted if e.get("event") == "warning" and "фактическое число токенов" in e.get("message", "")
        ]
        assert len(cal_warnings) == 1
        assert turn_state["token_scale"] >= 2.0
        assert len(seen_est_tokens) == 2
        # Step 2 compacted h using calibrated scale so estimated tokens * scale <= ~2000
        assert seen_est_tokens[1] <= int(2000 / turn_state["token_scale"]) + 10


class TestAutoContinueStreamingAndErrorPreservation:
    """Tests for finish_reason=length auto-continue, reasoning_delta, step_progress/limit, and partial errors."""

    def test_auto_continues_on_length_and_max_tokens_bounded_by_cap_and_max_steps(self, monkeypatch):
        """finish_reason in ('length', 'max_tokens') auto-continues up to 3x or active_max_steps; stop exits immediately."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # 1) Continues twice ('length' -> 'max_tokens' -> 'stop')
        calls1 = {"n": 0}

        def chat_seq(h, reg, on_delta=None):
            calls1["n"] += 1
            if calls1["n"] == 1:
                return {"role": "assistant", "content": "Part 1", "finish_reason": "length"}
            if calls1["n"] == 2:
                return {"role": "assistant", "content": "Part 2", "finish_reason": "max_tokens"}
            return {"role": "assistant", "content": "Part 3", "finish_reason": "stop"}

        h1, _ = asyncio.run(
            qrpc._run_turn([], "write essay", {}, chat_seq, lambda n, a: ("", False), is_rpc=True, max_steps=10)
        )
        assert calls1["n"] == 3
        assert [m["content"] for m in h1 if m["role"] == "assistant"] == ["Part 1", "Part 2", "Part 3"]
        assert not any(e.get("event") == "step_limit" for e in emitted)

        # 2) Non-truncated normal exit stops after 1 step
        emitted.clear()
        calls2 = {"n": 0}

        def chat_stop(h, reg, on_delta=None):
            calls2["n"] += 1
            return {"role": "assistant", "content": "Done", "finish_reason": "stop"}

        asyncio.run(qrpc._run_turn([], "hi", {}, chat_stop, lambda n, a: ("", False), is_rpc=True, max_steps=10))
        assert calls2["n"] == 1

        # 3) Always truncated hits 3 auto-continuations cap (4 total calls) without step_limit
        emitted.clear()
        calls3 = {"n": 0}

        def chat_always_len(h, reg, on_delta=None):
            calls3["n"] += 1
            return {"role": "assistant", "content": f"Chunk {calls3['n']}", "finish_reason": "length"}

        asyncio.run(
            qrpc._run_turn([], "long", {}, chat_always_len, lambda n, a: ("", False), is_rpc=True, max_steps=10)
        )
        assert calls3["n"] == 4
        assert not any(e.get("event") == "step_limit" for e in emitted)

        # 4) Bounded by active_max_steps=2 -> stops at 2 calls and emits step_limit
        emitted.clear()
        calls4 = {"n": 0}

        def chat_bounded(h, reg, on_delta=None):
            calls4["n"] += 1
            return {"role": "assistant", "content": f"Seg {calls4['n']}", "finish_reason": "length"}

        asyncio.run(
            qrpc._run_turn([], "bounded", {}, chat_bounded, lambda n, a: ("", False), is_rpc=True, max_steps=2)
        )
        assert calls4["n"] == 2
        limit_evs = [e for e in emitted if e.get("event") == "step_limit"]
        assert len(limit_evs) == 1
        assert limit_evs[0]["steps"] == 2

    def test_reasoning_delta_streaming_signature_fallback_and_overflow_retry_safety(self, monkeypatch):
        """Passes on_reasoning_delta safely, emits reasoning_delta without blocking overflow retry, and falls back on TypeError."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        req = httpx.Request("POST", "https://local.gguf/v1/chat/completions")
        attempts = {"n": 0}

        def chat_reasoning_then_overflow(h, reg, on_delta=None, on_reasoning_delta=None):
            attempts["n"] += 1
            assert on_reasoning_delta is not None
            if attempts["n"] == 1:
                # Reasoning arrives before overflow; MUST NOT mark content streamed[0]
                on_reasoning_delta("Thinking silently...")
                resp = httpx.Response(400, request=req, json={"error": "context_length_exceeded"})
                raise httpx.HTTPStatusError("400 overflow", request=req, response=resp)
            on_reasoning_delta("Second thought")
            on_delta("Answer")
            return {"role": "assistant", "content": "Answer", "reasoning": "Second thought"}

        init_h = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "u1 " + ("A" * 800)},
            {"role": "assistant", "content": "a1 " + ("B" * 800)},
        ]
        asyncio.run(
            qrpc._run_turn(
                init_h,
                "q",
                {},
                chat_reasoning_then_overflow,
                lambda n, a: ("", False),
                is_rpc=True,
                max_steps=3,
            )
        )
        assert attempts["n"] == 2
        r_deltas = [e for e in emitted if e.get("event") == "reasoning_delta"]
        assert [e["delta"] for e in r_deltas] == ["Thinking silently...", "Second thought"]
        asst_ev = next(e for e in emitted if e.get("event") == "assistant")
        assert asst_ev["reasoning"] == "Second thought"

        # Wrapper with **kwargs delegating to inner fn that rejects on_reasoning_delta falls back cleanly
        def legacy_inner(h, reg, on_delta=None):
            return {"role": "assistant", "content": "legacy ok"}

        async def varkw_wrapper(h, reg, on_delta=None, **kwargs):
            return legacy_inner(h, reg, on_delta=on_delta, **kwargs)

        emitted.clear()
        h_leg, _ = asyncio.run(
            qrpc._run_turn([], "hi", {}, varkw_wrapper, lambda n, a: ("", False), is_rpc=True)
        )
        assert h_leg[-1]["content"] == "legacy ok"

        # CLI mode does not pass on_reasoning_delta (does not emit reasoning_delta)
        seen_cli_reasoning_cb = []

        def cli_chat(h, reg, on_delta=None, on_reasoning_delta=None):
            seen_cli_reasoning_cb.append(on_reasoning_delta)
            return {"role": "assistant", "content": "cli done", "reasoning": "quiet thought"}

        monkeypatch.setattr(qrpc, "show", lambda _x: None)
        emitted.clear()
        asyncio.run(qrpc._run_turn([], "hi", {}, cli_chat, lambda n, a: ("", False), is_rpc=False))
        assert seen_cli_reasoning_cb == [None]
        assert not any(e.get("event") == "reasoning_delta" for e in emitted)

        # truncated=True without finish_reason='length' also auto-continues once
        trunc_calls = {"n": 0}

        def chat_trunc_flag(h, reg, on_delta=None):
            trunc_calls["n"] += 1
            if trunc_calls["n"] == 1:
                return {"role": "assistant", "content": "Incomplete", "truncated": True}
            return {"role": "assistant", "content": "Complete", "finish_reason": "stop"}

        h_tr, _ = asyncio.run(
            qrpc._run_turn([], "finish", {}, chat_trunc_flag, lambda n, a: ("", False), is_rpc=True, max_steps=4)
        )
        assert trunc_calls["n"] == 2
        assert [m["content"] for m in h_tr if m["role"] == "assistant"] == ["Incomplete", "Complete"]

    def test_step_progress_and_step_limit_events_on_tool_loop(self, monkeypatch):
        """Each active step emits step_progress and hitting max_steps emits step_limit."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        def chat_tool_loop(h, reg, on_delta=None):
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {"command": "id"}}}],
            }

        async def call_ok(name, args):
            return "uid=1000", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        asyncio.run(
            qrpc._run_turn(
                [],
                "loop",
                registry,
                chat_tool_loop,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=3,
            )
        )
        progress = [e for e in emitted if e.get("event") == "step_progress"]
        assert progress == [
            {"event": "step_progress", "step": 1, "max_steps": 3},
            {"event": "step_progress", "step": 2, "max_steps": 3},
            {"event": "step_progress", "step": 3, "max_steps": 3},
        ]
        limit_ev = next(e for e in emitted if e.get("event") == "step_limit")
        assert limit_ev["steps"] == 3
        assert "лимит шагов" in limit_ev["message"].lower()

    def test_handle_chat_error_step_zero_preserves_partial_and_rolls_back_empty(self, monkeypatch):
        """step==0 error keeps user+partial output with partial=True, while empty step==0 error rolls back with partial=False."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # 1) step == 0 with partial output preserves user prompt + partial assistant text and sets partial=True
        def chat_partial_fail(h, reg, on_delta=None):
            on_delta("Halfway answer ")
            raise httpx.HTTPError("read timeout with sk-secret-999")

        h_partial = [{"role": "system", "content": "SCOPE: ok"}]
        asyncio.run(
            qrpc._run_turn(
                h_partial,
                "first prompt",
                {},
                chat_partial_fail,
                lambda n, a: ("", False),
                is_rpc=True,
                redact_secrets=("sk-secret-999",),
            )
        )
        assert [m["role"] for m in h_partial] == ["system", "user", "assistant"]
        assert h_partial[1]["content"] == "first prompt"
        assert h_partial[2]["content"] == "Halfway answer "
        err_partial = next(e for e in emitted if e.get("event") == "error")
        assert err_partial["partial"] is True
        assert "sk-secret-999" not in err_partial["message"]

        # 2) step == 0 with NO partial output rolls back user prompt and sets partial=False
        emitted.clear()

        def chat_empty_fail(h, reg, on_delta=None):
            raise httpx.HTTPError("immediate 502")

        h_empty = [{"role": "system", "content": "SCOPE: ok"}]
        asyncio.run(
            qrpc._run_turn(
                h_empty,
                "should rollback",
                {},
                chat_empty_fail,
                lambda n, a: ("", False),
                is_rpc=True,
            )
        )
        assert [m["role"] for m in h_empty] == ["system"]
        err_empty = next(e for e in emitted if e.get("event") == "error")
        assert err_empty["partial"] is False

        # 3) step > 0 with partial output also preserves partial text and sets partial=True
        emitted.clear()
        step_calls = {"n": 0}

        def chat_step1_partial_fail(h, reg, on_delta=None):
            step_calls["n"] += 1
            if step_calls["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c_p", "function": {"name": "bash", "arguments": {"command": "id"}}}],
                }
            on_delta("Step1 partial ")
            raise httpx.HTTPError("stream dropped")

        async def call_ok(name, args):
            return "uid=1000", False

        h_s1 = [{"role": "system", "content": "SCOPE: ok"}]
        asyncio.run(
            qrpc._run_turn(
                h_s1,
                "run tool then fail",
                {"bash": (None, {"type": "function", "function": {"name": "bash"}})},
                chat_step1_partial_fail,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
            )
        )
        assert h_s1[-1] == {"role": "assistant", "content": "Step1 partial "}
        err_s1 = next(e for e in emitted if e.get("event") == "error")
        assert err_s1["partial"] is True

    def test_app_forwards_reasoning_delta_and_resolves_live_tool_call_timeout(self, monkeypatch):
        """app._invoke_apost_chat forwards on_reasoning_delta safely and app.main resolves live QWEN_TOOL_CALL_TIMEOUT."""
        seen_reasoning = []

        async def fake_apost(h, tools, on_delta=None, *, config=None, cancel_event=None, on_retry=None, on_reasoning_delta=None):
            assert callable(on_reasoning_delta)
            on_reasoning_delta("live thought")
            return {"role": "assistant", "content": "done", "reasoning": "live thought"}

        monkeypatch.setattr(qproviders, "_apost_chat", fake_apost)
        res = asyncio.run(
            qapp._invoke_apost_chat(
                [{"role": "user", "content": "hi"}],
                [],
                on_delta=lambda _d: None,
                llm_cfg={"provider": "openai", "model": "qwen", "api_key": "k"},
                on_reasoning_delta=seen_reasoning.append,
            )
        )
        assert res["content"] == "done"
        assert seen_reasoning == ["live thought"]

        # Sync override without on_reasoning_delta does not receive it; override accepting it does
        sync_reasoning = []
        with monkeypatch.context() as mp:
            def strict_openai(h, td, on_delta=None, provider="", model_name=None, base_url=None, api_key="", max_tokens=None, cancel_event=None, on_retry=None):
                return {"role": "assistant", "content": "strict-ok"}

            mp.setattr(client, "_post_chat_openai", strict_openai, raising=False)
            r_strict = qapp._invoke_post_chat(
                [{"role": "user", "content": "hi"}],
                [],
                llm_cfg={"provider": "openai", "model": "qwen", "api_key": "k"},
                on_reasoning_delta=sync_reasoning.append,
            )
            assert r_strict["content"] == "strict-ok"

            def rd_openai(h, td, on_delta=None, on_reasoning_delta=None, **_kw):
                on_reasoning_delta("sync thought")
                return {"role": "assistant", "content": "rd-ok"}

            mp.setattr(client, "_post_chat_openai", rd_openai, raising=False)
            r_rd = qapp._invoke_post_chat(
                [{"role": "user", "content": "hi"}],
                [],
                llm_cfg={"provider": "openai", "model": "qwen", "api_key": "k"},
                on_reasoning_delta=sync_reasoning.append,
            )
            assert r_rd["content"] == "rd-ok"
            assert sync_reasoning == ["sync thought"]

        # Verify app.main passes live resolved QWEN_TOOL_CALL_TIMEOUT to call_mcp_tool
        seen_timeouts: list[float] = []

        class _FakeTransport:
            def __init__(self, label: str):
                self.label = label

            async def __aenter__(self):
                return (self.label, self.label)

            async def __aexit__(self, *a):
                return False

        class _FakeSession:
            def __init__(self, r, w):
                self.label = r

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                name = "bash" if self.label == "Shell" else "browser_navigate"
                return types.SimpleNamespace(tools=[types.SimpleNamespace(name=name, description="d", inputSchema={})])

        async def fake_call_mcp_tool(registry, name, args, *, check_or_test=False, timeout=None, reconnect_cb=None):
            seen_timeouts.append(timeout)
            return "exit=0\n/data", False

        async def fake_run_cli(cur, registry, chat_fn, call_fn, **_kw):
            await call_fn("bash", {"command": "pwd"})

        with monkeypatch.context() as mp:
            mp.setenv("AIMLAPI_API_KEY", "sk-test")
            mp.setenv("QWEN_TOOL_CALL_TIMEOUT", "421.5")
            mp.setattr(client, "stdio_client", lambda p: _FakeTransport("Shell" if p.command == "socat" else "Playwright"))
            mp.setattr(client, "ClientSession", _FakeSession)
            mp.setattr(qapp, "call_mcp_tool", fake_call_mcp_tool)
            mp.setattr(client, "_run_cli", fake_run_cli)
            rc = asyncio.run(qapp.main(client.build_parser().parse_args([])))
        assert rc == 0
        assert seen_timeouts == [421.5]
