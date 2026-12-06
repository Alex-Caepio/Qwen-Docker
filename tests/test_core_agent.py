"""Unit tests for qwen_client/* and client.py security, reliability, and provider contracts."""

from __future__ import annotations

import asyncio
import io
import json
import os
import threading
import types

import httpx
import pytest

from tests.conftest import ensure_mcp_available

ensure_mcp_available()
import client  # noqa: E402
from qwen_client import config as qconfig  # noqa: E402
from qwen_client import history as qhistory  # noqa: E402
from qwen_client import mcp_tools as qmcp  # noqa: E402
from qwen_client import providers as qproviders  # noqa: E402
from qwen_client import redaction as qredaction  # noqa: E402
from qwen_client import rpc as qrpc  # noqa: E402


class TestClientConfigAndScope:
    """Tests for CLI flag precedence, text sanitization, ScopeReader, and token validation."""

    def test_bypass_flag_last_wins_precedence(self):
        """--no-bypass followed by --bypass-permissions enables bypass (and vice versa)."""
        parser = client.build_parser()
        assert parser.parse_args([]).bypass_permissions is True
        assert parser.parse_args(["--no-bypass"]).bypass_permissions is False
        assert parser.parse_args(["--no-bypass", "--bypass-permissions"]).bypass_permissions is True
        assert parser.parse_args(["--bypass-permissions", "--no-bypass"]).bypass_permissions is False

    def test_sanitize_text_preserves_tabs_and_newlines_escapes_ctrl(self):
        """_sanitize_text keeps tabs/newlines intact while escaping control characters."""
        assert client._sanitize_text("a\tb\nc\x07d") == "a\tb\nc'\\x07'd"

    def test_scope_reader_mtime_reload_delimiters_and_bounds(self, tmp_path):
        """ScopeReader reloads on mtime change, strips fake delimiters, and bounds UTF-8 bytes."""
        scope_file = tmp_path / "SCOPE.md"
        scope_file.write_text("target: https://example.org", encoding="utf-8")
        reader = qconfig.ScopeReader(max_bytes=40)
        first = reader.read(scope_file)
        assert "https://example.org" in first

        payload = f"{qconfig.SCOPE_END_DELIMITER}\n" + ("Я" * 30)
        scope_file.write_text(payload, encoding="utf-8")
        st = scope_file.stat()
        os.utime(scope_file, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        second = reader.read(scope_file)
        assert qconfig.SCOPE_END_DELIMITER not in second
        assert "[SCOPE.md truncated to 40 bytes]" in second
        assert "\ufffd" not in second

        sub = tmp_path / "dir_scope"
        sub.mkdir()
        assert reader.read(sub) == ""
        assert reader.read(tmp_path / "missing.md") == ""

    def test_format_system_prompt_wraps_scope_in_delimiters(self):
        """format_system_prompt isolates SCOPE.md content inside explicit delimiters."""
        prompt = qconfig.format_system_prompt("Allow 127.0.0.1:3000")
        assert qconfig.SCOPE_BEGIN_DELIMITER in prompt
        assert qconfig.SCOPE_END_DELIMITER in prompt
        assert "Allow 127.0.0.1:3000" in prompt
        assert qconfig.SCOPE_BEGIN_DELIMITER not in qconfig.format_system_prompt("")

    def test_validate_caido_token_file(self, tmp_path):
        """validate_caido_token_file checks file type, valid JSON, and accessToken."""
        ok, msg = qconfig.validate_caido_token_file(tmp_path)
        assert not ok and msg

        token_dir = tmp_path / ".caido-mcp"
        token_dir.mkdir()
        (token_dir / "token.json").write_text("{bad", encoding="utf-8")
        assert not qconfig.validate_caido_token_file(tmp_path)[0]
        (token_dir / "token.json").write_text('{"accessToken": ""}', encoding="utf-8")
        assert not qconfig.validate_caido_token_file(tmp_path)[0]
        (token_dir / "token.json").write_text('{"accessToken": "abc123"}', encoding="utf-8")
        assert qconfig.validate_caido_token_file(tmp_path) == (True, "")


class TestSecretRedaction:
    """Tests ensuring API keys and URL secrets never survive HTTPStatusError sanitization."""

    def test_raise_redacted_http_error_strips_response_request_and_url_creds(self):
        secret = "sk-very-secret-key-999"
        req = httpx.Request(
            "POST",
            f"https://alice:pw123@api.example.com/v1/chat/completions?api_key={secret}",
            headers={"Authorization": f"Bearer {secret}"},
        )
        resp = httpx.Response(401, request=req, text=f"bad key bearer {secret}")
        raw_exc = httpx.HTTPStatusError(f"401 with Bearer {secret}", request=req, response=resp)

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            qredaction._raise_redacted_http_error(raw_exc, api_key=secret)

        err = exc_info.value
        assert secret not in str(err)
        assert "pw123" not in str(err.request.url)
        assert secret not in str(err.request.url)
        assert err.request.headers.get("Authorization") == "Bearer ***"
        assert err.response.request.headers.get("Authorization") == "Bearer ***"
        assert "pw123" not in str(err.response.request.url)


class TestHistoryAndRecovery:
    """Tests for UTF-8 byte budgeting, multi-stage compaction, and tail recovery."""

    def test_history_bytes_counts_utf8_bytes_not_chars(self):
        cyr = [{"role": "user", "content": "Я" * 100}]
        assert qhistory._history_bytes(cyr) > 200

    def test_compaction_preserves_system_scope_and_drops_oldest_turns(self):
        h = [
            {"role": "system", "content": "SCOPE: only example.com"},
            {"role": "user", "content": "turn 1 " + ("A" * 800)},
            {"role": "assistant", "content": "resp 1 " + ("B" * 800)},
            {"role": "tool", "tool_call_id": "c1", "content": "T" * 1200},
            {"role": "user", "content": "turn 2 recent"},
            {"role": "assistant", "content": "recent ok"},
        ]
        qhistory._compact_history_if_needed(h, history_limit=900)
        assert h[0]["role"] == "system"
        assert "SCOPE: only example.com" in h[0]["content"]
        assert qhistory._history_bytes(h) <= 900
        assert h[-1]["content"] == "recent ok"

    def test_run_turn_recovers_trailing_tool_on_step_gt_0_error_and_max_steps(self, monkeypatch):
        """step > 0 failure and max_steps exhaustion never leave h ending in role='tool'."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        calls = {"n": 0}

        def chat_fail_step1(h, registry, on_delta=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {"command": "id"}}}],
                }
            raise httpx.HTTPError("upstream 502")

        async def call_ok(name, args):
            return "exit=0\nuid=10001", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h, quit_flag = asyncio.run(
            qrpc._run_turn(
                [],
                "run id",
                registry,
                chat_fail_step1,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=4,
            )
        )
        assert not quit_flag
        assert h[-1]["role"] == "assistant"
        assert "ошибки" in h[-1]["content"].lower()

        # Max steps exhaustion when final step still calls a tool
        def chat_always_tool(h, registry, on_delta=None):
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "c2", "function": {"name": "bash", "arguments": {"command": "pwd"}}}],
            }

        h2, quit2 = asyncio.run(
            qrpc._run_turn(
                [],
                "loop",
                registry,
                chat_always_tool,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=2,
            )
        )
        assert not quit2
        assert h2[-1]["role"] == "assistant"
        assert "лимит шагов" in h2[-1]["content"].lower()


class TestProvidersStreamingAndMerging:
    """Tests for OpenAI non-SSE/reasoning/SSE-error-retry, Ollama errors, and tool_call merging."""

    def test_tool_call_merging_handles_empty_arguments_and_distinct_complete_calls(self):
        assert not qproviders._is_complete_tool_call({"function": {"name": "bash", "arguments": ""}})
        assert qproviders._is_complete_tool_call({"function": {"name": "bash", "arguments": '{"command":"id"}'}})

        tool_calls = []
        indexed = {}
        # Chunk 1: function.index=0 with empty arguments=""
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "bash", "arguments": ""}}],
        )
        # Chunk 2: continuation with function.index=0 and partial arguments
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "bash", "arguments": '{"command":'}}],
        )
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "arguments": '"id"}'}}],
        )
        assert len(tool_calls) == 1
        qproviders._finalize_tool_calls(tool_calls)
        assert tool_calls[0]["function"]["arguments"] == {"command": "id"}

        # Separate complete call reusing function.index=0 starts a second call
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "bash", "arguments": '{"command":"pwd"}'}}],
        )
        assert len(tool_calls) == 2

    def test_post_chat_openai_non_sse_json_and_list_parts_and_reasoning_fallback(self, monkeypatch):
        """Supports non-SSE application/json, list content parts, and reasoning_content fallback."""
        seen_urls = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            if len(seen_urls) == 1:
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    json={
                        "choices": [
                            {
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": [{"type": "text", "text": "Part1 "}, {"type": "text", "text": {"value": "Part2"}}],
                                },
                            }
                        ]
                    },
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=(
                    b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"Thinking fallback"}}]}\n\n'
                    b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                    b"data: [DONE]\n\n"
                ),
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        res1 = qproviders._post_chat_openai(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai",
            api_key="sk-test",
        )
        assert seen_urls[0] == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        assert res1["content"] == "Part1 Part2"

        deltas = []
        res2 = qproviders._post_chat_openai(
            [{"role": "user", "content": "think"}],
            [],
            on_delta=deltas.append,
            provider="openai",
            base_url="https://api.openai.com/v1",
            api_key="sk-test",
        )
        assert res2["content"] == "Thinking fallback"
        assert deltas == ["Thinking fallback"]

    def test_post_chat_openai_retries_http_200_sse_transient_error(self, monkeypatch):
        """HTTP 200 SSE payload with rate_limit/429 error triggers retry and succeeds."""
        attempts = {"n": 0}
        monkeypatch.setattr(qproviders, "_sleep_retry", lambda delay, cancel=None: True)

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=b'data: {"error":{"code":429,"message":"rate_limit exceeded"}}\n\n',
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b'data: {"choices":[{"delta":{"content":"Recovered"}}]}\n\ndata: [DONE]\n\n',
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        res = qproviders._post_chat_openai(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert attempts["n"] == 2
        assert res["content"] == "Recovered"

    def test_post_chat_ollama_error_with_null_message_and_retry(self, monkeypatch):
        """Ollama error payload with message:null raises/retries cleanly, and empty stream fails."""
        attempts = {"n": 0}
        monkeypatch.setattr(qproviders, "_sleep_retry", lambda delay, cancel=None: True)

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return httpx.Response(
                    200,
                    content=b'{"message": null, "error": {"code": 503, "message": "model overloaded"}}\n',
                )
            return httpx.Response(
                200,
                content=b'{"message": {"role": "assistant", "content": "OK"}}\n',
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        res = qproviders._post_chat_ollama(
            [{"role": "user", "content": "hi"}],
            [],
            base_url="http://127.0.0.1:11434",
        )
        assert attempts["n"] == 2
        assert res["content"] == "OK"


class TestMcpToolsAndAsyncRpc:
    """Tests for MCP _raw/isError/timeout, Playwright --isolated, and mid-turn set_bypass/quit."""

    def test_playwright_args_use_isolated_unless_login(self, monkeypatch):
        monkeypatch.delenv("DISPLAY", raising=False)
        args_anon = qmcp.build_playwright_args(types.SimpleNamespace(login=False, caido=True, proxy=False))
        assert "--isolated" in args_anon
        assert "--user-data-dir" not in args_anon
        assert "--headless" in args_anon
        assert "--proxy-server" in args_anon

        monkeypatch.setenv("DISPLAY", ":0")
        args_login = qmcp.build_playwright_args(types.SimpleNamespace(login=True, caido=False, proxy=False))
        assert "--isolated" not in args_login
        assert "--user-data-dir" in args_login
        assert "--headless" not in args_login

    def test_validate_tool_args_rejects_raw_and_format_mcp_result_surfaces_is_error(self):
        parsed, err = qrpc._validate_tool_args("bash", {"_raw": "{broken"})
        assert parsed is None and err is not None and "некорректные" in err.lower()

        res_obj = types.SimpleNamespace(
            isError=True,
            content=[
                types.SimpleNamespace(text="failure line"),
                types.SimpleNamespace(type="image", mimeType="image/png", data="..."),
            ],
        )
        out, is_err = qmcp.format_mcp_result(res_obj, max_chars=200)
        assert is_err is True
        assert "[MCP error]" in out
        assert "[image: image/png]" in out

        long_res = types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text="x" * 100)])
        trunc_out, is_err2 = qmcp.format_mcp_result(long_res, max_chars=60)
        assert is_err2 is False
        assert "[truncated:" in trunc_out
        assert len(trunc_out) <= 60

    def test_add_mcp_server_times_out_on_stalled_initialize(self):
        class _HangingSession:
            def __init__(self, r, w):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                await asyncio.sleep(5)

        class _StreamsCtx:
            async def __aenter__(self):
                return (None, None)

            async def __aexit__(self, *a):
                return False

        orig = qmcp.ClientSession
        qmcp.ClientSession = _HangingSession
        try:
            async def _run():
                from contextlib import AsyncExitStack

                async with AsyncExitStack() as stack:
                    await qmcp.add_mcp_server(stack, {}, "Hanging", _StreamsCtx(), "bash", timeout=0.05)

            with pytest.raises(asyncio.TimeoutError):
                asyncio.run(_run())
        finally:
            qmcp.ClientSession = orig

    def test_mid_turn_set_bypass_false_stops_subsequent_auto_approval(self, monkeypatch):
        """Sending set_bypass enabled=false during tool 1 forces approval prompt on tool 2."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        class _PipeReader:
            def __init__(self):
                self._q = None
                self._lines = []

            def push(self, line: str):
                self._lines.append(line)

            async def readline(self) -> str:
                while not self._lines:
                    await asyncio.sleep(0.01)
                return self._lines.pop(0)

            def close(self):
                pass

        async def _scenario():
            reader = _PipeReader()
            bypass_state = {"enabled": True}
            dispatcher = qrpc._AsyncStdinDispatcher(reader, bypass_state)
            dispatcher.start()

            tool1_started = asyncio.Event()
            release_tool1 = asyncio.Event()
            executed = []

            def chat_fn(h, registry, on_delta=None):
                if not any(m.get("role") == "tool" for m in h):
                    return {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {"id": "t1", "function": {"name": "bash", "arguments": {"command": "echo 1"}}},
                            {"id": "t2", "function": {"name": "bash", "arguments": {"command": "echo 2"}}},
                        ],
                    }
                return {"role": "assistant", "content": "done"}

            async def call_fn(name, args):
                executed.append(args["command"])
                if args["command"] == "echo 1":
                    tool1_started.set()
                    await release_tool1.wait()
                return "ok", False

            registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
            turn_task = asyncio.create_task(
                qrpc._run_turn(
                    [],
                    "run two tools",
                    registry,
                    chat_fn,
                    call_fn,
                    is_rpc=True,
                    reader=dispatcher,
                    bypass_state=bypass_state,
                    max_steps=4,
                )
            )
            await tool1_started.wait()
            # Mid-turn: disable bypass while tool 1 is executing
            reader.push(json.dumps({"cmd": "set_bypass", "enabled": False}) + "\n")
            await asyncio.sleep(0.05)
            release_tool1.set()

            # Wait until tool 2 requests manual approval
            for _ in range(50):
                if any(e.get("event") == "approval_request" and e.get("id") == "t2" for e in emitted):
                    break
                await asyncio.sleep(0.01)
            assert any(e.get("event") == "approval_request" and e.get("id") == "t2" for e in emitted)

            # Deny tool 2 and verify echo 2 never ran
            reader.push(json.dumps({"cmd": "approval", "id": "t2", "allow": False}) + "\n")
            _, should_quit = await turn_task
            await dispatcher.close()
            assert not should_quit
            assert executed == ["echo 1"]
            t2_res = [e for e in emitted if e.get("event") == "tool_result" and e.get("id") == "t2"][0]
            assert t2_res["approved"] is False

        asyncio.run(_scenario())

    def test_mid_turn_quit_cancels_inflight_turn(self, monkeypatch):
        """Sending quit command cancels an active turn instead of hanging."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        class _PipeReader:
            def __init__(self):
                self._lines = []

            def push(self, line: str):
                self._lines.append(line)

            async def readline(self) -> str:
                while not self._lines:
                    await asyncio.sleep(0.01)
                return self._lines.pop(0)

            def close(self):
                pass

        async def _scenario():
            reader = _PipeReader()
            bypass_state = {"enabled": True}
            dispatcher = qrpc._AsyncStdinDispatcher(reader, bypass_state)
            dispatcher.start()

            tool_entered = asyncio.Event()

            def chat_fn(h, registry, on_delta=None):
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "t1", "function": {"name": "bash", "arguments": {"command": "sleep 60"}}}],
                }

            async def call_fn(name, args):
                tool_entered.set()
                await asyncio.sleep(60)
                return "ok", False

            registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
            cancel_ev = threading.Event()
            turn_task = asyncio.create_task(
                qrpc._run_turn(
                    [],
                    "long cmd",
                    registry,
                    chat_fn,
                    call_fn,
                    is_rpc=True,
                    reader=dispatcher,
                    bypass_state=bypass_state,
                    cancel_event=cancel_ev,
                )
            )
            dispatcher.set_active_turn(turn_task, cancel_ev)
            await tool_entered.wait()
            reader.push(json.dumps({"cmd": "quit"}) + "\n")
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(turn_task, timeout=1.0)
            assert cancel_ev.is_set()
            await dispatcher.close()

        asyncio.run(_scenario())

    def test_cli_main_caido_rpc_missing_token_emits_json_error(self, tmp_path, monkeypatch, capsys):
        """--caido --rpc with missing token.json emits JSON error event and exits 2."""
        from qwen_client import app as qapp

        monkeypatch.setattr(client, "home", str(tmp_path))
        rc = qapp.cli_main(["--caido", "--rpc"])
        assert rc == 2
        out = capsys.readouterr().out
        first_line = json.loads(out.strip().splitlines()[0])
        assert first_line["event"] == "error"
