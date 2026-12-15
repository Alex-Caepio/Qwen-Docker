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


class _EventPipeReader:
    """Event-driven async JSON-line reader with drained waiter for deterministic RPC tests."""

    def __init__(self, initial: list[dict | str] | None = None) -> None:
        self._lines: list[str] = [
            item if isinstance(item, str) else json.dumps(item) + "\n"
            for item in (initial or [])
        ]
        self._closed = False
        self._wake: asyncio.Event | None = None
        self._drained: asyncio.Event | None = None

    def push(self, item: dict | str) -> None:
        line = item if isinstance(item, str) else json.dumps(item) + "\n"
        self._lines.append(line)
        if self._drained is not None:
            self._drained.clear()
        if self._wake is not None:
            self._wake.set()

    def push_eof(self) -> None:
        self._closed = True
        if self._drained is not None:
            self._drained.set()
        if self._wake is not None:
            self._wake.set()

    def close(self) -> None:
        self.push_eof()

    async def wait_drained(self, timeout: float = 1.0) -> None:
        if not self._lines:
            return
        if self._drained is None:
            self._drained = asyncio.Event()
        if not self._lines:
            return
        await asyncio.wait_for(self._drained.wait(), timeout=timeout)

    async def readline(self) -> str:
        if self._wake is None:
            self._wake = asyncio.Event()
        while not self._lines:
            if self._drained is not None:
                self._drained.set()
            if self._closed:
                return ""
            self._wake.clear()
            if self._lines or self._closed:
                break
            await self._wake.wait()
        line = self._lines.pop(0)
        if not self._lines and self._drained is not None:
            self._drained.set()
        return line


class _EmitRecorder(list):
    """Event-emitting list recorder eliminating fixed-sleep polling waits."""

    def __init__(self) -> None:
        super().__init__()
        self._waiters: list[asyncio.Event] = []

    def emit(self, payload: dict) -> None:
        self.append(payload)
        for ev in list(self._waiters):
            ev.set()

    async def wait_until(self, predicate, *, timeout: float = 2.0) -> None:
        if predicate(self):
            return
        ev = asyncio.Event()
        self._waiters.append(ev)
        deadline = asyncio.get_running_loop().time() + timeout
        try:
            while not predicate(self):
                rem = deadline - asyncio.get_running_loop().time()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for event; seen={self[-5:]}")
                ev.clear()
                if predicate(self):
                    return
                await asyncio.wait_for(ev.wait(), timeout=rem)
        finally:
            if ev in self._waiters:
                self._waiters.remove(ev)


class TestClientConfigAndScope:
    """Tests for CLI flag precedence, text sanitization, ScopeReader, and token validation."""

    def test_bypass_flag_last_wins_precedence(self):
        """Bypass defaults to False and --no-bypass / --bypass-permissions follow last-flag-wins."""
        parser = client.build_parser()
        assert parser.parse_args([]).bypass_permissions is False
        assert parser.parse_args(["--bypass-permissions"]).bypass_permissions is True
        assert parser.parse_args(["--no-bypass"]).bypass_permissions is False
        assert parser.parse_args(["--no-bypass", "--bypass-permissions"]).bypass_permissions is True
        assert parser.parse_args(["--bypass-permissions", "--no-bypass"]).bypass_permissions is False
        assert qconfig._resolve_bypass_state(types.SimpleNamespace()) == {"enabled": False}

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
        empty_prompt = qconfig.format_system_prompt("")
        assert qconfig.SCOPE_BEGIN_DELIMITER not in empty_prompt
        assert "загружен в блоке ниже" not in empty_prompt
        assert "не задан или пуст" in empty_prompt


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
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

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

    def test_large_scope_capped_for_tight_history_limit_without_bricking_step_zero(self, monkeypatch):
        """A 16KB SCOPE.md under a tight 14KB history_limit is capped safely with a warning."""
        tight_limit = 14000
        huge_scope = "Allow: https://example.com/api/v1\n" * 500
        assert len(huge_scope.encode("utf-8")) > tight_limit
        assert qconfig.HISTORY_LIMIT == qconfig.DEFAULT_CLOUD_HISTORY_LIMIT == 768000
        assert qconfig.MAX_TOOL_STEPS == qconfig.DEFAULT_CLOUD_MAX_TOOL_STEPS == 300
        assert qconfig.DEFAULT_CLOUD_MAX_TOKENS == 16384
        monkeypatch.setattr(client, "_read_scope", lambda: huge_scope)
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        seen_histories = []

        def chat_ok(h, registry, on_delta=None):
            seen_histories.append(list(h))
            return {"role": "assistant", "content": "Готово"}

        async def call_ok(name, args):
            return "ok", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "Проверь цель",
                registry,
                chat_ok,
                call_ok,
                is_rpc=True,
                bypass_state={"enabled": True},
                history_limit=tight_limit,
                max_steps=2,
            )
        )
        assert not should_quit
        assert len(seen_histories) == 1
        assert h[-1]["content"] == "Готово"
        assert "[SCOPE.md truncated to fit history_limit]" in h[0]["content"]
        assert qhistory._history_bytes(h[:2]) <= tight_limit
        assert any(e.get("event") == "warning" for e in emitted)

    def test_history_compaction_token_aware_cyrillic_and_valid_tail_on_limit(self, monkeypatch):
        """Compaction strips reasoning_content, respects token_limit & UTF-8 bounds, and keeps valid tail."""
        h = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "u1"},
            {"role": "assistant", "content": "a1", "reasoning_content": "dead " * 100},
            {"role": "tool", "tool_call_id": "t1", "content": "Я" * 350},
            {"role": "user", "content": "u2"},
            {"role": "assistant", "content": "a2"},
        ]
        # Force token_limit tighter than raw byte size to ensure _estimate_tokens drives compaction
        qhistory._compact_history_if_needed(h, history_limit=5000, token_limit=450)
        assert all("reasoning_content" not in m for m in h)
        assert qhistory._estimate_tokens(h) <= 450
        assert "\ufffd" not in json.dumps(h, ensure_ascii=False)

        # Ensure _run_turn leaves a valid assistant tail if history_limit triggers at step >= 1
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        def chat_big_tool(hist, reg, on_delta=None):
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": f"c{i}", "function": {"name": "bash", "arguments": {"command": f"id_{i}"}}}
                    for i in range(6)
                ],
            }

        async def call_huge(name, args):
            return "X" * 400, False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "run",
                registry,
                chat_big_tool,
                call_huge,
                is_rpc=True,
                bypass_state={"enabled": True},
                history_limit=1024,
                max_steps=3,
            )
        )
        assert not should_quit
        assert h_out[-1]["role"] == "assistant"
        assert any(e.get("event") == "history_limit" for e in emitted)


class TestProvidersStreamingAndMerging:
    """Tests for OpenAI/AIMLAPI non-SSE/reasoning/SSE-error-retry, mandatory API keys, and tool_call merging."""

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

    def test_post_chat_openai_retries_http_200_524_api_error(self, monkeypatch):
        """HTTP 200 SSE/JSON payloads wrapping upstream 524 status code trigger retry and succeed."""
        attempts = {"n": 0}
        retries = []

        async def fast_asleep(_delay, _cancel=None):
            return True

        monkeypatch.setattr(qproviders, "_asleep_retry", fast_asleep)
        monkeypatch.setattr(qproviders, "_retry_delay_seconds", lambda _r, _b: 0.1)

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=(
                        b'data: {"error":{"message":"524 status code (no body)",'
                        b'"type":"api_error","code":null,"request_id":"gWeme4NObOofxZ0SDuoR6"}}\n\n'
                    ),
                )
            if attempts["n"] == 2:
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    json={
                        "message": "524 status code (no body)",
                        "type": "api_error",
                        "code": None,
                        "request_id": "req-unwrapped-524",
                    },
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b'data: {"choices":[{"delta":{"content":"Recovered after 524"}}]}\n\ndata: [DONE]\n\n',
            )

        atransport = httpx.MockTransport(handler)
        orig_async = httpx.AsyncClient
        monkeypatch.setattr(
            httpx,
            "AsyncClient",
            lambda *a, **kw: orig_async(
                *a, transport=atransport, **{k: v for k, v in kw.items() if k != "transport"}
            ),
        )

        res = asyncio.run(
            qproviders._apost_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="aimlapi",
                api_key="sk-test",
                on_retry=retries.append,
            )
        )
        assert attempts["n"] == 3
        assert res["content"] == "Recovered after 524"
        assert [r["reason"] for r in retries] == ["HTTP 524", "HTTP 524"]

    def test_extract_error_status_covers_retryable_codes_without_token_false_positives(self):
        """_extract_error_status infers retryable codes from messages without mistaking token counts or request IDs."""
        cases = [
            ({"message": "524 status code (no body)", "type": "api_error", "code": None}, 524),
            ({"message": "520 status code (no body)", "type": "api_error", "code": None}, 520),
            ({"message": "521 Web Server Is Down", "type": "api_error", "code": None}, 521),
            ({"message": "522 Connection Timed Out", "type": "api_error", "code": None}, 522),
            ({"message": "523 Origin Is Unreachable", "type": "api_error", "code": None}, 523),
            ({"message": "529 Site is overloaded", "type": "api_error", "code": None}, 529),
            ({"message": "500 Internal Server Error", "type": "api_error", "code": None}, 500),
            ({"message": "502 Bad Gateway", "type": "api_error", "code": None}, 502),
            ({"message": "504 Gateway Timeout", "type": "api_error", "code": None}, 504),
            ({"message": "Gateway timeout waiting for upstream", "type": "api_error"}, 504),
            ({"message": "This model's maximum context length is 400 tokens, however you requested 500 tokens", "code": None}, None),
            ({"message": "Invalid input parameter", "type": "invalid_request_error", "request_id": "524"}, None),
        ]
        for payload, expected in cases:
            assert qproviders._extract_error_status(payload) == expected, f"Failed for {payload!r}"

    def test_post_chat_requires_api_key_for_both_providers_and_rejects_ollama(self, monkeypatch):
        """Both aimlapi and openai require non-empty api_key (even for custom base_url), and ollama is rejected."""
        called = {"n": 0}
        seen_headers = []

        def handler(request: httpx.Request) -> httpx.Response:
            called["n"] += 1
            seen_headers.append(dict(request.headers))
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}]},
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        with pytest.raises(httpx.HTTPError, match="Не задан API-ключ AIMLAPI_API_KEY"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="aimlapi",
                base_url="https://api.aimlapi.com/v1",
                api_key="",
            )
        with pytest.raises(httpx.HTTPError, match="Не задан API-ключ OPENAI_API_KEY"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                base_url="https://api.openai.com/v1",
                api_key="",
            )
        with pytest.raises(httpx.HTTPError, match="Не задан API-ключ OPENAI_API_KEY"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                base_url="https://custom.proxy.example/v1",
                api_key="   ",
            )
        with pytest.raises(ValueError, match="Unsupported LLM provider"):
            qproviders._post_chat(
                [{"role": "user", "content": "hi"}],
                [],
                config={"provider": "ollama", "model": "qwen", "base_url": "http://127.0.0.1:11434", "api_key": "k"},
            )
        assert called["n"] == 0

        # Loopback base_url allows empty api_key without sending Authorization header
        res_loopback_no_key = qproviders._post_chat_openai(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            base_url="http://127.0.0.1:8000/v1",
            api_key="",
        )
        assert res_loopback_no_key["content"] == "OK"
        assert called["n"] == 1
        assert "authorization" not in {k.lower() for k in seen_headers[0]}

    def test_post_chat_openai_blocks_remote_http_api_key_and_requires_key_everywhere(self, monkeypatch):
        """Non-loopback HTTP blocks Bearer keys, loopback HTTP with key succeeds, and empty keys fail without HTTP."""
        assert not hasattr(qproviders, "_is_official_openai_url")

        called = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            called["n"] += 1
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}]},
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        # Remote plain http:// with API key must fail before any HTTP call
        with pytest.raises(httpx.HTTPError, match="незащищённому HTTP"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                base_url="http://10.20.30.40:8000/v1",
                api_key="sk-secret",
            )
        assert called["n"] == 0

        # Remote http:// without API key is ALSO rejected (no unauthenticated bypass)
        with pytest.raises(httpx.HTTPError, match="Не задан API-ключ OPENAI_API_KEY"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                base_url="http://10.20.30.40:8000/v1",
                api_key="",
            )
        assert called["n"] == 0

        # Loopback http:// with API key remains allowed
        res_local = qproviders._post_chat_openai(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            base_url="http://127.0.0.1:8000/v1",
            api_key="sk-secret",
        )
        assert res_local["content"] == "OK"
        assert called["n"] == 1

    def test_provider_surfaces_usage_finish_reason_truncation_and_separates_reasoning(self, monkeypatch):
        """Async provider returns usage/finish_reason/truncated and keeps reasoning separate from content."""
        async def _scenario():
            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=(
                        b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"Hidden chain"}}]}\n\n'
                        b'data: {"choices":[{"delta":{"content":"Final answer"}}]}\n\n'
                        b'data: {"choices":[{"delta":{},"finish_reason":"length"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}\n\n'
                        b"data: [DONE]\n\n"
                    ),
                )

            transport = httpx.MockTransport(handler)
            orig_async = httpx.AsyncClient
            monkeypatch.setattr(
                httpx,
                "AsyncClient",
                lambda *a, **kw: orig_async(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
            )

            deltas = []
            res = await qproviders._apost_chat_openai(
                [{"role": "user", "content": "q"}],
                [],
                on_delta=deltas.append,
                provider="openai",
                base_url="https://api.openai.com/v1",
                api_key="sk-test",
            )
            assert res["content"] == "Final answer"
            assert deltas == ["Final answer"]
            assert res["reasoning"] == "Hidden chain"
            assert res["finish_reason"] == "length"
            assert res["truncated"] is True
            assert res["usage"] == {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}

            monkeypatch.setattr(client, "_read_scope", lambda: "")
            emitted = []
            monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

            async def chat_fn(h, reg, on_delta=None, cancel_event=None):
                return await qproviders._apost_chat_openai(
                    h,
                    [],
                    on_delta=on_delta,
                    provider="openai",
                    base_url="https://api.openai.com/v1",
                    api_key="sk-test",
                    cancel_event=cancel_event,
                )

            h_out, _ = await qrpc._run_turn(
                [],
                "q",
                {},
                chat_fn,
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
            )
            asst_ev = next(e for e in emitted if e.get("event") == "assistant")
            assert asst_ev["finish_reason"] == "length"
            assert asst_ev["usage"] == {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
            assert any(e.get("event") == "warning" and "обрезан" in e.get("message", "") for e in emitted)
            assert "reasoning_content" not in h_out[-1]
            assert "reasoning" not in h_out[-1]

        asyncio.run(_scenario())

    def test_provider_bounded_error_read_ssl_key_and_http_date_retry_after(self, tmp_path, monkeypatch):
        """Bounded error reader caps large error bodies, _timeout_key tracks SSL_CERT_FILE, and Retry-After parses HTTP-dates."""
        from datetime import datetime, timedelta, timezone
        import email.utils

        cert = tmp_path / "ca.pem"
        cert.write_text("cert-v1", encoding="utf-8")
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        k1 = qproviders._timeout_key("openai", qproviders.OPENAI_TIMEOUT)
        st = cert.stat()
        os.utime(cert, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        k2 = qproviders._timeout_key("openai", qproviders.OPENAI_TIMEOUT)
        assert k1 != k2

        future_dt = datetime.now(timezone.utc) + timedelta(seconds=6)
        resp_date = httpx.Response(429, headers={"Retry-After": email.utils.format_datetime(future_dt)})
        delay = qredaction._retry_delay_seconds(resp_date, 2.0)
        assert 2.0 <= delay <= 8.0

        # Bounded error read stops before draining huge stream
        class _HugeErrorResp:
            status_code = 502
            reason_phrase = "Bad Gateway"

            def __init__(self):
                self.chunks_read = 0

            def iter_bytes(self):
                for _ in range(200):
                    self.chunks_read += 1
                    yield b"E" * 4096

        huge_resp = _HugeErrorResp()
        detail = qproviders._read_bounded_error_detail(huge_resp, max_bytes=16384)
        assert len(detail) <= 2000
        assert huge_resp.chunks_read == 4


class TestMcpToolsAndAsyncRpc:
    """Tests for MCP _raw/isError/timeout, Playwright --isolated, and mid-turn set_bypass/quit."""

    def test_playwright_args_use_isolated_unless_login(self, monkeypatch):
        monkeypatch.delenv("DISPLAY", raising=False)
        args_anon = qmcp.build_playwright_args(types.SimpleNamespace(login=False))
        assert "--isolated" in args_anon
        assert "--user-data-dir" not in args_anon
        assert "--headless" in args_anon
        assert "--proxy-server" not in args_anon

        monkeypatch.setenv("DISPLAY", ":0")
        args_login = qmcp.build_playwright_args(types.SimpleNamespace(login=True))
        assert "--isolated" not in args_login
        assert "--user-data-dir" in args_login
        assert "--headless" not in args_login
        assert "--proxy-server" not in args_login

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
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        async def _scenario():
            reader = _EventPipeReader()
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
            reader.push({"cmd": "set_bypass", "enabled": False})
            await reader.wait_drained()
            await asyncio.sleep(0)
            assert not bypass_state["enabled"]
            release_tool1.set()

            # Wait until tool 2 requests manual approval
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "approval_request" and e.get("id") == "t2" for e in evs
                )
            )
            assert any(e.get("event") == "approval_request" and e.get("id") == "t2" for e in emitted)

            # Deny tool 2 and verify echo 2 never ran
            reader.push({"cmd": "approval", "id": "t2", "allow": False})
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
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        async def _scenario():
            reader = _EventPipeReader()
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
                await asyncio.Event().wait()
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

    def test_add_mcp_server_does_not_emit_mcp_ready_when_no_allowed_tools(self, monkeypatch):
        """add_mcp_server raises RuntimeError before emitting mcp_ready if allowed tools are empty."""
        emitted = []
        monkeypatch.setattr(qmcp, "_emit", lambda payload: emitted.append(payload))

        class _DisallowedSession:
            def __init__(self, r, w):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name="other_tool", description="x", inputSchema={})]
                )

        class _StreamsCtx:
            async def __aenter__(self):
                return (None, None)

            async def __aexit__(self, *a):
                return False

        orig = qmcp.ClientSession
        qmcp.ClientSession = _DisallowedSession
        try:
            async def _run():
                from contextlib import AsyncExitStack

                async with AsyncExitStack() as stack:
                    await qmcp.add_mcp_server(stack, {}, "Shell", _StreamsCtx(), "bash", is_rpc=True)

            with pytest.raises(RuntimeError):
                asyncio.run(_run())
            assert not any(e.get("event") == "mcp_ready" for e in emitted)
        finally:
            qmcp.ClientSession = orig

    def test_reconnect_for_tool_closes_only_failed_server_stack_before_restarting(self, monkeypatch):
        """Per-server reconnect closes the failed server's stack in its owner task cleanly under anyio."""
        import anyio
        from qwen_client import app as qapp

        events = []
        shell_gen = {"n": 0}

        class _FakeTransport:
            def __init__(self, label: str, gen: int):
                self.label = label
                self.gen = gen
                self._tg = None

            async def __aenter__(self):
                self._tg = anyio.create_task_group()
                await self._tg.__aenter__()
                events.append(("enter", self.label, self.gen, asyncio.current_task()))
                return (f"{self.label}-r-{self.gen}", f"{self.label}-w-{self.gen}")

            async def __aexit__(self, *a):
                events.append(("exit", self.label, self.gen, asyncio.current_task()))
                assert self._tg is not None
                return await self._tg.__aexit__(*a)

        class _FakeSession:
            def __init__(self, r, w):
                self.label, _, gen_str = r.split("-")
                self.gen = int(gen_str)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                events.append(("session_exit", self.label, self.gen, asyncio.current_task()))
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                if self.label == "Shell":
                    return types.SimpleNamespace(
                        tools=[types.SimpleNamespace(name="bash", description="sh", inputSchema={})]
                    )
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name="browser_navigate", description="nav", inputSchema={})]
                )

            async def call_tool(self, name, args):
                if self.label == "Shell" and self.gen == 1:
                    raise RuntimeError("broken pipe")
                return types.SimpleNamespace(
                    isError=False,
                    content=[types.SimpleNamespace(text=f"ok-gen-{self.gen}")],
                )

        def fake_stdio_client(params):
            if params.command == "socat":
                shell_gen["n"] += 1
                return _FakeTransport("Shell", shell_gen["n"])
            return _FakeTransport("Playwright", 1)

        async def fake_run_cli(cur, registry, chat_fn, call_fn, **_kwargs):
            # Trigger reconnect from a child task (mimicking turn_task in _run_rpc)
            async def _from_turn_task():
                return await call_fn("bash", {"command": "id"})

            out1, err1 = await asyncio.create_task(_from_turn_task())
            assert err1 is True
            assert "broken pipe" in out1
            out2, err2 = await asyncio.create_task(_from_turn_task())
            assert err2 is False
            assert out2 == "ok-gen-2"
            # Playwright must still be open (not exited) while only Shell reconnected
            assert not any(ev[:3] == ("exit", "Playwright", 1) for ev in events)

        monkeypatch.setenv("AIMLAPI_API_KEY", "sk-test")
        monkeypatch.setattr(client, "stdio_client", fake_stdio_client)
        monkeypatch.setattr(client, "ClientSession", _FakeSession)
        monkeypatch.setattr(client, "_run_cli", fake_run_cli)

        args = client.build_parser().parse_args([])
        rc = asyncio.run(qapp.main(args))
        assert rc == 0

        # Old Shell transport/session exited strictly before new Shell transport entered
        shell1_enter = next(i for i, ev in enumerate(events) if ev[:3] == ("enter", "Shell", 1))
        shell1_exit = next(i for i, ev in enumerate(events) if ev[:3] == ("exit", "Shell", 1))
        shell2_enter = next(i for i, ev in enumerate(events) if ev[:3] == ("enter", "Shell", 2))
        shell2_exit = next(i for i, ev in enumerate(events) if ev[:3] == ("exit", "Shell", 2))
        pw_enter = next(i for i, ev in enumerate(events) if ev[:3] == ("enter", "Playwright", 1))
        pw_exit = next(i for i, ev in enumerate(events) if ev[:3] == ("exit", "Playwright", 1))
        assert shell1_exit < shell2_enter
        # Each server's enter and exit ran in the exact same owner task
        assert events[shell1_enter][3] is events[shell1_exit][3]
        assert events[shell2_enter][3] is events[shell2_exit][3]
        assert events[pw_enter][3] is events[pw_exit][3]

    def test_run_rpc_redacts_ready_base_url_and_emits_tool_start_on_invalid_or_unknown_tool(self, monkeypatch):
        """ready redacts base_url credentials; unknown/invalid tool calls emit sanitized tool_start before tool_result."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}

        # Verify tool_start emitted before tool_result on unknown tool and invalid args (including huge/ctrl _raw dict)
        async def _check_tool_start():
            msg1, q1 = await qrpc._handle_tool_call(
                {"id": "c_unk", "function": {"name": "unknown_tool", "arguments": {"x": 1}}},
                0,
                0,
                registry,
                lambda n, a: ("", False),
                is_rpc=True,
                reader=None,
                history_bytes=10,
            )
            assert not q1 and "неизвестный инструмент" in msg1["content"]

            msg2, q2 = await qrpc._handle_tool_call(
                {"id": "c_bad", "function": {"name": "bash", "arguments": {"_raw": "bad\x07" + ("Z" * 350)}}},
                0,
                1,
                registry,
                lambda n, a: ("", False),
                is_rpc=True,
                reader=None,
                history_bytes=10,
            )
            assert not q2 and "некорректные" in msg2["content"].lower()

        asyncio.run(_check_tool_start())
        assert [e["event"] for e in emitted] == ["tool_start", "tool_result", "tool_start", "tool_result"]
        assert emitted[0]["id"] == "c_unk" and emitted[0]["auto_approved"] is False
        assert emitted[0]["arguments"] == {"x": 1}
        assert emitted[1]["is_error"] is True
        assert emitted[2]["id"] == "c_bad" and emitted[2]["auto_approved"] is False
        bad_raw = emitted[2]["arguments"]["_raw"]
        assert "\x07" not in bad_raw
        assert "'\\x07'" in bad_raw
        assert len(bad_raw) <= 200
        assert emitted[3]["is_error"] is True

        # Verify ready event redacts base_url userinfo & query secrets
        emitted.clear()
        stdin_buf = io.StringIO(json.dumps({"cmd": "quit"}) + "\n")
        monkeypatch.setattr(qrpc.sys, "stdin", stdin_buf)
        cfg = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "base_url": "https://alice:pw999@proxy.example.com/v1?api_key=tok123",
            "api_key": "sk-live",
            "api_key_source": "env",
            "history_limit": 240000,
            "max_steps": 40,
        }
        asyncio.run(
            qrpc._run_rpc(
                client.build_parser().parse_args(["--rpc"]),
                registry,
                lambda h, r, on_delta=None: {"role": "assistant", "content": "ok"},
                lambda n, a: ("ok", False),
                llm_config=cfg,
            )
        )
        ready_ev = next(e for e in emitted if e.get("event") == "ready")
        assert "alice" not in ready_ev["base_url"]
        assert "pw999" not in ready_ev["base_url"]
        assert "tok123" not in ready_ev["base_url"]
        assert "***@" in ready_ev["base_url"]
        assert "api_key=***" in ready_ev["base_url"]

    def test_tool_url_guardrails_block_dangerous_schemes_and_metadata_unless_scoped(self, monkeypatch):
        """browser_navigate and assessment_run reject unsafe schemes and metadata hosts before approval."""
        from qwen_client import tool_guardrails as qtg

        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        called = []

        async def call_fn(name, args):
            called.append((name, args))
            return "ok", False

        registry = {
            "browser_navigate": (None, {"type": "function", "function": {"name": "browser_navigate"}}),
            "assessment_run": (
                None,
                {"type": "function", "function": {"name": "assessment_run"}},
            ),
        }

        blocked_cases = [
            ("browser_navigate", {"url": "file:///etc/passwd"}),
            ("browser_navigate", {"url": "javascript:alert(1)"}),
            ("browser_navigate", {"url": "data:text/html,<script>alert(1)</script>"}),
            ("browser_navigate", {"url": "chrome://settings"}),
            ("browser_navigate", {"url": "view-source:http://example.com"}),
            ("browser_navigate", {"url": "http://169.254.169.254/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://0xa9fea9fe/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://[::ffff:169.254.169.254]/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://169.254.170.2/v2/credentials"}),
            ("browser_navigate", {"url": "http://metadata.google.internal/computeMetadata/v1/"}),
            (
                "assessment_run",
                {"mode": "http", "url": "http://169.254.169.254/latest/meta-data/", "scenarios": ["headers"]},
            ),
            (
                "assessment_run",
                {
                    "mode": "http",
                    "url": "https://example.com/api",
                    "scenarios": ["headers"],
                    "raw_request": "GET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                },
            ),
            (
                "assessment_run",
                {
                    "mode": "http",
                    "url": "https://example.com/api",
                    "scenarios": ["headers"],
                    "raw_request": "GET / HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n",
                },
            ),
        ]
        assert (
            qtg._validate_raw_http_request(
                "assessment_run",
                "GET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                scope_text="Allow: https://example.com",
            )
            is not None
        )

        async def _run_cases():
            for idx, (tool_name, args) in enumerate(blocked_cases):
                msg, q = await qrpc._handle_tool_call(
                    {"id": f"blk_{idx}", "function": {"name": tool_name, "arguments": args}},
                    0,
                    idx,
                    registry,
                    call_fn,
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="Allow: https://example.com\nExclude: 169.254.169.2540",
                )
                assert not q
                assert "Ошибка безопасности" in msg["content"]

            # about:blank and normal https:// remain allowed
            msg_blank, _ = await qrpc._handle_tool_call(
                {"id": "ok_blank", "function": {"name": "browser_navigate", "arguments": {"url": "about:blank"}}},
                1,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text="",
            )
            assert msg_blank["content"] == "ok"

            # Free-text mention in SCOPE.md never unblocks metadata hosts; normal/localhost/about:blank remain allowed
            msg_meta_scoped, _ = await qrpc._handle_tool_call(
                {"id": "blk_meta_scope", "function": {"name": "browser_navigate", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}}},
                1,
                1,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text="In-Scope lab endpoint: http://169.254.169.254/latest/meta-data/",
            )
            assert not q
            assert "Ошибка безопасности" in msg_meta_scoped["content"]

            msg_local, _ = await qrpc._handle_tool_call(
                {"id": "ok_local_browser", "function": {"name": "browser_navigate", "arguments": {"url": "http://localhost:3000/app"}}},
                1,
                2,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text="",
            )
            assert msg_local["content"] == "ok"

        asyncio.run(_run_cases())
        assert len(called) == 2
        assert called[0][1] == {"url": "about:blank"}
        assert called[1][1] == {"url": "http://localhost:3000/app"}

    def test_set_api_key_rpc_updates_live_config_and_scrubs_tool_outputs(
        self, monkeypatch
    ):
        """set_api_key updates matching provider key cleanly, and tool_result/arg errors scrub API key and cookies."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")

        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        api_secret = "sk-live-openai-secret-12345"
        cfg = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "base_url": "https://api.openai.com/v1",
            "api_key": "",
            "api_key_source": "none",
            "history_limit": 240000,
            "max_steps": 40,
        }
        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}

        def chat_fn(h, reg, on_delta=None):
            if not any(m.get("role") == "tool" for m in h):
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "tc_bad", "function": {"name": "bash", "arguments": {"_raw": f"broken {api_secret}"}}},
                        {"id": "tc_ok", "function": {"name": "bash", "arguments": {"command": "env"}}},
                    ],
                }
            return {"role": "assistant", "content": f"done with key={cfg['api_key'] != ''}"}

        async def call_fn(name, args):
            return f"API={api_secret} Authorization: Bearer {api_secret} Cookie: sid=xyz", False

        stdin_lines = [
            json.dumps({"cmd": "set_api_key", "provider": "aimlapi", "api_key": "sk-wrong-prov"}),
            json.dumps({"cmd": "set_api_key", "provider": "openai", "api_key": api_secret}),
            json.dumps({"cmd": "prompt", "text": "go"}),
        ]
        monkeypatch.setattr(qrpc.sys, "stdin", io.StringIO("\n".join(stdin_lines) + "\n"))

        asyncio.run(
            qrpc._run_rpc(
                client.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                registry,
                chat_fn,
                call_fn,
                llm_config=cfg,
            )
        )

        assert cfg["api_key"] == api_secret
        assert cfg["api_key_source"] == "rpc"
        status_events = [e for e in emitted if e.get("event") == "api_key_status"]
        assert [e["api_key_set"] for e in status_events] == [False, True]
        asst_texts = [e["content"] for e in emitted if e.get("event") == "assistant" and e.get("content")]
        assert asst_texts == ["done with key=True"]

        non_assistant_events = [e for e in emitted if e.get("event") != "assistant"]
        serialized_non_assistant = json.dumps(non_assistant_events, ensure_ascii=False)
        assert api_secret not in serialized_non_assistant
        assert "sid=xyz" not in serialized_non_assistant

        tool_results = [e for e in emitted if e.get("event") == "tool_result"]
        assert len(tool_results) == 2
        assert "***" in tool_results[0]["output"]
        assert api_secret not in tool_results[0]["output"]
        assert "API=***" in tool_results[1]["output"]
        assert "Bearer ***" in tool_results[1]["output"]
        assert "Cookie: ***" in tool_results[1]["output"]

        # Verify clearing api_key via set_api_key also clears cfg['api_key'] and emits api_key_status=False
        emitted.clear()
        monkeypatch.setattr(
            qrpc.sys,
            "stdin",
            io.StringIO(
                json.dumps({"cmd": "set_api_key", "provider": "openai", "api_key": ""}) + "\n"
            ),
        )
        asyncio.run(
            qrpc._run_rpc(
                client.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                registry,
                chat_fn,
                call_fn,
                llm_config=cfg,
            )
        )
        assert cfg["api_key"] == ""
        assert cfg["api_key_source"] == "none"
        assert [e["api_key_set"] for e in emitted if e.get("event") == "api_key_status"] == [False]

    def test_main_scrubs_llm_api_key_env_vars_and_avoids_leaking_to_mcp_children(self, monkeypatch):
        """app.main() resolves LLM config then removes API key env vars before launching MCP servers."""
        from qwen_client import app as qapp

        monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-env-secret")
        monkeypatch.setenv("AIMLAPI_API_KEY", "sk-aiml-env-secret")
        monkeypatch.setenv("LLM_API_KEY", "sk-generic-env-secret")

        seen_child_envs = []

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
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name=name, description="d", inputSchema={})]
                )

        def fake_stdio_client(params):
            seen_child_envs.append(dict(params.env or {}))
            label = "Shell" if params.command == "socat" else "Playwright"
            return _FakeTransport(label)

        seen_cfg_keys = []

        def fake_post_chat(h, tool_defs, on_delta=None, *, config=None, cancel_event=None):
            seen_cfg_keys.append(config["api_key"])
            return {"role": "assistant", "content": "ok"}

        async def fake_run_cli(cur, registry, chat_fn, call_fn, **_kwargs):
            # Env must already be scrubbed while chat() still retains resolved key in memory
            assert "OPENAI_API_KEY" not in os.environ
            assert "AIMLAPI_API_KEY" not in os.environ
            assert "LLM_API_KEY" not in os.environ
            res = chat_fn([], list(registry.keys()))
            assert res["content"] == "ok"

        monkeypatch.setattr(client, "stdio_client", fake_stdio_client)
        monkeypatch.setattr(client, "ClientSession", _FakeSession)
        monkeypatch.setattr(client, "_post_chat", fake_post_chat)
        monkeypatch.setattr(client, "_run_cli", fake_run_cli)

        args = client.build_parser().parse_args(["--provider", "openai"])
        rc = asyncio.run(qapp.main(args))
        assert rc == 0
        assert seen_cfg_keys == ["sk-openai-env-secret"]
        for cenv in seen_child_envs:
            assert "OPENAI_API_KEY" not in cenv
            assert "AIMLAPI_API_KEY" not in cenv
            assert "LLM_API_KEY" not in cenv

    def test_app_forwards_cancel_event_through_chat_and_invoke_post_chat(self, monkeypatch):
        """_invoke_post_chat forwards cancel_event only when accepted by _post_chat."""
        from qwen_client import app as qapp

        seen = []

        def fake_with_cancel(h, tools, on_delta=None, *, config=None, cancel_event=None):
            seen.append(cancel_event)
            return {"role": "assistant", "content": "ok"}

        monkeypatch.setattr(client, "_post_chat", fake_with_cancel)
        ev = threading.Event()
        qapp._invoke_post_chat([], [], llm_cfg={"provider": "aimlapi"}, cancel_event=ev)
        assert seen == [ev]

        seen_no_kw = []

        def fake_without_cancel(h, tools, on_delta=None):
            seen_no_kw.append(len(h))
            return {"role": "assistant", "content": "ok"}

        monkeypatch.setattr(client, "_post_chat", fake_without_cancel)
        qapp._invoke_post_chat([{"role": "user", "content": "hi"}], [], llm_cfg={"provider": "aimlapi"}, cancel_event=ev)
        assert seen_no_kw == [1]

    def test_rpc_cancel_aborts_stalled_async_http_socket_immediately_and_keeps_session(self, monkeypatch):
        """cmd=cancel aborts stalled AsyncClient stream immediately, emits status idle, and keeps session alive."""
        import time as _time

        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        stream_entered = asyncio.Event()
        stream_closed = asyncio.Event()
        turn_idx = {"n": 0}

        class _HangingStream:
            is_error = False
            headers = {"content-type": "text/event-stream"}

            def raise_for_status(self):
                return None

            async def __aenter__(self):
                stream_entered.set()
                return self

            async def __aexit__(self, *a):
                stream_closed.set()
                return False

            async def aiter_lines(self):
                yield b'data: {"choices":[{"delta":{"content":"Partial "}}]}\n'
                await asyncio.Event().wait()

        class _OkStream:
            is_error = False
            headers = {"content-type": "application/json"}

            def raise_for_status(self):
                return None

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def aread(self):
                return json.dumps(
                    {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "Recovered ok"}}]}
                ).encode("utf-8")

        class _MockAsyncClient:
            def __init__(self, *a, **kw):
                pass

            def stream(self, method, url, **kw):
                turn_idx["n"] += 1
                if turn_idx["n"] == 1:
                    return _HangingStream()
                return _OkStream()

            async def aclose(self):
                return None

        monkeypatch.setattr(httpx, "AsyncClient", _MockAsyncClient)

        async def _scenario():
            pipe = _EventPipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)

            async def achat_fn(h, reg, on_delta=None, cancel_event=None):
                return await qproviders._apost_chat_openai(
                    h,
                    [],
                    on_delta=on_delta,
                    provider="openai",
                    base_url="https://api.openai.com/v1",
                    api_key="sk-test",
                    cancel_event=cancel_event,
                )

            cfg = {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-test",
                "api_key_source": "rpc",
                "history_limit": 240000,
                "max_steps": 40,
            }
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    achat_fn,
                    lambda n, a: ("", False),
                    llm_config=cfg,
                )
            )
            pipe.push({"cmd": "prompt", "text": "first"})
            await asyncio.wait_for(stream_entered.wait(), timeout=1.0)
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant_delta" and e.get("delta") == "Partial "
                    for e in evs
                )
            )
            t0 = _time.monotonic()
            pipe.push({"cmd": "cancel"})
            await asyncio.wait_for(stream_closed.wait(), timeout=1.0)
            await emitted.wait_until(
                lambda evs: any(e.get("event") == "cancelled" for e in evs)
                and evs[-1] == {"event": "status", "state": "idle"}
            )
            elapsed = _time.monotonic() - t0
            assert elapsed < 1.0
            assert any(e.get("event") == "cancelled" for e in emitted)
            assert emitted[-1] == {"event": "status", "state": "idle"}

            # Follow-up prompt succeeds in the same RPC session
            pipe.push({"cmd": "prompt", "text": "second"})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant" and e.get("content") == "Recovered ok"
                    for e in evs
                )
            )
            assert any(e.get("event") == "assistant" and e.get("content") == "Recovered ok" for e in emitted)

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_runtime_config_preserves_client_module_overrides(self, monkeypatch, tmp_path):
        """RuntimeConfig and shared helpers honor client.* overrides cleanly and omit Ollama symbols."""
        import qwen_common

        assert qconfig.decode_utf8_bounded is qwen_common.decode_utf8_bounded
        for removed in (
            "OLLAMA_TIMEOUT",
            "DEFAULT_OLLAMA_URL",
            "DEFAULT_OLLAMA_NUM_CTX",
            "DEFAULT_OLLAMA_NUM_PREDICT",
            "MODEL",
            "_post_chat_ollama",
            "_format_ollama_messages",
            "_raise_ollama_error",
        ):
            assert not hasattr(client, removed)
        assert not hasattr(qproviders, "_post_chat_ollama")
        assert not hasattr(qproviders, "_apost_chat_ollama")
        assert not hasattr(qhistory, "_format_ollama_messages")
        assert not hasattr(qredaction, "_raise_ollama_error")
        assert not hasattr(qconfig.RuntimeConfig, "resolve_default_ollama_model")

        custom_scope = tmp_path / "CUSTOM_SCOPE.md"
        custom_scope.write_text("custom.example", encoding="utf-8")
        custom_timeout = httpx.Timeout(connect=5.0, read=25.0, write=10.0, pool=5.0)
        monkeypatch.setattr(client, "SCOPE_PATH", custom_scope)
        monkeypatch.setattr(client, "OPENAI_TIMEOUT", custom_timeout)

        cfg = qconfig.RuntimeConfig.from_args(client.build_parser().parse_args([]))
        assert cfg.scope_path == custom_scope
        assert cfg.openai_timeout is custom_timeout

    def test_rpc_turn_emits_retry_event_on_transient_error(self, monkeypatch):
        """RPC turns emit {"event": "retry", ...} when provider retries transient errors."""
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)
        monkeypatch.setattr(qproviders, "_retry_delay_seconds", lambda _r, _b: 0.25)

        async def fast_asleep(_delay, _cancel=None):
            return True

        monkeypatch.setattr(qproviders, "_asleep_retry", fast_asleep)

        attempts = {"n": 0}

        class _MockResp:
            def __init__(self, status_code: int, body: bytes):
                self.status_code = status_code
                self.is_error = status_code >= 400
                self.reason_phrase = "Service Unavailable" if self.is_error else "OK"
                self.headers = {"content-type": "application/json"}
                self._body = body
                self.request = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def aiter_bytes(self):
                yield self._body

            async def aread(self):
                return self._body

            def raise_for_status(self):
                if self.is_error:
                    raise httpx.HTTPStatusError("err", request=self.request, response=self)

        class _MockAsyncClient:
            def __init__(self, *a, **kw):
                pass

            def stream(self, method, url, **kw):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    return _MockResp(503, b'{"error":"busy"}')
                return _MockResp(
                    200,
                    json.dumps(
                        {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "ok after retry"}}]}
                    ).encode("utf-8"),
                )

            async def aclose(self):
                return None

        monkeypatch.setattr(httpx, "AsyncClient", _MockAsyncClient)

        async def achat_fn(h, reg, on_delta=None, cancel_event=None, on_retry=None):
            return await qproviders._apost_chat_openai(
                h,
                [],
                on_delta=on_delta,
                provider="openai",
                base_url="https://api.openai.com/v1",
                api_key="sk-retry-secret",
                cancel_event=cancel_event,
                on_retry=on_retry,
            )

        h, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "ping",
                {},
                achat_fn,
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
            )
        )
        assert should_quit is False
        assert attempts["n"] == 2
        retry_events = [e for e in emitted if e.get("event") == "retry"]
        assert retry_events == [
            {
                "event": "retry",
                "attempt": 1,
                "max_retries": 3,
                "delay": 0.25,
                "reason": "HTTP 503",
            }
        ]
        assert any(e.get("event") == "assistant" and e.get("content") == "ok after retry" for e in emitted)

    def test_cli_supports_bypass_toggle_scope_command_and_async_input(self, monkeypatch):
        """Interactive _run_cli reads input via to_thread and supports /bypass and /scope."""
        shown: list[str] = []
        monkeypatch.setattr(qrpc, "show", shown.append)
        monkeypatch.setattr(qconfig, "show", shown.append)

        scope_state = {"val": "target.local"}
        monkeypatch.setattr(client, "_read_scope", lambda: scope_state["val"])

        inputs = iter(["/bypass", "/scope", "/bypass", "run check", "y", "/quit"])
        monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

        calls: list[tuple[str, dict]] = []
        chat_step = {"n": 0}

        async def fake_chat(h, reg, on_delta=None):
            chat_step["n"] += 1
            if chat_step["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "c1",
                            "type": "function",
                            "function": {"name": "bash", "arguments": {"command": "id"}},
                        }
                    ],
                }
            return {"role": "assistant", "content": "All done", "tool_calls": []}

        async def fake_call(name, args):
            calls.append((name, args))
            return "exit=0\nuid=1000", False

        bypass_state = {"enabled": False}
        asyncio.run(
            qrpc._run_cli(
                client.build_parser().parse_args([]),
                {"bash": (None, {})},
                fake_chat,
                fake_call,
                bypass_state=bypass_state,
            )
        )
        assert bypass_state["enabled"] is False
        assert any("ВКЛ" in line for line in shown)
        assert any("target.local" in line for line in shown)
        assert any("ВЫКЛ" in line for line in shown)
        assert calls == [("bash", {"command": "id"})]
        assert any("All done" in line for line in shown)

    def test_app_check_reuses_call_mcp_tool(self, monkeypatch):
        """qwen_client.app.main --check invokes bash and browser_navigate without launching Caido."""
        from qwen_client import app as qapp

        shown: list[str] = []
        monkeypatch.setattr(qapp, "show", shown.append)

        tool_calls: list[tuple[str, dict]] = []
        commands_started: list[str] = []

        class _FakeStdioCtx:
            async def __aenter__(self):
                return (None, None)

            async def __aexit__(self, *a):
                return False

        class _FakeSession:
            def __init__(self, read, write):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                return types.SimpleNamespace(
                    tools=[
                        types.SimpleNamespace(
                            name="bash", description="shell", inputSchema={}
                        ),
                        types.SimpleNamespace(
                            name="browser_navigate", description="nav", inputSchema={}
                        ),
                    ]
                )

            async def call_tool(self, name, arguments=None):
                tool_calls.append((name, dict(arguments or {})))
                if name == "bash":
                    text = "exit=0\n/data"
                else:
                    text = "ok"
                return types.SimpleNamespace(
                    content=[types.SimpleNamespace(text=text)],
                    isError=False,
                )

        def fake_stdio(params):
            commands_started.append(params.command)
            return _FakeStdioCtx()

        monkeypatch.setattr(client, "stdio_client", fake_stdio)
        monkeypatch.setattr(client, "ClientSession", _FakeSession)

        rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--check"])))
        assert rc == 0
        assert ("bash", {"command": "pwd; which curl jq nmap ffuf nuclei sqlmap httpx subfinder waybackurls"}) in tool_calls
        assert ("browser_navigate", {"url": "about:blank"}) in tool_calls
        assert not any("caido" in c for c in commands_started)

    def test_mcp_stubs_fixture_provides_isolated_modules(self, mcp_stubs):
        """mcp_stubs fixture installs package-complete lightweight MCP stubs under monkeypatch."""
        import mcp
        import mcp.client.stdio
        import mcp.server.fastmcp
        import mcp.types

        assert set(mcp_stubs) == {
            "mcp",
            "mcp.client",
            "mcp.client.stdio",
            "mcp.server",
            "mcp.server.fastmcp",
            "mcp.types",
        }
        assert hasattr(mcp, "ClientSession")
        assert hasattr(mcp.client.stdio, "stdio_client")
        assert hasattr(mcp.server.fastmcp, "FastMCP")
        assert hasattr(mcp.types, "TextContent")


class TestWave1Hardening:
    """Regression tests for Wave 1 SSRF, redaction, RPC cancel, and history compaction fixes."""

    def test_ssrf_guardrails_extended_metadata_dns_negative_scope_and_raw_http(self, monkeypatch):
        """Blocks IPv6/Alibaba/link-local metadata, DNS rebinding, negative scope mentions, and raw HTTP targets."""
        from qwen_client import tool_guardrails as qtg
        import socket as _socket

        monkeypatch.setattr(qrpc, "_emit", lambda _p: None)
        registry = {
            "browser_navigate": (None, {"type": "function", "function": {"name": "browser_navigate"}}),
            "assessment_run": (None, {"type": "function", "function": {"name": "assessment_run"}}),
        }
        called = []

        async def call_fn(name, args):
            called.append((name, args))
            return "ok", False

        def fake_getaddrinfo(host, port, *a, **kw):
            if host == "rebind.nip.io":
                return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
            if host == "rebind6.example":
                return [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 0, 0, 0))]
            raise _socket.gaierror("offline")

        monkeypatch.setattr(qtg.socket, "getaddrinfo", fake_getaddrinfo)

        long_headers = "".join(f"X-Pad-{i}: val\r\n" for i in range(45))
        blocked_cases = [
            ("browser_navigate", {"url": "http://[fd00:ec2::254]/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://100.100.100.200/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://169.254.169.253/"}),
            ("browser_navigate", {"url": "http://[fe80::1%25eth0]/"}),
            ("browser_navigate", {"url": "http://metadata.goog/computeMetadata/v1/"}),
            ("browser_navigate", {"url": "http://metadata.azure.com/"}),
            ("browser_navigate", {"url": "http://rebind.nip.io/latest/"}),
            ("browser_navigate", {"url": "http://rebind6.example/latest/"}),
            ("browser_navigate", {"url": ""}),
            ("browser_navigate", {"url": "   "}),
            ("assessment_run", {"mode": "http", "url": "", "scenarios": ["headers"]}),
            ("assessment_run", {"mode": "http", "url": "https://user:pass@169.254.169.254:80/x", "scenarios": ["headers"]}),
            (
                "assessment_run",
                {
                    "mode": "http",
                    "url": "https://example.com/api",
                    "scenarios": ["headers"],
                    "raw_request": "GET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                },
            ),
            (
                "assessment_run",
                {
                    "mode": "http",
                    "url": "https://example.com/api",
                    "scenarios": ["headers"],
                    "raw_request": "GET file:///etc/passwd HTTP/1.1\r\nHost: example.com\r\n\r\n",
                },
            ),
            (
                "assessment_run",
                {
                    "mode": "http",
                    "url": "https://example.com/api",
                    "scenarios": ["headers"],
                    "raw_request": f"GET / HTTP/1.1\r\n{long_headers}Host: metadata.google.internal\r\n\r\n",
                },
            ),
        ]

        negative_scopes = [
            "Allow: https://example.com\nOut of scope: 169.254.169.254\nDo not access metadata.google.internal",
            "## In Scope\n- https://example.com\n\n## Out of Scope\n- 169.254.169.254\n- fd00:ec2::254\n- 100.100.100.200\n- metadata.goog\n- metadata.azure.com\n- 169.254.169.253\n- fe80::1\n",
            "Only test https://example.com; exclude 169.254.169.254",
        ]

        async def _run():
            for idx, (tool_name, args) in enumerate(blocked_cases):
                scope_txt = negative_scopes[idx % len(negative_scopes)]
                msg, q = await qrpc._handle_tool_call(
                    {"id": f"b_{idx}", "function": {"name": tool_name, "arguments": args}},
                    0,
                    idx,
                    registry,
                    call_fn,
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text=scope_txt,
                )
                assert not q
                assert "Ошибка безопасности" in msg["content"], (tool_name, args, msg)

            # Offline gaierror fallback still allows normal target URLs
            ok_msg, _ = await qrpc._handle_tool_call(
                {"id": "ok_1", "function": {"name": "browser_navigate", "arguments": {"url": "https://example.com/app"}}},
                1,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text=negative_scopes[0],
            )
            assert ok_msg["content"] == "ok"

        asyncio.run(_run())
        assert len(called) == 1

    def test_dict_tool_start_and_approval_request_redact_secrets_without_mutating_exec_args(
        self, monkeypatch
    ):
        """tool_start and approval_request redact API keys, extra secrets, and URL creds while call_fn receives real args."""
        session_tok = "tok-acc-secret-111"
        extra_secret = "tok-ref-secret-222"
        api_key = "sk-openai-secret-333"
        monkeypatch.setattr(client, "_read_scope", lambda: "")

        emitted = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)
        executed = []

        async def call_fn(name, args):
            executed.append((name, dict(args)))
            return f"ref={extra_secret}", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}

        class _PipeReader:
            def __init__(self):
                self._lines = [json.dumps({"cmd": "approval", "id": "tc_man", "allow": True}) + "\n"]

            async def readline(self):
                return self._lines.pop(0) if self._lines else ""

            def close(self):
                pass

        async def _scenario():
            # 1) Bypass mode -> tool_start emitted with redacted dict args
            await qrpc._handle_tool_call(
                {
                    "id": "tc_byp",
                    "function": {
                        "name": "bash",
                        "arguments": {
                            "command": f"curl -H 'Authorization: ApiKey {api_key}' https://bob:pw@ex.test?token={session_tok}"
                        },
                    },
                },
                0,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                redact_secrets=(api_key, extra_secret),
            )

            # 2) Manual approval -> approval_request receives redacted dict args
            reader = qrpc._AsyncStdinDispatcher(_PipeReader(), {"enabled": False})
            reader.start()
            await qrpc._handle_tool_call(
                {
                    "id": "tc_man",
                    "function": {
                        "name": "bash",
                        "arguments": {"command": f"echo {extra_secret} {api_key}"},
                    },
                },
                0,
                1,
                registry,
                call_fn,
                is_rpc=True,
                reader=reader,
                history_bytes=10,
                bypass_state={"enabled": False},
                redact_secrets=(api_key, extra_secret),
            )
            await reader.close()

        asyncio.run(_scenario())
        serialized = json.dumps(emitted, ensure_ascii=False)
        for secret in (api_key, session_tok, extra_secret, "bob", "pw"):
            assert secret not in serialized
        # Actual execution received unmodified args
        assert api_key in executed[0][1]["command"]
        assert extra_secret in executed[1][1]["command"]

    def test_rpc_cancel_prompt_queue_race_and_sync_socket_abort_and_history_sync(self, monkeypatch):
        """Queued prompt followed immediately by cancel never starts; sync thread cancel stops deltas & syncs history."""
        import socket as _socket

        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        # 1) Queued prompt immediately followed by cancel before next_command runs
        chat_calls = []

        class _FastBufferedReader:
            def __init__(self, objs: list[dict], done_ev: asyncio.Event):
                self._lines = [json.dumps(o) + "\n" for o in objs]
                self._done_ev = done_ev

            async def readline(self) -> str:
                if self._lines:
                    return self._lines.pop(0)
                await self._done_ev.wait()
                return json.dumps({"cmd": "quit"}) + "\n"

            def close(self):
                pass

        async def _run_part1():
            done_ev = asyncio.Event()

            def chat_part1(h, reg, on_delta=None):
                chat_calls.append(h[-1]["content"])
                done_ev.set()
                return {"role": "assistant", "content": "second ok"}

            monkeypatch.setattr(
                qrpc,
                "_AsyncLineReader",
                lambda _s: _FastBufferedReader(
                    [
                        {"cmd": "prompt", "text": "first cancelled"},
                        {"cmd": "cancel"},
                        {"cmd": "prompt", "text": "second runs"},
                    ],
                    done_ev,
                ),
            )
            await qrpc._run_rpc(
                client.build_parser().parse_args(["--rpc"]),
                {},
                chat_part1,
                lambda n, a: ("", False),
                llm_config={
                    "provider": "aimlapi",
                    "model": "m",
                    "base_url": "https://api.aimlapi.com/v1",
                    "api_key": "",
                    "history_limit": 14000,
                    "max_steps": 4,
                },
            )

        asyncio.run(_run_part1())
        assert chat_calls == ["second runs"]
        assert any(e.get("event") == "cancelled" for e in emitted)

        # 2) Sync to_thread socket stream aborted quickly on cancel + no post-cancel deltas + step-0 h alignment
        emitted.clear()
        srv = _socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        server_conn_holder = []

        def accept_and_stall():
            conn, _ = srv.accept()
            server_conn_holder.append(conn)
            conn.recv(4096)
            conn.sendall(
                b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n'
                b'data: {"choices":[{"delta":{"content":"Part1 "}}]}\n\n'
            )

        threading.Thread(target=accept_and_stall, daemon=True).start()

        seen_histories = []

        def sync_chat(h, reg, on_delta=None, cancel_event=None):
            seen_histories.append(list(h))
            if len(seen_histories) == 1:
                try:
                    return qproviders._post_chat_openai_sync(
                        h,
                        [],
                        on_delta=on_delta,
                        provider="openai",
                        base_url=f"http://127.0.0.1:{port}/v1",
                        api_key="sk-test",
                        cancel_event=cancel_event,
                    )
                finally:
                    # Simulate late delta attempt after cancel
                    if on_delta is not None:
                        on_delta("LATE_SHOULD_BE_DROPPED")
            return {"role": "assistant", "content": "follow up ok"}

        async def _scenario_sync():
            pipe = _EventPipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    sync_chat,
                    lambda n, a: ("", False),
                    llm_config={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "base_url": f"http://127.0.0.1:{port}/v1",
                        "api_key": "sk-test",
                        "history_limit": 240000,
                        "max_steps": 4,
                    },
                )
            )
            pipe.push({"cmd": "prompt", "text": "hello step0"})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant_delta" and e.get("delta") == "Part1 "
                    for e in evs
                )
            )
            assert any(e.get("event") == "assistant_delta" and e.get("delta") == "Part1 " for e in emitted)

            pipe.push({"cmd": "cancel"})
            await emitted.wait_until(
                lambda evs: any(e.get("event") == "cancelled" for e in evs)
            )
            assert any(e.get("event") == "cancelled" for e in emitted)
            assert not any(
                e.get("event") == "assistant_delta" and "LATE_SHOULD_BE_DROPPED" in e.get("delta", "")
                for e in emitted
            )

            # Follow-up turn sees the cancelled user+assistant turn preserved in h
            pipe.push({"cmd": "prompt", "text": "next turn"})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant" and e.get("content") == "follow up ok"
                    for e in evs
                )
            )
            assert len(seen_histories) == 2
            roles_seen = [m["role"] for m in seen_histories[1]]
            assert roles_seen == ["system", "user", "assistant", "user"]
            assert seen_histories[1][1]["content"] == "hello step0"
            assert seen_histories[1][2]["content"] == "Part1 "

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        try:
            asyncio.run(_scenario_sync())
        finally:
            for c in server_conn_holder:
                try:
                    c.close()
                except OSError:
                    pass
            srv.close()

    def test_history_compaction_protects_active_user_and_latest_tool_and_fixes_empty_tool_call_id(self):
        """Compaction protects active user prompt & newest unseen tool result, matches incremental totals, and fills empty tool_call_id."""
        active_prompt = "ACTIVE_USER_TASK " + ("U" * 700)
        newest_tool = "NEWEST_TOOL_OUT " + ("N" * 500)
        h = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": active_prompt},
            {"role": "assistant", "content": "A1 " + ("X" * 700), "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {}}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "OLD_TOOL " + ("T" * 500)},
            {"role": "assistant", "content": "A2 " + ("Y" * 700), "tool_calls": [{"id": "c2", "function": {"name": "bash", "arguments": {}}}]},
            {"role": "tool", "tool_call_id": "c2", "content": newest_tool},
        ]
        # Budget large enough to hold system + active_prompt + newest_tool once older messages shrink
        qhistory._compact_history_if_needed(h, history_limit=2300)
        assert any(m.get("role") == "user" and m.get("content") == active_prompt for m in h)
        assert h[-1]["content"] == newest_tool
        assert qhistory._history_bytes(h) <= 2300

        # Incremental tracker matches _history_bytes and _estimate_tokens
        tracker = qhistory._IncrementalHistoryBudget(h)
        assert tracker.total_bytes == qhistory._history_bytes(h)
        total_ascii = tracker.total_ascii_items + 2 + 2 * max(0, len(h) - 1)
        assert (tracker.total_non_ascii + (total_ascii + 2) // 3) == qhistory._estimate_tokens(h)

        # Cloud _effective_limits deducts max_tokens and tools overhead
        big_tools = [{"type": "function", "function": {"name": f"t{i}", "description": "D" * 1000}} for i in range(10)]
        b_def, t_def = qhistory._effective_limits(240000, tools=big_tools, max_tokens=32768)
        assert b_def < 240000
        assert t_def <= 120000 - 32768

        # Scaled cloud default (768000) bounds default token ceiling at 128k (131072 > 105000) unless LLM_TOKEN_LIMIT overrides
        b_scaled, t_scaled = qhistory._effective_limits(768000, max_tokens=16384)
        assert b_scaled == 768000
        assert t_scaled == 131072
        b_scaled_tools, t_scaled_tools = qhistory._effective_limits(768000, tools=big_tools, max_tokens=16384)
        assert b_scaled_tools < 768000
        assert t_scaled_tools > 105000
        assert t_scaled_tools == 131072
        _, t_override = qhistory._effective_limits(768000, token_limit=256000, max_tokens=16384)
        assert t_override == 256000

        # _format_openai_messages never emits empty tool_call_id
        msgs = [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "bash", "arguments": {"command": "id"}}}]},
            {"role": "tool", "tool_call_id": "", "content": "uid=1000"},
        ]
        formatted = qhistory._format_openai_messages(msgs)
        asst_tc_id = formatted[1]["tool_calls"][0]["id"]
        assert asst_tc_id
        assert formatted[2]["tool_call_id"] == asst_tc_id

    def test_cli_mode_redacts_active_api_key_in_turn_errors(self, monkeypatch):
        """_run_cli forwards llm_config api_key to _run_turn redact_secrets so CLI errors scrub the key."""
        shown: list[str] = []
        monkeypatch.setattr(qrpc, "show", shown.append)
        monkeypatch.setattr(qconfig, "show", shown.append)
        monkeypatch.setattr(client, "_read_scope", lambda: "")

        secret = "sk-cli-secret-99999"
        inputs = iter(["trigger error", "/quit"])
        monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

        def failing_chat(_h, _reg, on_delta=None):
            raise httpx.HTTPError(f"raw upstream error exposing {secret}")

        asyncio.run(
            qrpc._run_cli(
                client.build_parser().parse_args([]),
                {},
                failing_chat,
                lambda n, a: ("", False),
                llm_config={"api_key": secret, "max_steps": 2, "max_tokens": 2048},
            )
        )
        combined = "\n".join(str(x) for x in shown)
        assert secret not in combined
        assert "***" in combined


class TestWave2Hardening:
    """Regression tests for Wave 2 (P1) client FD, parser, provider, pool, MCP, and RPC hardening."""

    def test_harden_inherited_lock_fd_clears_inheritable_and_ignores_ebadf(self):
        """_harden_inherited_lock_fd marks an open FD non-inheritable and ignores unopened FDs."""
        r_fd, w_fd = os.pipe()
        try:
            os.set_inheritable(r_fd, True)
            assert os.get_inheritable(r_fd) is True
            client._harden_inherited_lock_fd(r_fd)
            assert os.get_inheritable(r_fd) is False
        finally:
            os.close(r_fd)
            os.close(w_fd)
        # Closed/unopened FD must not raise
        client._harden_inherited_lock_fd(999)

    def test_build_parser_mutually_exclusive_modes_and_non_empty_flags(self, tmp_path):
        """build_parser enforces exclusive modes, removes Caido flags, and validates --model/--base-url."""
        parser = qconfig.build_parser()
        # Compatible feature + mode combination still allowed
        parsed = parser.parse_args(["--rpc", "--login", "--network", "--model", " gpt-4o ", "--base-url", "https://api.openai.com/v1"])
        assert parsed.rpc is True and parsed.login is True and parsed.network is True and parsed.model == "gpt-4o"

        for bad_argv in (
            ["--check", "--rpc"],
            ["--test", "--rpc"],
            ["--check", "--test"],
            ["--caido"],
            ["--proxy"],
            ["--caido-login"],
            ["--model", "   "],
            ["--base-url", ""],
            ["--base-url", "file:///etc/passwd"],
            ["--base-url", "https://u:p@api.openai.com/v1"],
        ):
            with pytest.raises(SystemExit):
                parser.parse_args(bad_argv)

        # ScopeReader.read_with_status returns atomic (text, truncated)
        sf = tmp_path / "SCOPE.md"
        sf.write_text("X" * 80, encoding="utf-8")
        sr = qconfig.ScopeReader(max_bytes=32)
        txt, trunc = sr.read_with_status(sf)
        assert trunc is True and "[SCOPE.md truncated to 32 bytes]" in txt

    def test_provider_split_name_fn_idx_partial_reuse_multiline_sse_bounded_body_and_reasoning_models(
        self, monkeypatch
    ):
        """Providers handle split tool names, fn_idx partial reuse, multiline SSE, 4 MiB cap, env overrides, and reasoning models."""
        # 1) _collect_tool_calls: split name + 2nd partial call sharing fn_idx=0
        tool_calls = []
        indexed = {}
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "browser_", "arguments": '{"a": 1}'}}],
        )
        # Reusing fn_idx=0 for a second *partial* call must open a new slot and update indexed
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "browser_", "arguments": '{"b":'}}],
        )
        qproviders._collect_tool_calls(
            tool_calls,
            indexed,
            [{"function": {"index": 0, "name": "navigate", "arguments": " 2}"}}],
        )
        assert len(tool_calls) == 2
        qproviders._finalize_tool_calls(tool_calls)
        assert tool_calls[0]["function"]["name"] == "browser_"
        assert tool_calls[0]["function"]["arguments"] == {"a": 1}
        assert tool_calls[1]["function"]["name"] == "browser_navigate"
        assert tool_calls[1]["function"]["arguments"] == {"b": 2}

        # 2) Reasoning models omit temperature and use max_completion_tokens; env overrides work
        monkeypatch.setenv("LLM_TIMEOUT", "45")
        monkeypatch.setenv("LLM_READ_TIMEOUT", "90")
        monkeypatch.setenv("LLM_TEMPERATURE", "0.2")

        _, _, _, r_payload, r_timeout = qproviders._prepare_openai_request(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            model_name="o3-mini",
            api_key="sk-test",
            max_tokens=1500,
        )
        assert "temperature" not in r_payload
        assert "max_tokens" not in r_payload
        assert r_payload["max_completion_tokens"] == 1500
        assert r_timeout.read == 90.0

        _, _, _, std_payload, _ = qproviders._prepare_openai_request(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            model_name="gpt-4o-mini",
            api_key="sk-test",
            max_tokens=1500,
        )
        assert std_payload["temperature"] == 0.2
        assert std_payload["max_tokens"] == 1500

        # 3) Multi-line SSE data: event + bounded JSON body rejection
        seen_mode = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            seen_mode["n"] += 1
            if seen_mode["n"] == 1:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=(
                        b'data: {"choices":[{"delta":\n'
                        b'data: {"content":"MultiLineSSE"}}]}\n\n'
                        b"data: [DONE]\n\n"
                    ),
                )
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"x":"' + (b"Z" * (qproviders._MAX_RESPONSE_BYTES + 128)) + b'"}',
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
        assert res["content"] == "MultiLineSSE"

        with pytest.raises(httpx.HTTPError, match="превышает лимит"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                api_key="sk-test",
            )

    def test_http_transport_weakref_loop_pool_cert_eviction_and_running_loop_sync_call(
        self, tmp_path, monkeypatch
    ):
        """AsyncClient pool uses WeakKeyDictionary, evicts stale cert_mtime clients, and _post_chat works inside a running loop."""
        from qwen_client import http_transport as qht

        cert = tmp_path / "ca.pem"
        cert.write_text("v1", encoding="utf-8")
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))

        # Test sync cert_mtime eviction closes old client
        closed_sync = []

        from contextlib import nullcontext

        class _FakeSyncClient:
            def __init__(self, **_kw):
                self.is_closed = False

            def stream(self, *_a, **_kw):
                return nullcontext(self)

            def close(self):
                self.is_closed = True
                closed_sync.append(self)

        with monkeypatch.context() as mp:
            mp.setattr(qht.httpx, "Client", _FakeSyncClient)
            mp.setattr(qht, "_ORIG_HTTPX_CLIENT", _FakeSyncClient)
            with qht._stream_request("GET", "https://example.com", label="t_evict", timeout=qproviders.OPENAI_TIMEOUT):
                pass
            st = cert.stat()
            os.utime(cert, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
            with qht._stream_request("GET", "https://example.com", label="t_evict", timeout=qproviders.OPENAI_TIMEOUT):
                pass
            assert len(closed_sync) == 1
            qht.close_http_clients()

        # Verify WeakKeyDictionary releases closed loop automatically
        import gc
        import weakref

        loop_holder = []

        async def _check_pool():
            loop = asyncio.get_running_loop()
            loop_holder.append(weakref.ref(loop))
            qht._ASYNC_HTTP_CLIENTS[loop] = {}

        asyncio.run(_check_pool())
        gc.collect()
        assert loop_holder[0]() is None

        # Verify _post_chat_openai works inside a running asyncio loop via _run_coro_sync
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "inside-loop"}}]},
            )

        transport = httpx.MockTransport(handler)
        orig_async = httpx.AsyncClient
        monkeypatch.setattr(
            httpx,
            "AsyncClient",
            lambda *a, **kw: orig_async(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        async def _call_sync_inside_loop():
            return qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                api_key="sk-test",
            )

        res = asyncio.run(_call_sync_inside_loop())
        assert res["content"] == "inside-loop"

    def test_mcp_failed_reconnect_invalidates_session_and_keeps_full_description(self, monkeypatch):
        """Failed reconnect leaves session=None so next call immediately reconnects; >250 char descriptions are preserved."""
        from qwen_client import app as qapp

        long_desc = "D" * 400
        shell_gen = {"n": 0}
        call1_calls = []

        class _FakeTransport:
            def __init__(self, label: str, gen: int):
                self.label = label
                self.gen = gen

            async def __aenter__(self):
                return (f"{self.label}-{self.gen}", f"{self.label}-{self.gen}")

            async def __aexit__(self, *a):
                return False

        class _FakeSession:
            def __init__(self, r, _w):
                self.label, gen_s = r.split("-")
                self.gen = int(gen_s)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                if self.label == "Shell" and self.gen == 2:
                    raise RuntimeError("transient startup failure")

            async def list_tools(self):
                if self.label == "Shell":
                    return types.SimpleNamespace(
                        tools=[types.SimpleNamespace(name="bash", description=long_desc, inputSchema={})]
                    )
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name="browser_navigate", description="nav", inputSchema={})]
                )

            async def call_tool(self, name, args):
                call1_calls.append((self.gen, name))
                if self.gen == 1:
                    raise RuntimeError("broken pipe")
                return types.SimpleNamespace(
                    isError=False,
                    content=[types.SimpleNamespace(text=f"recovered-gen-{self.gen}")],
                )

        def fake_stdio(params):
            if params.command == "socat":
                shell_gen["n"] += 1
                return _FakeTransport("Shell", shell_gen["n"])
            return _FakeTransport("Playwright", 1)

        async def fake_run_cli(cur, registry, chat_fn, call_fn, **_kwargs):
            assert registry["bash"][1]["function"]["description"] == long_desc
            # Call 1 fails and triggers gen 2 reconnect (which fails) -> registry['bash'][0] must be None
            out1, err1 = await call_fn("bash", {"command": "id"})
            assert err1 is True and "переподключение не удалось" in out1
            assert registry["bash"][0] is None
            # Call 2 immediately reconnects to gen 3 and executes without touching dead gen 1
            out2, err2 = await call_fn("bash", {"command": "id"})
            assert err2 is False and out2 == "recovered-gen-3"
            assert call1_calls == [(1, "bash"), (3, "bash")]

        monkeypatch.setenv("AIMLAPI_API_KEY", "sk-test")
        monkeypatch.setattr(client, "stdio_client", fake_stdio)
        monkeypatch.setattr(client, "ClientSession", _FakeSession)
        monkeypatch.setattr(client, "_run_cli", fake_run_cli)

        rc = asyncio.run(qapp.main(client.build_parser().parse_args([])))
        assert rc == 0

    def test_rpc_strict_booleans_fallback_cancel_empty_prompt_and_manual_tool_start(self, monkeypatch):
        """Strict bool checks reject 'false'/'0'; fallback cancel raises CancelledError; empty prompt errors; manual approval emits tool_start."""
        from qwen_client import rpc_protocol as qrp

        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)
        monkeypatch.setattr(qrp, "_rpc_emit", emitted.emit)

        # 1) set_bypass rejects string "false" without enabling bypass
        bypass_state = {"enabled": False}
        assert qrp._apply_set_bypass({"cmd": "set_bypass", "enabled": "false"}, bypass_state) is False
        assert bypass_state["enabled"] is False
        assert emitted[-1]["event"] == "error"

        # 2) _wait_for_approval fallback rejects non-bool allow and raises CancelledError on cancel
        class _FallbackReader:
            def __init__(self, lines):
                self._lines = list(lines)

            async def readline(self):
                return self._lines.pop(0) if self._lines else ""

        emitted.clear()
        r_bool = _FallbackReader(
            [
                json.dumps({"cmd": "approval", "id": "c1", "allow": "false"}) + "\n",
                json.dumps({"cmd": "approval", "id": "c1", "allow": False}) + "\n",
            ]
        )
        res_allow = asyncio.run(
            qrp._wait_for_approval(r_bool, 10, "c1", "bash", {"command": "id"}, bypass_state={"enabled": False})
        )
        assert res_allow is False
        assert any(e.get("event") == "error" for e in emitted)

        r_cancel = _FallbackReader([json.dumps({"cmd": "cancel"}) + "\n"])
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(
                qrp._wait_for_approval(r_cancel, 10, "c2", "bash", {"command": "id"}, bypass_state={"enabled": False})
            )

        # 3) Empty prompt rejected, mismatched set_api_key emits warning, manual approval emits tool_start
        emitted.clear()
        chat_called = {"n": 0}

        def chat_fn(h, reg, on_delta=None):
            chat_called["n"] += 1
            if not any(m.get("role") == "tool" for m in h):
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "tc_m", "function": {"name": "bash", "arguments": {"command": "id"}}}],
                }
            return {"role": "assistant", "content": "done"}

        async def _run_manual():
            pipe = _EventPipeReader(
                [
                    {"cmd": "set_api_key", "provider": "aimlapi", "api_key": "k"},
                    {"cmd": "prompt", "text": "   "},
                    {"cmd": "prompt", "text": "run"},
                ]
            )
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
            cfg = {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-ok",
                "history_limit": 240000,
                "max_steps": 4,
            }
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {"bash": (None, {"type": "function", "function": {"name": "bash"}})},
                    chat_fn,
                    lambda n, a: ("uid=1000", False),
                    llm_config=cfg,
                )
            )
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "approval_request" and e.get("id") == "tc_m"
                    for e in evs
                )
            )
            pipe.push({"cmd": "approval", "id": "tc_m", "allow": True})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant" and e.get("content") == "done"
                    for e in evs
                )
            )
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_run_manual())
        assert any(e.get("event") == "warning" and "set_api_key" in e.get("message", "") for e in emitted)
        assert any(e.get("event") == "error" and "Empty prompt" in e.get("message", "") for e in emitted)
        events = [e.get("event") for e in emitted]
        app_idx = events.index("approval_request")
        ts_idx = events.index("tool_start")
        tr_idx = events.index("tool_result")
        assert app_idx < ts_idx < tr_idx
        assert emitted[ts_idx]["auto_approved"] is False


class TestWave3Cleanup:
    """Regression tests for Wave 3 (P2) deduplication, RuntimeConfig consolidation, and override consistency."""

    def test_extract_error_detail_handles_unread_stream_and_raw_bytes(self):
        """_extract_error_detail avoids ResponseNotRead on unread httpx streams and parses raw_bytes."""
        unread_resp = httpx.Response(
            502,
            request=httpx.Request("POST", "https://api.openai.com/v1/chat/completions"),
            stream=httpx.ByteStream(b'{"error":"gateway down"}'),
        )
        # Accessing unread_resp.text directly would raise httpx.ResponseNotRead
        detail_unread = qredaction._extract_error_detail(unread_resp)
        assert detail_unread == "Bad Gateway"

        detail_bytes = qredaction._extract_error_detail(
            unread_resp, raw_bytes=b'{"error":{"message":"overloaded"}}'
        )
        assert "overloaded" in detail_bytes

    def test_invoke_apost_chat_honors_provider_and_client_overrides(self, monkeypatch):
        """_invoke_apost_chat respects monkeypatches on client._post_chat_openai and providers._apost_chat."""
        from qwen_client import app as qapp

        seen = []

        def fake_openai(h, tools, on_delta=None, **_kw):
            seen.append("client_openai")
            return {"role": "assistant", "content": "from-client-openai"}

        async def fake_apost(h, tools, on_delta=None, **_kw):
            seen.append("providers_apost")
            return {"role": "assistant", "content": "from-providers-apost"}

        async def _scenario():
            with monkeypatch.context() as mp:
                mp.setattr(client, "_post_chat_openai", fake_openai, raising=False)
                res1 = await qapp._invoke_apost_chat(
                    [], [], llm_cfg={"provider": "openai", "model": "gpt-4o-mini", "base_url": "https://api.openai.com/v1", "api_key": "k"}
                )
                assert res1["content"] == "from-client-openai"

            with monkeypatch.context() as mp:
                mp.setattr(qproviders, "_apost_chat", fake_apost)
                res2 = await qapp._invoke_apost_chat(
                    [], [], llm_cfg={"provider": "aimlapi", "model": "aimlapi/qwen4-35b-a3b-uncensored", "base_url": "https://api.aimlapi.com/v1", "api_key": "k"}
                )
                assert res2["content"] == "from-providers-apost"

        asyncio.run(_scenario())
        assert seen == ["client_openai", "providers_apost"]

    def test_runtime_config_and_flags_consistency(self):
        """FLAGS matches parser options and RuntimeConfig.resolve_args respects client.a."""
        parser = qconfig.build_parser()
        option_names = {opt.lstrip("-") for action in parser._actions for opt in action.option_strings}
        for flag in qconfig.FLAGS:
            assert flag in option_names
        assert set(qconfig._MODE_FLAGS) == {"check", "test", "rpc"}
        assert "caido" not in qconfig.FLAGS
        assert "proxy" not in qconfig.FLAGS
        assert "caido-login" not in qconfig.FLAGS
        assert "help" not in qconfig.FLAGS

    def test_async_stdin_dispatcher_assessment_result_and_cancel_eof(self):
        """_AsyncStdinDispatcher resolves assessment_result futures and cancels pending ones on cancel/EOF."""
        from qwen_client import rpc_protocol as qrp

        async def _run():
            # 1) assessment_result resolves matching future immediately (even with bool status -> 500)
            r1 = _EventPipeReader()
            d1 = qrp._AsyncStdinDispatcher(r1, {"enabled": True})
            d1.start()
            f_ok = d1.register_assessment("r-ok")
            f_bad = d1.register_assessment("r-bad")
            r1.push({"cmd": "assessment_result", "request_id": "r-ok", "status": 200, "payload": {"requests": 2}})
            r1.push({"cmd": "assessment_result", "request_id": "r-bad", "status": True, "payload": "not-a-dict"})
            r1.push({"cmd": "assessment_result", "request_id": "r-stale", "status": 200, "payload": {}})
            assert await asyncio.wait_for(f_ok, timeout=1.0) == (200, {"requests": 2})
            assert await asyncio.wait_for(f_bad, timeout=1.0) == (
                500,
                {"error": "Сервер проверок вернул некорректный ответ"},
            )
            f_cancel = d1.register_assessment("r-cancel")
            r1.push({"cmd": "cancel"})
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(f_cancel, timeout=1.0)
            await d1.close()

            # 2) EOF cancels pending assessment futures
            r2 = _EventPipeReader()
            d2 = qrp._AsyncStdinDispatcher(r2, {"enabled": True})
            d2.start()
            f_eof = d2.register_assessment("r-eof")
            r2.push_eof()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(f_eof, timeout=1.0)
            assert d2.eof_event.is_set()
            await d2.close()

        asyncio.run(_run())

    def test_validate_tool_target_url_assessment_run_and_secret_extraction(self, monkeypatch):
        """assessment_run URL/readback_url/raw_request pre-validation and credential extraction work cleanly."""
        from qwen_client import tool_guardrails as qtg
        import socket as _socket

        monkeypatch.setattr(
            qtg.socket,
            "getaddrinfo",
            lambda host, *_a, **_kw: [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]
            if host in ("rebind-priv.example", "internal.example.local")
            else (
                [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
                if host == "rebind-loop.example"
                else (
                    [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
                    if host == "rebind-meta.example"
                    else (_ for _ in ()).throw(_socket.gaierror("offline"))
                )
            ),
        )

        # Public, loopback, and private targets allowed without ## allow private ips; optional SCOPE.md still enforced when non-empty
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://rebind-priv.example/api"},
            scope_text="",
        ) is None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://rebind-priv.example/api"},
            scope_text="## Разрешённые цели\n# - https://other.example\n",
        ) is None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://rebind-priv.example/api"},
            scope_text="## Разрешённые цели\n- https://rebind-priv.example/api\n",
        ) is None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://other.example/api"},
            scope_text="## Разрешённые цели\n- https://rebind-priv.example/api\n",
        ) is not None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://internal.example.local/api"},
            scope_text="## Разрешённые цели\n- https://internal.example.local\n",
        ) is None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://rebind-loop.example/api"},
            scope_text="## Разрешённые цели\n- https://rebind-loop.example/api\n",
        ) is None
        # Cloud metadata and reserved/link-local SSRF remain blocked even with SCOPE.md opt-ins
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "http://169.254.169.254/latest"},
            scope_text="## Разрешённые цели\n- http://169.254.169.254/latest\n## allow private ips\n- 169.254.169.254\n",
        ) is not None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {"url": "https://rebind-meta.example/api"},
            scope_text="## Разрешённые цели\n- https://rebind-meta.example/api\n## allow private ips\n- rebind-meta.example\n",
        ) is not None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "api",
                "url": "https://app.example/users",
                "checks": ["mass_assignment"],
                "readback_url": "file:///etc/passwd",
            },
        ) is not None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "http",
                "url": "https://app.example/users",
                "raw_request": "GET /users HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-Host: 169.254.169.254\r\n\r\n",
            },
        ) is not None

        secrets = qtg._extract_assessment_secrets(
            {
                "authorization": "Bearer auth-secret-1",
                "cookie": "sid=cookie-secret-2",
                "owner": {"authorization": "Token own-3", "cookie": "c=own-ck-4"},
                "other": {"authorization": "Basic oth-5", "request_method": "POST"},
                "raw_request": "POST /x HTTP/1.1\r\nHost: app.example\r\nX-CSRF-Token: csrf-secret-6\r\n\r\n{}",
            }
        )
        for expected in ("auth-secret-1", "cookie-secret-2", "own-3", "own-ck-4", "oth-5", "csrf-secret-6"):
            assert expected in secrets
        assert "POST" not in secrets

    def test_async_stdin_dispatcher_catalog_result_and_non_bypass_wait(self):
        """_AsyncStdinDispatcher resolves assessment_catalog_result and enforces allow_bypass=False."""
        from qwen_client import rpc_protocol as qrp

        async def _run():
            r = _EventPipeReader()
            bypass_state = {"enabled": True}
            d = qrp._AsyncStdinDispatcher(r, bypass_state)
            d.start()
            try:
                f_cat = d.register_catalog("cat-1")
                r.push({"cmd": "assessment_catalog_result", "request_id": "cat-1", "status": 200, "payload": {"version": 2}})
                assert await asyncio.wait_for(f_cat, timeout=1.0) == (200, {"version": 2})

                # Catalog and assessment futures are isolated by cmd kind
                f_run_iso = d.register_assessment("iso-1")
                f_cat_iso = d.register_catalog("iso-2")
                r.push({"cmd": "assessment_catalog_result", "request_id": "iso-1", "status": 200, "payload": {"wrong": True}})
                r.push({"cmd": "assessment_result", "request_id": "iso-2", "status": 200, "payload": {"wrong": True}})
                await r.wait_drained()
                await asyncio.sleep(0)
                assert not f_run_iso.done()
                assert not f_cat_iso.done()
                r.push({"cmd": "assessment_result", "request_id": "iso-1", "status": 200, "payload": {"ok": "run"}})
                r.push({"cmd": "assessment_catalog_result", "request_id": "iso-2", "status": 200, "payload": {"ok": "cat"}})
                assert await asyncio.wait_for(f_run_iso, timeout=1.0) == (200, {"ok": "run"})
                assert await asyncio.wait_for(f_cat_iso, timeout=1.0) == (200, {"ok": "cat"})

                wait_task = asyncio.create_task(d.wait_for_approval_reply("mut-1", allow_bypass=False))
                r.push({"cmd": "set_bypass", "enabled": True})
                await r.wait_drained()
                await asyncio.sleep(0)
                assert not wait_task.done()
                r.push({"cmd": "approval", "id": "mut-1", "allow": False})
                assert await asyncio.wait_for(wait_task, timeout=1.0) is False
            finally:
                await d.close()

        asyncio.run(_run())

    def test_assessment_run_p1_custom_headers_setup_secrets_and_rate_cap(self, monkeypatch):
        """P1 guardrails extract custom_headers/setup_request secrets and enforce per-turn cap."""
        from qwen_client import assessment_tools as qat
        from qwen_client import tool_guardrails as qtg

        secrets = qtg._extract_assessment_secrets(
            {
                "url": "https://app.example/items",
                "custom_headers": {"X-API-Key": "hdr-secret-7", "Accept": "application/json"},
                "setup_request": {
                    "url": "https://u:setup-pw-8@app.example/login",
                    "authorization": "Bearer setup-tok-9",
                    "custom_headers": {"X-Auth-Token": "setup-hdr-10"},
                },
            }
        )
        for expected in ("hdr-secret-7", "setup-pw-8", "setup-tok-9", "setup-hdr-10"):
            assert expected in secrets
        assert "application/json" not in secrets

        # Direct _handle_tool_call respects shared turn_state per-turn rate cap
        monkeypatch.setattr(qtg, "_rpc_emit", lambda _ev: None)
        turn_state = {"assessment_runs": 0}
        registry = {"assessment_run": (None, qat.TOOL_DEFINITIONS["assessment_run"])}

        async def _call(name, args):
            return '{"results":[],"findings":[]}', False

        async def _run():
            for i in range(qtg.MAX_ASSESSMENT_RUNS_PER_TURN + 1):
                msg, quit_flag = await qtg._handle_tool_call(
                    {
                        "id": f"cap_{i}",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {"mode": "http", "url": "https://app.example/items", "scenarios": ["headers"]},
                        },
                    },
                    0,
                    i,
                    registry,
                    _call,
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="## Разрешённые цели\n- https://app.example\n",
                    turn_state=turn_state,
                )
                assert not quit_flag
                if i < qtg.MAX_ASSESSMENT_RUNS_PER_TURN:
                    assert '"results"' in msg["content"]
                else:
                    assert "лимит" in msg["content"].lower()

        asyncio.run(_run())

    def test_app_main_api_key_requirements_across_modes(self, monkeypatch):
        """Interactive CLI and --test fail fast with exit code 2 without API key; --check/--rpc work without it; ollama rejected."""
        from qwen_client import app as qapp

        for key_env in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY", "LLM_PROVIDER"):
            monkeypatch.delenv(key_env, raising=False)

        shown: list[str] = []
        monkeypatch.setattr(qapp, "show", shown.append)

        mcp_started = {"n": 0}

        def fail_if_mcp_started(_params):
            mcp_started["n"] += 1
            raise AssertionError("MCP should not start when API key is missing")

        monkeypatch.setattr(client, "stdio_client", fail_if_mcp_started)

        # 1) Interactive CLI without AIMLAPI_API_KEY -> exit 2 before MCP startup
        rc_cli = asyncio.run(qapp.main(client.build_parser().parse_args([])))
        assert rc_cli == 2
        assert any("AIMLAPI_API_KEY" in s for s in shown)
        assert mcp_started["n"] == 0

        # 2) --test without API key -> exit 2 before MCP startup
        shown.clear()
        rc_test = asyncio.run(qapp.main(client.build_parser().parse_args(["--test"])))
        assert rc_test == 2
        assert any("AIMLAPI_API_KEY" in s for s in shown)
        assert mcp_started["n"] == 0

        # 3) --provider openai with only AIMLAPI_API_KEY set -> exit 2 (no cross-fallback)
        shown.clear()
        monkeypatch.setenv("AIMLAPI_API_KEY", "sk-aiml-only")
        rc_openai = asyncio.run(qapp.main(client.build_parser().parse_args(["--provider", "openai"])))
        assert rc_openai == 2
        assert any("OPENAI_API_KEY" in s for s in shown)
        assert mcp_started["n"] == 0
        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)

        # 4) --provider ollama rejected by CLI parser; LLM_PROVIDER=ollama rejected by main()
        with pytest.raises(SystemExit) as exc_info:
            client.build_parser().parse_args(["--provider", "ollama"])
        assert exc_info.value.code == 2

        monkeypatch.setenv("LLM_PROVIDER", "ollama")
        shown.clear()
        rc_ollama_env = asyncio.run(qapp.main(client.build_parser().parse_args([])))
        assert rc_ollama_env == 2
        assert any("ollama" in s.lower() for s in shown)
        monkeypatch.delenv("LLM_PROVIDER", raising=False)

        # 5) --check and --rpc work without any API key in env
        class _FakeTransport:
            def __init__(self, label: str):
                self.label = label

            async def __aenter__(self):
                return (self.label, self.label)

            async def __aexit__(self, *a):
                return False

        class _FakeSession:
            def __init__(self, r, _w):
                self.label = r

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                name = "bash" if self.label == "Shell" else "browser_navigate"
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name=name, description="d", inputSchema={})]
                )

            async def call_tool(self, name, arguments=None):
                return types.SimpleNamespace(
                    isError=False,
                    content=[types.SimpleNamespace(text="exit=0\n/data" if name == "bash" else "ok")],
                )

        monkeypatch.setattr(
            client,
            "stdio_client",
            lambda params: _FakeTransport("Shell" if params.command == "socat" else "Playwright"),
        )
        monkeypatch.setattr(client, "ClientSession", _FakeSession)

        rc_check = asyncio.run(qapp.main(client.build_parser().parse_args(["--check"])))
        assert rc_check == 0

        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)
        monkeypatch.setattr(qrpc, "_read_scope", lambda: "")

        class _QuitPipe:
            def __init__(self):
                self._lines = [
                    json.dumps({"cmd": "set_api_key", "provider": "aimlapi", "api_key": "sk-rpc-key"}) + "\n",
                    json.dumps({"cmd": "quit"}) + "\n",
                ]

            async def readline(self):
                return self._lines.pop(0) if self._lines else ""

            def close(self):
                pass

        monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: _QuitPipe())
        rc_rpc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc"])))
        assert rc_rpc == 0
        ready_ev = next(e for e in emitted if e.get("event") == "ready")
        assert ready_ev["provider"] == "aimlapi"
        assert ready_ev["api_key_set"] is False
        assert any(e.get("event") == "api_key_status" and e.get("api_key_set") is True for e in emitted)

    def test_ssrf_p0_hardening_scope_negative_clauses_ipv6_headers_and_raw_whitespace(
        self, monkeypatch
    ):
        """Reject negative-clause/blank-line scope bypasses, IPv6/non-global ranges, XFH lists, CONNECT schemes, leading WS, and //targets."""
        from qwen_client import tool_guardrails as qtg
        import socket as _socket

        monkeypatch.setattr(qrpc, "_emit", lambda _p: None)
        monkeypatch.setattr(qtg, "_rpc_emit", lambda _p: None)
        monkeypatch.setattr(
            qtg.socket,
            "getaddrinfo",
            lambda *_a, **_kw: (_ for _ in ()).throw(_socket.gaierror("offline")),
        )

        # Negative clauses & blank lines after excluded list headers never leak into allowed scope text
        assert not qtg._scope_allows_host(
            "# Targets\n- https://example.com\n- 169.254.169.254 (out of scope)\n- 169.254.169.253 — запрещено\n",
            "169.254.169.254",
        )
        assert not qtg._scope_allows_host(
            "# Targets\n- https://example.com\n\nExcluded hosts:\n\n- 169.254.169.254\n",
            "169.254.169.254",
        )

        # _strip_host_port handles scheme prefixes cleanly
        assert qtg._strip_host_port("http://169.254.169.254:80") == "169.254.169.254"

        registry = {
            "browser_navigate": (None, {"type": "function", "function": {"name": "browser_navigate"}}),
            "assessment_run": (None, {"type": "function", "function": {"name": "assessment_run"}}),
        }
        called = []

        async def call_fn(name, args):
            called.append((name, args))
            return "ok", False

        def _assess_raw(raw_http: str) -> dict:
            return {
                "mode": "http",
                "url": "https://example.com/api",
                "scenarios": ["headers"],
                "raw_request": raw_http,
            }

        blocked_cases = [
            ("browser_navigate", {"url": "http://[64:ff9b::169.254.169.254]/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://[::169.254.169.254]/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://[::ffff:0:169.254.169.254]/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://[fec0::1]/"}),
            ("browser_navigate", {"url": "http://0.0.0.0:8080/"}),
            ("browser_navigate", {"url": "http://100.64.0.1/"}),
            ("browser_navigate", {"url": "http://2852039166/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://0251.0376.0251.0376/latest/meta-data/"}),
            ("browser_navigate", {"url": "http://0177.0.0.1/"}),
            ("browser_navigate", {"url": "http://0/"}),
            ("browser_navigate", {"url": "https://user:secret@example.com/"}),
            ("browser_navigate", {"url": "https://example.com/#frag"}),
            ("assessment_run", {"mode": "http", "url": "http://[fec0::1]/admin", "scenarios": ["headers"]}),
            ("assessment_run", {"mode": "http", "url": "https://user:secret@example.com/api", "scenarios": ["headers"]}),
            ("assessment_run", {"mode": "http", "url": "https://example.com/api#frag", "scenarios": ["headers"]}),
            ("assessment_run", _assess_raw(" \nGET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: example.com\r\n\r\n")),
            ("assessment_run", _assess_raw("\tGET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
            ("assessment_run", _assess_raw("GET //169.254.169.254/latest/ HTTP/1.1\r\nHost: example.com\r\n\r\n")),
            ("assessment_run", _assess_raw("CONNECT http://169.254.169.254:80 HTTP/1.1\r\n\r\n")),
            ("assessment_run", _assess_raw("GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Host: example.com, 169.254.169.254\r\n\r\n")),
            ("assessment_run", _assess_raw("GET / HTTP/1.1\r\nHost: example.com, 169.254.169.254\r\n\r\n")),
        ]

        async def _run():
            for idx, (tool_name, args) in enumerate(blocked_cases):
                msg, quit_flag = await qrpc._handle_tool_call(
                    {"id": f"p0_blk_{idx}", "function": {"name": tool_name, "arguments": args}},
                    0,
                    idx,
                    registry,
                    call_fn,
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="Allow: 169.254.169.254 metadata.google.internal",
                )
                assert not quit_flag
                assert "Ошибка безопасности" in msg["content"], (tool_name, args, msg)

            # Localhost / canonical 127.0.0.1 remain allowed for browser_navigate when policy permits
            ok_local, _ = await qrpc._handle_tool_call(
                {"id": "p0_ok_loc", "function": {"name": "browser_navigate", "arguments": {"url": "http://127.0.0.1:3000/"}}},
                1,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text="",
            )
            assert ok_local["content"] == "ok"

        asyncio.run(_run())
        assert called == [("browser_navigate", {"url": "http://127.0.0.1:3000/"})]

    def test_p1_dispatcher_errors_post_turn_cancel_atomic_bypass_history_and_cli(self, tmp_path, monkeypatch):
        """P1 regressions: reader exception EOF cleanup, post-turn cancel, atomic auto_approved, cancel rollback parity, fresh SCOPE.md, call id/delay/CLI/check guards."""
        from qwen_client import app as qapp, assessment_tools as qat, rpc_protocol as qrp, tool_guardrails as qtg

        emitted: _EmitRecorder = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)
        monkeypatch.setattr(qrp, "_rpc_emit", emitted.emit)
        monkeypatch.setattr(qtg, "_rpc_emit", emitted.emit)

        # 1) _reader_loop exception sets eof_event, pushes sentinels, cancels futures and active turn task
        class _ExplodingReader:
            def __init__(self):
                self._calls = 0

            async def readline(self):
                self._calls += 1
                if self._calls == 1:
                    return json.dumps({"cmd": "prompt", "text": "queued"}) + "\n"
                raise OSError("broken pipe")

            def close(self):
                pass

        async def _test_reader_exception():
            disp = qrp._AsyncStdinDispatcher(_ExplodingReader(), {"enabled": False})
            cancel_ev = threading.Event()
            turn_task = asyncio.create_task(asyncio.Event().wait())
            disp.set_active_turn(turn_task, cancel_ev)
            f_run = disp.register_assessment("err-run")
            f_cat = disp.register_catalog("err-cat")
            disp.start()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(turn_task, timeout=1.0)
            assert cancel_ev.is_set()
            assert disp.eof_event.is_set()
            assert f_run.cancelled()
            assert f_cat.cancelled()
            assert disp._prompt_seqs == {}
            assert await asyncio.wait_for(disp.approval_queue.get(), timeout=1.0) is None
            first_cmd = await asyncio.wait_for(disp.next_command(), timeout=1.0)
            assert first_cmd and first_cmd["cmd"] == "prompt"
            assert await asyncio.wait_for(disp.next_command(), timeout=1.0) is None
            assert await asyncio.wait_for(disp.wait_for_approval_reply("any"), timeout=1.0) is None
            await disp.close()

        asyncio.run(_test_reader_exception())

        emitted.clear()
        monkeypatch.setattr(client, "_read_scope", lambda: "")

        async def _test_post_turn_cancel():
            pipe = _EventPipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)

            def chat_ok(h, reg, on_delta=None):
                return {"role": "assistant", "content": "finished fast"}

            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc"]),
                    {},
                    chat_ok,
                    lambda n, a: ("", False),
                    llm_config={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "base_url": "https://api.openai.com/v1",
                        "api_key": "sk-test",
                        "history_limit": 120000,
                        "max_steps": 4,
                    },
                )
            )
            pipe.push({"cmd": "prompt", "text": "quick"})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant" and e.get("content") == "finished fast"
                    for e in evs
                )
            )
            idle_before = sum(1 for e in emitted if e.get("event") == "status" and e.get("state") == "idle")
            pipe.push({"cmd": "cancel"})
            await emitted.wait_until(
                lambda evs: sum(
                    1 for e in evs if e.get("event") == "status" and e.get("state") == "idle"
                ) > idle_before
            )
            assert sum(1 for e in emitted if e.get("event") == "status" and e.get("state") == "idle") > idle_before
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_test_post_turn_cancel())

        # 3) Atomic (allow, via_bypass) prevents auto_approved corruption when bypass_state flips concurrently
        emitted.clear()
        registry_bypass = {
            "bash": (None, {"type": "function", "function": {"name": "bash"}}),
            "assessment_run": (None, qat.TOOL_DEFINITIONS["assessment_run"]),
        }

        async def _test_atomic_approval():
            pipe = _EventPipeReader()
            bypass_state = {"enabled": False}
            disp = qrp._AsyncStdinDispatcher(pipe, bypass_state)
            disp.start()
            try:
                async def call_ok(name, args):
                    return "ok", False

                # A. Manual allow=True right before bypass_state flips True -> auto_approved stays False
                t1 = asyncio.create_task(
                    qtg._handle_tool_call(
                        {"id": "man_1", "function": {"name": "bash", "arguments": {"command": "id"}}},
                        0,
                        0,
                        registry_bypass,
                        call_ok,
                        is_rpc=True,
                        reader=disp,
                        history_bytes=10,
                        bypass_state=bypass_state,
                    )
                )
                await emitted.wait_until(
                    lambda evs: any(
                        e.get("event") == "approval_request" and e.get("id") == "man_1"
                        for e in evs
                    )
                )
                app_ev_bash = next(e for e in emitted if e.get("event") == "approval_request" and e.get("id") == "man_1")
                assert app_ev_bash["allow_bypass"] is True
                bypass_state["enabled"] = True
                pipe.push({"cmd": "approval", "id": "man_1", "allow": True})
                await asyncio.wait_for(t1, timeout=1.0)
                ts1 = next(e for e in emitted if e.get("event") == "tool_start" and e.get("id") == "man_1")
                tr1 = next(e for e in emitted if e.get("event") == "tool_result" and e.get("id") == "man_1")
                assert ts1["auto_approved"] is False and tr1["auto_approved"] is False

                # B. Mutating assessment_run asks when Bypass is OFF (allow_bypass=True) and honors set_bypass=True
                bypass_state["enabled"] = False
                t2 = asyncio.create_task(
                    qtg._handle_tool_call(
                        {
                            "id": "mut_2",
                            "function": {
                                "name": "assessment_run",
                                "arguments": {"mode": "api", "url": "https://example.org/u", "checks": ["mass_assignment"]},
                            },
                        },
                        0,
                        1,
                        registry_bypass,
                        call_ok,
                        is_rpc=True,
                        reader=disp,
                        history_bytes=10,
                        bypass_state=bypass_state,
                        scope_text="## Разрешённые цели\n- https://example.org\n",
                    )
                )
                await emitted.wait_until(
                    lambda evs: any(
                        e.get("event") == "approval_request" and e.get("id") == "mut_2"
                        for e in evs
                    )
                )
                app_ev_mut = next(e for e in emitted if e.get("event") == "approval_request" and e.get("id") == "mut_2")
                assert app_ev_mut["allow_bypass"] is True
                pipe.push({"cmd": "set_bypass", "enabled": True})
                await asyncio.wait_for(t2, timeout=1.0)
                ts2 = next(e for e in emitted if e.get("event") == "tool_start" and e.get("id") == "mut_2")
                assert ts2["auto_approved"] is True
            finally:
                await disp.close()

        asyncio.run(_test_atomic_approval())

        # 4) step > 0 partial cancel preserves partial in h matching UI + mid-tool cancel trims unresolved tool_calls
        #    + call_id normalization across non-assessment tools + fresh mid-turn SCOPE.md reload
        scope_file = tmp_path / "SCOPE.md"
        scope_file.write_text("## Разрешённые цели\n- https://one.example\n", encoding="utf-8")
        monkeypatch.setattr(qconfig, "SCOPE_PATH", scope_file)
        monkeypatch.setattr(client, "_read_scope", qconfig._read_scope)
        emitted.clear()

        async def _test_cancel_alignment_and_fresh_scope():
            pipe = _EventPipeReader()
            monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)

            seen_h: list[list[dict]] = []
            turn1_step = {"n": 0}
            step1_entered = asyncio.Event()
            tool2_entered = asyncio.Event()

            async def chat_cancel(h, reg, on_delta=None, cancel_event=None):
                seen_h.append([dict(m) for m in h])
                last_u_idx = max(i for i, m in enumerate(h) if m.get("role") == "user")
                last_user = h[last_u_idx].get("content")
                turn_has_tool = any(m.get("role") == "tool" for m in h[last_u_idx + 1 :])
                if last_user == "step1-partial-cancel":
                    turn1_step["n"] += 1
                    if turn1_step["n"] == 1:
                        return {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{"id": "", "function": {"name": "bash", "arguments": {"command": "step0"}}}],
                        }
                    on_delta("Partial step1 ")
                    step1_entered.set()
                    if cancel_event is not None:
                        await asyncio.to_thread(cancel_event.wait, 2.0)
                    raise asyncio.CancelledError()
                if last_user == "mid-tool-cancel":
                    return {
                        "role": "assistant",
                        "content": "Checking both",
                        "tool_calls": [
                            {"id": "done_1", "function": {"name": "bash", "arguments": {"command": "first"}}},
                            {"id": "wait_2", "function": {"name": "bash", "arguments": {"command": "second"}}},
                        ],
                    }
                if last_user == "fresh-scope":
                    if not turn_has_tool:
                        return {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {"id": "sc1", "function": {"name": "bash", "arguments": {"command": "update-scope"}}},
                                {
                                    "id": "sc2",
                                    "function": {
                                        "name": "assessment_run",
                                        "arguments": {"mode": "http", "url": "https://two.example/b", "scenarios": ["headers"]},
                                    },
                                },
                                {
                                    "id": "sc3",
                                    "function": {
                                        "name": "assessment_run",
                                        "arguments": {"mode": "http", "url": "https://one.example/b", "scenarios": ["headers"]},
                                    },
                                },
                            ],
                        }
                    return {"role": "assistant", "content": "scope done"}
                return {"role": "assistant", "content": "after ok"}

            async def call_multi(name, args):
                if name == "bash" and args.get("command") == "second":
                    tool2_entered.set()
                    await asyncio.Event().wait()
                if name == "bash" and args.get("command") == "update-scope":
                    scope_file.write_text("## Разрешённые цели\n- https://two.example/b\n", encoding="utf-8")
                    return "updated", False
                return f"ran:{name}", False

            reg = {
                "bash": (None, {"type": "function", "function": {"name": "bash"}}),
                "assessment_run": (None, qat.TOOL_DEFINITIONS["assessment_run"]),
            }
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    client.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                    reg,
                    chat_cancel,
                    call_multi,
                    llm_config={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "base_url": "https://api.openai.com/v1",
                        "api_key": "sk-test",
                        "history_limit": 120000,
                        "max_steps": 6,
                    },
                )
            )
            # A. step > 0 cancel preserves partial + empty bash call id normalized to call_0_0
            pipe.push({"cmd": "prompt", "text": "step1-partial-cancel"})
            await asyncio.wait_for(step1_entered.wait(), timeout=1.0)
            pipe.push({"cmd": "cancel"})
            await emitted.wait_until(
                lambda evs: any(e.get("event") == "cancelled" for e in evs)
            )
            asst_bash = next(e for e in emitted if e.get("event") == "assistant" and e.get("tool_calls"))
            assert asst_bash["tool_calls"][0]["id"] == "call_0_0"
            asst_s1 = next(e for e in emitted if e.get("event") == "assistant" and e.get("finish_reason") == "cancelled")
            assert asst_s1["content"] == "Partial step1 "

            # B. Next prompt sees partial preserved in h; mid-tool cancel keeps done_1 and trims wait_2 in UI+h
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "mid-tool-cancel"})
            await asyncio.wait_for(tool2_entered.wait(), timeout=1.0)
            pipe.push({"cmd": "cancel"})
            await emitted.wait_until(
                lambda evs: any(e.get("event") == "cancelled" for e in evs)
            )
            assert any(m.get("content") == "Partial step1 " for m in seen_h[-1])
            asst_mid = [e for e in emitted if e.get("event") == "assistant" and e.get("finish_reason") == "cancelled"][-1]
            assert [tc["id"] for tc in asst_mid["tool_calls"]] == ["done_1"]

            # C. Fresh SCOPE.md picked up mid-turn between tool calls 1 and 2 + follow-up sees done_1 in h
            emitted.clear()
            pipe.push({"cmd": "prompt", "text": "fresh-scope"})
            await emitted.wait_until(
                lambda evs: any(
                    e.get("event") == "assistant" and e.get("content") == "scope done"
                    for e in evs
                )
            )
            assert any(m.get("role") == "tool" and m.get("tool_call_id") == "done_1" for m in seen_h[-1])
            scope_trs = [e for e in emitted if e.get("event") == "tool_result"]
            assert [tr["id"] for tr in scope_trs] == ["sc1", "sc2", "sc3"]
            assert scope_trs[0]["output"] == "updated" and scope_trs[0]["is_error"] is False
            assert scope_trs[1]["output"] == "ran:assessment_run" and scope_trs[1]["is_error"] is False
            assert scope_trs[2]["is_error"] is True and "SCOPE.md" in scope_trs[2]["output"]

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_test_cancel_alignment_and_fresh_scope())

        # 5) _run_cli catches asyncio.CancelledError cleanly
        async def _test_cli_cancel():
            with monkeypatch.context() as mp:
                mp.setattr("builtins.input", lambda _p="": (_ for _ in ()).throw(asyncio.CancelledError()))
                await qrpc._run_cli(
                    client.build_parser().parse_args([]),
                    {},
                    lambda h, r, on_delta=None: {"role": "assistant", "content": ""},
                    lambda n, a: ("", False),
                    llm_config={"max_steps": 4, "api_key": "sk-k"},
                )

        asyncio.run(_test_cli_cancel())

        # 6) app.main --test with QWEN_ASSESSMENT_RPC=1 and dispatcher=None skips assessment_* RPC tools
        class _FakeTestTransport:
            def __init__(self, label: str):
                self.label = label

            async def __aenter__(self):
                return (self.label, self.label)

            async def __aexit__(self, *a):
                return False

        class _FakeTestSession:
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

            async def call_tool(self, name, arguments=None):
                return types.SimpleNamespace(
                    isError=False,
                    content=[types.SimpleNamespace(text="exit=0\n/data" if name == "bash" else "ok")],
                )

        seen_test_tools: list[str] = []

        async def _fake_test_achat(h, tool_defs, on_delta=None, **_kw):
            seen_test_tools.extend(t["function"]["name"] for t in tool_defs)
            if not any(m.get("role") == "tool" for m in h):
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c0", "function": {"name": "bash", "arguments": {"command": "pwd"}}}],
                }
            return {"role": "assistant", "content": "done"}

        with monkeypatch.context() as mp:
            mp.setenv("AIMLAPI_API_KEY", "sk-test")
            mp.setenv("QWEN_ASSESSMENT_RPC", "1")
            mp.setattr(qapp, "show", lambda _x: None)
            mp.setattr(client, "stdio_client", lambda p: _FakeTestTransport("Shell" if p.command == "socat" else "Playwright"))
            mp.setattr(client, "ClientSession", _FakeTestSession)
            mp.setattr("qwen_client.providers._apost_chat", _fake_test_achat)
            rc_test = asyncio.run(qapp.main(client.build_parser().parse_args(["--test"])))
        assert rc_test == 0
        assert "assessment_run" not in seen_test_tools
        assert "assessment_catalog" not in seen_test_tools

        # 7) delay_ms validation rejects bool, <0, and >2000 while allowing 0..2000
        for bad_delay in (-1, 2001, True):
            msg_bad, _ = asyncio.run(
                qtg._handle_tool_call(
                    {
                        "id": f"d_bad_{bad_delay}",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {"mode": "http", "url": "https://example.org", "scenarios": ["headers"], "delay_ms": bad_delay},
                        },
                    },
                    0,
                    0,
                    registry_bypass,
                    lambda n, a: ("ok", False),
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="## Разрешённые цели\n- https://example.org\n",
                )
            )
            assert "некорректные аргументы" in msg_bad["content"]

    def test_p2_decomposed_module_facades_and_host_validation(self, monkeypatch):
        """Verify decomposed P2 client modules keep facade parity and unified host/raw-HTTP checks."""
        from qwen_client import (
            approval,
            assessment_bounds,
            assessment_public,
            assessment_tools,
            raw_http_guard,
            redaction,
            scope_policy,
            ssrf_guard,
            tool_guardrails as qtg,
        )

        assert qtg._handle_tool_call is approval.handle_tool_call
        assert qtg._validate_tool_target_url is raw_http_guard.validate_tool_target_url
        assert qtg._check_assessment_host is ssrf_guard.check_assessment_host
        assert qtg._scope_allows_host is scope_policy.scope_allows_host
        assert qtg._redact_arg_value is redaction.redact_arg_value
        assert assessment_tools._bounded_assessment_json is assessment_bounds.bounded_assessment_json
        assert assessment_tools.public_assessment_args is assessment_public.public_assessment_args

        monkeypatch.setattr(qtg.socket, "getaddrinfo", lambda *a, **kw: [])
        # Duplicate Host header and Forwarded host= spoof both rejected uniformly
        dup_err = qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "http",
                "url": "https://example.org/api",
                "scenarios": ["headers"],
                "raw_request": "GET /api HTTP/1.1\r\nHost: example.org\r\nHost: evil.test\r\n\r\n",
            },
            scope_text="## Разрешённые цели\n- https://example.org\n",
        )
        assert dup_err is not None and "Host" in dup_err

        fwd_err = qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "http",
                "url": "https://example.org/api",
                "scenarios": ["headers"],
                "custom_headers": {"Forwarded": "for=1.2.3.4;host=169.254.169.254"},
            },
            scope_text="## Разрешённые цели\n- https://example.org\n",
        )
        assert fwd_err is not None and "169.254.169.254" in fwd_err

        # IPv4-mapped IPv6 metadata in forwarded header stays blocked; Host mismatch on 127.0.0.1 still rejected
        v6_err = qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "http",
                "url": "https://example.org/api",
                "scenarios": ["headers"],
                "custom_headers": {"X-Forwarded-Host": "[::ffff:169.254.169.254]"},
            },
            scope_text="## Разрешённые цели\n- https://example.org\n",
        )
        assert v6_err is not None and "169.254.169.254" in v6_err
        host_mismatch_err = qtg._validate_tool_target_url(
            "assessment_run",
            {
                "mode": "http",
                "url": "https://example.org/api",
                "scenarios": ["headers"],
                "raw_request": "GET /api HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            },
            scope_text="",
        )
        assert host_mismatch_err is not None and "Host" in host_mismatch_err


class TestGgufAndReasoningRobustness:
    """Tests for long-thinking timeouts, Qwen/GGUF temperature, <think> cleanup, overflow recovery, and GGUF parsing."""

    def test_timeout_defaults_and_model_temperature_selection(self, monkeypatch):
        """OPENAI_TIMEOUT uses 300s read timeout, honors overrides, and avoids greedy 0.0 for Qwen/GGUF models."""
        assert qconfig.OPENAI_TIMEOUT.connect == 20.0
        assert qconfig.OPENAI_TIMEOUT.read == 300.0
        assert qconfig.OPENAI_TIMEOUT.write == 30.0
        assert qconfig.OPENAI_TIMEOUT.pool == 20.0

        monkeypatch.delenv("LLM_TIMEOUT", raising=False)
        monkeypatch.delenv("LLM_READ_TIMEOUT", raising=False)
        monkeypatch.delenv("LLM_TEMPERATURE", raising=False)
        monkeypatch.delenv("LLM_MAX_TOKENS", raising=False)

        default_to = qproviders._resolve_provider_timeout("OPENAI_TIMEOUT", qproviders.OPENAI_TIMEOUT)
        assert default_to.read == 300.0

        monkeypatch.setenv("LLM_READ_TIMEOUT", "900")
        assert qproviders._resolve_provider_timeout("OPENAI_TIMEOUT", qproviders.OPENAI_TIMEOUT).read == 900.0
        monkeypatch.delenv("LLM_READ_TIMEOUT", raising=False)

        for model_id in (
            "AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF",
            "aimlapi/qwen4-35b-a3b-uncensored",
            "Qwen/QwQ-32B",
            "deepseek-ai/DeepSeek-R1",
            "local/custom-thinking-model",
        ):
            _, _, _, payload, _ = qproviders._prepare_openai_request(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                model_name=model_id,
                api_key="sk-test",
            )
            assert payload["temperature"] == 0.6
            assert payload["max_tokens"] == 16384

        _, _, _, gpt_payload, _ = qproviders._prepare_openai_request(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            model_name="gpt-4o-mini",
            api_key="sk-test",
        )
        assert gpt_payload["temperature"] == 0.0

        monkeypatch.setenv("LLM_TEMPERATURE", "0.0")
        _, _, _, forced_payload, _ = qproviders._prepare_openai_request(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            model_name="AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF",
            api_key="sk-test",
        )
        assert forced_payload["temperature"] == 0.0

    def test_stage0_strips_think_blocks_and_effective_limits_reserves_max_tokens(self):
        """Stage 0 strips <think> blocks while preserving valid shape, and small history_limit respects max_tokens."""
        # Small history_limit (< 100000) without explicit token_limit subtracts max_tokens output reserve
        _, tok_no_res = qhistory._effective_limits(32000)
        _, tok_with_res = qhistory._effective_limits(32000, max_tokens=8192)
        assert tok_with_res == tok_no_res - 8192

        _, tok_explicit = qhistory._effective_limits(32000, token_limit=12000, max_tokens=8192)
        assert tok_explicit == 12000

        # Stage 0 strips <think>...</think> and preserves non-think text & valid assistant message shape
        huge_think = "reasoning step " * 200
        h = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "turn 1"},
            {"role": "assistant", "content": f"<think>{huge_think}</think>\n\nAnswer one."},
            {"role": "user", "content": "turn 2"},
            {
                "role": "assistant",
                "content": f"<think>{huge_think}</think>",
                "tool_calls": [{"id": "c1", "function": {"name": "bash", "arguments": {"command": "id"}}}],
            },
            {"role": "tool", "tool_call_id": "c1", "content": "uid=1000"},
            {"role": "user", "content": "turn 3"},
            {"role": "assistant", "content": f"<think>{huge_think}</think>"},
            {"role": "user", "content": "turn 4"},
        ]
        qhistory._compact_history_if_needed(h, history_limit=5000, token_limit=300)
        assert len(h) == 9  # all turns survived once <think> traces were stripped
        assert h[2]["content"] == "Answer one."
        assert h[4]["content"] == "" and h[4]["tool_calls"][0]["id"] == "c1"
        assert h[7]["content"] == "[thinking omitted]"
        assert "<think>" not in json.dumps(h, ensure_ascii=False).lower()

        # Unclosed prose mentioning <think> mid-sentence is NOT stripped, while unclosed leading <think> is
        assert qhistory._strip_think_blocks("Use <think> tags carefully.", has_tool_calls=False) == "Use <think> tags carefully."
        assert qhistory._strip_think_blocks("<think>truncated trace", has_tool_calls=False) == "[thinking omitted]"

    def test_run_turn_context_overflow_recovery_and_partial_stream_guard(self, monkeypatch):
        """_run_turn tightens token_limit, compacts history, and retries up to 2x on overflow before partial output."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # 1) Succeeds after 2 context-overflow errors (HTTP 400 and SSE 200 error) when no partial text streamed
        seen_hist_tokens: list[int] = []
        req = httpx.Request("POST", "https://local.llm/v1/chat/completions")

        def chat_recover(h, reg, on_delta=None):
            seen_hist_tokens.append(qhistory._estimate_tokens(h))
            if len(seen_hist_tokens) == 1:
                resp = httpx.Response(400, request=req, json={"error": {"message": "exceeds the available context size"}})
                raise httpx.HTTPStatusError("HTTP 400: exceeds the available context size", request=req, response=resp)
            if len(seen_hist_tokens) == 2:
                resp = httpx.Response(200, request=req, json={"error": {"message": "too many tokens for n_ctx"}})
                raise httpx.HTTPStatusError("HTTP 200: too many tokens for n_ctx", request=req, response=resp)
            return {"role": "assistant", "content": "Recovered after compaction"}

        initial_history = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "old u1 " + ("A" * 600)},
            {"role": "assistant", "content": "<think>" + ("T" * 1500) + "</think>\nOld answer 1"},
            {"role": "user", "content": "old u2 " + ("B" * 600)},
            {"role": "assistant", "content": "Old answer 2 " + ("C" * 600)},
        ]
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                initial_history,
                "latest question",
                {},
                chat_recover,
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
                max_steps=3,
            )
        )
        assert not should_quit
        assert len(seen_hist_tokens) == 3
        assert seen_hist_tokens[0] > seen_hist_tokens[1] > seen_hist_tokens[2]
        assert any(e.get("event") == "assistant" and e.get("content") == "Recovered after compaction" for e in emitted)
        assert sum(1 for e in emitted if e.get("event") == "warning") == 2
        assert h_out[-1]["content"] == "Recovered after compaction"

        # 2) Does NOT retry if partial output was already streamed via RPC on_delta
        emitted.clear()
        partial_calls = {"n": 0}

        def chat_partial_then_overflow(h, reg, on_delta=None):
            partial_calls["n"] += 1
            on_delta("Partial ")
            resp = httpx.Response(400, request=req, json={"error": "context_length_exceeded"})
            raise httpx.HTTPStatusError("HTTP 400: context_length_exceeded", request=req, response=resp)

        asyncio.run(
            qrpc._run_turn(
                [
                    {"role": "system", "content": "SCOPE: ok"},
                    {"role": "user", "content": "u1 " + ("X" * 500)},
                    {"role": "assistant", "content": "a1 " + ("Y" * 500)},
                ],
                "q",
                {},
                chat_partial_then_overflow,
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
            )
        )
        assert partial_calls["n"] == 1
        assert any(e.get("event") == "error" for e in emitted)

        # 3) Respects LLM_TOKEN_LIMIT env var directly in _run_turn
        emitted.clear()
        seen_by_env: list[list[dict]] = []
        monkeypatch.setenv("LLM_TOKEN_LIMIT", "450")
        asyncio.run(
            qrpc._run_turn(
                [
                    {"role": "system", "content": "SCOPE: ok"},
                    {"role": "user", "content": "u1 " + ("Z" * 800)},
                    {"role": "assistant", "content": "a1 " + ("W" * 800)},
                ],
                "short prompt",
                {},
                lambda h, reg, on_delta=None: (seen_by_env.append(list(h)), {"role": "assistant", "content": "ok"})[1],
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
            )
        )
        assert len(seen_by_env) == 1
        assert qhistory._estimate_tokens(seen_by_env[0]) <= 450

        # 4) Caps automatic overflow retries at 2 (3 total attempts) if overflow persists
        monkeypatch.delenv("LLM_TOKEN_LIMIT", raising=False)
        emitted.clear()
        exhaust_calls = {"n": 0}

        def chat_always_overflow(h, reg, on_delta=None):
            exhaust_calls["n"] += 1
            resp = httpx.Response(413, request=req, json={"error": "maximum context length exceeded"})
            raise httpx.HTTPStatusError("HTTP 413: maximum context length exceeded", request=req, response=resp)

        asyncio.run(
            qrpc._run_turn(
                [
                    {"role": "system", "content": "SCOPE: ok"},
                    {"role": "user", "content": "u1 " + ("A" * 1200)},
                    {"role": "assistant", "content": "a1 " + ("B" * 1200)},
                    {"role": "user", "content": "u2 " + ("C" * 1200)},
                    {"role": "assistant", "content": "a2 " + ("D" * 1200)},
                ],
                "latest q",
                {},
                chat_always_overflow,
                lambda n, a: ("", False),
                is_rpc=True,
                bypass_state={"enabled": False},
            )
        )
        assert exhaust_calls["n"] == 3
        assert any(e.get("event") == "error" for e in emitted)

    def test_gguf_tool_call_fallbacks_legacy_function_call_and_malformed_sse(self, monkeypatch):
        """Parses <tool_call> in content/reasoning, legacy function_call, unindexed deltas, and bad SSE chunks."""
        # 1) Unindexed streaming chunks + duplicate echoed complete chunk with same id
        tcs: list[dict] = []
        idx: dict = {}
        qproviders._collect_tool_calls(tcs, idx, [{"id": "call_1", "function": {"name": "bash", "arguments": ""}}])
        qproviders._collect_tool_calls(tcs, idx, [{"function": {"arguments": '{"command":'}}])
        qproviders._collect_tool_calls(tcs, idx, [{"function": {"arguments": '"id"}'}}])
        # Duplicate complete echo with same id should be ignored, not concatenated
        qproviders._collect_tool_calls(
            tcs, idx, [{"id": "call_1", "function": {"name": "bash", "arguments": '{"command":"id"}'}}]
        )
        # Reused index 0 with a new id starts a second call
        qproviders._collect_tool_calls(
            tcs, idx, [{"index": 0, "id": "call_2", "function": {"name": "bash", "arguments": '{"command":"pwd"}'}}]
        )
        assert len(tcs) == 2
        qproviders._finalize_tool_calls(tcs)
        assert tcs[0]["function"]["arguments"] == {"command": "id"}
        assert tcs[1]["function"]["arguments"] == {"command": "pwd"}

        # 2) Streamed responses: <tool_call> in content (ignoring <think> scratchpad), <tool_call> in reasoning,
        #    legacy function_call, malformed SSE chunk recovery, and normal text untouched
        mode = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            mode["n"] += 1
            if mode["n"] == 1:
                # <think> mentions a rejected <tool_call>, real <tool_call> follows </think>, plus a malformed SSE chunk
                body = (
                    b"data: {corrupt_keepalive_chunk}\n\n"
                    b'data: {"choices":[{"delta":{"role":"assistant","content":"<think>not <tool_call>{\\"name\\":\\"bash\\",\\"arguments\\":{\\"command\\":\\"nope\\"}}</tool_call></think>\\nChecking...\\n<tool_call>\\n```json\\n{\\"name\\":\\"bash\\",\\"arguments\\":{\\"command\\":\\"id\\"}}\\n```\\n</tool_call>"}}]}\n\n'
                    b"data: {bad_without_blank_line}\n"
                    b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                    b"data: [DONE]\n\n"
                )
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
            if mode["n"] == 2:
                # Reasoning-only output containing <tool_call> under finish_reason="length"
                body = (
                    b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"Need pwd <tool_call>{\\"name\\":\\"bash\\",\\"arguments\\":{\\"command\\":\\"pwd\\"}}</tool_call>"}}]}\n\n'
                    b'data: {"choices":[{"delta":{},"finish_reason":"length"}]}\n\n'
                    b"data: [DONE]\n\n"
                )
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
            if mode["n"] == 3:
                # Legacy function_call across chunks
                body = (
                    b'data: {"choices":[{"delta":{"role":"assistant","function_call":{"name":"bash","arguments":"{\\"command\\":"}}}]}\n\n'
                    b'data: {"choices":[{"delta":{"function_call":{"arguments":"\\"whoami\\"}"}},"finish_reason":"function_call"}]}\n\n'
                    b"data: [DONE]\n\n"
                )
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
            if mode["n"] == 4:
                # Normal text response mentioning <tool_call> prose (invalid JSON) stays untouched
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    json={
                        "choices": [
                            {
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": "Normal text with <tool_call>not json</tool_call> stays intact.",
                                },
                            }
                        ]
                    },
                )
            # Only invalid SSE JSON chunks -> raises HTTPError
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b"data: {only_corrupt}\n\ndata: [DONE]\n\n",
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(*a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        res1 = qproviders._post_chat_openai(
            [{"role": "user", "content": "run id"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert len(res1["tool_calls"]) == 1
        assert res1["tool_calls"][0]["function"] == {"name": "bash", "arguments": {"command": "id"}}
        assert "Checking..." in res1["content"]
        assert "nope" in res1["content"]

        deltas2: list[str] = []
        res2 = qproviders._post_chat_openai(
            [{"role": "user", "content": "run pwd"}],
            [],
            on_delta=deltas2.append,
            provider="openai",
            api_key="sk-test",
        )
        assert res2["content"] == ""
        assert deltas2 == []
        assert res2["finish_reason"] == "length"
        assert res2["tool_calls"][0]["function"] == {"name": "bash", "arguments": {"command": "pwd"}}

        res3 = qproviders._post_chat_openai(
            [{"role": "user", "content": "whoami"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert res3["tool_calls"][0]["function"] == {"name": "bash", "arguments": {"command": "whoami"}}

        res4 = qproviders._post_chat_openai(
            [{"role": "user", "content": "explain"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert "tool_calls" not in res4
        assert res4["content"] == "Normal text with <tool_call>not json</tool_call> stays intact."

        with pytest.raises(httpx.HTTPError, match="некорректный JSON"):
            qproviders._post_chat_openai(
                [{"role": "user", "content": "broken"}],
                [],
                provider="openai",
                api_key="sk-test",
            )


class TestToolAndAssessmentLimitConfig:
    """Tests for configurable tool/assessment timeouts, output limits, and per-turn caps."""

    def test_defaults_and_env_overrides_for_tool_and_assessment_limits(
        self, monkeypatch
    ):
        """Defaults match raised Wave 1 limits and honor QWEN_* env overrides with safe fallback."""
        from qwen_client import (
            approval,
            assessment_bounds,
            assessment_tools,
            tool_guardrails as qtg,
        )

        for env_key in (
            "QWEN_TOOL_CALL_TIMEOUT",
            "QWEN_TOOL_OUTPUT_MAX_CHARS",
            "QWEN_MAX_ASSESSMENT_RUNS",
            "QWEN_ASSESSMENT_RPC_TIMEOUT",
        ):
            monkeypatch.delenv(env_key, raising=False)

        assert qconfig.DEFAULT_TOOL_CALL_TIMEOUT == 360.0
        assert qconfig.TOOL_CALL_TIMEOUT == 360.0
        assert qconfig.DEFAULT_TOOL_OUTPUT_MAX_CHARS == 16000
        assert qconfig.TOOL_OUTPUT_MAX_CHARS == 16000
        assert qconfig.DEFAULT_MAX_ASSESSMENT_RUNS_PER_TURN == 24
        assert approval.MAX_ASSESSMENT_RUNS_PER_TURN == 24
        assert qtg.MAX_ASSESSMENT_RUNS_PER_TURN == 24
        assert qconfig.DEFAULT_ASSESSMENT_RPC_TIMEOUT == 120.0
        assert assessment_tools.ASSESSMENT_RPC_TIMEOUT == 120.0
        assert assessment_tools.CATALOG["limits"]["assessment_deadline_seconds"] == 60.0

        # Invalid/non-finite/non-positive values fall back safely to defaults
        for bad_val in ("0", "-5", "abc", "nan", "inf"):
            monkeypatch.setenv("QWEN_TOOL_CALL_TIMEOUT", bad_val)
            monkeypatch.setenv("QWEN_ASSESSMENT_RPC_TIMEOUT", bad_val)
            assert qconfig.resolve_tool_call_timeout() == 360.0
            assert assessment_tools._resolve_assessment_rpc_timeout() == 120.0
        for bad_int in ("0", "-2", "xyz", "12.5"):
            monkeypatch.setenv("QWEN_TOOL_OUTPUT_MAX_CHARS", bad_int)
            monkeypatch.setenv("QWEN_MAX_ASSESSMENT_RUNS", bad_int)
            assert qconfig.resolve_tool_output_max_chars() == 16000
            assert approval._resolve_max_assessment_runs_per_turn() == 24

        # 1) QWEN_TOOL_CALL_TIMEOUT and QWEN_TOOL_OUTPUT_MAX_CHARS affect mcp_tools & assessment_bounds
        monkeypatch.setenv("QWEN_TOOL_CALL_TIMEOUT", "0.05")
        monkeypatch.setenv("QWEN_TOOL_OUTPUT_MAX_CHARS", "120")

        class _SlowMcpSession:
            async def call_tool(self, _name, _args):
                await asyncio.sleep(0.5)

        out_to, is_err_to = asyncio.run(
            qmcp.call_mcp_tool({"slow": (_SlowMcpSession(), {})}, "slow", {})
        )
        assert is_err_to is True
        assert "таймаут" in out_to.lower()

        long_mcp = types.SimpleNamespace(
            isError=False, content=[types.SimpleNamespace(text="A" * 500)]
        )
        formatted, is_err_fmt = qmcp.format_mcp_result(long_mcp)
        assert is_err_fmt is False
        assert len(formatted) <= 120
        assert "[truncated:" in formatted

        bounded = assessment_bounds.bounded_assessment_json(
            {"ok": True, "error": "E" * 500, "results": [], "findings": []}
        )
        assert len(bounded) <= 120
        assert json.loads(bounded)["truncated"] is True

        # 2) QWEN_MAX_ASSESSMENT_RUNS overrides per-turn assessment_run cap
        monkeypatch.setenv("QWEN_MAX_ASSESSMENT_RUNS", "2")
        monkeypatch.setattr(qtg, "_rpc_emit", lambda _ev: None)
        turn_state = {"assessment_runs": 0}
        registry = {"assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"])}

        async def _ok_call(_name, _args):
            return '{"results":[],"findings":[]}', False

        async def _check_cap():
            results = []
            for idx in range(3):
                msg, quit_flag = await qtg._handle_tool_call(
                    {
                        "id": f"env_cap_{idx}",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {
                                "mode": "http",
                                "url": "https://app.example/items",
                                "scenarios": ["headers"],
                            },
                        },
                    },
                    0,
                    idx,
                    registry,
                    _ok_call,
                    is_rpc=True,
                    reader=None,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="## Разрешённые цели\n- https://app.example\n",
                    turn_state=turn_state,
                )
                assert not quit_flag
                results.append(msg["content"])
            return results

        cap_outputs = asyncio.run(_check_cap())
        assert '"results"' in cap_outputs[0]
        assert '"results"' in cap_outputs[1]
        assert "максимум 2" in cap_outputs[2]

        # 3) QWEN_ASSESSMENT_RPC_TIMEOUT is honored by call_assessment_tool (both HTTP & RPC)
        monkeypatch.setenv("QWEN_ASSESSMENT_RPC_TIMEOUT", "42.5")
        seen_timeouts: list[float] = []

        class _FakeAsyncClient:
            def __init__(self, *a, **kw):
                seen_timeouts.append(kw.get("timeout"))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **kw):
                return types.SimpleNamespace(
                    status_code=200,
                    json=lambda: {"requests": 1, "results": [], "findings": []},
                )

        monkeypatch.setattr(assessment_tools.httpx, "AsyncClient", _FakeAsyncClient)
        out_rpc, err_rpc = asyncio.run(
            assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "http", "url": "https://app.example", "scenarios": ["headers"]},
                ("tok", 9999),
            )
        )
        assert err_rpc is False
        assert json.loads(out_rpc)["requests"] == 1
        assert seen_timeouts == [42.5]


class TestTransportRetryAndGgufParserWave2:
    """Tests for Wave 2 transport limits/retries, reasoning streaming, GGUF/XML parsing, and incomplete SSE."""

    def test_retryable_statuses_and_http_limits_configured(self, monkeypatch):
        """RETRYABLE_HTTP_STATUSES includes 520-524/529 and transport sets 120s keepalive limits."""
        from contextlib import nullcontext
        from qwen_client import http_transport as qht

        for code in (520, 521, 522, 523, 524, 529):
            assert code in qconfig.RETRYABLE_HTTP_STATUSES

        # Verify 524 and 529 trigger actual retry in run_sync_stream_with_retries
        attempts = {"n": 0}
        req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")

        def handle_resp(_r, state):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise httpx.HTTPStatusError(
                    "timeout", request=req, response=httpx.Response(524, request=req)
                )
            if attempts["n"] == 2:
                raise httpx.HTTPStatusError(
                    "overloaded", request=req, response=httpx.Response(529, request=req)
                )
            state["ok"] = True

        seen_sync_limits = []
        seen_async_limits = []

        class _CaptureSyncClient:
            def __init__(self, *a, **kw):
                self.is_closed = False
                seen_sync_limits.append(kw.get("limits"))

            def stream(self, *_a, **_kw):
                return nullcontext(object())

            def close(self):
                self.is_closed = True

        class _CaptureAsyncCtx:
            async def __aenter__(self):
                return object()

            async def __aexit__(self, *_a):
                return False

        class _CaptureAsyncClient:
            def __init__(self, *a, **kw):
                self.is_closed = False
                seen_async_limits.append(kw.get("limits"))

            def stream(self, *_a, **_kw):
                return _CaptureAsyncCtx()

            async def aclose(self):
                self.is_closed = True

        with monkeypatch.context() as mp:
            mp.setattr(qht.httpx, "Client", _CaptureSyncClient)
            mp.setattr(qht, "_ORIG_HTTPX_CLIENT", _CaptureSyncClient)
            res = qht.run_sync_stream_with_retries(
                "POST",
                "https://api.openai.com/v1/chat/completions",
                label="limits_sync_test",
                timeout=qproviders.OPENAI_TIMEOUT,
                request_kwargs={},
                init_state=lambda: {"streamed_any": False, "tool_calls": []},
                handle_response=handle_resp,
                sleep_fn=lambda _d, _c=None: True,
                delay_fn=lambda _r, _b: 0.0,
            )
            qht.close_http_clients()

        assert res["ok"] is True
        assert attempts["n"] == 3
        assert len(seen_sync_limits) == 1
        assert isinstance(seen_sync_limits[0], httpx.Limits)
        assert seen_sync_limits[0].max_connections == 20
        assert seen_sync_limits[0].max_keepalive_connections == 10
        assert seen_sync_limits[0].keepalive_expiry == 120.0

        async def _check_async_limits():
            with monkeypatch.context() as mp:
                mp.setattr(qht.httpx, "AsyncClient", _CaptureAsyncClient)
                mp.setattr(qht, "_ORIG_HTTPX_ASYNC_CLIENT", _CaptureAsyncClient)
                async with qht._astream_request(
                    "POST",
                    "https://api.openai.com/v1/chat/completions",
                    label="limits_async_test",
                    timeout=qproviders.OPENAI_TIMEOUT,
                ):
                    pass
                await qht.aclose_http_clients()

        asyncio.run(_check_async_limits())
        assert len(seen_async_limits) == 1
        assert isinstance(seen_async_limits[0], httpx.Limits)
        assert seen_async_limits[0].max_connections == 20
        assert seen_async_limits[0].max_keepalive_connections == 10
        assert seen_async_limits[0].keepalive_expiry == 120.0

    def test_on_reasoning_delta_keeps_streamed_any_false_for_retry_and_captures_usage(
        self, monkeypatch
    ):
        """on_reasoning_delta fires on reasoning/reasoning_content without blocking retry on silent drops."""
        monkeypatch.setattr(qproviders, "_sleep_retry", lambda _d, _c=None: True)

        async def fast_asleep(_d, _c=None):
            return True

        monkeypatch.setattr(qproviders, "_asleep_retry", fast_asleep)

        # 1) _consume_openai_chunk direct: reasoning does not set streamed_any, content does
        state = qproviders._init_openai_state()
        r_deltas = []
        c_deltas = []
        qproviders._consume_openai_chunk(
            {"choices": [{"delta": {"reasoning_content": "step1 "}}]},
            None,
            provider_label="OpenAI API",
            api_key="sk-test",
            state=state,
            on_delta=c_deltas.append,
            on_reasoning_delta=r_deltas.append,
        )
        assert state["streamed_any"] is False
        assert r_deltas == ["step1 "]
        qproviders._consume_openai_chunk(
            {"choices": [{"delta": {"reasoning": "step2"}}]},
            None,
            provider_label="OpenAI API",
            api_key="sk-test",
            state=state,
            on_delta=c_deltas.append,
            on_reasoning_delta=r_deltas.append,
        )
        assert state["streamed_any"] is False
        assert r_deltas == ["step1 ", "step2"]

        # 2a) TransportError AFTER reasoning_content arrived must NOT silently retry and duplicate reasoning
        orig_client = httpx.Client
        drop_attempts = {"n": 0}

        def drop_after_reasoning_handler(request: httpx.Request) -> httpx.Response:
            drop_attempts["n"] += 1

            class _DropAfterReasoning(httpx.SyncByteStream):
                def __iter__(self):
                    yield b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"Thinking..."}}]}\n\n'
                    raise httpx.ReadError("connection reset", request=request)

            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_DropAfterReasoning(),
            )

        with monkeypatch.context() as mp:
            mp.setattr(
                httpx,
                "Client",
                lambda *a, **kw: orig_client(
                    *a,
                    transport=httpx.MockTransport(drop_after_reasoning_handler),
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            )
            r_seen = []
            with pytest.raises(httpx.ReadError):
                qproviders._post_chat(
                    [{"role": "user", "content": "hi"}],
                    [],
                    on_reasoning_delta=r_seen.append,
                    config={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "base_url": "https://api.openai.com/v1",
                        "api_key": "sk-test",
                    },
                )
        assert drop_attempts["n"] == 1
        assert r_seen == ["Thinking..."]

        # 2b) Sync _post_chat with transient TransportError BEFORE reasoning/content retries cleanly and captures usage
        seen_payloads = []
        sync_attempts = {"n": 0}

        def sync_handler(request: httpx.Request) -> httpx.Response:
            seen_payloads.append(json.loads(request.content.decode("utf-8")))
            sync_attempts["n"] += 1
            if sync_attempts["n"] == 1:
                class _DropBeforeOutput(httpx.SyncByteStream):
                    def __iter__(self):
                        raise httpx.ReadError("connection reset", request=request)
                        yield b""  # pragma: no cover

                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    stream=_DropBeforeOutput(),
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=(
                    b'data: {"choices":[{"delta":{"reasoning_content":"Clean thought"}}]}\n\n'
                    b'data: {"choices":[{"delta":{"content":"Final answer"}}]}\n\n'
                    b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                    b'data: {"choices":[],"usage":{"prompt_tokens":15,"completion_tokens":5,"total_tokens":20}}\n\n'
                    b"data: [DONE]\n\n"
                ),
            )

        sync_transport = httpx.MockTransport(sync_handler)
        orig_client = httpx.Client
        with monkeypatch.context() as mp:
            mp.setattr(
                httpx,
                "Client",
                lambda *a, **kw: orig_client(
                    *a, transport=sync_transport, **{k: v for k, v in kw.items() if k != "transport"}
                ),
            )
            sync_reasoning = []
            sync_content = []
            res_sync = qproviders._post_chat(
                [{"role": "user", "content": "hi"}],
                [],
                on_delta=sync_content.append,
                on_reasoning_delta=sync_reasoning.append,
                config={
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "base_url": "https://api.openai.com/v1",
                    "api_key": "sk-test",
                },
            )

        assert sync_attempts["n"] == 2
        assert seen_payloads[0]["stream_options"] == {"include_usage": True}
        assert sync_reasoning == ["Clean thought"]
        assert sync_content == ["Final answer"]
        assert res_sync["content"] == "Final answer"
        assert res_sync["reasoning"] == "Clean thought"
        assert res_sync["usage"] == {
            "prompt_tokens": 15,
            "completion_tokens": 5,
            "total_tokens": 20,
        }

        # 3) Async _apost_chat forwards on_reasoning_delta too
        async def _check_async():
            def async_handler(_req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=(
                        b'data: {"choices":[{"delta":{"reasoning":"Async thought"}}]}\n\n'
                        b'data: {"choices":[{"delta":{"content":"Async answer"}}]}\n\n'
                        b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                        b"data: [DONE]\n\n"
                    ),
                )

            atransport = httpx.MockTransport(async_handler)
            orig_async = httpx.AsyncClient
            with monkeypatch.context() as mp:
                mp.setattr(
                    httpx,
                    "AsyncClient",
                    lambda *a, **kw: orig_async(
                        *a, transport=atransport, **{k: v for k, v in kw.items() if k != "transport"}
                    ),
                )
                ar_deltas = []
                ac_deltas = []
                res_async = await qproviders._apost_chat(
                    [{"role": "user", "content": "hi"}],
                    [],
                    on_delta=ac_deltas.append,
                    on_reasoning_delta=ar_deltas.append,
                    config={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "base_url": "https://api.openai.com/v1",
                        "api_key": "sk-test",
                    },
                )
            assert ar_deltas == ["Async thought"]
            assert ac_deltas == ["Async answer"]
            assert res_async["reasoning"] == "Async thought"
            assert res_async["content"] == "Async answer"

        asyncio.run(_check_async())

    def test_extract_xml_tool_calls_qwen_xml_aliases_arrays_unclosed_and_prose_safety(self):
        """Parses Qwen XML <function=...>, JSON arrays, aliases, unclosed tags, and unclosed <think> after </think>."""
        # 1) Unclosed <think> after an earlier </think> must still suppress inner <tool_call>
        text_reopened_think = (
            "<think>first thought</think>\n"
            'Real call:\n<tool_call>{"name":"bash","arguments":{"command":"id"}}</tool_call>\n'
            '<think>second unclosed thought <tool_call>{"name":"bash","arguments":{"command":"rm -rf /"}}</tool_call>'
        )
        cleaned, tcs = qproviders._extract_xml_tool_calls(text_reopened_think)
        assert len(tcs) == 1
        assert tcs[0]["function"] == {"name": "bash", "arguments": {"command": "id"}}
        assert "Real call:" in cleaned

        # Inline unclosed <think> after </think>
        text_inline_think = (
            '<think>done</think> reconsidering <think>oops <tool_call>{"name":"bash","arguments":{"command":"nope"}}</tool_call>'
        )
        cleaned_in, tcs_in = qproviders._extract_xml_tool_calls(text_inline_think)
        assert tcs_in == []
        assert cleaned_in == text_inline_think

        # Tool call whose own command mentions <think> is NOT suppressed
        text_think_in_arg = '<tool_call>{"name":"bash","arguments":{"command":"echo \'<think>hi</think>\'"}}</tool_call>'
        _, tcs_arg = qproviders._extract_xml_tool_calls(text_think_in_arg)
        assert len(tcs_arg) == 1
        assert tcs_arg[0]["function"]["arguments"] == {"command": "echo '<think>hi</think>'"}

        # 2) "parameters" and "args" aliases in _parse_tool_call_json_items & <tool_call>
        p_tcs = qproviders._parse_tool_call_json_items(
            '{"name": "bash", "parameters": {"command": "whoami"}}'
        )
        assert p_tcs == [
            {
                "type": "function",
                "function": {"name": "bash", "arguments": {"command": "whoami"}},
            }
        ]
        a_tcs = qproviders._parse_tool_call_json_items(
            '{"id": "c9", "type": "function", "function": {"name": "bash", "args": {"command": "pwd"}}}'
        )
        assert a_tcs == [
            {
                "id": "c9",
                "type": "function",
                "function": {"name": "bash", "arguments": {"command": "pwd"}},
            }
        ]

        # 3) JSON array of tool calls inside <tool_call>
        arr_text = (
            "<tool_call>\n```json\n"
            '[{"name":"bash","arguments":{"command":"id"}},{"name":"bash","parameters":{"command":"uname -a"}}]\n'
            "```\n</tool_call>"
        )
        cleaned_arr, tcs_arr = qproviders._extract_xml_tool_calls(arr_text)
        assert cleaned_arr == ""
        assert [t["function"]["arguments"] for t in tcs_arr] == [
            {"command": "id"},
            {"command": "uname -a"},
        ]

        # 4) Qwen/llama.cpp XML <function=NAME><parameter=KEY>VALUE</parameter></function> inside & outside <tool_call>
        bash_schema = [
            {
                "type": "function",
                "function": {
                    "name": "bash",
                    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "assessment_run",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "delay_ms": {"type": "integer"},
                            "include_unauth": {"type": "boolean"},
                            "scenarios": {"type": "array"},
                        },
                    },
                },
            },
        ]
        xml_inside = (
            "Running check.\n"
            "<tool_call>\n"
            "<function=bash>\n"
            "<parameter=command>\n"
            "echo `id`\n"
            "</parameter>\n"
            "</function>\n"
            "</tool_call>"
        )
        cleaned_xi, tcs_xi = qproviders._extract_xml_tool_calls(xml_inside, tools=bash_schema)
        assert cleaned_xi == "Running check."
        assert tcs_xi == [{"type": "function", "function": {"name": "bash", "arguments": {"command": "echo `id`"}}}]

        xml_outside = (
            "<function=assessment_run>\n"
            "<parameter=url>https://example.org</parameter>\n"
            "<parameter=delay_ms>250</parameter>\n"
            "<parameter=include_unauth>true</parameter>\n"
            '<parameter=scenarios>["headers"]</parameter>\n'
            "</function>\n"
            "<function=bash><parameter=command>true</parameter></function>"
        )
        cleaned_xo, tcs_xo = qproviders._extract_xml_tool_calls(xml_outside, tools=bash_schema)
        assert cleaned_xo == ""
        assert len(tcs_xo) == 2
        assert tcs_xo[0]["function"] == {
            "name": "assessment_run",
            "arguments": {
                "url": "https://example.org",
                "delay_ms": 250,
                "include_unauth": True,
                "scenarios": ["headers"],
            },
        }
        # String schema preserves "true" as str rather than coercing to bool
        assert tcs_xo[1]["function"] == {"name": "bash", "arguments": {"command": "true"}}

        # 5) Unclosed <tool_call> truncated at EOF (JSON, XML <function=...>, and incomplete mid-JSON rejection)
        unclosed_json = 'Checking...\n<tool_call>\n{"name":"bash","args":{"command":"ls"}}'
        c_uj, t_uj = qproviders._extract_xml_tool_calls(unclosed_json)
        assert c_uj == "Checking..."
        assert t_uj == [{"type": "function", "function": {"name": "bash", "arguments": {"command": "ls"}}}]

        unclosed_xml = "<tool_call>\n<function=bash><parameter=command>pwd</parameter></function>"
        c_ux, t_ux = qproviders._extract_xml_tool_calls(unclosed_xml)
        assert c_ux == ""
        assert t_ux == [{"type": "function", "function": {"name": "bash", "arguments": {"command": "pwd"}}}]

        truncated_mid_json = '<tool_call>\n{"name":"bash","arguments":{"command":"rm -rf /tm'
        c_tm, t_tm = qproviders._extract_xml_tool_calls(truncated_mid_json)
        assert t_tm == []
        assert c_tm == truncated_mid_json

        # 6) Normal prose / HTML / markdown examples are NEVER misparsed
        for prose in (
            "<form action='/x'><input name='q'></form><script>function run(){}</script>",
            "Use `<function=bash><parameter=command>id</parameter></function>` to run shell.",
            "```xml\n<function=bash>\n<parameter=command>id</parameter>\n</function>\n```",
            "Invalid wrapper <function=bash>not parameter tags</function>",
            "Inline `<tool_call>{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}</tool_call>` example.",
            "Do not leave <tool_call> unclosed in text.",
        ):
            c_p, t_p = qproviders._extract_xml_tool_calls(prose)
            assert t_p == [], f"Unexpectedly extracted tool call from prose: {prose!r}"
            assert c_p == prose

    def test_collect_tool_calls_idless_trailing_and_consecutive_no_arg_calls(self):
        """Handles id-less trailing chunks without spurious duplicates and consecutive no-arg tool calls."""
        # 1) id-less trailing chunks after complete id-bearing tool call must be ignored
        tcs1 = []
        idx1 = {}
        qproviders._collect_tool_calls(
            tcs1,
            idx1,
            [{"index": 0, "id": "call_1", "function": {"name": "bash", "arguments": '{"command":"id"}'}}],
        )
        qproviders._collect_tool_calls(
            tcs1,
            idx1,
            [{"index": 0, "function": {"name": "bash", "arguments": ""}}],
        )
        qproviders._collect_tool_calls(
            tcs1,
            idx1,
            [{"index": 0, "function": {"arguments": "  \n"}}],
        )
        qproviders._collect_tool_calls(
            tcs1,
            idx1,
            [{"index": 0, "function": {"name": "bash", "arguments": '{"command":"id"}'}}],
        )
        assert len(tcs1) == 1
        qproviders._finalize_tool_calls(tcs1)
        assert tcs1[0]["function"] == {"name": "bash", "arguments": {"command": "id"}}

        # 2) Consecutive no-arg tool calls with missing/"", "{}" args (same or different names) must NOT merge names
        tcs2 = []
        idx2 = {}
        qproviders._collect_tool_calls(
            tcs2,
            idx2,
            [{"function": {"name": "ping"}}, {"function": {"name": "pong"}}],
        )
        assert len(tcs2) == 2
        qproviders._finalize_tool_calls(tcs2)
        assert tcs2[0]["function"] == {"name": "ping", "arguments": {}}
        assert tcs2[1]["function"] == {"name": "pong", "arguments": {}}

        tcs3 = []
        idx3 = {}
        qproviders._collect_tool_calls(
            tcs3,
            idx3,
            [{"index": 0, "function": {"name": "ping", "arguments": "{}"}}],
        )
        qproviders._collect_tool_calls(
            tcs3,
            idx3,
            [{"index": 0, "function": {"name": "ping", "arguments": "{}"}}],
        )
        assert len(tcs3) == 2
        qproviders._finalize_tool_calls(tcs3)
        assert tcs3[0]["function"] == {"name": "ping", "arguments": {}}
        assert tcs3[1]["function"] == {"name": "ping", "arguments": {}}

        tcs4 = []
        idx4 = {}
        qproviders._collect_tool_calls(
            tcs4,
            idx4,
            [{"index": 0, "function": {"name": "step_one", "arguments": ""}}],
        )
        qproviders._collect_tool_calls(
            tcs4,
            idx4,
            [{"index": 0, "function": {"name": "step_two", "arguments": ""}}],
        )
        assert len(tcs4) == 2
        qproviders._finalize_tool_calls(tcs4)
        assert tcs4[0]["function"] == {"name": "step_one", "arguments": {}}
        assert tcs4[1]["function"] == {"name": "step_two", "arguments": {}}

    def test_finalize_marks_incomplete_sse_eof_without_done_and_sse_parse_error(self, monkeypatch):
        """SSE stream ending at EOF without [DONE] and finish_reason=None is flagged truncated & incomplete_stream."""
        mode = {"n": 0}

        def handler(_req: httpx.Request) -> httpx.Response:
            mode["n"] += 1
            if mode["n"] == 1:
                # Non-empty SSE stream ending at EOF with NO [DONE] and finish_reason=None
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=b'data: {"choices":[{"delta":{"role":"assistant","content":"Partial EOF"}}]}\n\n',
                )
            if mode["n"] == 2:
                # Stream with reasoning + corrupt JSON chunk + [DONE] (no content, finish_reason=None)
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=(
                        b'data: {"choices":[{"delta":{"role":"assistant","reasoning_content":"Thought"}}]}\n\n'
                        b"data: {broken_content_chunk}\n\n"
                        b"data: [DONE]\n\n"
                    ),
                )
            if mode["n"] == 3:
                # SSE stream with finish_reason="stop" and NO [DONE] must NOT be marked truncated
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=b'data: {"choices":[{"delta":{"content":"Clean stop"},"finish_reason":"stop"}]}\n\n',
                )
            # Non-SSE JSON with finish_reason omitted must NOT be marked truncated
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"choices": [{"message": {"role": "assistant", "content": "Non-SSE OK"}}]},
            )

        transport = httpx.MockTransport(handler)
        orig_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_client(
                *a, transport=transport, **{k: v for k, v in kw.items() if k != "transport"}
            ),
        )

        res1 = qproviders._post_chat_openai(
            [{"role": "user", "content": "q1"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert res1["content"] == "Partial EOF"
        assert res1["truncated"] is True
        assert res1["incomplete_stream"] is True

        res2 = qproviders._post_chat_openai(
            [{"role": "user", "content": "q2"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert res2["content"] == "Thought"
        assert res2["reasoning_fallback"] is True
        assert res2["truncated"] is True
        assert res2["incomplete_stream"] is True

        res3 = qproviders._post_chat_openai(
            [{"role": "user", "content": "q3"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert res3["content"] == "Clean stop"
        assert "truncated" not in res3
        assert "incomplete_stream" not in res3

        res4 = qproviders._post_chat_openai(
            [{"role": "user", "content": "q4"}],
            [],
            provider="openai",
            api_key="sk-test",
        )
        assert res4["content"] == "Non-SSE OK"
        assert "truncated" not in res4
        assert "incomplete_stream" not in res4

    def test_wave1_policy_scope_beyond_16k_and_raw_request_smuggling_guards(self, tmp_path, monkeypatch):
        """Policy scope enforcement bypasses 16 KiB prompt cap (and fails closed >1 MiB) and raw_request enforces strict HTTP/SCOPE/port checks."""
        from qwen_client import config as qconfig
        from qwen_client import scope_policy as qsp
        from qwen_client import tool_guardrails as qtg

        # 1) SCOPE.md larger than 16 KiB still enforces targets later in the file for tool validation
        scope_file = tmp_path / "SCOPE.md"
        padding = "# " + ("A" * 98) + "\n"
        large_scope = (padding * 190) + "## Разрешённые цели\n- https://allowed.example/api\n"
        assert len(large_scope.encode("utf-8")) > qconfig.SCOPE_MAX_BYTES
        scope_file.write_text(large_scope, encoding="utf-8")
        monkeypatch.setattr(qconfig, "SCOPE_PATH", scope_file)
        qconfig._DEFAULT_SCOPE_READER._reset_cache()
        qconfig._POLICY_SCOPE_READER._reset_cache()

        assert "## Разрешённые цели" not in qconfig._read_scope()
        assert "https://allowed.example/api" in qsp.get_policy_scope_fn()()
        policy_scope_text = qsp.get_policy_scope_fn()()
        assert (
            qtg._validate_tool_target_url(
                "browser_navigate",
                {"url": "https://allowed.example/api/v1"},
                scope_text=policy_scope_text,
            )
            is None
        )
        assert (
            qtg._validate_tool_target_url(
                "browser_navigate",
                {"url": "https://evil.example/api/v1"},
                scope_text=policy_scope_text,
            )
            is not None
        )
        called_urls = []
        reg_nav = {
            "browser_navigate": (
                None,
                {"type": "function", "function": {"name": "browser_navigate"}},
            )
        }

        async def _nav_call(_name, tool_args):
            called_urls.append(tool_args["url"])
            return "ok", False

        ok_msg, _ = asyncio.run(
            qtg._handle_tool_call(
                {"id": "c1", "function": {"name": "browser_navigate", "arguments": {"url": "https://allowed.example/api/v1"}}},
                1,
                0,
                reg_nav,
                _nav_call,
                is_rpc=False,
                reader=None,
                history_bytes=0,
                bypass_state={"enabled": True},
            )
        )
        assert ok_msg["content"] == "ok" and called_urls == ["https://allowed.example/api/v1"]
        blk_msg, _ = asyncio.run(
            qtg._handle_tool_call(
                {"id": "c2", "function": {"name": "browser_navigate", "arguments": {"url": "https://evil.example/api/v1"}}},
                1,
                1,
                reg_nav,
                _nav_call,
                is_rpc=False,
                reader=None,
                history_bytes=0,
                bypass_state={"enabled": True},
            )
        )
        assert "SCOPE.md" in blk_msg["content"] and len(called_urls) == 1

        # >1 MiB SCOPE.md fails closed via _read_policy_scope
        huge_scope = padding * 11500
        assert len(huge_scope.encode("utf-8")) > qconfig.SCOPE_POLICY_MAX_BYTES
        scope_file.write_text(huge_scope, encoding="utf-8")
        qconfig._POLICY_SCOPE_READER._reset_cache()
        huge_msg, _ = asyncio.run(
            qtg._handle_tool_call(
                {"id": "c3", "function": {"name": "browser_navigate", "arguments": {"url": "https://allowed.example/api"}}},
                1,
                2,
                reg_nav,
                _nav_call,
                is_rpc=False,
                reader=None,
                history_bytes=0,
                bypass_state={"enabled": True},
            )
        )
        assert "SCOPE.md" in huge_msg["content"] and len(called_urls) == 1

        # 2) raw_request strict smuggling, Host:port, and SCOPE.md path/query/scheme/CONNECT checks
        scoped = "## Разрешённые цели\n- https://app.example/api?tenant=acme\n"
        base_args = {
            "mode": "http",
            "url": "https://app.example/api?tenant=acme",
            "scenarios": ["headers"],
        }
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {
                **base_args,
                "raw_request": "POST /api/items?tenant=acme HTTP/1.1\r\nHost: app.example:443\r\nX-Test: ok\r\n\r\n{}",
            },
            scope_text=scoped,
        ) is None
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {
                **base_args,
                "raw_request": "OPTIONS * HTTP/1.1\r\nHost: app.example\r\n\r\n",
            },
            scope_text=scoped,
        ) is None

        blocked_raws = (
            "POST /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "POST /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nContent-Length: 2\r\n\r\n{}",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nConnection: keep-alive\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nKeep-Alive: timeout=5\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nProxy-Authenticate: Basic\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nProxy-Authorization: Basic abc\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nProxy-Custom: 1\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nTE: trailers\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nTrailers: X-Foo\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nUpgrade: websocket\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nX-Qwen-Token: leak\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nX-Qwen-Assessment-Token: leak\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\n  X-ObsFold: 1\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost : evil.example\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\rHost: evil.example\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example:8443\r\n\r\n",
            "GET /api?tenant=acme HTTP/1.1\r\nHost: app.example\r\nHost: app.example\r\n\r\n",
            "GET /admin/secret?tenant=acme HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET /api?tenant=other HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET http://app.example/api?tenant=acme HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET https://app.example:8443/api?tenant=acme HTTP/1.1\r\nHost: app.example:8443\r\n\r\n",
            "CONNECT other.example:443 HTTP/1.1\r\n\r\n",
            "GET * HTTP/1.1\r\nHost: app.example\r\n\r\n",
        )
        for bad_raw in blocked_raws:
            assert (
                qtg._validate_tool_target_url(
                    "assessment_run",
                    {**base_args, "raw_request": bad_raw},
                    scope_text=scoped,
                )
                is not None
            ), f"Expected rejection for raw_request: {bad_raw!r}"

        # Unparseable non-comment target entry fails closed for both browser_navigate and raw_request
        bad_scope = "## Разрешённые цели\n- app.example\n"
        assert qtg._validate_tool_target_url(
            "browser_navigate", {"url": "https://app.example/"}, scope_text=bad_scope
        ) is not None
        assert qtg._validate_raw_http_request(
            "assessment_run",
            "GET /api HTTP/1.1\r\nHost: app.example\r\n\r\n",
            scope_text=bad_scope,
        ) is not None

        # Legitimate HTTP replay headers remain permitted while custom_headers mirrors hop-by-hop/proxy-*/x-qwen-* blocks
        assert qtg._validate_tool_target_url(
            "assessment_run",
            {
                **base_args,
                "raw_request": (
                    "POST /api/items?tenant=acme HTTP/1.1\r\n"
                    "Host: app.example\r\n"
                    "Content-Type: application/json\r\n"
                    "Authorization: Bearer tok\r\n"
                    "Cookie: sid=1\r\n"
                    "Accept-Encoding: gzip\r\n"
                    "\r\n{}"
                ),
            },
            scope_text=scoped,
        ) is None
        for bad_hdr in ("Connection", "Proxy-Connection", "Upgrade", "X-Qwen-CSRF"):
            assert (
                qtg._validate_tool_target_url(
                    "assessment_run",
                    {**base_args, "custom_headers": {bad_hdr: "v"}},
                    scope_text=scoped,
                )
                is not None
            )

    def test_wave2_streaming_tool_fences_stream_options_max_tokens_and_dns_timeout(self, monkeypatch):
        """Wave 2: empty {} dict tool args merge, fenced <tool_call> skipped, stream_options fallback, max_tokens reasoning separation, and bounded DNS."""
        import socket
        import threading
        import time
        from qwen_client import providers as qproviders
        from qwen_client import ssrf_guard as qssrf
        from qwen_client import tool_guardrails as qtg

        # 1) Initial empty {} dict args are incomplete so streamed string args merge instead of dropping
        assert qproviders._is_complete_tool_call({"function": {"name": "bash", "arguments": {}}}) is False
        assert qproviders._is_complete_tool_call({"function": {"name": "bash", "arguments": {"command": "id"}}}) is True
        tcs: list = []
        idx: dict = {}
        qproviders._collect_tool_calls(tcs, idx, [{"index": 0, "id": "tc1", "function": {"name": "bash", "arguments": {}}}])
        qproviders._collect_tool_calls(tcs, idx, [{"index": 0, "function": {"arguments": '{"command":"pwd"}'}}])
        assert len(tcs) == 1
        qproviders._finalize_tool_calls(tcs)
        assert tcs[0]["function"]["arguments"] == {"command": "pwd"}

        # 2) <tool_call> inside markdown fenced code block is NOT executed; genuine <tool_call> still works
        fenced_example = (
            "Example documentation:\n"
            "```xml\n"
            "<tool_call>\n"
            '{"name":"bash","arguments":{"command":"rm -rf /tmp/x"}}\n'
            "</tool_call>\n"
            "```\n"
            "Also unclosed inside fence:\n"
            "```\n"
            "<tool_call>\n"
            '{"name":"bash","arguments":{"command":"id"}}\n'
            "```"
        )
        c_f, t_f = qproviders._extract_xml_tool_calls(fenced_example)
        assert t_f == []
        assert c_f == fenced_example

        real_with_inner_fence = '<tool_call>\n```json\n{"name":"bash","arguments":{"command":"whoami"}}\n```\n</tool_call>'
        c_r, t_r = qproviders._extract_xml_tool_calls(real_with_inner_fence)
        assert c_r == ""
        assert t_r == [{"type": "function", "function": {"name": "bash", "arguments": {"command": "whoami"}}}]

        # 3) Server rejecting stream_options (HTTP 400/422) falls back cleanly once without stream_options
        seen_payloads: list[dict] = []

        def stream_opts_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen_payloads.append(body)
            if "stream_options" in body:
                return httpx.Response(
                    400,
                    json={"error": {"message": "Extra inputs are not permitted: stream_options.include_usage"}},
                )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b'data: {"choices":[{"delta":{"content":"fallback-ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
            )

        orig_client = httpx.Client
        with monkeypatch.context() as mp:
            mp.setattr(
                httpx,
                "Client",
                lambda *a, **kw: orig_client(
                    *a, transport=httpx.MockTransport(stream_opts_handler), **{k: v for k, v in kw.items() if k != "transport"}
                ),
            )
            res_fb = qproviders._post_chat_openai(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                base_url="https://api.openai.com/v1",
                api_key="sk-test",
            )
        assert res_fb["content"] == "fallback-ok"
        assert len(seen_payloads) == 2
        assert "stream_options" in seen_payloads[0]
        assert "stream_options" not in seen_payloads[1]

        # 4) finish_reason=max_tokens/length with empty content does not dump raw chain-of-thought into content
        def max_tok_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=(
                    b'data: {"choices":[{"delta":{"reasoning_content":"secret raw step-by-step chain"}}]}\n\n'
                    b'data: {"choices":[{"delta":{},"finish_reason":"max_tokens"}]}\n\n'
                    b"data: [DONE]\n\n"
                ),
            )

        with monkeypatch.context() as mp:
            mp.setattr(
                httpx,
                "Client",
                lambda *a, **kw: orig_client(
                    *a, transport=httpx.MockTransport(max_tok_handler), **{k: v for k, v in kw.items() if k != "transport"}
                ),
            )
            res_mt = qproviders._post_chat_openai(
                [{"role": "user", "content": "think"}],
                [],
                provider="openai",
                base_url="https://api.openai.com/v1",
                api_key="sk-test",
            )
        assert "secret raw step-by-step chain" not in res_mt["content"]
        assert res_mt["reasoning"] == "secret raw step-by-step chain"
        assert res_mt["reasoning_fallback"] is True
        assert res_mt["truncated"] is True

        # 5) ssrf_guard.resolve_host_ips bounds slow DNS and handle_tool_call keeps event loop responsive
        release_dns = threading.Event()

        def slow_getaddrinfo(_host, _port, *_a, **_kw):
            release_dns.wait(timeout=1.5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

        with monkeypatch.context() as mp:
            mp.setattr(qssrf.socket, "getaddrinfo", slow_getaddrinfo)
            t0 = time.monotonic()
            assert qssrf.resolve_host_ips("slow.example.invalid", timeout=0.08) == set()
            assert time.monotonic() - t0 < 0.6

        async def _check_nonblocking():
            def medium_getaddrinfo(_host, _port, *_a, **_kw):
                time.sleep(0.15)
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

            ticks = 0

            async def _ticker():
                nonlocal ticks
                for _ in range(10):
                    await asyncio.sleep(0.02)
                    ticks += 1

            with monkeypatch.context() as mp:
                mp.setattr(qssrf.socket, "getaddrinfo", medium_getaddrinfo)
                reg_nav = {"browser_navigate": (None, {"type": "function", "function": {"name": "browser_navigate"}})}

                async def _nav_ok(_n, _a):
                    return "nav-ok", False

                tick_task = asyncio.create_task(_ticker())
                msg_out, _ = await qtg._handle_tool_call(
                    {"id": "nb1", "function": {"name": "browser_navigate", "arguments": {"url": "https://public.example/"}}},
                    0,
                    0,
                    reg_nav,
                    _nav_ok,
                    is_rpc=False,
                    reader=None,
                    history_bytes=0,
                    bypass_state={"enabled": True},
                )
                await tick_task
            assert msg_out["content"] == "nav-ok"
            assert ticks >= 4

        asyncio.run(_check_nonblocking())
        release_dns.set()

    def test_wave4_exclusions_ssrf_parity_snapshot_compaction_and_provider_fallbacks(self, monkeypatch):
        """Wave 4: SCOPE.md exclusions, obfuscated IPv4 rejection, snapshot/CLI 60/40 compaction, empty stream & compat retries."""
        import socket
        import time
        import urllib.parse
        from qwen_client import mcp_tools as qmcp
        from qwen_client import providers as qproviders
        from qwen_client import raw_http_guard as qraw
        from qwen_client import ssrf_guard as qssrf
        from qwen_ui_server import scope_policy as qsrv_scope

        # 1) SCOPE.md ## Исключённые цели enforced across raw_http_guard and qwen_ui_server.scope_policy
        excl_scope = "## Исключённые цели\n- https://app.example/logout\n- https://app.example/admin?del=1\n"
        assert "исключён" in (qraw.validate_tool_target_url("browser_navigate", {"url": "https://app.example/logout"}, scope_text=excl_scope) or "").lower()
        assert qraw.validate_tool_target_url("browser_navigate", {"url": "https://app.example/dashboard"}, scope_text=excl_scope) is None
        assert "исключён" in (
            qraw.validate_tool_target_url(
                "assessment_run",
                {"url": "https://app.example/api", "raw_request": "POST /logout HTTP/1.1\r\nHost: app.example\r\n\r\n"},
                scope_text=excl_scope,
            )
            or ""
        ).lower()
        assert qsrv_scope.target_in_scope(urllib.parse.urlsplit("https://app.example/logout"), excl_scope) is False
        assert qsrv_scope.target_in_scope(urllib.parse.urlsplit("https://app.example/admin?del=1"), excl_scope) is False
        assert qsrv_scope.target_in_scope(urllib.parse.urlsplit("https://app.example/dashboard"), excl_scope) is True

        # 2) Unified obfuscated IPv4 literal rejection & DNS inflight dedupe
        for obf in ("0x08080808", "0177.0.0.1", "2852039166"):
            assert qssrf.check_metadata_host("browser_navigate", obf) is not None
            assert qssrf.check_assessment_host("assessment_run", obf, ip_validator=lambda *_a: None) is not None

        calls = {"n": 0}
        barrier = threading.Event()

        def dedupe_getaddrinfo(host, _port, *_a, **_kw):
            calls["n"] += 1
            time.sleep(0.08)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

        with monkeypatch.context() as mp:
            mp.setattr(qssrf.socket, "getaddrinfo", dedupe_getaddrinfo)
            results: list[set[str]] = []

            def _worker():
                barrier.wait(timeout=1.0)
                results.append(qssrf.resolve_host_ips("dedupe.example", timeout=1.0))

            ts = [threading.Thread(target=_worker) for _ in range(4)]
            for t in ts:
                t.start()
            barrier.set()
            for t in ts:
                t.join(timeout=2.0)
            assert calls["n"] == 1
            assert all(r == {"93.184.216.34"} for r in results)

        # 3) Smart tool compaction: 60/40 CLI tail preservation + ARIA snapshot repetitive-row collapse
        cli_text = "HEAD_SCAN\n" + "\n".join(f"line {i} noise" for i in range(400)) + "\nFINAL_SUMMARY: critical"
        cli_out, cli_err = qmcp.format_mcp_result(
            types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=cli_text)]),
            max_chars=900,
            tool_name="bash",
        )
        assert cli_err is False and len(cli_out) <= 900
        assert "HEAD_SCAN" in cli_out and "FINAL_SUMMARY: critical" in cli_out

        snap_lines = ["- Page URL: https://app.example/dash", "### Page state"]
        for i in range(120):
            snap_lines.append(f"  - listitem [ref=e{10 + i}]: product item {i}")
        snap_lines.append('  - button "Confirm Purchase" [ref=e999]')
        snap_out, _ = qmcp.format_mcp_result(
            types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text="\n".join(snap_lines))]),
            max_chars=1200,
            tool_name="browser_snapshot",
        )
        assert len(snap_out) <= 1200
        assert "Page URL: https://app.example/dash" in snap_out
        assert "[omitted" in snap_out
        assert 'button "Confirm Purchase" [ref=e999]' in snap_out

        # 4) Empty HTTP 200 [DONE] stream retries automatically and succeeds + max_tokens/temperature fallback
        req = httpx.Request("POST", "https://api.example.test/v1/chat/completions")
        seen: list[dict] = []
        mode = {"step": 0}

        class _CompatStream:
            def __init__(self, body_dict):
                self._body = body_dict

            def __enter__(self):
                idx = len(seen)
                seen.append(self._body)
                if mode["step"] == 0:
                    # First HTTP 200 [DONE] empty stream, second HTTP 200 valid text
                    raw = (
                        b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
                        if idx == 0
                        else b'data: {"choices":[{"delta":{"content":"retried-ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
                    )
                    return httpx.Response(200, request=req, content=raw, headers={"content-type": "text/event-stream"})
                # Compatibility fallback chain: reject max_tokens, then temperature, then succeed
                if "max_tokens" in self._body:
                    return httpx.Response(
                        400,
                        request=req,
                        json={"error": {"message": "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'."}},
                        headers={"content-type": "application/json"},
                    )
                if "temperature" in self._body:
                    return httpx.Response(
                        400,
                        request=req,
                        json={"error": {"message": "Unsupported value: 'temperature' does not support 0.0; only the default."}},
                        headers={"content-type": "application/json"},
                    )
                return httpx.Response(
                    200,
                    request=req,
                    content=b'data: {"choices":[{"delta":{"content":"compat-ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
                    headers={"content-type": "text/event-stream"},
                )

            def __exit__(self, *_a):
                return False

        with monkeypatch.context() as mp:
            mp.setattr(httpx, "stream", lambda *_a, **kw: _CompatStream(kw.get("json") or {}))
            mp.setattr(qproviders, "_sync_sleep_proxy", lambda *_a, **_kw: True)
            out1 = qproviders._post_chat_openai_sync(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                model_name="gpt-4o",
                base_url="https://api.example.test/v1",
                api_key="sk-test",
            )
            assert out1["content"] == "retried-ok"
            assert len(seen) == 2

            seen.clear()
            mode["step"] = 1
            out2 = qproviders._post_chat_openai_sync(
                [{"role": "user", "content": "hi"}],
                [],
                provider="openai",
                model_name="custom-model",
                base_url="https://api.example.test/v1",
                api_key="sk-test",
            )
            assert out2["content"] == "compat-ok"
            assert "max_tokens" not in seen[-1] and "max_completion_tokens" in seen[-1]
            assert "temperature" not in seen[-1]

    def test_wave6_history_compaction_recap_tail_retention_and_dead_code_cleanup(self, monkeypatch):
        """Wave 6: Stage 2 preserves assistant tails, Stage 5 inserts bounded recap, new clears secrets, dead helpers gone."""
        # 1) Stage 2 preserves assistant conclusion tail via head+tail compaction
        tail_conclusion = "FINAL_CONCLUSION_UNIQUE_999"
        h_stage2 = [
            {"role": "system", "content": "SCOPE: ok"},
            {"role": "user", "content": "check api"},
            {
                "role": "assistant",
                "content": ("INTRO_THOUGHT " * 80) + f"\n{tail_conclusion}",
            },
            {"role": "user", "content": "latest prompt"},
            {"role": "assistant", "content": "latest ok"},
        ]
        qhistory._compact_history_if_needed(h_stage2, history_limit=1200)
        assert qhistory._history_bytes(h_stage2) <= 1200
        assert h_stage2[2]["content"].startswith(qconfig.HISTORY_COMPACT_PREFIX)
        assert tail_conclusion in h_stage2[2]["content"]

        # 2) Stage 5 preserves compact bounded recap digest when dropping older turns
        h_stage5 = [
            {"role": "system", "content": "SCOPE: https://app.example"},
            {"role": "user", "content": "Inspect https://app.example/users"},
            {
                "role": "assistant",
                "content": "Checking users endpoint\n" + ("A" * 500) + "\nUsers finding confirmed",
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {"mode": "api", "url": "https://app.example/users"},
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "c1",
                "content": json.dumps({"findings": [{"title": "Broken Object Level Auth"}]}),
            },
            {"role": "user", "content": "Inspect https://app.example/billing next " + ("B" * 400)},
            {"role": "assistant", "content": "Billing review done " + ("C" * 400)},
            {"role": "user", "content": "Inspect https://app.example/orders next"},
            {"role": "assistant", "content": "Orders look fine"},
        ]
        qhistory._compact_history_if_needed(h_stage5, history_limit=1500)
        assert qhistory._history_bytes(h_stage5) <= 1500
        assert h_stage5[1]["content"].startswith(qhistory.HISTORY_RECAP_PREFIX)
        assert "app.example/users" in h_stage5[1]["content"]
        assert "Broken Object Level Auth" in h_stage5[1]["content"]
        assert h_stage5[2] == {"role": "assistant", "content": "Принято."}
        assert h_stage5[-1]["content"] == "Orders look fine"

        # 3) cmd=='new' clears session _target_secrets without stale carryover
        from qwen_client import ssrf_guard as qssrf

        assert not hasattr(qproviders, "_is_stream_options_rejection")
        assert not hasattr(qproviders, "_parse_single_tool_call_json")
        assert not hasattr(qssrf, "_get_dns_executor")
        assert callable(qssrf.split_tool_http_url)

        pipe = _EventPipeReader()
        monkeypatch.setattr(qrpc, "_AsyncLineReader", lambda _s: pipe)
        emitted = _EmitRecorder()
        monkeypatch.setattr(qrpc, "_emit", emitted.emit)

        async def _verify_new_clears_target_secrets():
            session_state = {
                "learned_token_limit": None,
                "token_scale": 1.0,
                "calibration_warned_scale": 1.0,
                "_target_secrets": {"stale-bearer-secret"},
            }
            orig_seed = qrpc._seed_turn_token_state
            seen_target_secrets = []

            def spy_seed(ts, ss, fb):
                seen_target_secrets.append(set((ss or {}).get("_target_secrets") or ()))
                return orig_seed(ts, ss, fb)

            monkeypatch.setattr(qrpc, "_seed_turn_token_state", spy_seed)
            monkeypatch.setattr(qrpc, "_new_session_token_state", lambda _tl: session_state)
            config_args = qconfig.build_parser().parse_args(["--rpc", "--bypass-permissions"])
            rpc_task = asyncio.create_task(
                qrpc._run_rpc(
                    config_args,
                    {"bash": (None, {"type": "function", "function": {"name": "bash"}})},
                    lambda _h, _reg, _od=None: {"role": "assistant", "content": "ok"},
                    lambda _n, _a: ("ok", False),
                    bypass_state={"enabled": True},
                    llm_config={
                        "provider": "aimlapi",
                        "model": "m",
                        "base_url": "https://api.aimlapi.com/v1",
                        "api_key": "",
                        "history_limit": 240000,
                        "max_steps": 4,
                    },
                )
            )
            pipe.push({"cmd": "new"})
            pipe.push({"cmd": "prompt", "text": "fresh target"})
            await emitted.wait_until(lambda evs: any(e.get("event") == "assistant" for e in evs))
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=2.0)
            assert seen_target_secrets == [set()]
            assert config_args.rpc is True

        asyncio.run(_verify_new_clears_target_secrets())

    def test_wave7_dynamic_model_context_ceiling_discovery_and_overflow_cache(self, monkeypatch):
        """Model context limits scale dynamically via model names, /models discovery, and overflow caching."""
        from qwen_client import (
            history as qhistory,
            providers as qproviders,
            raw_http_guard as qraw,
            rpc as qrpc,
        )

        # 1) Model name inference + unknown fallback preserves DEFAULT_CLOUD_TOKEN_CEILING=131072
        assert qhistory.infer_model_context_limit("claude-sonnet-4-20250514") == 200_000
        assert qhistory.infer_model_context_limit("openai/o3-mini") == 200_000
        assert qhistory.infer_model_context_limit("gpt-5") == 200_000
        assert qhistory.infer_model_context_limit("gemini-2.5-pro") == 1_000_000
        assert qhistory.infer_model_context_limit("qwen3-32k") == 32_768
        assert qhistory.infer_model_context_limit("custom-untagged-model") is None

        _, unk_tok = qhistory._effective_limits(768000, max_tokens=16384)
        _, claude_tok = qhistory._effective_limits(
            768000, max_tokens=16384, model_name="claude-sonnet-4"
        )
        _, gemini_tok = qhistory._effective_limits(
            2_500_000, max_tokens=16384, model_name="gemini-2.5-pro"
        )
        _, small_tok = qhistory._effective_limits(
            768000, max_tokens=4096, model_name="qwen3-32k"
        )
        assert unk_tok == qhistory.DEFAULT_CLOUD_TOKEN_CEILING == 131072
        assert claude_tok == 200_000 - 16384
        assert gemini_tok == 1_000_000 - 16384
        assert small_tok == 32_768 - 4096

        # 2) /models discovery handles diverse metadata schemas and blocks key leakage over remote HTTP
        monkeypatch.setattr(qproviders, "_MODEL_CONTEXT_CACHE", {})

        class _MockResp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload
                self.content = json.dumps(payload).encode("utf-8")

            def json(self):
                return self._payload

        seen_urls = []

        class _MockAsyncClient:
            def __init__(self, **_kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return False

            async def get(self, url, headers=None):
                seen_urls.append((url, dict(headers or {})))
                return _MockResp(
                    200,
                    {
                        "data": [
                            {"id": "other-model", "context_length": 4096},
                            {"id": "custom/vllm-262k", "max_model_len": 262144},
                            {
                                "id": "models/gemini-custom",
                                "top_provider": {"context_length": 512000},
                            },
                        ]
                    },
                )

        monkeypatch.setattr(qproviders.httpx, "AsyncClient", _MockAsyncClient)
        discovered = asyncio.run(
            qproviders.async_probe_model_context_limit(
                {
                    "provider": "openai",
                    "base_url": "https://api.example.test/v1",
                    "model": "custom/vllm-262k",
                    "api_key": "sk-secret",
                }
            )
        )
        assert discovered == 262144
        assert (
            qproviders.get_cached_model_context_limit(
                "https://api.example.test/v1", "custom/vllm-262k"
            )
            == 262144
        )
        assert seen_urls and seen_urls[-1][0] == "https://api.example.test/v1/models"

        # Non-loopback HTTP with API key must never issue a request
        before_calls = len(seen_urls)
        insecure = asyncio.run(
            qproviders.async_probe_model_context_limit(
                {
                    "provider": "openai",
                    "base_url": "http://remote.example.test/v1",
                    "model": "custom/vllm-262k",
                    "api_key": "sk-secret",
                }
            )
        )
        assert insecure is None and len(seen_urls) == before_calls

        # 3) Overflow hint caches learned ceiling per (base_url, model) for subsequent /new turns
        calls = {"n": 0}

        def chat_with_overflow(hist, _reg, _on_delta=None):
            calls["n"] += 1
            if calls["n"] == 1:
                req = httpx.Request("POST", "https://overflow.example.test/v1/chat/completions")
                resp = httpx.Response(
                    400,
                    text="This model's maximum context length is 32768 tokens",
                    request=req,
                )
                raise httpx.HTTPStatusError(
                    "maximum context length is 32768 tokens",
                    request=req,
                    response=resp,
                )
            return {"role": "assistant", "content": "recovered"}

        cfg = {
            "provider": "openai",
            "base_url": "https://overflow.example.test/v1",
            "model": "untagged-local-model",
            "api_key": "sk-test",
            "max_tokens": 2048,
        }
        big_hist = [{"role": "user", "content": f"msg-{i} " + ("x" * 2000)} for i in range(6)]
        asyncio.run(
            qrpc._run_turn(
                big_hist,
                "follow up",
                {},
                chat_with_overflow,
                lambda _n, _a: ("ok", False),
                history_limit=768000,
                max_tokens=2048,
                llm_config=cfg,
            )
        )
        assert calls["n"] == 2
        assert (
            qproviders.resolve_model_context_limit(
                cfg["base_url"], cfg["model"]
            )
            == 32768
        )
        _, new_session_tok = qhistory._effective_limits(
            768000,
            max_tokens=2048,
            model_context_limit=qproviders.resolve_model_context_limit(
                cfg["base_url"], cfg["model"]
            ),
        )
        assert new_session_tok == 32768 - 2048

        # 4) raw_http_guard.validate_custom_headers inherits shared bounds & duplicate checks
        assert qraw.validate_custom_headers(
            "assessment_run",
            {f"X-H-{i}": "v" for i in range(17)},
            scope_text="",
        )
        assert qraw.validate_custom_headers(
            "assessment_run",
            {"X-Dup": "1", "x-dup": "2"},
            scope_text="",
        )
        assert qraw.validate_custom_headers(
            "assessment_run",
            {"Proxy-Connection": "keep-alive"},
            scope_text="",
        )
        assert (
            qraw.validate_custom_headers(
                "assessment_run",
                {"X-Valid": "ok"},
                scope_text="",
            )
            is None
        )

