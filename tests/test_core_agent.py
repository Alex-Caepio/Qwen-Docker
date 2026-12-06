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

    def test_large_scope_capped_for_ollama_history_limit_without_bricking_step_zero(self, monkeypatch):
        """A 16KB SCOPE.md under Ollama's 14KB HISTORY_LIMIT is capped safely with a warning."""
        huge_scope = "Allow: https://example.com/api/v1\n" * 500
        assert len(huge_scope.encode("utf-8")) > qconfig.HISTORY_LIMIT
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
                history_limit=qconfig.HISTORY_LIMIT,
                max_steps=2,
            )
        )
        assert not should_quit
        assert len(seen_histories) == 1
        assert h[-1]["content"] == "Готово"
        assert "[SCOPE.md truncated to fit history_limit]" in h[0]["content"]
        assert qhistory._history_bytes(h[:2]) <= qconfig.HISTORY_LIMIT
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
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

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

    def test_is_official_openai_url_and_post_chat_openai_blocks_remote_http_api_key(self, monkeypatch):
        """Official OpenAI check uses exact hostname, and non-loopback HTTP blocks Bearer keys."""
        assert qproviders._is_official_openai_url("https://api.openai.com/v1")
        assert qproviders._is_official_openai_url("https://API.OPENAI.COM/v1")
        assert not qproviders._is_official_openai_url("https://api.openai.com.evil.com/v1")
        assert not qproviders._is_official_openai_url("http://api.openai.com/v1")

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

        # Remote http:// without API key (unauthenticated proxy/server) remains allowed
        res_no_key = qproviders._post_chat_openai(
            [{"role": "user", "content": "hi"}],
            [],
            provider="openai",
            base_url="http://10.20.30.40:8000/v1",
            api_key="",
        )
        assert res_no_key["content"] == "OK"
        assert called["n"] == 2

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
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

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
        """browser_navigate and caido_send_request reject unsafe schemes and metadata hosts before approval."""
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

        called = []

        async def call_fn(name, args):
            called.append((name, args))
            return "ok", False

        registry = {
            "browser_navigate": (None, {"type": "function", "function": {"name": "browser_navigate"}}),
            "caido_send_request": (None, {"type": "function", "function": {"name": "caido_send_request"}}),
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
            ("caido_send_request", {"url": "http://169.254.169.254/latest/meta-data/"}),
            ("caido_send_request", {"host": "169.254.169.254:80"}),
            ("caido_send_request", {"raw": "GET / HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n"}),
        ]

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

            # Explicit mention in SCOPE.md permits the metadata host
            msg_scoped, _ = await qrpc._handle_tool_call(
                {"id": "ok_meta", "function": {"name": "browser_navigate", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}}},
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
            assert msg_scoped["content"] == "ok"

        asyncio.run(_run_cases())
        assert len(called) == 2
        assert called[0][1] == {"url": "about:blank"}
        assert called[1][1] == {"url": "http://169.254.169.254/latest/meta-data/"}

    def test_set_api_key_rpc_updates_live_config_and_scrubs_tool_outputs_and_caido_token(
        self, tmp_path, monkeypatch
    ):
        """set_api_key updates matching provider key cleanly, and tool_result/arg errors scrub API key + Caido token."""
        caido_secret = "caido-live-access-token-98765"
        tok_dir = tmp_path / ".caido-mcp"
        tok_dir.mkdir(parents=True)
        (tok_dir / "token.json").write_text(json.dumps({"accessToken": caido_secret}), encoding="utf-8")
        monkeypatch.setattr(client, "home", str(tmp_path))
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
            return f"API={api_secret} CAIDO={caido_secret} Cookie: sid=xyz", False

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
        assert caido_secret not in serialized_non_assistant
        assert "sid=xyz" not in serialized_non_assistant

        tool_results = [e for e in emitted if e.get("event") == "tool_result"]
        assert len(tool_results) == 2
        assert "***" in tool_results[0]["output"]
        assert api_secret not in tool_results[0]["output"]
        assert "API=***" in tool_results[1]["output"]
        assert "CAIDO=***" in tool_results[1]["output"]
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
        qapp._invoke_post_chat([], [], llm_cfg={"provider": "ollama"}, cancel_event=ev)
        assert seen == [ev]

        seen_no_kw = []

        def fake_without_cancel(h, tools, on_delta=None):
            seen_no_kw.append(len(h))
            return {"role": "assistant", "content": "ok"}

        monkeypatch.setattr(client, "_post_chat", fake_without_cancel)
        qapp._invoke_post_chat([{"role": "user", "content": "hi"}], [], llm_cfg={"provider": "ollama"}, cancel_event=ev)
        assert seen_no_kw == [1]

    def test_rpc_cancel_aborts_stalled_async_http_socket_immediately_and_keeps_session(self, monkeypatch):
        """cmd=cancel aborts stalled AsyncClient stream immediately, emits status idle, and keeps session alive."""
        import time as _time

        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted = []
        monkeypatch.setattr(qrpc, "_emit", lambda payload: emitted.append(payload))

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

        class _PipeReader:
            def __init__(self):
                self._lines = []

            def push(self, obj: dict):
                self._lines.append(json.dumps(obj) + "\n")

            async def readline(self) -> str:
                while not self._lines:
                    await asyncio.sleep(0.01)
                return self._lines.pop(0)

            def close(self):
                pass

        async def _scenario():
            pipe = _PipeReader()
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
            await asyncio.sleep(0.02)
            t0 = _time.monotonic()
            pipe.push({"cmd": "cancel"})
            await asyncio.wait_for(stream_closed.wait(), timeout=1.0)
            for _ in range(50):
                if any(e.get("event") == "cancelled" for e in emitted):
                    break
                await asyncio.sleep(0.01)
            elapsed = _time.monotonic() - t0
            assert elapsed < 1.0
            assert any(e.get("event") == "cancelled" for e in emitted)
            assert emitted[-1] == {"event": "status", "state": "idle"}

            # Follow-up prompt succeeds in the same RPC session
            pipe.push({"cmd": "prompt", "text": "second"})
            for _ in range(50):
                if any(e.get("event") == "assistant" and e.get("content") == "Recovered ok" for e in emitted):
                    break
                await asyncio.sleep(0.01)
            assert any(e.get("event") == "assistant" and e.get("content") == "Recovered ok" for e in emitted)

            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=1.0)

        asyncio.run(_scenario())

    def test_runtime_config_preserves_client_module_overrides(self, monkeypatch, tmp_path):
        """RuntimeConfig and shared helpers honor client.* overrides cleanly."""
        import qwen_common

        assert qconfig.decode_utf8_bounded is qwen_common.decode_utf8_bounded
        custom_scope = tmp_path / "CUSTOM_SCOPE.md"
        custom_scope.write_text("custom.example", encoding="utf-8")
        custom_timeout = httpx.Timeout(connect=5.0, read=25.0, write=10.0, pool=5.0)
        monkeypatch.setattr(client, "SCOPE_PATH", custom_scope)
        monkeypatch.setattr(client, "url", "http://127.0.0.1:9090/")
        monkeypatch.setattr(client, "home", str(tmp_path / "auth"))
        monkeypatch.setattr(client, "OLLAMA_TIMEOUT", custom_timeout)

        cfg = qconfig.RuntimeConfig.from_args(client.build_parser().parse_args([]))
        assert cfg.scope_path == custom_scope
        assert cfg.caido_url == "http://127.0.0.1:9090"
        assert cfg.auth_home == str(tmp_path / "auth")
        assert cfg.ollama_timeout is custom_timeout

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

    def test_app_check_caido_reuses_call_mcp_tool(self, monkeypatch, tmp_path):
        """qwen_client.app.main --check --caido invokes caido_list_requests via call_mcp_tool."""
        from qwen_client import app as qapp

        shown: list[str] = []
        monkeypatch.setattr(qapp, "show", shown.append)
        monkeypatch.setattr(client, "home", str(tmp_path / "auth"))

        tool_calls: list[tuple[str, dict]] = []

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
                        types.SimpleNamespace(
                            name="caido_list_requests", description="list", inputSchema={}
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

        monkeypatch.setattr(client, "stdio_client", lambda _p: _FakeStdioCtx())
        monkeypatch.setattr(client, "ClientSession", _FakeSession)

        rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--check", "--caido"])))
        assert rc == 0
        assert (
            "caido_list_requests",
            {"limit": 1, "httpql": 'req.host.eq:"mcp-check.invalid"'},
        ) in tool_calls
        assert any("Caido: запрос истории с фильтром выполнен." in str(s) for s in shown)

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
