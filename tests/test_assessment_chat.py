"""Conversation assessment bridge: capability isolation, scope, and private arguments."""

from __future__ import annotations

import asyncio
import json
import socket as _socket
import threading
import types

import httpx
import pytest

from tests.conftest import REPO_ROOT, ensure_mcp_available

ensure_mcp_available()
from qwen_client import app, assessment_tools, config, rpc, rpc_protocol  # noqa: E402
from qwen_client import tool_guardrails  # noqa: E402
from qwen_ui_server import AppController, create_http_server  # noqa: E402
from qwen_ui_server.api_assessment import API_CHECKS  # noqa: E402
from qwen_ui_server.assessment_runner import SCENARIOS  # noqa: E402
from qwen_ui_server.docker_ops import build_client_container_cmd  # noqa: E402


class _TestPipeReader:
    """Async line reader test double allowing dynamic push/eof injection."""

    def __init__(self, initial: list[dict] | None = None):
        self._lines: list[str] = [json.dumps(obj) + "\n" for obj in (initial or [])]
        self._eof = False

    def push(self, obj: dict) -> None:
        self._lines.append(json.dumps(obj) + "\n")

    def push_eof(self) -> None:
        self._eof = True

    async def readline(self) -> str:
        while not self._lines:
            if self._eof:
                return ""
            await asyncio.sleep(0.01)
        return self._lines.pop(0)

    def close(self) -> None:
        pass


@pytest.fixture
def assessment_server(tmp_path):
    ctrl = AppController(base_dir=tmp_path, token="ui-token")
    ctrl.scope_path.write_text("## Разрешённые цели\n- http://127.0.0.1:9999\n", encoding="utf-8")
    srv = create_http_server(ctrl, 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield ctrl, f"http://127.0.0.1:{ctrl.port}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
        ctrl.shutdown()


def test_catalog_and_runtime_registration(monkeypatch, tmp_path):
    assert tuple(assessment_tools.CATALOG["http"]["scenarios"]) == SCENARIOS
    assert tuple(assessment_tools.CATALOG["api"]["checks"]) == API_CHECKS
    monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "1")
    assert assessment_tools.load_assessment_runtime() == ("rpc", 0)
    assert assessment_tools.load_assessment_runtime() is None

    # Explicit token/port fallback remains supported when QWEN_ASSESSMENT_RPC != "1"
    monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "0")
    monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "narrow-token")
    monkeypatch.setenv("QWEN_ASSESSMENT_PORT", "8123")
    assert assessment_tools.load_assessment_runtime() == ("narrow-token", 8123)
    assert assessment_tools.load_assessment_runtime() is None

    # QWEN_ASSESSMENT_RPC=1 takes precedence and scrubs any stray token/port env vars
    monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "1")
    monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "stray-token")
    monkeypatch.setenv("QWEN_ASSESSMENT_PORT", "8123")
    assert assessment_tools.load_assessment_runtime() == ("rpc", 0)
    assert assessment_tools.load_assessment_runtime() is None

    assert "assessment_run" in assessment_tools.TOOL_DEFINITIONS
    assert "assessment_catalog" in assessment_tools.TOOL_DEFINITIONS
    cmd = build_client_container_cmd(
        base_dir=REPO_ROOT, scope_path=tmp_path / "SCOPE.md", caido_cert_path=tmp_path / "caido.crt",
        client_name="client", ipc_vol="ipc", flags={"security": "seccomp"},
        apparmor_loaded=False, apparmor_enabled=False, selinux_enforcing=False,
        client_image="qwen-caido-client:1", enable_assessment_tool=True,
    )
    assert "QWEN_ASSESSMENT_RPC=1" in cmd
    assert not any("QWEN_ASSESSMENT_TOKEN" in item for item in cmd)
    assert not any("QWEN_ASSESSMENT_PORT" in item for item in cmd)
    cmd_disabled = build_client_container_cmd(
        base_dir=REPO_ROOT, scope_path=tmp_path / "SCOPE.md", caido_cert_path=tmp_path / "caido.crt",
        client_name="client", ipc_vol="ipc", flags={"security": "seccomp"},
        apparmor_loaded=False, apparmor_enabled=False, selinux_enforcing=False,
        client_image="qwen-caido-client:1", enable_assessment_tool=False,
    )
    assert not any("QWEN_ASSESSMENT_RPC" in item for item in cmd_disabled)


def test_capability_is_restricted_to_assessment_and_scope(assessment_server):
    ctrl, base = assessment_server
    runtime = (ctrl._assessment_tool_token, ctrl.port)
    payload = {"mode": "http", "url": "http://example.invalid/private", "scenarios": ["headers"]}

    async def run():
        catalog, failed = await assessment_tools.call_assessment_tool("assessment_catalog", {}, runtime)
        assert not failed and "mass_assignment" in catalog
        result, failed = await assessment_tools.call_assessment_tool("assessment_run", payload, runtime)
        assert failed and "SCOPE.md" in json.loads(result)["error"]
        ctrl.scope_path.write_text(f"## Разрешённые цели\n- {base}\n", encoding="utf-8")
        result, failed = await assessment_tools.call_assessment_tool(
            "assessment_run", {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]}, runtime,
        )
        assert not failed and json.loads(result)["requests"] == 1

    asyncio.run(run())
    with httpx.Client(trust_env=False) as client:
        url = f"{base}/api/assessment/tool-run"
        assert client.post(url, json=payload).status_code == 403
        assert client.post(url, json=payload, headers={"X-Qwen-Assessment-Token": "wrong"}).status_code == 403
        assert client.post(url, json=payload, headers={"X-Qwen-Assessment-Token": runtime[0], "Origin": base}).status_code == 403
        assert client.post(f"{base}/api/scope", json={"content": "changed"}, headers={"X-Qwen-Assessment-Token": runtime[0]}).status_code == 403
    ctrl._stop_session_under_lifecycle_lock()
    assert not ctrl.authorize_assessment_tool(runtime[0])


def test_chat_executes_original_arguments_but_hides_credentials(monkeypatch):
    secret = "Bearer private-token-123"
    cookie = "session=private-cookie-456"
    body = '{"password":"private-body-789","q":"x"}'
    args = {
        "mode": "http",
        "url": "https://alice:private-password@example.org/search?api_key=private-query-key",
        "scenarios": ["reflection"],
        "parameter": "q",
        "authorization": secret,
        "cookie": cookie,
        "request_method": "POST",
        "parameter_location": "json",
        "body": body,
    }
    events = []
    executed = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "")

    async def chat(history, registry, on_delta=None, **kwargs):
        if any(item.get("role") == "tool" for item in history):
            return {"role": "assistant", "content": "Готово"}
        return {"role": "assistant", "content": "", "tool_calls": [
            {"id": "check1", "type": "function", "function": {"name": "assessment_run", "arguments": json.dumps(args)}}
        ]}

    async def call(name, arguments):
        executed.append((name, arguments))
        return '{"results":[],"findings":[]}', False

    history, _ = asyncio.run(rpc._run_turn(
        [], "Проверь URL", assessment_tools.TOOL_DEFINITIONS, chat, call,
        is_rpc=True, bypass_state={"enabled": True}, max_steps=3,
    ))
    assert executed == [("assessment_run", args)]
    public = json.dumps({"events": events, "history": history}, ensure_ascii=False)
    for private in (secret, cookie, "private-body-789", "private-password", "private-query-key"):
        assert private not in public
    assert "https://example.org/search" in public
    assert any(event.get("event") == "tool_start" and event["arguments"]["scenarios"] == ["reflection"] for event in events)


def test_rpc_pipe_assessment_dispatch_status_and_timeout(monkeypatch):
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")

    req_payload = {"mode": "http", "url": "https://example.org/api", "scenarios": ["headers"]}

    async def call_fn(name, arguments):
        return await assessment_tools.call_assessment_tool(name, arguments, ("rpc", 0))

    async def _scenario():
        pipe = _TestPipeReader()
        monkeypatch.setattr(rpc, "_AsyncLineReader", lambda _s: pipe)

        turn_num = {"i": 0}

        def chat_fn(h, registry, on_delta=None):
            if h and h[-1].get("role") == "tool":
                last_tool = h[-1]
                return {"role": "assistant", "content": f"tool_out={last_tool['content']}"}
            turn_num["i"] += 1
            if turn_num["i"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "c_cat", "function": {"name": "assessment_catalog", "arguments": {}}},
                        {"id": "c_ok", "function": {"name": "assessment_run", "arguments": req_payload}},
                    ],
                }
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "c_err", "function": {"name": "assessment_run", "arguments": req_payload}},
                ],
            }

        rpc_task = asyncio.create_task(
            rpc._run_rpc(
                config.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                assessment_tools.TOOL_DEFINITIONS,
                chat_fn,
                call_fn,
                bypass_state={"enabled": True},
                llm_config={
                    "provider": "ollama",
                    "model": "m",
                    "base_url": "http://127.0.0.1:11434",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )

        # Prompt 1: assessment_catalog runs locally, assessment_run emits assessment_request
        pipe.push({"cmd": "prompt", "text": "run 1"})
        for _ in range(100):
            if any(e.get("event") == "assessment_request" for e in events):
                break
            await asyncio.sleep(0.01)
        req_ev = next(e for e in events if e.get("event") == "assessment_request")
        assert req_ev["args"] == req_payload
        pipe.push(
            {
                "cmd": "assessment_result",
                "request_id": req_ev["request_id"],
                "status": 200,
                "payload": {"results": [{"scenario": "headers", "status": "clear", "detail": "ok"}], "findings": [], "requests": 1},
            }
        )
        for _ in range(100):
            if any(e.get("event") == "tool_result" and e.get("id") == "c_ok" for e in events):
                break
            await asyncio.sleep(0.01)
        tr_ok = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "c_ok")
        assert tr_ok["is_error"] is False
        assert json.loads(tr_ok["output"])["requests"] == 1

        # Prompt 2: non-200 status (409) marks tool_result as error
        for _ in range(100):
            if any(e.get("event") == "status" and e.get("state") == "idle" for e in events):
                break
            await asyncio.sleep(0.01)
        events.clear()
        pipe.push({"cmd": "prompt", "text": "run 2"})
        for _ in range(100):
            if any(e.get("event") == "assessment_request" for e in events):
                break
            await asyncio.sleep(0.01)
        req_ev2 = next(e for e in events if e.get("event") == "assessment_request")
        pipe.push(
            {
                "cmd": "assessment_result",
                "request_id": req_ev2["request_id"],
                "status": 409,
                "payload": {"error": "Другая проверка уже выполняется."},
            }
        )
        for _ in range(100):
            if any(e.get("event") == "tool_result" and e.get("id") == "c_err" for e in events):
                break
            await asyncio.sleep(0.01)
        tr_err = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "c_err")
        assert tr_err["is_error"] is True
        assert "Другая проверка" in tr_err["output"]

        pipe.push({"cmd": "quit"})
        await asyncio.wait_for(rpc_task, timeout=2.0)

        # Direct call_assessment_tool timeout & missing dispatcher error handling
        no_disp_out, no_disp_err = await assessment_tools.call_assessment_tool(
            "assessment_run", req_payload, ("rpc", 0)
        )
        assert no_disp_err and "RPC-диспетчер" in no_disp_out

        disp = rpc_protocol._AsyncStdinDispatcher(_TestPipeReader(), {"enabled": True})
        disp.start()
        try:
            t_out, t_err = await assessment_tools.call_assessment_tool(
                "assessment_run", req_payload, ("rpc", 0), dispatcher=disp, timeout=0.05
            )
            assert t_err and "TimeoutError" in t_out
            assert disp._pending_assessments == {}
        finally:
            await disp.close()

    asyncio.run(_scenario())


def test_rpc_pipe_assessment_cancellation_on_cancel_and_eof(monkeypatch):
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")

    req_payload = {"mode": "http", "url": "https://example.org/api", "scenarios": ["headers"]}

    async def call_fn(name, arguments):
        return await assessment_tools.call_assessment_tool(name, arguments, ("rpc", 0))

    async def _scenario_cancel():
        pipe = _TestPipeReader()
        monkeypatch.setattr(rpc, "_AsyncLineReader", lambda _s: pipe)

        def chat_fn(h, registry, on_delta=None):
            if any(item.get("role") == "tool" for item in h):
                return {"role": "assistant", "content": "ok after cancel"}
            if len(h) == 2 and h[-1]["content"] == "after":
                return {"role": "assistant", "content": "recovered"}
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "c_wait", "function": {"name": "assessment_run", "arguments": req_payload}}],
            }

        rpc_task = asyncio.create_task(
            rpc._run_rpc(
                config.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                assessment_tools.TOOL_DEFINITIONS,
                chat_fn,
                call_fn,
                bypass_state={"enabled": True},
                llm_config={
                    "provider": "ollama",
                    "model": "m",
                    "base_url": "http://127.0.0.1:11434",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )
        pipe.push({"cmd": "prompt", "text": "slow"})
        for _ in range(100):
            if any(e.get("event") == "assessment_request" for e in events):
                break
            await asyncio.sleep(0.01)
        req_id = next(e["request_id"] for e in events if e.get("event") == "assessment_request")

        # Cancel mid-assessment -> cancels pending future & turn, ignores late result
        pipe.push({"cmd": "cancel"})
        for _ in range(100):
            if any(e.get("event") == "cancelled" for e in events):
                break
            await asyncio.sleep(0.01)
        assert any(e.get("event") == "cancelled" for e in events)

        pipe.push({"cmd": "assessment_result", "request_id": req_id, "status": 200, "payload": {"results": []}})
        pipe.push({"cmd": "prompt", "text": "after"})
        for _ in range(100):
            if any(e.get("event") == "assistant" and e.get("content") == "recovered" for e in events):
                break
            await asyncio.sleep(0.01)
        assert not any(e.get("event") == "error" for e in events)
        pipe.push({"cmd": "quit"})
        await asyncio.wait_for(rpc_task, timeout=2.0)

    async def _scenario_eof():
        events.clear()
        pipe = _TestPipeReader()
        monkeypatch.setattr(rpc, "_AsyncLineReader", lambda _s: pipe)
        rpc_task = asyncio.create_task(
            rpc._run_rpc(
                config.build_parser().parse_args(["--rpc", "--bypass-permissions"]),
                assessment_tools.TOOL_DEFINITIONS,
                lambda h, reg, on_delta=None: {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c_eof", "function": {"name": "assessment_run", "arguments": req_payload}}],
                },
                call_fn,
                bypass_state={"enabled": True},
                llm_config={
                    "provider": "ollama",
                    "model": "m",
                    "base_url": "http://127.0.0.1:11434",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )
        pipe.push({"cmd": "prompt", "text": "eof test"})
        for _ in range(100):
            if any(e.get("event") == "assessment_request" for e in events):
                break
            await asyncio.sleep(0.01)
        pipe.push_eof()
        await asyncio.wait_for(rpc_task, timeout=2.0)
        assert not any(e.get("event") == "cancelled" for e in events)

    asyncio.run(_scenario_cancel())
    asyncio.run(_scenario_eof())


def test_app_main_registers_rpc_assessment_tools_and_wires_dispatcher(monkeypatch):
    monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "1")
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(config, "_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")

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

    monkeypatch.setattr(app, "stdio_client", lambda params: _FakeTransport("Shell" if params.command == "socat" else "Playwright"))
    monkeypatch.setattr("qwen_client.mcp_tools.ClientSession", _FakeSession)

    async def fake_apost_chat(h, tool_defs, on_delta=None, **_kw):
        names = {t["function"]["name"] for t in tool_defs}
        assert {"assessment_catalog", "assessment_run"} <= names
        if any(m.get("role") == "tool" for m in h):
            return {"role": "assistant", "content": "done"}
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_app",
                    "function": {
                        "name": "assessment_run",
                        "arguments": {"mode": "http", "url": "https://example.org/app", "scenarios": ["headers"]},
                    },
                }
            ],
        }

    monkeypatch.setattr("qwen_client.providers._apost_chat", fake_apost_chat)
    pipe = _TestPipeReader([{"cmd": "prompt", "text": "go"}])
    monkeypatch.setattr(rpc, "_AsyncLineReader", lambda _s: pipe)

    async def _driver():
        main_task = asyncio.create_task(
            app.main(config.build_parser().parse_args(["--rpc", "--bypass-permissions", "--provider", "ollama"]))
        )
        for _ in range(100):
            if any(e.get("event") == "assessment_request" for e in events):
                break
            await asyncio.sleep(0.01)
        req = next(e for e in events if e.get("event") == "assessment_request")
        pipe.push(
            {
                "cmd": "assessment_result",
                "request_id": req["request_id"],
                "status": 200,
                "payload": {"results": [{"scenario": "headers", "status": "clear", "detail": "ok"}], "findings": [], "requests": 1},
            }
        )
        for _ in range(100):
            if any(e.get("event") == "assistant" and e.get("content") == "done" for e in events):
                break
            await asyncio.sleep(0.01)
        pipe.push({"cmd": "quit"})
        rc = await asyncio.wait_for(main_task, timeout=2.0)
        assert rc == 0

    asyncio.run(_driver())
    ready_ev = next(e for e in events if e.get("event") == "ready")
    assert "assessment_catalog" in ready_ev["tools"]
    assert "assessment_run" in ready_ev["tools"]
    assert any(e.get("event") == "tool_result" and e.get("id") == "call_app" and not e.get("is_error") for e in events)


def test_assessment_run_pre_validation_blocks_before_approval_and_host(monkeypatch):
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)

    def fake_getaddrinfo(host, port, *a, **kw):
        if host == "rebind-loopback.example":
            return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        if host == "rebind-meta.example":
            return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        raise _socket.gaierror("offline")

    monkeypatch.setattr(tool_guardrails.socket, "getaddrinfo", fake_getaddrinfo)

    approval_prompts = []
    host_calls = []

    async def fake_wait_for_approval(*args, **kwargs):
        approval_prompts.append(args)
        return True

    async def fake_call_fn(name, args):
        host_calls.append((name, args))
        return '{"results":[],"findings":[]}', False

    monkeypatch.setattr(rpc, "_wait_for_approval", fake_wait_for_approval)

    scope_txt = (
        "## Разрешённые цели\n"
        "- https://example.org/api\n"
        "- https://rebind-loopback.example/api\n"
        "- https://rebind-meta.example/api\n"
    )
    registry = {"assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"])}

    blocked_args = [
        {"mode": "http", "url": "file:///etc/passwd", "scenarios": ["headers"]},
        {"mode": "http", "url": "javascript:alert(1)", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://169.254.169.254/latest/meta-data/", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://127.0.0.1:8080/admin", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://10.0.0.5/internal", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://localhost:8080/admin", "scenarios": ["headers"]},
        {"mode": "http", "url": "https://rebind-loopback.example/api", "scenarios": ["headers"]},
        {"mode": "http", "url": "https://rebind-meta.example/api", "scenarios": ["headers"]},
        {"mode": "http", "url": "https://disallowed.example/api", "scenarios": ["headers"]},
        {"mode": "http", "url": "https://example.org/api/%2e%2e/secret", "scenarios": ["headers"]},
        {"mode": "http", "scenarios": ["headers"]},
        {
            "mode": "api",
            "url": "https://example.org/api/users",
            "checks": ["mass_assignment"],
            "json_body": '{"name":"x"}',
            "readback_url": "http://169.254.169.254/latest/",
        },
        {
            "mode": "api",
            "url": "https://example.org/api/users",
            "checks": ["mass_assignment"],
            "json_body": '{"name":"x"}',
            "readback_url": "https://other-origin.example/users",
        },
        {
            "mode": "http",
            "url": "https://example.org/api",
            "raw_request": "GET /api HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        },
        {
            "mode": "http",
            "url": "https://example.org/api",
            "raw_request": "GET http://127.0.0.1:8080/api HTTP/1.1\r\nHost: example.org\r\n\r\n",
        },
        {
            "mode": "http",
            "url": "https://example.org/api",
            "raw_request": "GET /api HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        },
        {
            "mode": "access",
            "url": "https://example.org/api",
            "owner": {"raw_request": "GET /api HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"},
            "other": {"authorization": "Bearer y"},
        },
    ]

    async def _run():
        for idx, bad in enumerate(blocked_args):
            msg, quit_flag = await tool_guardrails._handle_tool_call(
                {"id": f"bad_{idx}", "function": {"name": "assessment_run", "arguments": bad}},
                0,
                idx,
                registry,
                fake_call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": False},
                scope_text=scope_txt,
            )
            assert not quit_flag
            assert "Ошибка безопасности" in msg["content"], (bad, msg)

        # Valid target with valid readback_url reaches approval and host
        ok_msg, _ = await tool_guardrails._handle_tool_call(
            {
                "id": "ok_ma",
                "function": {
                    "name": "assessment_run",
                    "arguments": {
                        "mode": "api",
                        "url": "https://example.org/api/users",
                        "checks": ["mass_assignment"],
                        "json_body": '{"name":"x"}',
                        "readback_url": "https://example.org/api/users",
                    },
                },
            },
            1,
            0,
            registry,
            fake_call_fn,
            is_rpc=True,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": False},
            scope_text=scope_txt,
        )
        assert '"results"' in ok_msg["content"]

        # Explicitly scoped 127.0.0.1 is allowed
        ok_local, _ = await tool_guardrails._handle_tool_call(
            {
                "id": "ok_local",
                "function": {
                    "name": "assessment_run",
                    "arguments": {"mode": "http", "url": "http://127.0.0.1:8080/api", "scenarios": ["headers"]},
                },
            },
            2,
            0,
            registry,
            fake_call_fn,
            is_rpc=True,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": False},
            scope_text="## Разрешённые цели\n- http://127.0.0.1:8080\n",
        )
        assert '"results"' in ok_local["content"]

        # Comments/prose mentioning localhost/127.0.0.1/::1 do NOT bypass SSRF checks
        comment_scope = (
            "# Example: localhost 127.0.0.1 ::1\n"
            "## Разрешённые цели\n"
            "- https://rebind-loopback.example/api\n"
            "## Разрешённые локальные адреса\n"
            "# - 127.0.0.1\n"
            "# - localhost\n"
            "# - rebind-loopback.example\n"
        )
        for idx, bad_comment_arg in enumerate(
            [
                {"mode": "http", "url": "http://127.0.0.1:8080/api", "scenarios": ["headers"]},
                {"mode": "http", "url": "http://localhost:8080/api", "scenarios": ["headers"]},
                {"mode": "http", "url": "http://[::1]:8080/api", "scenarios": ["headers"]},
                {"mode": "http", "url": "https://rebind-loopback.example/api", "scenarios": ["headers"]},
            ]
        ):
            msg_c, _ = await tool_guardrails._handle_tool_call(
                {"id": f"cmt_{idx}", "function": {"name": "assessment_run", "arguments": bad_comment_arg}},
                3,
                idx,
                registry,
                fake_call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": False},
                scope_text=comment_scope,
            )
            assert "Ошибка безопасности" in msg_c["content"], bad_comment_arg

        # Unconditional block on link_local/metadata/multicast/unspecified/reserved even with opt-in
        optin_meta_scope = (
            "## Разрешённые цели\n"
            "- http://169.254.169.254/latest/meta-data/\n"
            "- http://0.0.0.0/\n"
            "- http://224.0.0.1/\n"
            "- https://rebind-meta.example/api\n"
            "## allow private ips\n"
            "- 169.254.169.254\n"
            "- 169.254.0.0/16\n"
            "- 0.0.0.0/8\n"
            "- 224.0.0.0/4\n"
            "- rebind-meta.example\n"
        )
        for idx, bad_meta_arg in enumerate(
            [
                {"mode": "http", "url": "http://169.254.169.254/latest/meta-data/", "scenarios": ["headers"]},
                {"mode": "http", "url": "http://0.0.0.0/", "scenarios": ["headers"]},
                {"mode": "http", "url": "http://224.0.0.1/", "scenarios": ["headers"]},
                {"mode": "http", "url": "https://rebind-meta.example/api", "scenarios": ["headers"]},
            ]
        ):
            msg_m, _ = await tool_guardrails._handle_tool_call(
                {"id": f"meta_{idx}", "function": {"name": "assessment_run", "arguments": bad_meta_arg}},
                4,
                idx,
                registry,
                fake_call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": False},
                scope_text=optin_meta_scope,
            )
            assert "Ошибка безопасности" in msg_m["content"], bad_meta_arg

        # Hostname bullet opt-in in ## Разрешённые локальные адреса allows private DNS resolution
        monkeypatch.setattr(
            tool_guardrails.socket,
            "getaddrinfo",
            lambda host, *_a, **_kw: [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("10.20.30.40", 0))]
            if host == "internal.example.local"
            else fake_getaddrinfo(host, *_a, **_kw),
        )
        ok_optin_host, _ = await tool_guardrails._handle_tool_call(
            {
                "id": "ok_optin_host",
                "function": {
                    "name": "assessment_run",
                    "arguments": {"mode": "http", "url": "https://internal.example.local/api", "scenarios": ["headers"]},
                },
            },
            5,
            0,
            registry,
            fake_call_fn,
            is_rpc=True,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": False},
            scope_text=(
                "## Разрешённые цели\n"
                "- https://internal.example.local\n"
                "## Разрешённые локальные адреса\n"
                "- internal.example.local\n"
            ),
        )
        assert '"results"' in ok_optin_host["content"]

    asyncio.run(_run())
    assert len(approval_prompts) == 3
    assert len(host_calls) == 3


def test_assessment_run_redacts_target_credentials_in_downstream_outputs(monkeypatch):
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")

    auth_tok = "target-jwt-secret-111"
    ck_val = "target-cookie-secret-222"
    owner_tok = "owner-jwt-secret-333"
    owner_ck = "owner-cookie-secret-444"
    owner_custom = "owner-apikey-secret-555"
    other_tok = "other-token-secret-666"
    other_ck = "other-cookie-secret-777"

    args = {
        "mode": "access",
        "url": "https://example.org/api/items/1",
        "access_kind": "object",
        "authorization": f"Bearer {auth_tok}",
        "cookie": f"sid={ck_val}; theme=light",
        "owner": {
            "authorization": f"Bearer {owner_tok}",
            "cookie": f"o_sid={owner_ck}",
            "api_key": owner_custom,
        },
        "other": {
            "authorization": f"ApiKey {other_tok}",
            "cookie": f"x_sid={other_ck}",
        },
    }

    executed = []

    def chat_fn(h, registry, on_delta=None):
        tool_msgs = [m for m in h if m.get("role") == "tool"]
        if len(tool_msgs) == 0:
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "a1", "function": {"name": "assessment_run", "arguments": args}}],
            }
        if len(tool_msgs) == 1:
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "b1", "function": {"name": "bash", "arguments": {"command": "echo check"}}}],
            }
        return {"role": "assistant", "content": "done"}

    async def call_fn(name, tool_args):
        executed.append((name, tool_args))
        if name == "assessment_run":
            return (
                f"echoed {auth_tok} and {ck_val} and {owner_tok} and {owner_ck} "
                f"and {owner_custom} and {other_tok} and {other_ck}",
                False,
            )
        return f"downstream bash leaked {owner_tok} and {other_ck}", False

    registry = {
        "assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"]),
        "bash": (None, {"type": "function", "function": {"name": "bash"}}),
    }

    history, _ = asyncio.run(
        rpc._run_turn(
            [],
            "check access",
            registry,
            chat_fn,
            call_fn,
            is_rpc=True,
            bypass_state={"enabled": True},
            max_steps=4,
        )
    )

    assert executed[0] == ("assessment_run", args)
    public = json.dumps({"events": events, "history": history}, ensure_ascii=False)
    for secret_val in (auth_tok, ck_val, owner_tok, owner_ck, owner_custom, other_tok, other_ck):
        assert secret_val not in public
    tool_outputs = [m["content"] for m in history if m.get("role") == "tool"]
    assert len(tool_outputs) == 2
    assert "***" in tool_outputs[0]
    assert "***" in tool_outputs[1]


def test_pipe_rpc_end_to_end_with_app_controller(assessment_server):
    """End-to-end pipe RPC: call_assessment_tool -> AppController._handle_rpc_event -> _AsyncStdinDispatcher."""
    ctrl, base = assessment_server
    ctrl.scope_path.write_text(f"## Разрешённые цели\n- {base}\n", encoding="utf-8")

    async def _scenario():
        pipe = _TestPipeReader()

        class _ControllerStdin:
            closed = False

            def __init__(self):
                self._buf = ""

            def write(self, data: str) -> int:
                self._buf += data
                while "\n" in self._buf:
                    line, self._buf = self._buf.split("\n", 1)
                    if line.strip():
                        pipe.push(json.loads(line))
                return len(data)

            def flush(self) -> None:
                pass

        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._client_proc = types.SimpleNamespace(stdin=_ControllerStdin())

        disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
        disp.start()

        orig_emit = rpc_protocol._rpc_emit

        def bridge_emit(ev: dict) -> None:
            if ev.get("event") == "assessment_request":
                ctrl._handle_rpc_event(1, ev)
            else:
                orig_emit(ev)

        try:
            # Temporarily bridge _rpc_emit -> AppController._handle_rpc_event
            old_fn = assessment_tools._rpc_emit
            assessment_tools._rpc_emit = bridge_emit
            try:
                out, failed = await assessment_tools.call_assessment_tool(
                    "assessment_run",
                    {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]},
                    ("rpc", 0),
                    dispatcher=disp,
                )
            finally:
                assessment_tools._rpc_emit = old_fn
            assert not failed
            assert json.loads(out)["requests"] == 1
        finally:
            await disp.close()

    asyncio.run(_scenario())
