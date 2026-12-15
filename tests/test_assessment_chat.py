"""Conversation assessment bridge: capability isolation, scope, and private arguments."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler
import json
import socket as _socket
import threading
import types

import httpx
import pytest

from tests.assessment_test_helpers import local_http_server
from tests.conftest import REPO_ROOT, ensure_mcp_available

ensure_mcp_available()
from qwen_client import app, assessment_tools, config, rpc, rpc_protocol  # noqa: E402
from qwen_client import tool_guardrails  # noqa: E402
from qwen_ui_server import AppController, create_http_server  # noqa: E402
from qwen_ui_server.api_assessment import API_CHECKS  # noqa: E402
from qwen_ui_server.assessment_runner import SCENARIOS  # noqa: E402
from qwen_ui_server.docker_ops import build_client_container_cmd  # noqa: E402


class _AsyncEventList(list):
    """Thread-safe list that wakes async `wait_for` callers whenever events are appended."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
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
        with self._lock:
            super().append(item)
            self._wake()

    def clear(self) -> None:
        with self._lock:
            super().clear()
            self._wake()

    async def wait_for(self, predicate, *, timeout: float = 2.0) -> None:
        loop = asyncio.get_running_loop()
        if self._ev is None or self._loop is not loop:
            self._loop = loop
            self._ev = asyncio.Event()
        deadline = loop.time() + timeout
        while True:
            with self._lock:
                self._ev.clear()
                if predicate(self):
                    return
            rem = deadline - loop.time()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for event; seen={list(self)}")
            await asyncio.wait_for(self._ev.wait(), timeout=rem)


class _TestPipeReader:
    """Async line reader test double with thread-safe event wakeup (no polling sleep)."""

    def __init__(self, initial: list[dict] | None = None):
        self._lock = threading.Lock()
        self._lines: list[str] = [json.dumps(obj) + "\n" for obj in (initial or [])]
        self._eof = False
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

    def push(self, obj: dict) -> None:
        self.push_raw(json.dumps(obj) + "\n")

    def push_raw(self, raw_line: str) -> None:
        with self._lock:
            self._lines.append(raw_line)
            self._wake()

    def push_eof(self) -> None:
        with self._lock:
            self._eof = True
            self._wake()

    async def readline(self) -> str:
        loop = asyncio.get_running_loop()
        if self._ev is None or self._loop is not loop:
            self._loop = loop
            self._ev = asyncio.Event()
        while True:
            with self._lock:
                if self._lines:
                    return self._lines.pop(0)
                if self._eof:
                    return ""
                self._ev.clear()
            await self._ev.wait()

    def close(self) -> None:
        self.push_eof()


class _ControllerStdin:
    """In-memory writable stdin adapter forwarding complete JSON Lines into _TestPipeReader."""

    closed = False

    def __init__(self, pipe: _TestPipeReader, on_line=None):
        self._pipe = pipe
        self._buf = ""
        self._on_line = on_line

    def write(self, data: str) -> int:
        self._buf += data
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                obj = json.loads(line)
                self._pipe.push(obj)
                if self._on_line is not None:
                    self._on_line(obj)
        return len(data)

    def flush(self) -> None:
        pass


class _FakeHttpxResponse:
    """Lightweight httpx.Response stand-in supporting configurable text/json/errors."""

    def __init__(self, status_code: int, text: str = "", json_val=None, json_exc: Exception | None = None):
        self.status_code = status_code
        self.text = text
        self._json_val = json_val
        self._json_exc = json_exc

    def json(self):
        if self._json_exc is not None:
            raise self._json_exc
        return self._json_val


def _make_fake_httpx_client(response: _FakeHttpxResponse):
    """Return an httpx.AsyncClient drop-in returning `response` from `.post()`."""

    class _FakeHttpxClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, *a, **kw):
            return response

    return _FakeHttpxClient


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
        base_dir=REPO_ROOT, scope_path=tmp_path / "SCOPE.md",
        client_name="client", ipc_vol="ipc", flags={"security": "seccomp"},
        apparmor_loaded=False, apparmor_enabled=False, selinux_enforcing=False,
        client_image="qwen-caido-client:1", enable_assessment_tool=True,
    )
    assert "QWEN_ASSESSMENT_RPC=1" in cmd
    assert not any("QWEN_ASSESSMENT_TOKEN" in item for item in cmd)
    assert not any("QWEN_ASSESSMENT_PORT" in item for item in cmd)
    cmd_disabled = build_client_container_cmd(
        base_dir=REPO_ROOT, scope_path=tmp_path / "SCOPE.md",
        client_name="client", ipc_vol="ipc", flags={"security": "seccomp"},
        apparmor_loaded=False, apparmor_enabled=False, selinux_enforcing=False,
        client_image="qwen-caido-client:1", enable_assessment_tool=False,
    )
    assert not any("QWEN_ASSESSMENT_RPC" in item for item in cmd_disabled)


class _DummyTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass


def test_capability_is_restricted_to_assessment_and_scope(assessment_server):
    ctrl, base = assessment_server
    runtime = (ctrl._assessment_tool_token, ctrl.port)
    payload = {"mode": "http", "url": "http://example.invalid/private", "scenarios": ["headers"]}

    with local_http_server(_DummyTargetHandler) as (_target_srv, target_base, _target_port):
        async def run():
            catalog, failed = await assessment_tools.call_assessment_tool("assessment_catalog", {}, runtime)
            assert not failed and "mass_assignment" in catalog
            result, failed = await assessment_tools.call_assessment_tool("assessment_run", payload, runtime)
            assert failed and "SCOPE.md" in json.loads(result)["error"]
            ctrl.scope_path.write_text(
                f"## Разрешённые цели\n- {target_base}\n- {base}\n", encoding="utf-8"
            )
            result, failed = await assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "http", "url": f"{target_base}/", "scenarios": ["headers"]},
                runtime,
            )
            assert not failed and json.loads(result)["requests"] == 1

            # Targeting the UI's own loopback port is still rejected even when listed in SCOPE.md.
            self_res, self_failed = await assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]},
                runtime,
            )
            assert self_failed and "порту UI" in json.loads(self_res)["error"]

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
        "url": "https://example.org/search?q=books&api_key=private-query-key",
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
    approval_prompts = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "")

    async def fake_wait_for_approval(*wait_args, **wait_kwargs):
        approval_prompts.append((wait_args, wait_kwargs))
        return True

    monkeypatch.setattr(rpc, "_wait_for_approval", fake_wait_for_approval)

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
        is_rpc=True, bypass_state={"enabled": False}, max_steps=3,
    ))
    assert len(approval_prompts) == 1
    assert executed == [("assessment_run", args)]
    public = json.dumps({"events": events, "history": history}, ensure_ascii=False)
    for private in (secret, cookie, "private-body-789", "private-query-key"):
        assert private not in public
    assert "https://example.org/search?q=books&api_key=***" in public
    ts = next(event for event in events if event.get("event") == "tool_start")
    assert ts["auto_approved"] is False
    assert ts["arguments"]["scenarios"] == ["reflection"]
    assert ts["arguments"]["body_keys"] == ["password", "q"]
    assert ts["arguments"]["has_authorization"] is True
    assert ts["arguments"]["has_cookie"] is True
    assert ts["arguments"]["has_custom_headers"] is False

    # URLs containing userinfo or #fragment are rejected before approval/execution
    for bad_url in (
        "https://alice:private-password@example.org/search?q=books",
        "https://example.org/search?q=books#frag",
    ):
        err_msg = tool_guardrails._validate_tool_target_url(
            "assessment_run",
            {**args, "url": bad_url},
            scope_text="## Разрешённые цели\n- https://example.org\n",
        )
        assert err_msg is not None and "Ошибка безопасности" in err_msg


def test_rpc_pipe_assessment_dispatch_status_and_timeout(monkeypatch):
    events = _AsyncEventList()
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
                    "provider": "aimlapi",
                    "model": "m",
                    "base_url": "https://api.aimlapi.com/v1",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )

        # Prompt 1: assessment_catalog runs via live RPC, assessment_run emits assessment_request
        pipe.push({"cmd": "prompt", "text": "run 1"})
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_catalog_request" for e in evs))
        cat_ev = next(e for e in events if e.get("event") == "assessment_catalog_request")
        pipe.push(
            {
                "cmd": "assessment_catalog_result",
                "request_id": cat_ev["request_id"],
                "status": 200,
                "payload": {"version": 2, "api": {"checks": list(API_CHECKS)}, "live": True},
            }
        )
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_request" for e in evs))
        tr_cat = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "c_cat")
        assert tr_cat["is_error"] is False
        assert json.loads(tr_cat["output"])["live"] is True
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
        await events.wait_for(lambda evs: any(e.get("event") == "tool_result" and e.get("id") == "c_ok" for e in evs))
        tr_ok = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "c_ok")
        assert tr_ok["is_error"] is False
        assert json.loads(tr_ok["output"])["requests"] == 1

        # Prompt 2: non-200 status (409) marks tool_result as error
        await events.wait_for(lambda evs: any(e.get("event") == "status" and e.get("state") == "idle" for e in evs))
        events.clear()
        pipe.push({"cmd": "prompt", "text": "run 2"})
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_request" for e in evs))
        req_ev2 = next(e for e in events if e.get("event") == "assessment_request")
        pipe.push(
            {
                "cmd": "assessment_result",
                "request_id": req_ev2["request_id"],
                "status": 409,
                "payload": {"error": "Другая проверка уже выполняется."},
            }
        )
        await events.wait_for(lambda evs: any(e.get("event") == "tool_result" and e.get("id") == "c_err" for e in evs))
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
    events = _AsyncEventList()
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
            if h and h[-1].get("content") == "after":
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
                    "provider": "aimlapi",
                    "model": "m",
                    "base_url": "https://api.aimlapi.com/v1",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )
        pipe.push({"cmd": "prompt", "text": "slow"})
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_request" for e in evs))
        req_id = next(e["request_id"] for e in events if e.get("event") == "assessment_request")

        # Cancel mid-assessment -> emits assessment_cancel, cancels pending future & turn, ignores late result
        pipe.push({"cmd": "cancel"})
        await events.wait_for(lambda evs: any(e.get("event") == "cancelled" for e in evs))
        assert any(e.get("event") == "cancelled" for e in events)
        assert any(
            e.get("event") == "assessment_cancel" and e.get("request_id") == req_id
            for e in events
        )

        pipe.push({"cmd": "assessment_result", "request_id": req_id, "status": 200, "payload": {"results": []}})
        pipe.push({"cmd": "prompt", "text": "after"})
        await events.wait_for(lambda evs: any(e.get("event") == "assistant" and e.get("content") == "recovered" for e in evs))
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
                    "provider": "aimlapi",
                    "model": "m",
                    "base_url": "https://api.aimlapi.com/v1",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )
        pipe.push({"cmd": "prompt", "text": "eof test"})
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_request" for e in evs))
        pipe.push_eof()
        await asyncio.wait_for(rpc_task, timeout=2.0)
        assert not any(e.get("event") == "cancelled" for e in events)

    asyncio.run(_scenario_cancel())
    asyncio.run(_scenario_eof())


def test_app_main_registers_rpc_assessment_tools_and_wires_dispatcher(monkeypatch):
    monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "1")
    events = _AsyncEventList()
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
            app.main(config.build_parser().parse_args(["--rpc", "--bypass-permissions", "--provider", "aimlapi"]))
        )
        await events.wait_for(lambda evs: any(e.get("event") == "assessment_request" for e in evs))
        req = next(e for e in events if e.get("event") == "assessment_request")
        pipe.push(
            {
                "cmd": "assessment_result",
                "request_id": req["request_id"],
                "status": 200,
                "payload": {"results": [{"scenario": "headers", "status": "clear", "detail": "ok"}], "findings": [], "requests": 1},
            }
        )
        await events.wait_for(lambda evs: any(e.get("event") == "assistant" and e.get("content") == "done" for e in evs))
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
        {"mode": "http", "url": "http://100.100.100.200/latest/", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://[fe80::1]/", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://[fec0::1]/", "scenarios": ["headers"]},
        {"mode": "http", "url": "http://0.0.0.0:8080/", "scenarios": ["headers"]},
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

        # Loopback and private targets are allowed when SCOPE.md omits targets or lists them cleanly
        for ok_idx, (ok_url_args, ok_scope) in enumerate(
            [
                ({"mode": "http", "url": "http://127.0.0.1:8080/api", "scenarios": ["headers"]}, ""),
                ({"mode": "http", "url": "http://10.0.0.5/internal", "scenarios": ["headers"]}, "## Разрешённые цели\n# - https://other.test\n"),
                ({"mode": "http", "url": "http://localhost:8080/api", "scenarios": ["headers"]}, ""),
                ({"mode": "http", "url": "http://[::1]:8080/api", "scenarios": ["headers"]}, ""),
                ({"mode": "http", "url": "https://rebind-loopback.example/api", "scenarios": ["headers"]}, ""),
            ]
        ):
            ok_local, _ = await tool_guardrails._handle_tool_call(
                {"id": f"ok_local_{ok_idx}", "function": {"name": "assessment_run", "arguments": ok_url_args}},
                2,
                ok_idx,
                registry,
                fake_call_fn,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": False},
                scope_text=ok_scope,
            )
            assert '"results"' in ok_local["content"], (ok_url_args, ok_local)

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

        # Private DNS resolution (10.20.30.40) allowed without ## Разрешённые локальные адреса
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
            scope_text="## Разрешённые цели\n- https://internal.example.local\n",
        )
        assert '"results"' in ok_optin_host["content"]

    asyncio.run(_run())
    assert len(approval_prompts) == 7
    assert len(host_calls) == 7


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

    with local_http_server(_DummyTargetHandler) as (_target_srv, target_base, _target_port):
        ctrl.scope_path.write_text(
            f"## Разрешённые цели\n- {target_base}\n- {base}\n", encoding="utf-8"
        )

        async def _scenario():
            pipe = _TestPipeReader()

            with ctrl._lock:
                ctrl._session_gen = 1
                ctrl._client_proc = types.SimpleNamespace(stdin=_ControllerStdin(pipe))

            disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
            disp.start()

            orig_emit = rpc_protocol._rpc_emit

            def bridge_emit(ev: dict) -> None:
                if ev.get("event") in ("assessment_request", "assessment_catalog_request"):
                    ctrl._handle_rpc_event(1, ev)
                else:
                    orig_emit(ev)

            try:
                # Temporarily bridge _rpc_emit -> AppController._handle_rpc_event
                old_fn = assessment_tools._rpc_emit
                assessment_tools._rpc_emit = bridge_emit
                try:
                    cat_out, cat_failed = await assessment_tools.call_assessment_tool(
                        "assessment_catalog",
                        {},
                        ("rpc", 0),
                        dispatcher=disp,
                    )
                    assert not cat_failed
                    assert json.loads(cat_out)["api"]["checks"] == list(API_CHECKS)

                    out, failed = await assessment_tools.call_assessment_tool(
                        "assessment_run",
                        {"mode": "http", "url": f"{target_base}/", "scenarios": ["headers"]},
                        ("rpc", 0),
                        dispatcher=disp,
                    )
                    assert not failed
                    assert json.loads(out)["requests"] == 1

                    self_out, self_failed = await assessment_tools.call_assessment_tool(
                        "assessment_run",
                        {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]},
                        ("rpc", 0),
                        dispatcher=disp,
                    )
                    assert self_failed
                    assert "порту UI" in json.loads(self_out)["error"]
                finally:
                    assessment_tools._rpc_emit = old_fn
            finally:
                await disp.close()

        asyncio.run(_scenario())


def test_public_assessment_args_transparency_and_strict_bool():
    raw_args = {
        "mode": "api",
        "url": "https://user:pw-top@api.example.org:8443/v2/users?page=2&author=alice&design=dark&token=sec-tok&api_key=sec-k&hmac_sig=sec-sig&clientSecret=sec-cs#sec-frag",
        "readback_url": "https://api.example.org:8443/v2/users/1?include=profile&auth_code=sec-auth",
        "other_url": "https://api.example.org:8443/v2/users/2?tab=info&password=sec-other-pw",
        "openapi_url": "https://api.example.org:8443/openapi.json?key=sec-oa",
        "checks": ["mass_assignment", "openapi_inventory"],
        "request_method": "PATCH",
        "parameter_location": "json",
        "content_type": "application/json",
        "include_unauth": True,
        "cleanup": False,
        "delay_ms": True,
        "authorization": "Bearer top-secret-bearer",
        "cookie": "sid=top-secret-cookie",
        "custom_headers": {"X-API-Key": "custom-hdr-secret", "X-Tenant": "acme"},
        "json_body": json.dumps({"role": "admin", "secretNote": "hidden-json-val"}),
        "body": "email=user%40example.org&secretField=hidden-form-val",
        "raw_request": (
            "PUT /v2/users/1?api_key=raw-secret HTTP/1.1\r\n"
            "Host: api.example.org:8443\r\n"
            "Authorization: Bearer raw-hdr-secret\r\n"
            "\r\n"
            '{"name":"hidden-raw-val"}'
        ),
        "setup_request": {
            "url": "https://api.example.org:8443/v2/sessions?token=setup-secret",
            "request_method": "POST",
            "authorization": "Bearer setup-secret-auth",
            "body": '{"username":"alice","password":"setup-body-secret"}',
            "extract": {"sid": "data.id"},
        },
        "owner": {
            "authorization": "Bearer owner-secret-tok",
            "url": "https://api.example.org:8443/v2/users/1",
        },
        "other": {
            "cookie": "o_sid=other-secret-ck",
        },
    }
    pub = assessment_tools.public_assessment_args(raw_args)
    dumped = json.dumps(pub, ensure_ascii=False)
    for leaked in (
        "pw-top",
        "sec-tok",
        "sec-k",
        "sec-sig",
        "sec-cs",
        "sec-frag",
        "sec-auth",
        "sec-other-pw",
        "sec-oa",
        "top-secret-bearer",
        "top-secret-cookie",
        "custom-hdr-secret",
        "acme",
        "hidden-json-val",
        "hidden-form-val",
        "raw-secret",
        "raw-hdr-secret",
        "hidden-raw-val",
        "setup-secret",
        "setup-secret-auth",
        "setup-body-secret",
        "owner-secret-tok",
        "other-secret-ck",
    ):
        assert leaked not in dumped

    assert "delay_ms" not in pub
    assert pub["url"] == (
        "https://api.example.org:8443/v2/users?page=2&author=alice&design=dark"
        "&token=***&api_key=***&hmac_sig=***&clientSecret=***"
    )
    assert pub["readback_url"] == "https://api.example.org:8443/v2/users/1?include=profile&auth_code=***"
    assert pub["other_url"] == "https://api.example.org:8443/v2/users/2?tab=info&password=***"
    assert pub["openapi_url"] == "https://api.example.org:8443/openapi.json?key=***"
    assert pub["owner_url"] == "https://api.example.org:8443/v2/users/1"
    assert pub["json_body_keys"] == ["role", "secretNote"]
    assert pub["body_keys"] == ["email", "secretField"]
    assert pub["raw_request_summary"] == "PUT /v2/users/1"
    assert pub["setup_summary"] == "POST /v2/sessions"
    assert pub["has_authorization"] is True
    assert pub["has_cookie"] is True
    assert pub["has_custom_headers"] is True
    assert pub["has_owner_creds"] is True
    assert pub["has_other_creds"] is True
    assert pub["include_unauth"] is True
    assert pub["cleanup"] is False

    # Valid int delay_ms is kept; non-'=' raw string is never treated as a body key; raw_request auth flags work
    pub2 = assessment_tools.public_assessment_args(
        {
            "mode": "http",
            "url": "https://example.org/items",
            "delay_ms": 250,
            "body": "secret-token-without-equals",
            "raw_request": "GET /items HTTP/1.1\r\nHost: example.org\r\nCookie: sid=abc\r\nX-Custom-Hdr: val\r\n\r\n",
            "other": {"url": "https://example.org/items/2?view=full"},
        }
    )
    assert pub2["delay_ms"] == 250
    assert "body_keys" not in pub2
    assert pub2["raw_request_summary"] == "GET /items"
    assert pub2["other_url"] == "https://example.org/items/2?view=full"
    assert pub2["has_authorization"] is False
    assert pub2["has_cookie"] is True
    assert pub2["has_custom_headers"] is True
    assert pub2["has_owner_creds"] is False
    assert pub2["has_other_creds"] is False


def test_non_bypass_mutating_confirmation_and_catalog_auto_allow(monkeypatch):
    events = _AsyncEventList()
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")

    executed = []

    async def call_fn(name, args):
        executed.append((name, args))
        return json.dumps({"ok": True}), False

    registry = {
        "assessment_catalog": (None, assessment_tools.TOOL_DEFINITIONS["assessment_catalog"]),
        "assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"]),
    }

    async def _scenario():
        # 1) assessment_catalog is exempt from approval prompts even when bypass is False
        pipe_cat = _TestPipeReader()
        disp_cat = rpc_protocol._AsyncStdinDispatcher(pipe_cat, {"enabled": False})
        disp_cat.start()
        try:
            msg_cat, quit_cat = await tool_guardrails._handle_tool_call(
                {"id": "cat1", "function": {"name": "assessment_catalog", "arguments": {}}},
                0,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=disp_cat,
                history_bytes=10,
                bypass_state={"enabled": False},
                scope_text="",
            )
            assert not quit_cat
            assert not any(e.get("event") == "approval_request" for e in events)
            tr_cat = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "cat1")
            assert tr_cat["approved"] is True and tr_cat["auto_approved"] is True
        finally:
            await disp_cat.close()

        # 2) Read-only GET assessment_run (including explicit GET graphql_schema) auto-approves when bypass is True
        for ro_idx, ro_args in enumerate(
            [
                {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure", "rate_limit"]},
                {"mode": "api", "url": "https://example.org/graphql", "request_method": "GET", "checks": ["graphql_schema"]},
                {
                    "mode": "api",
                    "url": "https://example.org/graphql",
                    "raw_request": "GET /graphql HTTP/1.1\r\nHost: example.org\r\n\r\n",
                    "checks": ["graphql_schema"],
                },
            ]
        ):
            events.clear()
            executed.clear()
            pipe_ro = _TestPipeReader()
            disp_ro = rpc_protocol._AsyncStdinDispatcher(pipe_ro, {"enabled": True})
            disp_ro.start()
            try:
                msg_ro, _ = await tool_guardrails._handle_tool_call(
                    {
                        "id": f"ro_{ro_idx}",
                        "function": {
                            "name": "assessment_run",
                            "arguments": ro_args,
                        },
                    },
                    0,
                    ro_idx,
                    registry,
                    call_fn,
                    is_rpc=True,
                    reader=disp_ro,
                    history_bytes=10,
                    bypass_state={"enabled": True},
                    scope_text="## Разрешённые цели\n- https://example.org\n",
                )
                assert not any(e.get("event") == "approval_request" for e in events), ro_args
                assert len(executed) == 1
            finally:
                await disp_ro.close()

        # 3) Mutating assessment_run asks confirmation when Bypass is OFF and auto-approves when Bypass is ON
        mutating_cases = [
            {"mode": "api", "url": "https://example.org/graphql", "checks": ["graphql_schema"]},
            {"mode": "api", "url": "https://example.org/api", "checks": ["nosql_operator"], "json_body": '{"k":"v"}', "field": "k"},
            {"mode": "api", "url": "https://example.org/api", "checks": ["mass_assignment"], "json_body": '{"k":"v"}'},
            {"mode": "http", "url": "https://example.org/api", "request_method": "PUT", "scenarios": ["reflection"], "parameter": "q"},
            {"mode": "http", "url": "https://example.org/api", "request_method": "PATCH", "scenarios": ["reflection"], "parameter": "q"},
            {"mode": "http", "url": "https://example.org/api", "request_method": "DELETE", "scenarios": ["reflection"], "parameter": "q"},
            {"mode": "http", "url": "https://example.org/api", "raw_request": "DELETE /api HTTP/1.1\r\nHost: example.org\r\n\r\n", "scenarios": ["reflection"], "parameter": "q"},
            {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure"], "setup_request": {"url": "https://example.org/login", "request_method": "POST", "body": '{"u":"a"}'}},
            {"mode": "access", "url": "https://example.org/api", "owner": {"request_method": "PATCH", "authorization": "Bearer a"}, "other": {"authorization": "Bearer b"}},
        ]
        for idx, mut_args in enumerate(mutating_cases):
            events.clear()
            executed.clear()
            pipe_m = _TestPipeReader()
            bypass_state = {"enabled": False}
            disp_m = rpc_protocol._AsyncStdinDispatcher(pipe_m, bypass_state)
            disp_m.start()
            try:
                call_id = f"mut_{idx}"
                task = asyncio.create_task(
                    tool_guardrails._handle_tool_call(
                        {"id": call_id, "function": {"name": "assessment_run", "arguments": mut_args}},
                        idx,
                        0,
                        registry,
                        call_fn,
                        is_rpc=True,
                        reader=disp_m,
                        history_bytes=10,
                        bypass_state=bypass_state,
                        scope_text="## Разрешённые цели\n- https://example.org\n",
                    )
                )
                await events.wait_for(
                    lambda evs: any(e.get("event") == "approval_request" and e.get("id") == call_id for e in evs),
                    timeout=1.0,
                )
                app_req = next(e for e in events if e.get("event") == "approval_request" and e.get("id") == call_id)
                assert app_req["allow_bypass"] is True, mut_args
                # Deny on odd indices, approve on even indices
                allow = idx % 2 == 0
                pipe_m.push({"cmd": "approval", "id": call_id, "allow": allow})
                msg_m, _ = await asyncio.wait_for(task, timeout=1.0)
                tr_m = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == call_id)
                assert tr_m["auto_approved"] is False
                if allow:
                    assert tr_m["approved"] is True
                    assert len(executed) == 1
                else:
                    assert tr_m["approved"] is False
                    assert msg_m["content"] == "Отказано"
                    assert executed == []
            finally:
                await disp_m.close()

        # When Bypass Permissions is ON, mutating assessment_run auto-approves cleanly
        events.clear()
        executed.clear()
        pipe_mb = _TestPipeReader()
        disp_mb = rpc_protocol._AsyncStdinDispatcher(pipe_mb, {"enabled": True})
        disp_mb.start()
        try:
            msg_mb, _ = await tool_guardrails._handle_tool_call(
                {
                    "id": "mut_bypass_ok",
                    "function": {
                        "name": "assessment_run",
                        "arguments": {"mode": "http", "url": "https://example.org/api", "request_method": "DELETE", "scenarios": ["headers"]},
                    },
                },
                9,
                0,
                registry,
                call_fn,
                is_rpc=True,
                reader=disp_mb,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text="",
            )
            assert not any(e.get("event") == "approval_request" for e in events)
            tr_mb = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "mut_bypass_ok")
            assert tr_mb["approved"] is True and tr_mb["auto_approved"] is True
            assert len(executed) == 1
        finally:
            await disp_mb.close()

    asyncio.run(_scenario())

    # 4) CLI mode: assessment_catalog auto-allows without input(), while mutating assessment_run prompts unless bypass=True
    cli_shown = []
    monkeypatch.setattr(tool_guardrails, "_show_output", cli_shown.append)
    cli_prompts = []

    def fake_input(prompt=""):
        cli_prompts.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", fake_input)

    async def _cli_scenario():
        msg_cat, _ = await tool_guardrails._handle_tool_call(
            {"id": "cli_cat", "function": {"name": "assessment_catalog", "arguments": {}}},
            0,
            0,
            registry,
            call_fn,
            is_rpc=False,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": False},
            scope_text="",
        )
        assert cli_prompts == []
        assert msg_cat["content"] == json.dumps({"ok": True})

        msg_mut, _ = await tool_guardrails._handle_tool_call(
            {
                "id": "cli_mut",
                "function": {
                    "name": "assessment_run",
                    "arguments": {"mode": "http", "url": "https://example.org/api", "request_method": "DELETE", "scenarios": ["reflection"], "parameter": "q"},
                },
            },
            0,
            1,
            registry,
            call_fn,
            is_rpc=False,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": False},
            scope_text="",
        )
        assert len(cli_prompts) == 1
        assert msg_mut["content"] == "Отказано"

        msg_mut_byp, _ = await tool_guardrails._handle_tool_call(
            {
                "id": "cli_mut_byp",
                "function": {
                    "name": "assessment_run",
                    "arguments": {"mode": "http", "url": "https://example.org/api", "request_method": "DELETE", "scenarios": ["reflection"], "parameter": "q"},
                },
            },
            0,
            2,
            registry,
            call_fn,
            is_rpc=False,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": True},
            scope_text="",
        )
        assert len(cli_prompts) == 1
        assert json.loads(msg_mut_byp["content"]) == {"ok": True}

    asyncio.run(_cli_scenario())


def test_per_turn_assessment_run_rate_cap(monkeypatch):
    events = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc, "_read_scope", lambda: "## Разрешённые цели\n- https://example.org\n")
    monkeypatch.delenv("QWEN_MAX_ASSESSMENT_RUNS", raising=False)

    default_cap = tool_guardrails.MAX_ASSESSMENT_RUNS_PER_TURN
    assert default_cap == 24

    executed = []
    step_idx = {"n": 0}

    def chat_fn(h, registry, on_delta=None):
        step_idx["n"] += 1
        if step_idx["n"] == 1:
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "cat_0", "function": {"name": "assessment_catalog", "arguments": {}}},
                    *[
                        {
                            "id": f"run_{i}",
                            "function": {
                                "name": "assessment_run",
                                "arguments": {"mode": "http", "url": "https://example.org/a", "scenarios": ["headers"]},
                            },
                        }
                        for i in range(default_cap + 2)
                    ],
                ],
            }
        return {"role": "assistant", "content": "finished"}

    async def call_fn(name, args):
        executed.append(name)
        if name == "assessment_catalog":
            return json.dumps(assessment_tools.CATALOG), False
        return '{"results":[],"findings":[],"requests":1}', False

    registry = {
        "assessment_catalog": (None, assessment_tools.TOOL_DEFINITIONS["assessment_catalog"]),
        "assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"]),
    }

    history1, _ = asyncio.run(
        rpc._run_turn(
            [],
            "scan loop",
            registry,
            chat_fn,
            call_fn,
            is_rpc=True,
            bypass_state={"enabled": True},
            max_steps=4,
        )
    )
    assert executed.count("assessment_catalog") == 1
    assert executed.count("assessment_run") == default_cap
    tool_msgs = [m for m in history1 if m.get("role") == "tool"]
    assert len(tool_msgs) == default_cap + 3
    for blocked_id in (f"run_{default_cap}", f"run_{default_cap + 1}"):
        blocked_res = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == blocked_id)
        assert blocked_res["is_error"] is True
        assert "лимит" in blocked_res["output"].lower()

    # A new user turn resets the per-turn assessment_run budget
    step_idx["n"] = 0
    executed.clear()
    events.clear()
    asyncio.run(
        rpc._run_turn(
            [],
            "second turn",
            registry,
            chat_fn,
            call_fn,
            is_rpc=True,
            bypass_state={"enabled": True},
            max_steps=4,
        )
    )
    assert executed.count("assessment_run") == default_cap

    # Explicit QWEN_MAX_ASSESSMENT_RUNS env override caps cleanly
    monkeypatch.setenv("QWEN_MAX_ASSESSMENT_RUNS", "3")
    step_idx["n"] = 0
    executed.clear()
    events.clear()
    asyncio.run(
        rpc._run_turn(
            [],
            "env override turn",
            registry,
            chat_fn,
            call_fn,
            is_rpc=True,
            bypass_state={"enabled": True},
            max_steps=4,
        )
    )
    assert executed.count("assessment_run") == 3
    blocked_env = next(e for e in events if e.get("event") == "tool_result" and e.get("id") == "run_3")
    assert blocked_env["is_error"] is True
    assert "максимум 3" in blocked_env["output"].lower()


def test_bounded_assessment_output_and_non_json_http_error(monkeypatch):
    huge_payload = {
        "requests": 14,
        "method": "GET",
        "results": [
            {"scenario": f"check_{i}", "status": "finding", "detail": "D" * 300}
            for i in range(12)
        ],
        "findings": [
            {
                "rule": f"api.rule-{i}",
                "severity": "medium",
                "title": f"Finding {i} " + ("T" * 120),
                "evidence": "E" * 900,
                "recommendation": "R" * 400,
            }
            for i in range(15)
        ],
        "spec_summary": {"server_urls": [f"https://example.org/v{i}" for i in range(20)]},
    }

    captured = _AsyncEventList()
    monkeypatch.setattr(assessment_tools, "_rpc_emit", captured.append)

    async def _test_rpc_bound():
        disp = rpc_protocol._AsyncStdinDispatcher(_TestPipeReader(), {"enabled": True})
        disp.start()
        try:
            task = asyncio.create_task(
                assessment_tools.call_assessment_tool(
                    "assessment_run",
                    {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure"]},
                    ("rpc", 0),
                    dispatcher=disp,
                )
            )
            await captured.wait_for(bool, timeout=1.0)
            req_id = captured[0]["request_id"]
            fut = disp._pending_assessments.pop(req_id)
            fut.set_result((200, huge_payload))
            out, is_err = await task
            assert not is_err
            assert len(out) <= config.TOOL_OUTPUT_MAX_CHARS
            parsed = json.loads(out)
            assert isinstance(parsed, dict)
            assert isinstance(parsed["results"], list)
            assert isinstance(parsed["findings"], list)
            assert parsed["requests"] == 14
        finally:
            await disp.close()

    asyncio.run(_test_rpc_bound())

    # Even a huge single error string bounds cleanly as valid JSON <= TOOL_OUTPUT_MAX_CHARS
    bounded_err = assessment_tools._bounded_assessment_json(
        {"results": [], "findings": [], "requests": 0, "error": "X" * 10000}
    )
    assert len(bounded_err) <= config.TOOL_OUTPUT_MAX_CHARS
    assert json.loads(bounded_err)["error"].startswith("X")

    # Non-JSON HTTP errors propagate exact HTTP status codes cleanly
    for status_code, body_text in ((429, "Rate limit exceeded"), (502, "<html>Bad Gateway</html>")):
        monkeypatch.setattr(
            assessment_tools.httpx,
            "AsyncClient",
            _make_fake_httpx_client(
                _FakeHttpxResponse(status_code, body_text, json_exc=ValueError("not json"))
            ),
        )
        out, err = asyncio.run(
            assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "http", "url": "https://example.org", "scenarios": ["headers"]},
                ("tok", 9999),
            )
        )
        assert err is True
        assert f"HTTP {status_code}" in out


def test_schema_sync_live_catalog_fallback_and_p1_guardrails(monkeypatch):
    params = assessment_tools.TOOL_DEFINITIONS["assessment_run"]["function"]["parameters"]
    assert params["additionalProperties"] is False
    props = params["properties"]
    assert props["request_method"]["enum"] == ["GET", "POST", "PUT", "PATCH", "DELETE"]
    assert props["checks"]["items"]["enum"] == list(API_CHECKS)
    for expected_prop in (
        "custom_headers",
        "content_type",
        "other_url",
        "include_unauth",
        "verb_tampering",
        "openapi_spec",
        "openapi_url",
        "extra_fields",
        "cleanup",
        "setup_request",
        "owner",
        "other",
    ):
        assert expected_prop in props

    # Live assessment_catalog RPC fallback on missing dispatcher, timeout, and non-200
    async def _test_catalog_fallback():
        out_missing, err_missing = await assessment_tools.call_assessment_tool(
            "assessment_catalog", {}, ("rpc", 0)
        )
        assert not err_missing
        assert json.loads(out_missing)["api"]["checks"] == list(API_CHECKS)

        disp = rpc_protocol._AsyncStdinDispatcher(_TestPipeReader(), {"enabled": True})
        disp.start()
        try:
            out_to, err_to = await assessment_tools.call_assessment_tool(
                "assessment_catalog", {}, ("rpc", 0), dispatcher=disp, timeout=0.05
            )
            assert not err_to
            assert json.loads(out_to)["api"]["checks"] == list(API_CHECKS)
            assert disp._pending_assessments == {}

            # Non-200 assessment_catalog_result also falls back cleanly to local CATALOG
            cat_events = _AsyncEventList()
            monkeypatch.setattr(assessment_tools, "_rpc_emit", cat_events.append)
            task_non200 = asyncio.create_task(
                assessment_tools.call_assessment_tool(
                    "assessment_catalog", {}, ("rpc", 0), dispatcher=disp
                )
            )
            await cat_events.wait_for(bool, timeout=1.0)
            req_id = cat_events[0]["request_id"]
            disp._pending_assessments.pop(req_id).set_result((500, {"error": "boom"}))
            out_500, err_500 = await asyncio.wait_for(task_non200, timeout=1.0)
            assert not err_500
            assert json.loads(out_500)["api"]["checks"] == list(API_CHECKS)
        finally:
            await disp.close()

    asyncio.run(_test_catalog_fallback())

    # P1 guardrail validation for custom_headers, other_url, openapi_url, setup_request, mass_assignment without readback_url
    events = _AsyncEventList()
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", events.append)
    scope_txt = "## Разрешённые цели\n- https://example.org\n"
    registry = {"assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"])}

    async def _noop_call(name, args):
        return '{"results":[],"findings":[]}', False

    async def _test_guardrails():
        bad_cases = [
            {"mode": "access", "url": "https://example.org/items/1", "other_url": "http://169.254.169.254/latest"},
            {"mode": "api", "url": "https://example.org/api", "checks": ["openapi_inventory"], "openapi_url": "https://evil.example/openapi.json"},
            {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure"], "custom_headers": {"X-Test": "bad\r\nInjected: 1"}},
            {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure"], "custom_headers": {"Host": "evil.example"}},
            {"mode": "api", "url": "https://example.org/api", "checks": ["json_exposure"], "setup_request": {"url": "http://127.0.0.1:8080/init", "request_method": "GET"}},
            {"mode": "http", "url": "https://example.org/api", "scenarios": ["headers"], "delay_ms": True},
        ]
        for idx, bad in enumerate(bad_cases):
            msg, _ = await tool_guardrails._handle_tool_call(
                {"id": f"p1_bad_{idx}", "function": {"name": "assessment_run", "arguments": bad}},
                0,
                idx,
                registry,
                _noop_call,
                is_rpc=True,
                reader=None,
                history_bytes=10,
                bypass_state={"enabled": True},
                scope_text=scope_txt,
            )
            assert "Ошибка" in msg["content"], (bad, msg)

        # mass_assignment without explicit readback_url is permitted in P1 (and prompts manually)
        pipe = _TestPipeReader()
        disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
        disp.start()
        try:
            task = asyncio.create_task(
                tool_guardrails._handle_tool_call(
                    {
                        "id": "ma_auto_rb",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {
                                "mode": "api",
                                "url": "https://example.org/users",
                                "checks": ["mass_assignment"],
                                "json_body": '{"name":"a"}',
                            },
                        },
                    },
                    1,
                    0,
                    registry,
                    _noop_call,
                    is_rpc=True,
                    reader=disp,
                    history_bytes=10,
                    bypass_state={"enabled": False},
                    scope_text=scope_txt,
                )
            )
            await events.wait_for(
                lambda evs: any(
                    e.get("event") == "approval_request" and e.get("id") == "ma_auto_rb"
                    for e in evs
                ),
                timeout=1.0,
            )
            pipe.push({"cmd": "approval", "id": "ma_auto_rb", "allow": True})
            ok_msg, _ = await asyncio.wait_for(task, timeout=1.0)
            assert '"results"' in ok_msg["content"]
        finally:
            await disp.close()

    asyncio.run(_test_guardrails())


def test_bounded_assessment_json_preserves_owasp_cwe_and_compact_diagnostics(
    assessment_server, monkeypatch
):
    ctrl, base = assessment_server
    ctrl.scope_path.write_text(f"## Разрешённые цели\n- {base}\n", encoding="utf-8")

    # 1) Large payload > 4000 chars preserves owasp_api/cwe and compact diagnostics + baseline_vs_probe
    large_payload = {
        "requests": 12,
        "method": "PATCH",
        "results": [
            {
                "scenario": f"check_{i}",
                "status": "finding",
                "detail": f"Check {i}: " + ("D" * 240),
                "diagnostics": {
                    "method": "PATCH",
                    "path": f"/api/v2/orders/{i}/items",
                    "status": 200,
                    "content_type": "application/json",
                    "bytes": 512 + i,
                    "duration_ms": 14 + i,
                    "owasp_api": "API3:2023",
                    "cwe": "CWE-915",
                    "baseline_vs_probe": {
                        "baseline_status": 200,
                        "baseline_bytes": 400,
                        "probe_status": 200,
                        "probe_bytes": 512 + i,
                        "added_keys": [f"added_{i}_{k}" for k in range(16)],
                        "removed_keys": [f"removed_{i}_{k}" for k in range(10)],
                        "changed_keys": [f"changed_{i}_{k}" for k in range(10)],
                    },
                },
            }
            for i in range(6)
        ],
        "findings": [
            {
                "rule": "api.mass-assignment",
                "severity": "low",
                "title": f"Mass assignment {i} " + ("T" * 100),
                "evidence": "E" * 600,
                "recommendation": "R" * 300,
                "owasp_api": "API3:2023",
                "cwe": "CWE-915",
            }
            for i in range(6)
        ],
    }

    bounded = assessment_tools._bounded_assessment_json(large_payload)
    assert len(bounded) <= config.TOOL_OUTPUT_MAX_CHARS
    parsed = json.loads(bounded)
    assert parsed["requests"] == 12
    assert len(parsed["results"]) == 6
    assert len(parsed["findings"]) >= 1
    for f in parsed["findings"]:
        assert f["owasp_api"] == "API3:2023"
        assert f["cwe"] == "CWE-915"
    for r in parsed["results"]:
        d = r["diagnostics"]
        assert d["method"] == "PATCH"
        assert d["path"].startswith("/api/v2/orders/")
        assert d["status"] == 200
        assert d["bytes"] >= 512
        assert d["duration_ms"] >= 14
        assert d["owasp_api"] == "API3:2023"
        assert d["cwe"] == "CWE-915"
        bvp = d["baseline_vs_probe"]
        assert bvp["baseline_status"] == 200
        assert bvp["baseline_bytes"] == 400
        assert bvp["probe_status"] == 200
        assert bvp["probe_bytes"] >= 512
        assert bvp.get("added_count") == 16 or len(bvp.get("added_keys", [])) > 0

    # 2) Extreme compaction collapses baseline_vs_probe key lists into *_count cleanly
    extreme_payload = {
        "requests": 16,
        "results": [
            {
                "scenario": f"s_{i}",
                "status": "finding",
                "detail": "D" * 150,
                "diagnostics": {
                    "method": "POST",
                    "path": f"/api/resource/{i}/very-long-segment-" + ("x" * 80),
                    "status": 200,
                    "content_type": "application/json",
                    "bytes": 1000,
                    "duration_ms": 25,
                    "owasp_api": "API1:2023",
                    "cwe": "CWE-639",
                    "baseline_vs_probe": {
                        "baseline_status": 200,
                        "baseline_bytes": 900,
                        "probe_status": 200,
                        "probe_bytes": 1000,
                        "added_keys": [f"extra_added_key_{i}_{k}" for k in range(20)],
                        "removed_keys": [f"extra_removed_key_{i}_{k}" for k in range(20)],
                        "changed_keys": [f"extra_changed_key_{i}_{k}" for k in range(20)],
                    },
                },
            }
            for i in range(12)
        ],
        "findings": [
            {
                "rule": "active.access-comparison",
                "severity": "medium",
                "title": f"BOLA {i}",
                "evidence": "Ev" * 200,
                "recommendation": "Rec" * 100,
                "owasp_api": "API1:2023",
                "cwe": "CWE-639",
            }
            for i in range(8)
        ],
    }
    bounded_extreme = assessment_tools._bounded_assessment_json(extreme_payload)
    assert len(bounded_extreme) <= config.TOOL_OUTPUT_MAX_CHARS
    parsed_extreme = json.loads(bounded_extreme)
    assert parsed_extreme["results"], parsed_extreme
    d0 = parsed_extreme["results"][0]["diagnostics"]
    assert d0["owasp_api"] == "API1:2023"
    assert d0["cwe"] == "CWE-639"
    assert d0["baseline_vs_probe"]["added_count"] == 20
    assert d0["baseline_vs_probe"]["removed_count"] == 20
    assert d0["baseline_vs_probe"]["changed_count"] == 20

    # 3) End-to-end through call_assessment_tool (both HTTP and RPC pipe)
    def fake_api_runner(body, scope_text, *, cancel_event=None):
        return {
            "results": [
                {
                    "scenario": "json_exposure",
                    "status": "finding",
                    "detail": "Найдено 1 чувствительное поле",
                    "diagnostics": {
                        "method": "GET",
                        "path": "/api/profile",
                        "status": 200,
                        "content_type": "application/json",
                        "bytes": 256,
                        "duration_ms": 5,
                        "owasp_api": "API3:2023",
                        "cwe": "CWE-200",
                    },
                }
            ],
            "findings": [
                {
                    "rule": "api.sensitive-fields",
                    "severity": "medium",
                    "title": "Чувствительные поля",
                    "evidence": "GET /api/profile: api_key",
                    "recommendation": "Удалите лишние поля.",
                    "owasp_api": "API3:2023",
                    "cwe": "CWE-200",
                }
            ],
            "requests": 1,
            "method": "GET",
        }

    monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", fake_api_runner)

    async def _roundtrip():
        http_out, http_err = await assessment_tools.call_assessment_tool(
            "assessment_run",
            {"mode": "api", "url": f"{base}/api/profile", "checks": ["json_exposure"]},
            (ctrl._assessment_tool_token, ctrl.port),
        )
        assert not http_err
        http_data = json.loads(http_out)
        assert http_data["results"][0]["diagnostics"]["owasp_api"] == "API3:2023"
        assert http_data["results"][0]["diagnostics"]["cwe"] == "CWE-200"
        assert http_data["findings"][0]["owasp_api"] == "API3:2023"
        assert http_data["findings"][0]["cwe"] == "CWE-200"

        pipe = _TestPipeReader()

        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._client_proc = types.SimpleNamespace(stdin=_ControllerStdin(pipe))

        disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
        disp.start()
        old_emit = assessment_tools._rpc_emit
        assessment_tools._rpc_emit = lambda ev: ctrl._handle_rpc_event(1, ev)
        try:
            rpc_out, rpc_err = await assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "api", "url": f"{base}/api/profile", "checks": ["json_exposure"]},
                ("rpc", 0),
                dispatcher=disp,
            )
            assert not rpc_err
            rpc_data = json.loads(rpc_out)
            assert rpc_data["results"][0]["diagnostics"]["cwe"] == "CWE-200"
            assert rpc_data["findings"][0]["owasp_api"] == "API3:2023"
        finally:
            assessment_tools._rpc_emit = old_emit
            await disp.close()

    asyncio.run(_roundtrip())


def test_lock_contention_409_and_token_rotation_through_call_assessment_tool(
    assessment_server, monkeypatch
):
    ctrl, base = assessment_server
    ctrl.scope_path.write_text(f"## Разрешённые цели\n- {base}\n", encoding="utf-8")
    started = threading.Event()
    release = threading.Event()

    def slow_runner(body, scope_text, *, cancel_event=None):
        started.set()
        if not release.wait(timeout=3.0):
            raise RuntimeError("timed out waiting for release")
        return {
            "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
            "findings": [],
            "requests": 1,
        }

    monkeypatch.setattr("qwen_ui_server.controller.run_assessment", slow_runner)
    payload = {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]}

    ui_results: list[tuple[int, dict]] = []

    def _run_ui():
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            r = client.post(
                f"{base}/api/assessment/run",
                json=payload,
                headers={"X-Qwen-Token": ctrl.token},
            )
            ui_results.append((r.status_code, r.json()))

    ui_thread = threading.Thread(target=_run_ui, daemon=True)
    ui_thread.start()
    try:
        assert started.wait(timeout=2.0)

        async def _contend():
            # HTTP chat bridge gets 409 error
            out_http, err_http = await assessment_tools.call_assessment_tool(
                "assessment_run",
                payload,
                (ctrl._assessment_tool_token, ctrl.port),
            )
            assert err_http is True
            assert "Другая проверка" in json.loads(out_http)["error"]

            # Pipe RPC bridge also gets 409 error from AppController
            pipe = _TestPipeReader()

            with ctrl._lock:
                ctrl._session_gen = 1
                ctrl._session["status"] = "running"
                ctrl._client_proc = types.SimpleNamespace(stdin=_ControllerStdin(pipe))

            disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
            disp.start()
            old_emit = assessment_tools._rpc_emit
            assessment_tools._rpc_emit = lambda ev: ctrl._handle_rpc_event(1, ev)
            try:
                out_rpc, err_rpc = await assessment_tools.call_assessment_tool(
                    "assessment_run",
                    payload,
                    ("rpc", 0),
                    dispatcher=disp,
                )
                assert err_rpc is True
                assert "Другая проверка" in json.loads(out_rpc)["error"]
            finally:
                assessment_tools._rpc_emit = old_emit
                await disp.close()

        asyncio.run(_contend())
    finally:
        release.set()
        ui_thread.join(timeout=2.0)

    assert ui_results and ui_results[0][0] == 200
    assert not ctrl._assessment_lock.locked()

    # Once UI finishes, chat assessment succeeds; after crash rotation, old token is rejected with HTTP 403
    async def _after_release_and_rotation():
        ok_out, ok_err = await assessment_tools.call_assessment_tool(
            "assessment_run",
            payload,
            (ctrl._assessment_tool_token, ctrl.port),
        )
        assert not ok_err and json.loads(ok_out)["requests"] == 1

        old_tok = ctrl._assessment_tool_token
        ctrl._fail_session(ctrl._session_gen, "container crashed")
        rot_out, rot_err = await assessment_tools.call_assessment_tool(
            "assessment_run",
            payload,
            (old_tok, ctrl.port),
        )
        assert rot_err is True and json.loads(rot_out)["error"] == "Forbidden"

    asyncio.run(_after_release_and_rotation())


def test_cancel_turn_aborts_inflight_rpc_pipe_assessment_end_to_end(
    assessment_server, monkeypatch
):
    ctrl, base = assessment_server
    ctrl.scope_path.write_text(f"## Разрешённые цели\n- {base}\n", encoding="utf-8")

    events = _AsyncEventList()
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(config, "SCOPE_PATH", ctrl.scope_path)
    monkeypatch.setattr(rpc, "_read_scope", lambda: ctrl.scope_path.read_text(encoding="utf-8"))
    monkeypatch.setattr(
        rpc,
        "_read_scope_with_status",
        lambda: (ctrl.scope_path.read_text(encoding="utf-8"), False),
    )

    started = threading.Event()
    host_cancelled = threading.Event()
    runner_loop: dict[str, asyncio.AbstractEventLoop | None] = {"loop": None}
    started_async: dict[str, asyncio.Event | None] = {"ev": None}
    done_async: dict[str, asyncio.Event | None] = {"ev": None}

    def slow_runner(body, scope_text, *, cancel_event=None):
        started.set()
        if runner_loop["loop"] and started_async["ev"]:
            runner_loop["loop"].call_soon_threadsafe(started_async["ev"].set)
        assert cancel_event is not None
        if cancel_event.wait(timeout=3.0):
            host_cancelled.set()
        return {
            "results": [{"scenario": "headers", "status": "error", "detail": "cancelled"}],
            "findings": [],
            "requests": 0,
        }

    monkeypatch.setattr("qwen_ui_server.controller.run_assessment", slow_runner)
    req_payload = {"mode": "http", "url": f"{base}/", "scenarios": ["headers"]}

    async def call_fn(name, arguments):
        return await assessment_tools.call_assessment_tool(name, arguments, ("rpc", 0))

    async def _scenario():
        loop = asyncio.get_running_loop()
        runner_loop["loop"] = loop
        started_async["ev"] = asyncio.Event()
        done_async["ev"] = asyncio.Event()
        pipe = _TestPipeReader()
        monkeypatch.setattr(rpc, "_AsyncLineReader", lambda _s: pipe)

        def _on_controller_line(obj: dict) -> None:
            if obj.get("cmd") == "assessment_result" and done_async["ev"] is not None:
                loop.call_soon_threadsafe(done_async["ev"].set)

        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "running_tool"
            ctrl._client_proc = types.SimpleNamespace(
                stdin=_ControllerStdin(pipe, on_line=_on_controller_line)
            )

        orig_emit = rpc_protocol._rpc_emit

        def bridge_emit(ev: dict) -> None:
            if ev.get("event") in ("assessment_request", "assessment_catalog_request"):
                ctrl._handle_rpc_event(1, ev)
            else:
                orig_emit(ev)

        old_assess_emit = assessment_tools._rpc_emit
        assessment_tools._rpc_emit = bridge_emit

        def chat_fn(h, registry, on_delta=None):
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "c_inflight", "function": {"name": "assessment_run", "arguments": req_payload}}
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
                    "provider": "aimlapi",
                    "model": "m",
                    "base_url": "https://api.aimlapi.com/v1",
                    "api_key": "",
                    "history_limit": 240000,
                    "max_steps": 4,
                },
            )
        )
        try:
            pipe.push({"cmd": "prompt", "text": "run slow check"})
            await asyncio.wait_for(started_async["ev"].wait(), timeout=2.0)
            assert started.is_set()
            assert ctrl._assessment_lock.locked()

            st_cancel, _ = ctrl.cancel_turn()
            assert st_cancel == 200

            await events.wait_for(lambda evs: any(e.get("event") == "cancelled" for e in evs), timeout=2.0)
            await asyncio.wait_for(done_async["ev"].wait(), timeout=2.0)
            assert any(e.get("event") == "cancelled" for e in events)
            assert host_cancelled.is_set()
            assert not ctrl._assessment_lock.locked()
        finally:
            pipe.push({"cmd": "quit"})
            await asyncio.wait_for(rpc_task, timeout=2.0)
            assessment_tools._rpc_emit = old_assess_emit

    asyncio.run(_scenario())

    # After cancel_turn() releases _assessment_lock, subsequent assessment runs cleanly
    monkeypatch.setattr(
        "qwen_ui_server.controller.run_assessment",
        lambda body, scope_text, *, cancel_event=None: {
            "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
            "findings": [],
            "requests": 1,
        },
    )
    st_after, out_after = ctrl.run_http_assessment(req_payload)
    assert st_after == 200
    assert out_after["requests"] == 1


def test_call_assessment_tool_malformed_json_and_non_json_error_statuses(
    assessment_server, monkeypatch
):
    ctrl, base = assessment_server
    req_payload = {"mode": "http", "url": "https://example.org", "scenarios": ["headers"]}

    # 1) Live server rejects malformed JSON body with HTTP 400 JSON error
    with httpx.Client(trust_env=False, timeout=2.0) as client:
        r_bad = client.post(
            f"{base}/api/assessment/tool-run",
            content=b"{malformed",
            headers={
                "X-Qwen-Assessment-Token": ctrl._assessment_tool_token,
                "Content-Type": "application/json",
            },
        )
        assert r_bad.status_code == 400
        assert "JSON" in r_bad.json()["error"]

    # 2) call_assessment_tool HTTP error handling for malformed JSON / non-dict JSON / non-JSON error status
    cases = [
        (200, "{not json", None, ValueError("bad json"), "не JSON"),
        (200, "[]", [], None, "некорректный ответ"),
        (502, "[]", [], None, "HTTP 502"),
        (400, "Bad Request text", None, ValueError("no json"), "HTTP 400"),
        (503, "Service Unavailable", None, ValueError("no json"), "HTTP 503"),
    ]
    for status_code, body_text, json_val, json_exc, expected_sub in cases:
        monkeypatch.setattr(
            assessment_tools.httpx,
            "AsyncClient",
            _make_fake_httpx_client(
                _FakeHttpxResponse(status_code, body_text, json_val=json_val, json_exc=json_exc)
            ),
        )
        out, err = asyncio.run(
            assessment_tools.call_assessment_tool(
                "assessment_run",
                req_payload,
                ("tok", 9999),
            )
        )
        assert err is True
        assert expected_sub in out

    # 3) RPC malformed JSON line on pipe emits error without crashing and non-dict payload returns error
    events = _AsyncEventList()
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", events.append)
    monkeypatch.setattr(assessment_tools, "_rpc_emit", events.append)

    async def _rpc_malformed():
        pipe = _TestPipeReader()
        disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
        disp.start()
        try:
            # Push raw malformed JSON line via event-signaled raw helper
            pipe.push_raw("{not-valid-json\n")
            await events.wait_for(lambda evs: any(e.get("event") == "error" for e in evs), timeout=1.0)
            assert any(e.get("event") == "error" for e in events)

            task = asyncio.create_task(
                assessment_tools.call_assessment_tool(
                    "assessment_run",
                    req_payload,
                    ("rpc", 0),
                    dispatcher=disp,
                )
            )
            await events.wait_for(
                lambda evs: any(e.get("event") == "assessment_request" for e in evs), timeout=1.0
            )
            req_id = next(e["request_id"] for e in events if e.get("event") == "assessment_request")
            pipe.push({"cmd": "assessment_result", "request_id": req_id, "status": 200, "payload": ["not-a-dict"]})
            out, is_err = await asyncio.wait_for(task, timeout=1.0)
            assert is_err is True
            assert "некорректный ответ" in json.loads(out)["error"]
        finally:
            await disp.close()

    asyncio.run(_rpc_malformed())


def test_p0_mutating_gating_openai_history_and_redaction_isolation(monkeypatch):
    """P0 regressions: access/ssrf_probe gating, dict arguments in OpenAI history, pre-clip redaction, and turn isolation."""
    from qwen_client import history as qhistory

    events: list[dict] = []
    monkeypatch.setattr(rpc, "_emit", events.append)
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", events.append)
    monkeypatch.setattr(
        rpc,
        "_read_scope",
        lambda: "## Разрешённые цели\n- https://example.org\n## Разрешённые изменения\n- https://example.org/api\n",
    )

    # 1) _is_mutating_assessment gates ssrf_probe with json/form/body and access function verb_tampering
    assert tool_guardrails._is_mutating_assessment(
        {"mode": "api", "url": "https://example.org/api", "checks": ["ssrf_probe"], "json_body": '{"url":"https://a.test"}'}
    ) is True
    assert tool_guardrails._is_mutating_assessment(
        {"mode": "api", "url": "https://example.org/api", "checks": ["ssrf_probe"], "parameter_location": "form", "body": "url=https://a.test"}
    ) is True
    assert tool_guardrails._is_mutating_assessment(
        {"mode": "api", "url": "https://example.org/fetch?url=https://a.test", "checks": ["ssrf_probe"]}
    ) is False
    assert tool_guardrails._is_mutating_assessment(
        {"mode": "access", "access_kind": "function", "url": "https://example.org/admin"}
    ) is True
    assert tool_guardrails._is_mutating_assessment(
        {"mode": "access", "access_kind": "function", "verb_tampering": False, "url": "https://example.org/admin"}
    ) is False

    # 2) Pre-clip redaction prevents mid-secret truncation leaks and handles JSON-escaped errors
    long_secret = "SECRET_TOKEN_LONG_1234567890ABCDEF"
    payload = {
        "results": [],
        "findings": [
            {
                "rule": "api.sensitive-fields",
                "severity": "info",
                "title": "Leak",
                "evidence": ("A" * 265) + long_secret,
                "recommendation": "R" * 100,
            }
        ],
        "extra": "x" * 3900,
    }
    bounded = assessment_tools._bounded_assessment_json(payload, extra_secrets=(long_secret,))
    assert "SECRET_TOKEN_" not in bounded
    assert "***" in bounded

    escaped_err = assessment_tools._bounded_assessment_json(
        {"error": "\n" * 40, "requests": 2}, max_chars=64
    )
    parsed_escaped = json.loads(escaped_err)
    assert len(escaped_err) <= 64
    assert parsed_escaped["requests"] == 2
    assert "error" in parsed_escaped

    # 3) _extract_assessment_secrets extracts URL username, query secrets, and custom raw_request headers;
    #    short/trivial cookie values like theme=light or debug=true do not become standalone secrets
    extracted = tool_guardrails._extract_assessment_secrets(
        {
            "url": "https://sk_live_usersecret99@example.org/api?api_key=query_secret_999",
            "cookie": "sid=real_cookie_secret_123; theme=light; debug=true",
            "raw_request": "GET /api?token=raw_q_secret_777 HTTP/1.1\r\nHost: example.org\r\nX-Session-Token: raw_hdr_secret_888\r\n\r\n",
        }
    )
    for expected in (
        "sk_live_usersecret99",
        "query_secret_999",
        "real_cookie_secret_123",
        "raw_q_secret_777",
        "raw_hdr_secret_888",
    ):
        assert expected in extracted
    for trivial in ("light", "true"):
        assert trivial not in extracted

    # 4) Multi-step tool_calls preserve dict arguments in history, format cleanly for OpenAI,
    #    redact non-assessment calls, and keep session-wide active_secrets isolated across turns
    non_assess_secret = "Bearer shell-req-secret-444"
    turn_args = {
        "mode": "http",
        "url": "https://example.org/api",
        "scenarios": ["headers"],
        "cookie": "sid=turn_cookie_secret_555; theme=light",
        "custom_headers": {"X-Session-Token": "turn_hdr_secret_666"},
    }
    session_secrets = {"sk-session-llm-key"}
    recorded_histories: list[list[dict]] = []
    executed_calls: list[tuple[str, dict]] = []

    def chat_fn(h, registry, on_delta=None):
        recorded_histories.append([dict(m) for m in h])
        if any(m.get("role") == "tool" for m in h):
            return {"role": "assistant", "content": "done"}
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "tc_assess", "function": {"name": "assessment_run", "arguments": turn_args}},
                {
                    "id": "tc_bash",
                    "function": {
                        "name": "bash",
                        "arguments": {
                            "command": f"curl -H 'Authorization: {non_assess_secret}' https://example.org"
                        },
                    },
                },
            ],
        }

    async def call_fn(name, args):
        executed_calls.append((name, args))
        if name == "assessment_run":
            # Simulate response containing cookie/header secrets and literal words "light" / "true"
            return json.dumps(
                {
                    "results": [{"scenario": "headers", "status": "clear", "detail": "light true turn_cookie_secret_555"}],
                    "findings": [],
                    "requests": 1,
                }
            ), False
        return f"shell saw {non_assess_secret}", False

    registry = {
        "assessment_run": (None, assessment_tools.TOOL_DEFINITIONS["assessment_run"]),
        "bash": (None, {"type": "function", "function": {"name": "bash"}}),
    }

    hist_turn1, _ = asyncio.run(
        rpc._run_turn(
            [],
            "turn 1",
            registry,
            chat_fn,
            call_fn,
            is_rpc=True,
            bypass_state={"enabled": True},
            redact_secrets=session_secrets,
            max_steps=4,
        )
    )
    # History retains dict arguments for assessment_run and formats cleanly via _format_openai_messages
    assert len(recorded_histories) == 2
    step2_asst = next(m for m in recorded_histories[1] if m.get("role") == "assistant")
    assert isinstance(step2_asst["tool_calls"][0]["function"]["arguments"], dict)
    formatted_openai = qhistory._format_openai_messages(recorded_histories[1])
    formatted_asst = next(m for m in formatted_openai if m.get("role") == "assistant")
    assert isinstance(formatted_asst["tool_calls"][0]["function"]["arguments"], str)
    # Non-assessment tool_calls in assistant event and history are redacted while execution receives raw args
    asst_ev = next(e for e in events if e.get("event") == "assistant" and e.get("tool_calls"))
    assert "shell-req-secret-444" not in json.dumps(asst_ev["tool_calls"])
    assert "shell-req-secret-444" in executed_calls[1][1]["command"]
    # "light" and "true" were NOT corrupted while turn_cookie_secret_555 WAS redacted
    assess_tool_msg = next(m for m in hist_turn1 if m.get("tool_name") == "assessment_run")
    assert "light true ***" in assess_tool_msg["content"]
    assert "turn_cookie_secret_555" not in assess_tool_msg["content"]
    # Session-wide active_secrets was NOT mutated by turn 1's assessment secrets
    assert session_secrets == {"sk-session-llm-key"}
    assert "turn_hdr_secret_666" not in session_secrets

    # End-to-end ContextVar secret propagation through _handle_tool_call -> call_assessment_tool -> _bounded_assessment_json
    fake_preclip_resp = _FakeHttpxResponse(
        200,
        "",
        json_val={
            "results": [],
            "findings": [
                {
                    "rule": "api.sensitive-fields",
                    "severity": "info",
                    "title": "Pre-clip leak",
                    "evidence": ("Z" * 265) + "sk-session-llm-key-extra-suffix",
                    "recommendation": "R" * 100,
                }
            ],
            "extra": "x" * 3900,
        },
    )
    monkeypatch.setattr(
        assessment_tools.httpx, "AsyncClient", _make_fake_httpx_client(fake_preclip_resp)
    )

    async def _call_via_bridge(name, args):
        return await assessment_tools.call_assessment_tool(name, args, ("tok", 9999))

    ctx_msg, _ = asyncio.run(
        tool_guardrails._handle_tool_call(
            {
                "id": "ctx_preclip",
                "function": {
                    "name": "assessment_run",
                    "arguments": {"mode": "http", "url": "https://example.org/api", "scenarios": ["headers"]},
                },
            },
            0,
            0,
            registry,
            _call_via_bridge,
            is_rpc=True,
            reader=None,
            history_bytes=10,
            bypass_state={"enabled": True},
            scope_text="## Разрешённые цели\n- https://example.org\n",
            redact_secrets={"sk-session-llm-key-extra-suffix"},
        )
    )
    assert "sk-session-llm" not in ctx_msg["content"]
    assert "***" in ctx_msg["content"]
    assert rpc_protocol.get_assessment_secrets() == ()

    # Rejects comma-separated X-Forwarded-Host bypasses
    assert tool_guardrails._validate_tool_target_url(
        "assessment_run",
        {
            "mode": "http",
            "url": "https://example.org/api",
            "custom_headers": {"X-Forwarded-Host": "example.org, 169.254.169.254"},
        },
        scope_text="## Разрешённые цели\n- https://example.org\n",
    ) is not None

    # 5) Explicit approval denial while set_bypass=True races in never emits auto_approved=True
    deny_events = _AsyncEventList()
    monkeypatch.setattr(tool_guardrails, "_rpc_emit", deny_events.append)
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", deny_events.append)
    pipe_race = _TestPipeReader()
    bypass_race = {"enabled": False}

    async def _run_deny_race():
        disp_race = rpc_protocol._AsyncStdinDispatcher(pipe_race, bypass_race)
        disp_race.start()
        try:
            task = asyncio.create_task(
                tool_guardrails._handle_tool_call(
                    {
                        "id": "deny_race",
                        "function": {
                            "name": "assessment_run",
                            "arguments": {
                                "mode": "api",
                                "url": "https://example.org/api",
                                "checks": ["ssrf_probe"],
                                "json_body": '{"u":"https://example.org"}',
                            },
                        },
                    },
                    0,
                    0,
                    registry,
                    call_fn,
                    is_rpc=True,
                    reader=disp_race,
                    history_bytes=10,
                    bypass_state=bypass_race,
                    scope_text="## Разрешённые цели\n- https://example.org\n",
                )
            )
            await deny_events.wait_for(
                lambda evs: any(e.get("event") == "approval_request" and e.get("id") == "deny_race" for e in evs),
                timeout=1.0,
            )
            bypass_race["enabled"] = True
            pipe_race.push({"cmd": "approval", "id": "deny_race", "allow": False})
            msg_r, _ = await asyncio.wait_for(task, timeout=1.0)
            assert msg_r["content"] == "Отказано"
            tr_r = next(e for e in deny_events if e.get("event") == "tool_result" and e.get("id") == "deny_race")
            assert tr_r["approved"] is False
            assert tr_r["auto_approved"] is False
        finally:
            await disp_race.close()

    asyncio.run(_run_deny_race())


def test_p1_timeout_emits_assessment_cancel_schema_sync_and_cred_helpers(monkeypatch):
    """P1 fixes: timeout emits assessment_cancel, _SETUP_REQUEST_SCHEMA/mode match runner, and body/account/custom_headers helpers handle edge cases."""
    events: list[dict] = []
    monkeypatch.setattr(assessment_tools, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", events.append)

    # 1) ASSESSMENT_RPC_TIMEOUT emits {"event": "assessment_cancel", "request_id": req_id}
    async def _test_timeout_cancel():
        pipe = _TestPipeReader()
        disp = rpc_protocol._AsyncStdinDispatcher(pipe, {"enabled": True})
        disp.start()
        try:
            out, is_err = await assessment_tools.call_assessment_tool(
                "assessment_run",
                {"mode": "http", "url": "https://example.org/slow", "scenarios": ["headers"]},
                ("rpc", 0),
                dispatcher=disp,
                timeout=0.05,
            )
            assert is_err is True and "TimeoutError" in out
            assert disp._pending_assessments == {}
            req_ev = next(e for e in events if e.get("event") == "assessment_request")
            cancel_ev = next(e for e in events if e.get("event") == "assessment_cancel")
            assert cancel_ev["request_id"] == req_ev["request_id"]
        finally:
            await disp.close()

    asyncio.run(_test_timeout_cancel())

    # 2) _SETUP_REQUEST_SCHEMA includes method/headers/json_body and mode includes "assessment"
    params = assessment_tools.TOOL_DEFINITIONS["assessment_run"]["function"]["parameters"]
    props = params["properties"]
    assert props["mode"]["enum"] == ["http", "assessment", "access", "api"]
    assert props["delay_ms"]["type"] == "integer"
    assert props["delay_ms"]["minimum"] == 0
    assert props["delay_ms"]["maximum"] == 2000
    assert isinstance(props["delay_ms"].get("description"), str) and props["delay_ms"]["description"]
    setup_props = props["setup_request"]["properties"]
    for key in ("method", "request_method", "headers", "custom_headers", "json_body", "body", "extract"):
        assert key in setup_props

    # 3) _extract_body_keys does not treat base64 strings ending in '=' or '==' as form keys
    assert assessment_tools._extract_body_keys("eyJhIjoxfQ==") == []
    assert assessment_tools._extract_body_keys("SGVsbG8gd29ybGQ=") == []
    assert assessment_tools._extract_body_keys("Basic c2VjcmV0=") == []
    assert assessment_tools._extract_body_keys("email=a%40b.test&role=user") == ["email", "role"]

    # 4) _account_has_creds ignores benign Accept and checks _SECRET_HEADER_WORDS; has_custom_headers inspects owner/other raw_request
    assert assessment_tools._account_has_creds({"custom_headers": {"Accept": "application/json"}}) is False
    assert assessment_tools._account_has_creds(
        {"raw_request": "GET /me HTTP/1.1\r\nHost: example.org\r\nAccept: application/json\r\n\r\n"}
    ) is False
    assert assessment_tools._account_has_creds(
        {"raw_request": "GET /me HTTP/1.1\r\nHost: example.org\r\nX-Session-Token: s123\r\n\r\n"}
    ) is True

    pub = assessment_tools.public_assessment_args(
        {
            "mode": "access",
            "url": "https://example.org/item",
            "owner": {"raw_request": "GET /item HTTP/1.1\r\nHost: example.org\r\nX-Tenant-Id: t1\r\n\r\n"},
            "other": {"raw_request": "GET /item HTTP/1.1\r\nHost: example.org\r\nX-Session-Token: secret-o\r\n\r\n"},
        }
    )
    assert pub["has_custom_headers"] is True
    assert pub["has_owner_creds"] is False
    assert pub["has_other_creds"] is True
    assert "secret-o" not in json.dumps(pub, ensure_ascii=False)


def test_bounded_assessment_json_preserves_higher_severity_findings(monkeypatch):
    """When size-trimming findings, drop low/info entries before medium/high/critical ones."""
    from qwen_client import config as client_config

    monkeypatch.delenv("QWEN_TOOL_OUTPUT_MAX_CHARS", raising=False)
    assert client_config.TOOL_OUTPUT_MAX_CHARS == 16000

    def make_finding(idx: int, severity: str, owasp: str, cwe: str) -> dict:
        return {
            "severity": severity,
            "rule_id": f"rule.{severity}.{idx}",
            "title": f"{severity.upper()} finding {idx} " + ("z" * 160),
            "owasp": owasp,
            "cwe": cwe,
            "evidence": "E" * 240,
            "recommendation": "R" * 160,
        }

    findings = [make_finding(i, "low", "API9:2023", "CWE-200") for i in range(100)]
    findings.extend(make_finding(i, "info", "API9:2023", "CWE-200") for i in range(20))
    findings.append(make_finding(99, "critical", "API1:2023", "CWE-639"))
    findings.append(make_finding(98, "high", "API3:2023", "CWE-915"))
    payload = {
        "ok": True,
        "mode": "api",
        "target_url": "https://example.org/api/users",
        "summary": {"total": len(findings)},
        "results": [],
        "findings": findings,
    }
    bounded_text = assessment_tools._bounded_assessment_json(payload)
    assert len(bounded_text) <= client_config.TOOL_OUTPUT_MAX_CHARS
    parsed = json.loads(bounded_text)
    severities = [f.get("severity") for f in parsed["findings"]]
    assert parsed["truncated"] is True
    assert parsed["findings_total"] == len(findings)
    assert len(parsed["findings"]) < len(findings)
    assert "critical" in severities
    assert "high" in severities
    assert "info" not in severities
    crit = next(f for f in parsed["findings"] if f.get("severity") == "critical")
    assert crit["owasp"] == "API1:2023" and crit["cwe"] == "CWE-639"

    # Explicit QWEN_TOOL_OUTPUT_MAX_CHARS env override tightens the cap cleanly
    monkeypatch.setenv("QWEN_TOOL_OUTPUT_MAX_CHARS", "4000")
    tight_text = assessment_tools._bounded_assessment_json(payload)
    assert len(tight_text) <= 4000
    tight_parsed = json.loads(tight_text)
    tight_sevs = [f.get("severity") for f in tight_parsed["findings"]]
    assert tight_parsed["truncated"] is True
    assert "critical" in tight_sevs
    assert "high" in tight_sevs
    assert "info" not in tight_sevs


def test_chat_assessment_400_validation_error_does_not_burn_rpm_quota(tmp_path):
    """Failed 400 validation calls from chat do not consume chat_assessment_rpm slots."""
    ctrl = AppController(
        base_dir=tmp_path,
        state_file=None,
        chat_assessment_rpm=1,
    )
    try:
        for _ in range(3):
            st_bad, body_bad = ctrl.run_http_assessment(
                {"mode": "http", "url": "not-a-valid-url", "scenarios": ["headers"]},
                source="chat",
            )
            assert st_bad == 400
            assert "error" in body_bad
        with ctrl._lock:
            assert len(ctrl._chat_assessment_timestamps) == 0

        # Subsequent valid-shape request (which only checks scope before network) is not blocked with 429
        ctrl.scope_path.write_text("## Разрешённые цели\n- https://allowed.example.org/\n", encoding="utf-8")
        st_scope, _ = ctrl.run_http_assessment(
            {"mode": "http", "url": "https://other.example.org/", "scenarios": ["headers"]},
            source="chat",
        )
        assert st_scope == 400
        with ctrl._lock:
            assert len(ctrl._chat_assessment_timestamps) == 0
    finally:
        ctrl.shutdown()


def test_wave6_rpc_cancel_on_cancelled_error_catalog_fallback_and_schema_descriptions(monkeypatch):
    """Wave 6: CancelledError & dispatcher abort emit assessment_cancel once; catalog fallback reports reason; schema props documented."""
    events = _AsyncEventList()
    monkeypatch.setattr(assessment_tools, "_rpc_emit", events.append)
    monkeypatch.setattr(rpc_protocol, "_rpc_emit", events.append)

    async def _run_cancel_checks():
        disp = rpc_protocol._AsyncStdinDispatcher(_TestPipeReader(), {"enabled": True})
        disp.start()
        try:
            task = asyncio.create_task(
                assessment_tools.call_assessment_tool(
                    "assessment_run",
                    {"mode": "http", "url": "https://example.org/cancel", "scenarios": ["headers"]},
                    ("rpc", 0),
                    dispatcher=disp,
                    timeout=5.0,
                )
            )
            await events.wait_for(
                lambda evs: any(e.get("event") == "assessment_request" for e in evs),
                timeout=1.0,
            )
            assert len(events) == 1 and events[0]["event"] == "assessment_request"
            req_id = events[0]["request_id"]
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            cancel_evs = [
                e for e in events if e.get("event") == "assessment_cancel" and e.get("request_id") == req_id
            ]
            assert len(cancel_evs) == 1

            # Catalog fallback includes explicit fallback_reason and catalog_source
            events.clear()
            out_to, err_to = await assessment_tools.call_assessment_tool(
                "assessment_catalog", {}, ("rpc", 0), dispatcher=disp, timeout=0.02
            )
            assert err_to is False
            cat_parsed = json.loads(out_to)
            assert cat_parsed["catalog_source"] == "local_fallback"
            assert cat_parsed["fallback_reason"] == "timeout"

            # Direct dispatcher close/cancel emits assessment_cancel once even if task also cancels
            events.clear()
            task2 = asyncio.create_task(
                assessment_tools.call_assessment_tool(
                    "assessment_run",
                    {"mode": "http", "url": "https://example.org/eof", "scenarios": ["headers"]},
                    ("rpc", 0),
                    dispatcher=disp,
                    timeout=5.0,
                )
            )
            await events.wait_for(
                lambda evs: any(e.get("event") == "assessment_request" for e in evs),
                timeout=1.0,
            )
            req_id2 = next(e["request_id"] for e in events if e.get("event") == "assessment_request")
            disp._cancel_pending_assessments()
            with pytest.raises(asyncio.CancelledError):
                await task2
            cancel_evs2 = [
                e for e in events if e.get("event") == "assessment_cancel" and e.get("request_id") == req_id2
            ]
            assert len(cancel_evs2) == 1
        finally:
            await disp.close()

    asyncio.run(_run_cancel_checks())

    props = assessment_tools.TOOL_DEFINITIONS["assessment_run"]["function"]["parameters"]["properties"]
    for pname, pspec in props.items():
        assert isinstance(pspec.get("description"), str) and pspec["description"].strip(), pname
    assert props["extra_fields"]["type"] == ["boolean", "object"]
    assert "anyOf" not in props["extra_fields"]
    assert not hasattr(assessment_tools, "_is_secret_query_param")

