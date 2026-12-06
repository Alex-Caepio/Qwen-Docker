"""Conversation assessment bridge: capability isolation, scope, and private arguments."""

from __future__ import annotations

import asyncio
import json
import threading

import httpx
import pytest

from tests.conftest import REPO_ROOT, ensure_mcp_available

ensure_mcp_available()
from qwen_client import assessment_tools, rpc  # noqa: E402
from qwen_client import tool_guardrails  # noqa: E402
from qwen_ui_server import AppController, create_http_server  # noqa: E402
from qwen_ui_server.api_assessment import API_CHECKS  # noqa: E402
from qwen_ui_server.assessment_runner import SCENARIOS  # noqa: E402
from qwen_ui_server.docker_ops import build_client_container_cmd  # noqa: E402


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
    monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "narrow-token")
    monkeypatch.setenv("QWEN_ASSESSMENT_PORT", "8123")
    assert assessment_tools.load_assessment_runtime() == ("narrow-token", 8123)
    assert assessment_tools.load_assessment_runtime() is None
    assert "assessment_run" in assessment_tools.TOOL_DEFINITIONS
    assert "assessment_catalog" in assessment_tools.TOOL_DEFINITIONS
    cmd = build_client_container_cmd(
        base_dir=REPO_ROOT, scope_path=tmp_path / "SCOPE.md", caido_cert_path=tmp_path / "caido.crt",
        client_name="client", ipc_vol="ipc", flags={"security": "seccomp"},
        apparmor_loaded=False, apparmor_enabled=False, selinux_enforcing=False,
        client_image="qwen-caido-client:1", enable_assessment_tool=True,
    )
    assert cmd.count("QWEN_ASSESSMENT_TOKEN") == 1
    assert cmd.count("QWEN_ASSESSMENT_PORT") == 1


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
