"""Tests for in-container SSRF/Scope browser proxy, Playwright launch config, and takeover lock."""

from __future__ import annotations

import asyncio
import json
import socket
import types

import pytest

from tests.conftest import ensure_mcp_available

ensure_mcp_available()


def test_browser_proxy_blocks_ssrf_obfuscated_rebinding_and_internal_ports(monkeypatch):
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        async def echo_handler(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
            writer.close()

        target_srv = await asyncio.start_server(echo_handler, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        async def fake_getaddrinfo(host, port, **_kw):
            if host == "rebind.test":
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
                ]
            if host == "localhost":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)

        proxy = BrowserFilterProxy(blocked_loopback_ports=(11434, 8765))
        pport = await proxy.start()
        try:
            async def send_raw(raw_req: bytes) -> bytes:
                r, w = await asyncio.open_connection("127.0.0.1", pport)
                w.write(raw_req)
                await w.drain()
                data = await r.read(4096)
                w.close()
                return data

            # Allowed loopback lab target succeeds
            ok_resp = await send_raw(
                f"GET http://127.0.0.1:{target_port}/hello HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\n\r\n".encode()
            )
            assert ok_resp.startswith(b"HTTP/1.1 200 OK") and ok_resp.endswith(b"OK")

            # Blocked cases: metadata, obfuscated IP, DNS rebinding/mixed-A, proxy self-port, LLM UDS port, UI port
            for bad_req in (
                b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
                b"GET http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n",
                b"GET http://0177.0.0.1:80/ HTTP/1.1\r\nHost: 0177.0.0.1\r\n\r\n",
                b"GET http://2852039166/latest/ HTTP/1.1\r\nHost: 2852039166\r\n\r\n",
                b"CONNECT rebind.test:443 HTTP/1.1\r\nHost: rebind.test:443\r\n\r\n",
                b"CONNECT 127.0.0.1:11434 HTTP/1.1\r\nHost: 127.0.0.1:11434\r\n\r\n",
                b"GET http://localhost:8765/api/state HTTP/1.1\r\nHost: localhost:8765\r\n\r\n",
                f"CONNECT 127.0.0.1:{pport} HTTP/1.1\r\nHost: 127.0.0.1:{pport}\r\n\r\n".encode(),
            ):
                resp = await send_raw(bad_req)
                assert b"403 Forbidden" in resp, f"Expected 403 for {bad_req!r}, got {resp!r}"
        finally:
            await proxy.aclose()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(_run())


def test_validate_tool_target_url_enforces_scope_targets_for_browser_navigate_and_tabs():
    from qwen_client.raw_http_guard import validate_tool_target_url

    scoped = "# Scope\n\n## Разрешённые цели\n- https://target.example:8443/app\n"
    assert validate_tool_target_url("browser_navigate", {"url": "https://target.example:8443/app/login"}, scope_text=scoped) is None
    assert validate_tool_target_url("browser_navigate", {"url": "about:blank"}, scope_text=scoped) is None
    err = validate_tool_target_url("browser_navigate", {"url": "https://evil.example/"}, scope_text=scoped)
    assert err is not None and "Разрешённые цели" in err

    err_tab = validate_tool_target_url("browser_tabs", {"action": "new", "url": "https://evil.example/"}, scope_text=scoped)
    assert err_tab is not None and "Разрешённые цели" in err_tab
    assert validate_tool_target_url("browser_tabs", {"action": "list"}, scope_text=scoped) is None
    assert validate_tool_target_url("browser_tabs", {"action": "new", "url": "https://target.example:8443/app/home"}, scope_text=scoped) is None
    # Empty/no-target-section SCOPE.md still permits non-SSRF targets
    assert validate_tool_target_url("browser_navigate", {"url": "https://any.example/"}, scope_text="Free text without target header") is None


def test_playwright_args_virtual_display_always_uses_user_data_dir_and_proxy(tmp_path, monkeypatch):
    from qwen_client import mcp_tools

    monkeypatch.setenv("QWEN_VNC_SOCKET", "/vnc/vnc.sock")
    monkeypatch.setenv("DISPLAY", ":99")
    cfg = mcp_tools.write_playwright_config(tmp_path / "pw-cfg.json")
    cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
    assert "--start-maximized" in cfg_data["browser"]["launchOptions"]["args"]
    assert "--window-position=0,0" in cfg_data["browser"]["launchOptions"]["args"]

    args_anon = mcp_tools.build_playwright_args(types.SimpleNamespace(login=False), proxy_port=41234, config_path=cfg)
    assert "--isolated" not in args_anon
    assert "--headless" not in args_anon
    assert args_anon[args_anon.index("--user-data-dir") + 1] == "/tmp/pw-profile"
    assert args_anon[args_anon.index("--proxy-server") + 1] == "http://127.0.0.1:41234"
    assert args_anon[args_anon.index("--config") + 1] == str(cfg)

    args_login = mcp_tools.build_playwright_args(types.SimpleNamespace(login=True), proxy_port=41234, config_path=cfg)
    assert "--isolated" not in args_login
    assert "--headless" not in args_login
    assert args_login[args_login.index("--user-data-dir") + 1].endswith("/logged-in")

    prof = tmp_path / "pw-profile"
    prof.mkdir()
    for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        (prof / stale).write_text("x", encoding="utf-8")
    mcp_tools.prepare_ephemeral_profile(prof)
    for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        assert not (prof / stale).exists()


def test_takeover_blocks_browser_tools_even_with_bypass_while_allowing_bash(monkeypatch):
    from qwen_client import approval as qapp_mod
    from qwen_client import rpc_protocol as qrp
    from qwen_client import tool_guardrails as qtg

    emitted = []
    monkeypatch.setattr(qrp, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qtg, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qapp_mod, "_default_rpc_emit", emitted.append)

    class _QueueReader:
        def __init__(self):
            self.q = asyncio.Queue()

        async def readline(self):
            return await self.q.get()

    async def _run():
        qr = _QueueReader()
        disp = qrp._AsyncStdinDispatcher(qr, {"enabled": True})
        disp.start()
        try:
            # Enable takeover before browser_click with bypass enabled
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":true}\n')
            await asyncio.sleep(0.02)
            assert disp.takeover_state["enabled"] is True
            assert {"event": "browser_takeover_changed", "enabled": True} in emitted

            called = []

            async def call_fn(name, args):
                called.append((name, args))
                return "ok", False

            # bash MUST NOT be blocked by browser takeover
            bash_msg, quit_bash = await qapp_mod.handle_tool_call(
                {"id": "c_bash", "function": {"name": "bash", "arguments": {"command": "id"}}},
                1, 0, {"bash": (None, {})}, call_fn,
                is_rpc=True, reader=disp, history_bytes=0, bypass_state={"enabled": True}, scope_text="",
            )
            assert not quit_bash and bash_msg["content"] == "ok"

            # browser_click MUST wait in waiting_takeover even under bypass_state={"enabled": True}
            browser_task = asyncio.create_task(
                qapp_mod.handle_tool_call(
                    {"id": "c_br", "function": {"name": "browser_click", "arguments": {"element": "btn"}}},
                    1, 1, {"browser_click": (None, {})}, call_fn,
                    is_rpc=True, reader=disp, history_bytes=0, bypass_state={"enabled": True}, scope_text="",
                )
            )
            await asyncio.sleep(0.03)
            assert not browser_task.done()
            assert ("browser_click", {"element": "btn"}) not in called
            assert {"event": "status", "state": "waiting_takeover"} in emitted

            # Release takeover -> resumes, sets needs_tab_sync, and executes
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":false}\n')
            br_msg, quit_br = await asyncio.wait_for(browser_task, timeout=1.0)
            assert not quit_br and br_msg["content"] == "ok"
            assert disp.takeover_state["needs_tab_sync"] is True
            assert ("browser_click", {"element": "btn"}) in called
        finally:
            await qr.q.put("")
            await disp.close()

    asyncio.run(_run())


def test_app_main_starts_proxy_eagerly_launches_browser_and_syncs_tabs_after_takeover(tmp_path, monkeypatch):
    import client
    from qwen_client import app as qapp
    from qwen_client import rpc_protocol as qrp

    monkeypatch.setenv("QWEN_VNC_SOCKET", "/vnc/vnc.sock")
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setenv("AIMLAPI_API_KEY", "sk-test")

    recorded_pw_args = []
    tool_calls = []
    teardown_order = []

    class _FakeTransport:
        def __init__(self, label):
            self.label = label

        async def __aenter__(self):
            return (self.label, self.label)

        async def __aexit__(self, *a):
            if self.label == "Playwright":
                teardown_order.append("playwright_transport_exit")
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
            if self.label == "Shell":
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name="bash", description="sh", inputSchema={})]
                )
            return types.SimpleNamespace(
                tools=[
                    types.SimpleNamespace(name="browser_navigate", description="nav", inputSchema={}),
                    types.SimpleNamespace(name="browser_snapshot", description="snap", inputSchema={}),
                    types.SimpleNamespace(name="browser_tabs", description="tabs", inputSchema={}),
                ]
            )

        async def call_tool(self, name, args=None):
            tool_calls.append((name, dict(args or {})))
            if name == "bash":
                txt = "exit=0\nok"
            elif name == "browser_tabs":
                txt = "- 0: (current) [Login](https://app.test/)\n- 1: [NewTab](https://app.test/dash)"
            else:
                txt = "snapshot-ok"
            return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=txt)])

    prepare_calls = 0

    def spy_prepare_ephemeral_profile(*_a, **_kw):
        nonlocal prepare_calls
        prepare_calls += 1

    def fake_stdio(params):
        if params.command == "node":
            recorded_pw_args.clear()
            recorded_pw_args.extend(params.args)
            assert "HOME" in (params.env or {})
        return _FakeTransport("Shell" if params.command == "socat" else "Playwright")

    async def fake_run_rpc(cur, registry, chat_fn, call_fn, **_kw):
        disp = types.SimpleNamespace(takeover_state={"enabled": False, "needs_tab_sync": True})
        tok = qrp.set_assessment_dispatcher(disp)
        try:
            # Calling browser_tabs(action="list") after takeover clears needs_tab_sync without a duplicate tab-list call
            calls_before = len(tool_calls)
            list_out, list_err = await call_fn("browser_tabs", {"action": "list"})
            assert list_err is False
            assert "NewTab" in list_out
            assert len(tool_calls) == calls_before + 1
            assert disp.takeover_state["needs_tab_sync"] is False

            # Any other browser_* tool triggers sync_tabs_after_takeover once and appends tab context
            disp.takeover_state["needs_tab_sync"] = True
            calls_before = len(tool_calls)
            out, is_err = await call_fn("browser_snapshot", {})
            assert is_err is False
            assert "snapshot-ok" in out
            assert "NewTab" in out
            assert len(tool_calls) == calls_before + 2
            assert disp.takeover_state["needs_tab_sync"] is False

            # Simulate reconnect of "Shell": must not touch Playwright's ephemeral profile directory
            calls_before_shell = prepare_calls
            registry["bash"] = (None, registry["bash"][1])
            bash_out, bash_err = await call_fn("bash", {"command": "id"})
            assert bash_err is False and "exit=0" in bash_out
            assert prepare_calls == calls_before_shell

            # Simulate reconnect of "Playwright": cleans ephemeral profile after stopping old handle
            registry["browser_snapshot"] = (None, registry["browser_snapshot"][1])
            snap_out, snap_err = await call_fn("browser_snapshot", {})
            assert snap_err is False and "snapshot-ok" in snap_out
            assert prepare_calls == calls_before_shell + 1
        finally:
            qrp.reset_assessment_dispatcher(tok)

    orig_aclose = qapp.BrowserFilterProxy.aclose

    async def tracked_aclose(self):
        teardown_order.append("proxy_aclose")
        return await orig_aclose(self)

    monkeypatch.setattr(qapp.BrowserFilterProxy, "aclose", tracked_aclose)
    monkeypatch.setattr(qapp, "prepare_ephemeral_profile", spy_prepare_ephemeral_profile)
    monkeypatch.setattr(client, "stdio_client", fake_stdio)
    monkeypatch.setattr(client, "ClientSession", _FakeSession)
    monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
    monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())

    rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc"])))
    assert rc == 0
    assert prepare_calls >= 1
    assert "--proxy-server" in recorded_pw_args
    assert "--config" in recorded_pw_args
    assert any(name in ("browser_tabs", "browser_navigate") for name, _ in tool_calls)
    last_pw_exit = len(teardown_order) - 1 - teardown_order[::-1].index("playwright_transport_exit")
    assert last_pw_exit < teardown_order.index("proxy_aclose")


def test_browser_proxy_connect_post_upgrade_and_sync_validation(monkeypatch):
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        async def target_handler(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            if head.startswith(b"POST "):
                body = await reader.readexactly(5)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + body)
                await writer.drain()
                writer.close()
            elif b"Upgrade: websocket" in head:
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                await writer.drain()
                ping = await reader.readexactly(4)
                writer.write(ping.upper())
                await writer.drain()
                writer.close()
            else:
                writer.write(head[::-1])
                await writer.drain()
                writer.close()

        target_srv = await asyncio.start_server(target_handler, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        async def fake_getaddrinfo(host, port, **_kw):
            if host == "missing.invalid":
                raise socket.gaierror("NXDOMAIN")
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)

        proxy = BrowserFilterProxy(blocked_loopback_ports=(11434,))
        pport = await proxy.start()
        try:
            # Sync validation checks
            ip_ok, err_ok = proxy.resolve_and_validate_target("127.0.0.1", target_port)
            assert ip_ok == "127.0.0.1" and err_ok is None
            ip_bad, err_bad = proxy.resolve_and_validate_target("127.0.0.1", 11434)
            assert ip_bad is None and err_bad is not None

            # POST body forwarding
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(
                f"POST http://127.0.0.1:{target_port}/submit HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\nContent-Length: 5\r\n\r\nhello".encode()
            )
            await w.drain()
            post_resp = await r.read(4096)
            w.close()
            assert post_resp.endswith(b"hello")

            # CONNECT bidirectional tunnel
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode())
            await w.drain()
            established = await r.readuntil(b"\r\n\r\n")
            assert established.startswith(b"HTTP/1.1 200 Connection Established")
            w.write(b"POST /x\r\n\r\nworld")
            await w.drain()
            tunnel_resp = await r.read(4096)
            w.close()
            assert tunnel_resp.endswith(b"world")

            # WebSocket Upgrade forwarding
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(
                f"GET http://127.0.0.1:{target_port}/ws HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode()
            )
            await w.drain()
            up_head = await r.readuntil(b"\r\n\r\n")
            assert b"101 Switching Protocols" in up_head
            w.write(b"ping")
            await w.drain()
            ws_echo = await r.readexactly(4)
            w.close()
            assert ws_echo == b"PING"

            # DNS NXDOMAIN -> 502 Bad Gateway; conflicting CL+TE -> 400
            for raw_req, expected_code in (
                (b"GET http://missing.invalid/ HTTP/1.1\r\nHost: missing.invalid\r\n\r\n", b"502 Bad Gateway"),
                (
                    f"POST http://127.0.0.1:{target_port}/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{target_port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n".encode(),
                    b"400 Bad Request",
                ),
            ):
                r, w = await asyncio.open_connection("127.0.0.1", pport)
                w.write(raw_req)
                await w.drain()
                resp = await r.read(4096)
                w.close()
                assert expected_code in resp
        finally:
            await proxy.aclose()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(_run())


def test_takeover_mid_approval_race_and_invalid_boolean(monkeypatch):
    from qwen_client import approval as qapp_mod
    from qwen_client import rpc_protocol as qrp
    from qwen_client import tool_guardrails as qtg

    emitted = []
    monkeypatch.setattr(qrp, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qtg, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qapp_mod, "_default_rpc_emit", emitted.append)

    class _QueueReader:
        def __init__(self):
            self.q = asyncio.Queue()

        async def readline(self):
            return await self.q.get()

    async def _run():
        qr = _QueueReader()
        disp = qrp._AsyncStdinDispatcher(qr, {"enabled": False})
        disp.start()
        try:
            # Invalid non-boolean value emits error and keeps disabled
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":"true"}\n')
            await asyncio.sleep(0.02)
            assert disp.takeover_state["enabled"] is False
            assert any(e.get("event") == "error" for e in emitted)

            called = []

            async def call_fn(name, args):
                called.append((name, args))
                return "ok", False

            # Start browser_navigate waiting for manual approval, then toggle takeover ON before approving
            task = asyncio.create_task(
                qapp_mod.handle_tool_call(
                    {"id": "c_race", "function": {"name": "browser_navigate", "arguments": {"url": "https://example.org"}}},
                    1, 0, {"browser_navigate": (None, {})}, call_fn,
                    is_rpc=True, reader=disp, history_bytes=0, bypass_state={"enabled": False}, scope_text="",
                )
            )
            await asyncio.sleep(0.03)
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":true}\n')
            await asyncio.sleep(0.02)
            await qr.q.put('{"cmd":"approval","id":"c_race","allow":true}\n')
            await asyncio.sleep(0.03)
            # Must still be paused in waiting_takeover even after approval!
            assert not task.done()
            assert called == []

            await qr.q.put('{"cmd":"set_browser_takeover","enabled":false}\n')
            msg, quit_flag = await asyncio.wait_for(task, timeout=1.0)
            assert not quit_flag and msg["content"] == "ok"
            assert called == [("browser_navigate", {"url": "https://example.org"})]
        finally:
            await qr.q.put("")
            await disp.close()

    asyncio.run(_run())


def test_browser_proxy_aclose_completes_quickly_with_active_connect_tunnel():
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        upstream_received = asyncio.Event()
        upstream_eof = asyncio.Event()
        upstream_chunks: list[bytes] = []

        async def hold_open_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        upstream_eof.set()
                        break
                    upstream_chunks.append(data)
                    upstream_received.set()
            finally:
                writer.close()

        target_srv = await asyncio.start_server(hold_open_handler, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]
        proxy = BrowserFilterProxy()
        pport = await proxy.start()
        c_writer = None
        try:
            c_reader, c_writer = await asyncio.open_connection("127.0.0.1", pport)
            c_writer.write(
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\n\r\n".encode()
            )
            await c_writer.drain()
            status_block = await asyncio.wait_for(c_reader.readuntil(b"\r\n\r\n"), timeout=1.0)
            assert b"200 Connection Established" in status_block

            c_writer.write(b"ping-tunnel")
            await c_writer.drain()
            await asyncio.wait_for(upstream_received.wait(), timeout=1.0)
            assert b"".join(upstream_chunks) == b"ping-tunnel"

            # Close proxy while CONNECT tunnel is actively held open by both endpoints.
            await asyncio.wait_for(proxy.aclose(), timeout=1.0)
            assert proxy._client_tasks == set()

            eof = await asyncio.wait_for(c_reader.read(1024), timeout=1.0)
            assert eof == b""
            await asyncio.wait_for(upstream_eof.wait(), timeout=1.0)
        finally:
            if c_writer is not None:
                c_writer.close()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(_run())

