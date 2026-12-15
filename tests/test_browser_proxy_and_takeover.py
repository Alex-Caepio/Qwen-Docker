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


class _TakeoverEventList(list):
    """List with asyncio.Event notification for emitted RPC takeover/approval events."""

    def __init__(self) -> None:
        super().__init__()
        self._ev: asyncio.Event | None = None

    def append(self, item) -> None:
        super().append(item)
        if self._ev is not None:
            self._ev.set()

    async def wait_for(self, predicate, *, timeout: float = 1.5) -> None:
        if predicate(self):
            return
        if self._ev is None:
            self._ev = asyncio.Event()
        deadline = asyncio.get_running_loop().time() + timeout
        while not predicate(self):
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for event; emitted={list(self)!r}")
            self._ev.clear()
            if predicate(self):
                return
            await asyncio.wait_for(self._ev.wait(), timeout=rem)


class _EventQueueReader:
    """Async line reader notifying waiters once queued commands have been consumed."""

    def __init__(self) -> None:
        self.q: asyncio.Queue[str] = asyncio.Queue()
        self._idle_reads = 0
        self._ev: asyncio.Event | None = None

    async def readline(self) -> str:
        while self.q.empty():
            self._idle_reads += 1
            if self._ev is not None:
                self._ev.set()
            return await self.q.get()
        return self.q.get_nowait()

    async def put_and_wait_idle(self, line: str, *, timeout: float = 1.5) -> None:
        target = self._idle_reads + 1
        await self.q.put(line)
        if not line:
            return
        if self._ev is None:
            self._ev = asyncio.Event()
        deadline = asyncio.get_running_loop().time() + timeout
        while self._idle_reads < target:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                raise AssertionError("Timed out waiting for queue reader to drain")
            self._ev.clear()
            if self._idle_reads >= target:
                return
            await asyncio.wait_for(self._ev.wait(), timeout=rem)


def test_takeover_blocks_browser_tools_even_with_bypass_while_allowing_bash(monkeypatch):
    from qwen_client import approval as qapp_mod
    from qwen_client import rpc_protocol as qrp
    from qwen_client import tool_guardrails as qtg

    emitted = _TakeoverEventList()
    monkeypatch.setattr(qrp, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qtg, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qapp_mod, "_default_rpc_emit", emitted.append)

    async def _run():
        qr = _EventQueueReader()
        disp = qrp._AsyncStdinDispatcher(qr, {"enabled": True})
        disp.start()
        try:
            # Enable takeover before browser_click with bypass enabled
            await qr.put_and_wait_idle('{"cmd":"set_browser_takeover","enabled":true}\n')
            await emitted.wait_for(
                lambda evs: {"event": "browser_takeover_changed", "enabled": True} in evs
            )
            assert disp.takeover_state["enabled"] is True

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
            await emitted.wait_for(
                lambda evs: {"event": "status", "state": "waiting_takeover"} in evs
            )
            assert not browser_task.done()
            assert ("browser_click", {"element": "btn"}) not in called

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

    emitted = _TakeoverEventList()
    monkeypatch.setattr(qrp, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qtg, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qapp_mod, "_default_rpc_emit", emitted.append)

    async def _run():
        qr = _EventQueueReader()
        disp = qrp._AsyncStdinDispatcher(qr, {"enabled": False})
        disp.start()
        try:
            # Invalid non-boolean value emits error and keeps disabled
            await qr.put_and_wait_idle('{"cmd":"set_browser_takeover","enabled":"true"}\n')
            await emitted.wait_for(lambda evs: any(e.get("event") == "error" for e in evs))
            assert disp.takeover_state["enabled"] is False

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
            await emitted.wait_for(
                lambda evs: any(
                    e.get("event") == "approval_request" and e.get("id") == "c_race"
                    for e in evs
                )
            )
            await qr.put_and_wait_idle('{"cmd":"set_browser_takeover","enabled":true}\n')
            await emitted.wait_for(
                lambda evs: {"event": "browser_takeover_changed", "enabled": True} in evs
            )
            await qr.put_and_wait_idle('{"cmd":"approval","id":"c_race","allow":true}\n')
            await emitted.wait_for(
                lambda evs: {"event": "status", "state": "waiting_takeover"} in evs
            )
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


def test_browser_filter_proxy_enforces_scope_targets_connect_and_host_consistency():
    """BrowserFilterProxy enforces active SCOPE.md allowlist on HTTP/CONNECT, fails closed on bad SCOPE.md, and validates Host headers."""
    import urllib.error
    import urllib.request
    import pytest
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        async def upstream_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
        uport = upstream.sockets[0].getsockname()[1]
        other_srv = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
        oport = other_srv.sockets[0].getsockname()[1]

        scope_state = {"text": f"## Разрешённые цели\n- http://127.0.0.1:{uport}/app?tenant=acme\n"}
        proxy = BrowserFilterProxy(scope_reader=lambda: scope_state["text"])
        pport = await proxy.start()

        async def _send_raw(payload: bytes) -> str:
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            try:
                w.write(payload)
                await w.drain()
                resp = await asyncio.wait_for(r.read(4096), timeout=2.0)
                return resp.decode("latin-1", errors="replace")
            finally:
                w.close()

        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{pport}"})
            )
            ok_resp = await asyncio.to_thread(
                lambda: opener.open(f"http://127.0.0.1:{uport}/app/items?tenant=acme", timeout=2.0).read()
            )
            assert ok_resp == b"ok"

            for bad_url in (
                f"http://127.0.0.1:{uport}/admin?tenant=acme",
                f"http://127.0.0.1:{uport}/app/items?tenant=other",
                "http://evil.example/app?tenant=acme",
                f"http://127.0.0.1:{oport}/app?tenant=acme",
            ):
                with pytest.raises(urllib.error.HTTPError) as exc_info:
                    await asyncio.to_thread(lambda u=bad_url: opener.open(u, timeout=2.0).read())
                assert exc_info.value.code == 403

            bad_host_resp = await _send_raw(
                f"GET http://127.0.0.1:{uport}/app?tenant=acme HTTP/1.1\r\nHost: evil.example\r\n\r\n".encode()
            )
            assert bad_host_resp.startswith("HTTP/1.1 403")
            dup_host_resp = await _send_raw(
                f"GET http://127.0.0.1:{uport}/app?tenant=acme HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{uport}\r\nHost: 127.0.0.1:{uport}\r\n\r\n".encode()
            )
            assert dup_host_resp.startswith("HTTP/1.1 400")

            ok_conn = await _send_raw(
                f"CONNECT 127.0.0.1:{uport} HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\n\r\n".encode()
            )
            assert "200 Connection Established" in ok_conn
            bad_conn_port = await _send_raw(
                f"CONNECT 127.0.0.1:{oport} HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\n\r\n".encode()
            )
            assert bad_conn_port.startswith("HTTP/1.1 403")
            bad_conn_host = await _send_raw(
                b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n"
            )
            assert bad_conn_host.startswith("HTTP/1.1 403")

            scope_state["text"] = "## Разрешённые цели\n- not-a-url\n"
            fail_closed_resp = await _send_raw(
                f"GET http://127.0.0.1:{uport}/app?tenant=acme HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\n\r\n".encode()
            )
            assert fail_closed_resp.startswith("HTTP/1.1 403")
        finally:
            await proxy.aclose()
            upstream.close()
            other_srv.close()
            await upstream.wait_closed()
            await other_srv.wait_closed()

    asyncio.run(_run())


def test_login_profile_lock_cleanup_on_reconnect(tmp_path, monkeypatch):
    """--login startup and Playwright reconnect clean stale Singleton* locks without deleting profile data."""
    import types
    import client
    from qwen_client import app as qapp
    from qwen_client import config as qconfig
    from qwen_client import mcp_tools as qmcp

    login_dir = tmp_path / "logged-in"
    login_dir.mkdir()
    for name in ("SingletonLock", "SingletonSocket", "SingletonCookie", "Cookies"):
        (login_dir / name).write_text("data", encoding="utf-8")

    monkeypatch.setattr(qconfig, "PROFILES_DIR", tmp_path)
    monkeypatch.setattr(qmcp, "PROFILES_DIR", tmp_path)
    monkeypatch.setattr(qapp, "PROFILES_DIR", tmp_path)
    monkeypatch.setenv("QWEN_VNC_SOCKET", "/tmp/fake-vnc.sock")

    class _FakeSession:
        def __init__(self, label, _w):
            self.label = label

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def initialize(self):
            return None

        async def list_tools(self):
            if self.label == "Shell":
                return types.SimpleNamespace(
                    tools=[types.SimpleNamespace(name="bash", description="sh", inputSchema={})]
                )
            return types.SimpleNamespace(
                tools=[types.SimpleNamespace(name="browser_snapshot", description="snap", inputSchema={})]
            )

        async def call_tool(self, name, _args):
            return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=f"ok:{name}")])

    class _FakeTransport:
        def __init__(self, label: str):
            self.label = label

        async def __aenter__(self):
            return (self.label, self.label)

        async def __aexit__(self, *_a):
            return False

    recorded_args = []
    monkeypatch.setattr(
        client,
        "stdio_client",
        lambda p: (
            recorded_args.append(p.args),
            _FakeTransport("Shell" if p.command == "socat" else "Playwright"),
        )[1],
    )
    monkeypatch.setattr(client, "ClientSession", _FakeSession)

    async def fake_run_rpc(_cur, registry, _chat_fn, call_fn, **_kw):
        (login_dir / "SingletonLock").write_text("stale", encoding="utf-8")
        registry["browser_snapshot"] = (None, registry["browser_snapshot"][1])
        out, is_err = await call_fn("browser_snapshot", {})
        assert is_err is False and "ok:browser_snapshot" in out

    monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
    monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())

    rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc", "--login"])))
    assert rc == 0
    assert not (login_dir / "SingletonLock").exists()
    assert not (login_dir / "SingletonSocket").exists()
    assert not (login_dir / "SingletonCookie").exists()
    assert (login_dir / "Cookies").exists()
    pw_call_args = [
        a for a in recorded_args if any("playwright" in str(x) or "chromium" in str(x) for x in a)
    ]
    assert pw_call_args and "--proxy-bypass" in pw_call_args[-1] and "<-loopback>" in pw_call_args[-1]


def test_browser_proxy_timeouts_on_stalled_headers_upstream_and_idle_relay():
    """BrowserFilterProxy bounds header reads, stalled HTTP upstreams, and idle CONNECT relays."""
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        stop_stall = asyncio.Event()

        async def stalled_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                if b"/slow-upstream" in head:
                    await stop_stall.wait()
                else:
                    # CONNECT idle tunnel endpoint: wait silently until peer closes
                    await reader.read(64)
            except Exception:
                pass
            finally:
                writer.close()

        upstream = await asyncio.start_server(stalled_upstream, "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]
        proxy = BrowserFilterProxy(head_timeout=0.08, io_timeout=0.08, relay_idle_timeout=0.08)
        pport = await proxy.start()
        try:
            # 1) Stalled partial HTTP headers -> 408 Request Timeout
            r1, w1 = await asyncio.open_connection("127.0.0.1", pport)
            w1.write(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1")
            await w1.drain()
            resp1 = await asyncio.wait_for(r1.read(4096), timeout=1.0)
            w1.close()
            assert resp1.startswith(b"HTTP/1.1 408 Request Timeout")

            # 2) Upstream accepts HTTP request then stalls -> 504 Gateway Timeout
            r2, w2 = await asyncio.open_connection("127.0.0.1", pport)
            w2.write(
                f"GET http://127.0.0.1:{up_port}/slow-upstream HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{up_port}\r\n\r\n".encode()
            )
            await w2.drain()
            resp2 = await asyncio.wait_for(r2.read(4096), timeout=1.0)
            w2.close()
            assert resp2.startswith(b"HTTP/1.1 504 Gateway Timeout")

            # 3) CONNECT tunnel idle on both sides -> relay closes on idle timeout quickly
            r3, w3 = await asyncio.open_connection("127.0.0.1", pport)
            w3.write(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode())
            await w3.drain()
            established = await asyncio.wait_for(r3.readuntil(b"\r\n\r\n"), timeout=1.0)
            assert established.startswith(b"HTTP/1.1 200 Connection Established")
            eof_bytes = await asyncio.wait_for(r3.read(1024), timeout=1.0)
            assert eof_bytes == b""
            w3.close()
        finally:
            stop_stall.set()
            await asyncio.wait_for(proxy.aclose(), timeout=1.0)
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_takeover_tab_sync_reselects_drifted_tab_and_preserves_retry_on_error(monkeypatch):
    """sync_tabs_after_takeover selects an open tab if (current) drifted, and app.py retains sync state on failure."""
    import types
    import client
    from qwen_client import app as qapp
    from qwen_client import mcp_tools as qmcp
    from qwen_client import rpc_protocol as qrp

    monkeypatch.setenv("QWEN_VNC_SOCKET", "/tmp/fake-vnc.sock")
    tool_calls: list[tuple[str, dict]] = []
    mode = {"fail_list": False, "fail_snap": False, "no_current": True}

    class _FakeTransport:
        def __init__(self, label):
            self.label = label

        async def __aenter__(self):
            return (self.label, self.label)

        async def __aexit__(self, *a):
            return False

    class _FakeSession:
        def __init__(self, label, _w):
            self.label = label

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
                    types.SimpleNamespace(name="browser_tabs", description="tabs", inputSchema={}),
                    types.SimpleNamespace(name="browser_snapshot", description="snap", inputSchema={}),
                ]
            )

        async def call_tool(self, name, args=None):
            d = dict(args or {})
            tool_calls.append((name, d))
            if name == "browser_tabs" and d.get("action") == "list":
                if mode["fail_list"]:
                    return types.SimpleNamespace(isError=True, content=[types.SimpleNamespace(text="tabs-err")])
                if mode["no_current"]:
                    txt = "- 0: [Home](https://app.test/)\n- 2: [Dashboard](https://app.test/dash)"
                else:
                    txt = "- 0: [Home](https://app.test/)\n- 2: (current) [Dashboard](https://app.test/dash)"
                return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=txt)])
            if name == "browser_tabs" and d.get("action") == "select":
                mode["no_current"] = False
                return types.SimpleNamespace(
                    isError=False,
                    content=[types.SimpleNamespace(text="- 0: [Home](https://app.test/)\n- 2: (current) [Dashboard](https://app.test/dash)")],
                )
            if name == "browser_snapshot" and mode["fail_snap"]:
                return types.SimpleNamespace(isError=True, content=[types.SimpleNamespace(text="stale target tab")])
            return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text="snap-ok")])

    async def fake_run_rpc(_cur, _registry, _chat_fn, call_fn, **_kw):
        disp = types.SimpleNamespace(takeover_state={"enabled": False, "needs_tab_sync": True})
        tok = qrp.set_assessment_dispatcher(disp)
        try:
            # 1) Direct browser_tabs(list) error keeps needs_tab_sync=True for retry
            mode["fail_list"] = True
            _, is_err = await call_fn("browser_tabs", {"action": "list"})
            assert is_err is True
            assert disp.takeover_state["needs_tab_sync"] is True

            # 2) Pre-step sync with missing (current) automatically selects tab 2, and still appends tab list even on tool error
            mode["fail_list"] = False
            mode["fail_snap"] = True
            tool_calls.clear()
            out, snap_err = await call_fn("browser_snapshot", {})
            assert snap_err is True
            assert disp.takeover_state["needs_tab_sync"] is False
            assert ("browser_tabs", {"action": "list"}) in tool_calls
            assert ("browser_tabs", {"action": "select", "index": 2}) in tool_calls
            assert "stale target tab" in out
            assert "[Dashboard](https://app.test/dash)" in out
        finally:
            qrp.reset_assessment_dispatcher(tok)

    monkeypatch.setattr(qapp, "prepare_ephemeral_profile", lambda *_a, **_kw: None)
    monkeypatch.setattr(client, "stdio_client", lambda p: _FakeTransport("Shell" if p.command == "socat" else "Playwright"))
    monkeypatch.setattr(client, "ClientSession", _FakeSession)
    monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
    monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())

    rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc"])))
    assert rc == 0


def test_wave4_browser_proxy_enforces_scope_negative_exclusions():
    """BrowserFilterProxy blocks excluded URLs and root-origin CONNECT targets even with empty allowlist."""
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        async def ok_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                if b"GET /ok" in head:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        upstream = await asyncio.start_server(ok_upstream, "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]

        scope_state = {
            "text": (
                "## Out of Scope\n"
                f"- http://127.0.0.1:{up_port}/logout\n"
                f"- https://127.0.0.1:{up_port}\n"
            )
        }
        proxy = BrowserFilterProxy(scope_reader=lambda: scope_state["text"])
        pport = await proxy.start()
        try:
            async def send(req: str) -> str:
                r, w = await asyncio.open_connection("127.0.0.1", pport)
                w.write(req.encode("latin-1"))
                await w.drain()
                data = await asyncio.wait_for(r.read(4096), timeout=1.0)
                w.close()
                return data.decode("latin-1", errors="replace")

            # 1) Path exclusion blocks /logout over HTTP proxy while /ok passes
            assert (await send(f"GET http://127.0.0.1:{up_port}/logout HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")).startswith("HTTP/1.1 403")
            assert (await send(f"GET http://127.0.0.1:{up_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")).startswith("HTTP/1.1 200")

            # 2) Origin-wide HTTPS root exclusion blocks CONNECT on that host:port
            assert (await send(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")).startswith("HTTP/1.1 403")

            # 3) Path-only exclusion lets CONNECT through while blocking plain HTTP path
            scope_state["text"] = f"## Исключённые цели\n- http://127.0.0.1:{up_port}/logout\n"
            conn_resp = await send(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")
            assert conn_resp.startswith("HTTP/1.1 200 Connection Established")

            # 4) Unparseable exclusion bullet fails closed on both HTTP and CONNECT
            scope_state["text"] = "## Исключённые цели\n- invalid-bare-host\n"
            assert (await send(f"GET http://127.0.0.1:{up_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")).startswith("HTTP/1.1 403")
            assert (await send(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")).startswith("HTTP/1.1 403")
        finally:
            await asyncio.wait_for(proxy.aclose(), timeout=1.0)
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_wave7_mcp_reconnect_epoch_guard_and_playwright_crash_notice(monkeypatch):
    """Concurrent Playwright failures trigger one restart via epoch guard and clear/report reset state."""
    import client
    from qwen_client import app as qapp, mcp_tools as qmcp, rpc_protocol as qrp

    # 1) Standalone call_mcp_tool invalidates dead session and notifies LLM of Playwright reset
    dead_calls = {"n": 0}
    reconnected = {"count": 0}

    class _DeadSession:
        async def call_tool(self, _name, _args):
            dead_calls["n"] += 1
            raise RuntimeError("browser crashed")

    class _FreshSession:
        async def call_tool(self, _name, _args):
            return types.SimpleNamespace(
                isError=False,
                content=[types.SimpleNamespace(text="new blank page")],
            )

    tool_def = {"type": "function", "function": {"name": "browser_snapshot"}}
    standalone_reg = {"browser_snapshot": (_DeadSession(), tool_def)}

    async def standalone_reconnect(name):
        reconnected["count"] += 1
        standalone_reg[name] = (_FreshSession(), tool_def)

    err_out, err_flag = asyncio.run(
        qmcp.call_mcp_tool(
            standalone_reg,
            "browser_snapshot",
            {},
            reconnect_cb=standalone_reconnect,
        )
    )
    assert err_flag is True
    assert reconnected["count"] == 1
    assert "Playwright перезапущен" in err_out
    assert "cookies" in err_out and "DOM" in err_out

    # 2) Full app.main() epoch guard deduplicates concurrent reconnects and clears takeover_state["needs_tab_sync"]
    monkeypatch.setenv("AIMLAPI_API_KEY", "test-key-wave7")
    monkeypatch.setattr(qapp, "prepare_ephemeral_profile", lambda *_a, **_kw: None)
    pw_starts = {"count": 0}

    class _FakeTransport:
        def __init__(self, label):
            self.label = label

        async def __aenter__(self):
            return ("r", "w")

        async def __aexit__(self, *_a):
            return False

    class _FakeSession:
        def __init__(self, *_a):
            self.idx = 0
            self.fail_next = False

        async def __aenter__(self):
            pw_starts["count"] += 1
            self.idx = pw_starts["count"]
            return self

        async def __aexit__(self, *_a):
            return False

        async def initialize(self):
            return None

        async def list_tools(self):
            return types.SimpleNamespace(
                tools=[
                    types.SimpleNamespace(
                        name="bash", description="b", inputSchema={"type": "object"}
                    ),
                    types.SimpleNamespace(
                        name="browser_snapshot",
                        description="s",
                        inputSchema={"type": "object"},
                    ),
                    types.SimpleNamespace(
                        name="browser_click",
                        description="c",
                        inputSchema={"type": "object"},
                    ),
                    types.SimpleNamespace(
                        name="browser_tabs",
                        description="t",
                        inputSchema={"type": "object"},
                    ),
                ]
            )

        async def call_tool(self, name, _args):
            if self.fail_next:
                raise asyncio.TimeoutError("hung browser")
            return types.SimpleNamespace(
                isError=False,
                content=[types.SimpleNamespace(text=f"{name}-ok-session-{self.idx}")],
            )

    monkeypatch.setattr(
        client,
        "stdio_client",
        lambda p: _FakeTransport("Shell" if p.command == "socat" else "Playwright"),
    )
    monkeypatch.setattr(client, "ClientSession", _FakeSession)

    async def fake_run_rpc(_cur, registry, _chat_fn, call_fn, **_kw):
        # Initial Shell + Playwright = 2 sessions (Playwright session idx=2)
        pw_starts_at_ready = pw_starts["count"]
        disp = types.SimpleNamespace(
            takeover_state={"enabled": False, "needs_tab_sync": True}
        )
        tok = qrp.set_assessment_dispatcher(disp)
        try:
            # Invalidate both Playwright tools concurrently at same epoch
            snap_def = registry["browser_snapshot"][1]
            click_def = registry["browser_click"][1]
            registry["browser_snapshot"] = (None, snap_def)
            registry["browser_click"] = (None, click_def)
            # Clear needs_tab_sync via sync failure OR direct timeout: exercise concurrent calls
            disp.takeover_state["needs_tab_sync"] = True
            res1, res2 = await asyncio.gather(
                call_fn("browser_snapshot", {}),
                call_fn("browser_click", {"element": "btn"}),
            )
            out1, is_err1 = res1
            out2, is_err2 = res2
            assert is_err1 is False and is_err2 is False
            assert "сессия Playwright была перезапущена" in out1 or "сессия Playwright была перезапущена" in out2
            assert disp.takeover_state["needs_tab_sync"] is False
            # Concurrent failures at identical epoch triggered only ONE Playwright restart
            assert pw_starts["count"] == pw_starts_at_ready + 1

            # Next failure in the new epoch DOES trigger a subsequent restart cleanly
            registry["browser_snapshot"][0].fail_next = True
            disp.takeover_state["needs_tab_sync"] = True
            crash_out, crash_err = await call_fn("browser_snapshot", {})
            assert crash_err is True
            assert "Playwright перезапущен" in crash_out
            assert disp.takeover_state["needs_tab_sync"] is False
            assert pw_starts["count"] == pw_starts_at_ready + 2
        finally:
            qrp.reset_assessment_dispatcher(tok)

    monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
    monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())
    rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc"])))
    assert rc == 0

