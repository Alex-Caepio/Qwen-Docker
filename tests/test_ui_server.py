"""Tests for ui_server.py and qwen_ui_server security, concurrency, SSE, and lifecycle."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import threading
import time
import types

import httpx
import pytest

from tests.conftest import REPO_ROOT
import ui_server
from qwen_ui_server import (
    AppController,
    CLIENT_IMAGE_NAME,
    MAX_LOGS,
    SECURITY_HEADERS,
    SHELL_IMAGE_NAME,
    build_safe_opener,
    create_http_server,
    validate_xauth_env,
)
from qwen_ui_server.docker_ops import build_client_container_cmd
from qwen_ui_server.llm_probe import probe_caido


@pytest.fixture
def isolated_controller(tmp_path):
    """Create an AppController isolated from repo SCOPE.md/caido.crt, serving real web/."""
    ctrl = AppController(base_dir=tmp_path, token="test-secret-token")
    ctrl.web_dir = REPO_ROOT / "web"
    try:
        yield ctrl
    finally:
        ctrl.shutdown()


@pytest.fixture
def running_server(isolated_controller):
    """Start QwenUIHTTPServer on an ephemeral localhost port."""
    srv = create_http_server(isolated_controller, 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv, isolated_controller, f"http://127.0.0.1:{isolated_controller.port}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


class TestHttpSecurityAuthAndCsp:
    """Auth, cookie-vs-CSRF isolation, port-80 Origin, cookieless static assets, and headers."""

    def test_root_sets_distinct_httponly_cookie_and_csrf_token_works(self, running_server):
        _, ctrl, base = running_server
        with httpx.Client(trust_env=False) as client:
            # Unauthenticated GET / -> 403
            r_unauth = client.get(f"{base}/")
            assert r_unauth.status_code == 403

            # Bootstrap GET /?token=... -> 200 and sets cookie != controller.token
            r_boot = client.get(f"{base}/?token={ctrl.token}")
            assert r_boot.status_code == 200
            cookie_val = client.cookies.get("qwen_ui_token")
            assert cookie_val and cookie_val == ctrl.cookie_token
            assert cookie_val != ctrl.token
            for hdr_name, hdr_val in SECURITY_HEADERS.items():
                assert r_boot.headers.get(hdr_name) == hdr_val

            # Cookie-only POST (simulating cross-port localhost leak) MUST fail with 403
            r_cookie_post = client.post(
                f"{base}/api/scope",
                json={"content": "ok"},
                headers={"Origin": base},
            )
            assert r_cookie_post.status_code == 403

            # Fetch /api/state using cookie to obtain memory-only csrf_token
            r_state = client.get(f"{base}/api/state")
            assert r_state.status_code == 200
            state_json = r_state.json()
            assert state_json["csrf_token"] == ctrl.csrf_token
            assert state_json["csrf_token"] != ctrl.token
            assert state_json["csrf_token"] != ctrl.cookie_token
            assert isinstance(state_json["state_seq"], int)

            # Cookie + X-Qwen-CSRF WITHOUT Origin MUST fail with 403
            r_no_origin = client.post(
                f"{base}/api/scope",
                json={"content": "new scope"},
                headers={"X-Qwen-CSRF": ctrl.csrf_token},
            )
            assert r_no_origin.status_code == 403

            # Cookie + X-Qwen-CSRF + same-origin Origin succeeds
            r_ok = client.post(
                f"{base}/api/scope",
                json={"content": "new scope"},
                headers={"X-Qwen-CSRF": ctrl.csrf_token, "Origin": base},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["content"] == "new scope"

    def test_header_token_and_port_80_origin_handling(self, running_server):
        _, ctrl, base = running_server
        with httpx.Client(trust_env=False) as client:
            # Cross-origin rejected even with valid X-Qwen-Token
            r_xsite = client.post(
                f"{base}/api/scope",
                json={"content": "x"},
                headers={"X-Qwen-Token": ctrl.token, "Origin": "http://evil.example"},
            )
            assert r_xsite.status_code == 403

            # Valid X-Qwen-Token without cookie succeeds
            r_ok = client.post(
                f"{base}/api/scope",
                json={"content": "via header"},
                headers={"Authorization": f"Bearer {ctrl.token}", "Origin": base},
            )
            assert r_ok.status_code == 200

            # Port-80 Origin (without :80) allowed when controller.port == 80
            orig_port = ctrl.port
            ctrl.port = 80
            try:
                r_p80 = client.post(
                    f"{base}/api/scope",
                    json={"content": "port 80"},
                    headers={"X-Qwen-Token": ctrl.token, "Origin": "http://localhost"},
                )
                assert r_p80.status_code == 200
            finally:
                ctrl.port = orig_port

    def test_cookieless_static_assets_and_all_es_modules_served_with_csp(self, running_server):
        _, _, base = running_server
        routes = [
            "/styles.css",
            "/app.js",
            "/assessment",
            "/assessment.js",
            "/assessment_checks.js",
            *[f"/modules/{p.name}" for p in sorted((REPO_ROOT / "web" / "modules").glob("*.js"))],
        ]
        with httpx.Client(trust_env=False) as client:
            for route in routes:
                resp = client.get(f"{base}{route}")
                assert resp.status_code == 200, f"Static route {route} failed: {resp.status_code}"
                for hdr_name, hdr_val in SECURITY_HEADERS.items():
                    assert resp.headers.get(hdr_name) == hdr_val

            # Traversal / invalid module rejected (httpx normalizes '..', so check subdirs & raw socket path)
            assert client.get(f"{base}/modules/sub/app.js").status_code == 404
            assert client.get(f"{base}/modules/%2e%2e/app.js").status_code == 404
            assert client.get(f"{base}/modules/bad.txt").status_code == 404
            with socket.create_connection(("127.0.0.1", running_server[1].port), timeout=2.0) as sock:
                sock.sendall(
                    f"GET /modules/../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{running_server[1].port}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                raw = sock.recv(1024).decode("utf-8", errors="replace")
            assert "404" in raw.splitlines()[0]

    def test_json_500_handler_and_chunked_rejection(self, running_server, monkeypatch):
        _, ctrl, base = running_server
        monkeypatch.setattr(ctrl, "set_scope", lambda _c: (_ for _ in ()).throw(OSError("disk full")))
        with httpx.Client(trust_env=False) as client:
            r_err = client.post(
                f"{base}/api/scope",
                json={"content": "boom"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_err.status_code == 500
            assert "error" in r_err.json()

            # Raw socket test for Transfer-Encoding: chunked -> 411
            host, port = "127.0.0.1", ctrl.port
            with socket.create_connection((host, port), timeout=3.0) as sock:
                req = (
                    f"POST /api/scope HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"X-Qwen-Token: {ctrl.token}\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Connection: close\r\n\r\n0\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req)
                raw_resp = sock.recv(4096).decode("utf-8", errors="replace")
            assert "411" in raw_resp.splitlines()[0]


class TestSsrfRedirectsAndValidation:
    """30x redirect blocking, unconfirmed ?base_url= SSRF guard, and strict input validation."""

    def test_no_redirect_opener_blocks_30x(self):
        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9999/steal")
                self.end_headers()

            def log_message(self, *args):
                return

        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = build_safe_opener()
            import urllib.error
            import urllib.request

            req = urllib.request.Request(f"http://127.0.0.1:{port}/models", headers={"Authorization": "Bearer sk-secret"})
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                opener.open(req, timeout=2.0)
            assert exc_info.value.code == 302
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_models_ssrf_guard_and_plaintext_key_blocking(self, running_server):
        _, ctrl, base = running_server
        with httpx.Client(trust_env=False) as client:
            # Set session API key
            r_key = client.post(
                f"{base}/api/llm/key",
                json={"api_key": "sk-test-secret-123"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_key.status_code == 200

            # GET /api/llm/models with unconfirmed custom base_url MUST return 403
            r_get = client.get(
                f"{base}/api/llm/models?provider=openai&base_url=https://evil.invalid/v1",
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_get.status_code == 403
            assert r_get.json()["ok"] is False

            # POST /api/llm/models without confirm_base_url=true -> 400
            r_post_unconf = client.post(
                f"{base}/api/llm/models",
                json={"provider": "openai", "base_url": "https://evil.invalid/v1"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_post_unconf.status_code == 400

            # POST /api/llm/models over remote plaintext http:// with API key -> 400
            r_post_http = client.post(
                f"{base}/api/llm/models",
                json={
                    "provider": "openai",
                    "base_url": "http://remote.attacker.invalid/v1",
                    "confirm_base_url": True,
                },
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_post_http.status_code == 400

    def test_strict_flag_api_key_and_caido_url_validation(self, isolated_controller, monkeypatch):
        # Non-latin1 or whitespace API key rejected
        st, _ = isolated_controller.set_api_key("ключ-не-ascii")
        assert st == 400
        st2, _ = isolated_controller.set_api_key("sk-with space")
        assert st2 == 400

        # String "false" must NOT coerce to True in start_session
        ok, err = isolated_controller.start_session({"caido": "false"})  # type: ignore[dict-item]
        assert not ok and err

        # probe_caido validates CAIDO_URL and rejects file://
        monkeypatch.setenv("CAIDO_URL", "file:///etc/passwd")
        caido_res = probe_caido(isolated_controller.caido_cert_path, {"ok": False})
        assert not caido_res["ok"]
        assert "Некорректный CAIDO_URL" in caido_res["detail"]


class TestConcurrencyLifecycleAndSse:
    """Concurrent start_session, TimeoutExpired shell cleanup, non-locking pipe I/O, SSE & rollback."""

    def test_concurrent_start_session_no_orphan_leak(self, isolated_controller, monkeypatch):
        """Two concurrent start_session calls serialize cleanly via _lifecycle_lock."""
        created_vols = []
        removed_vols = []
        removed_cids = []

        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["docker", "volume", "create"]:
                vol = f"vol-{len(created_vols) + 1}"
                created_vols.append(vol)
                return types.SimpleNamespace(returncode=0, stdout=vol + "\n", stderr="")
            if cmd[:3] == ["docker", "volume", "rm"]:
                removed_vols.append(cmd[3])
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            if cmd[:3] == ["docker", "rm", "-f"]:
                removed_cids.append(cmd[3])
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="cid-1\n", stderr="")

        class _FakeProc:
            def __init__(self, *a, **kw):
                self.stdin = io.StringIO()
                self.stdout = io.StringIO('{"event":"ready","tools":["bash"]}\n')
                self.stderr = io.StringIO("")
                self._done = False

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0 if self._done else None

            def terminate(self):
                self._done = True

            def kill(self):
                self._done = True

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(subprocess, "Popen", _FakeProc)
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {"ok": True, "client_image": "qwen-caido-client:1", "shell_image": "qwen-caido-shell:1"},
        )

        results = []
        barrier = threading.Barrier(2)

        def _worker():
            barrier.wait()
            results.append(isolated_controller.start_session({"provider": "ollama"}))

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert results == [(True, None), (True, None)]
        isolated_controller.stop_session()
        # Every created IPC volume must be cleaned up (zero leaked volumes)
        assert set(created_vols).issubset(set(removed_vols))

    def test_shell_cid_cleaned_up_on_subprocess_timeout(self, isolated_controller, monkeypatch):
        """If docker run -d for serve-shell times out, shell_name is still rm -f'd."""
        removed_cids = []
        removed_vols = []

        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["docker", "volume", "create"]:
                return types.SimpleNamespace(returncode=0, stdout="vol-timeout\n", stderr="")
            if cmd[:3] == ["docker", "run", "-d"]:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=15)
            if cmd[:3] == ["docker", "rm", "-f"]:
                removed_cids.append(cmd[3])
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            if cmd[:3] == ["docker", "volume", "rm"]:
                removed_vols.append(cmd[3])
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {"ok": True, "client_image": "qwen-caido-client:1", "shell_image": "qwen-caido-shell:1"},
        )
        ok, err = isolated_controller.start_session({"provider": "ollama"})
        assert ok and err is None
        # Wait for session thread to finish handling TimeoutExpired
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if isolated_controller.get_state()["session"]["status"] == "error":
                break
            time.sleep(0.02)
        assert isolated_controller.get_state()["session"]["status"] == "error"
        assert any(cid.startswith("qwen-ui-shell-") for cid in removed_cids)
        assert "vol-timeout" in removed_vols

    def test_send_rpc_cmd_performs_pipe_io_outside_lock(self, isolated_controller):
        """_send_rpc_cmd must NOT hold self._lock while writing/flushing proc.stdin."""
        lock_state_inside_write = []

        class _CheckingPipe:
            closed = False

            def write(self, data):
                # Test from another thread whether controller._lock is currently acquirable
                acquired = False
                done = threading.Event()

                def _probe():
                    nonlocal acquired
                    acquired = isolated_controller._lock.acquire(blocking=False)
                    if acquired:
                        isolated_controller._lock.release()
                    done.set()

                th = threading.Thread(target=_probe)
                th.start()
                done.wait(timeout=1.0)
                lock_state_inside_write.append(acquired)
                return len(data)

            def flush(self):
                pass

        isolated_controller._client_proc = types.SimpleNamespace(stdin=_CheckingPipe())
        ok, err = isolated_controller._send_rpc_cmd({"cmd": "new"})
        assert ok and err is None
        assert lock_state_inside_write == [True], "_send_rpc_cmd held self._lock during pipe I/O!"

    def test_sse_atomic_snapshot_state_seq_and_queue_overflow_resync(self, running_server):
        _, ctrl, base = running_server
        # Verify monotonic state_seq & queue overflow resync
        q, snap = ctrl.subscribe_with_snapshot()
        try:
            seq0 = snap["state_seq"]
            for idx in range(4096):
                q.put_nowait(("log", f"{idx}"))
            ctrl.append_log("session", "overflow trigger")
            item = q.get_nowait()
            assert item[0] == "resync"
            assert json.loads(item[1])["state_seq"] >= seq0
        finally:
            ctrl.remove_subscriber(q)

        # Verify SSE HTTP stream delivers snapshot event with state_seq & csrf_token + security headers
        with httpx.Client(trust_env=False) as client:
            with client.stream("GET", f"{base}/api/events?token={ctrl.token}") as stream_resp:
                assert stream_resp.status_code == 200
                for hdr_name, hdr_val in SECURITY_HEADERS.items():
                    assert stream_resp.headers.get(hdr_name) == hdr_val
                lines = []
                for line in stream_resp.iter_lines():
                    lines.append(line)
                    if line.startswith("data: ") and any("event: snapshot" in l for l in lines):
                        snap_data = json.loads(line[6:])
                        assert "state_seq" in snap_data
                        assert snap_data["csrf_token"] == ctrl.csrf_token
                        break

    def test_rpc_failure_rollbacks_state_and_pending_args_cleared_on_exit(self, isolated_controller):
        """send_prompt, send_approval, and set_bypass_permissions roll back cleanly on pipe failure."""
        with isolated_controller._lock:
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "idle"
            isolated_controller._client_proc = types.SimpleNamespace(
                stdin=types.SimpleNamespace(closed=True)
            )

        st, _ = isolated_controller.send_prompt("hello world")
        assert st == 500
        state_after_prompt = isolated_controller.get_state()
        assert state_after_prompt["messages"] == []
        assert state_after_prompt["session"]["phase"] == "idle"

        with isolated_controller._lock:
            isolated_controller._pending_approval = {
                "id": "call_1",
                "name": "bash",
                "arguments": {"command": "id"},
            }
            isolated_controller._session["phase"] = "waiting_approval"

        st_app, _ = isolated_controller.send_approval("call_1", True)
        assert st_app == 500
        state_after_app = isolated_controller.get_state()
        assert state_after_app["pending_approval"]["id"] == "call_1"
        assert state_after_app["session"]["phase"] == "waiting_approval"

        st_byp, _ = isolated_controller.set_bypass_permissions(False)
        assert st_byp == 500
        assert isolated_controller.get_state()["session"]["flags"]["bypass_permissions"] is True

    def test_active_provider_only_keys_xauth_caido_crt_and_caido_login_parsing(
        self, isolated_controller, tmp_path, monkeypatch
    ):
        """Env key isolation, QWEN_XAUTH/caido.crt validation, and caido-login URL parsing."""
        xauth_file = tmp_path / "xauth.cookie"
        xauth_file.write_text("cookie", encoding="utf-8")
        os.chmod(xauth_file, 0o644)
        monkeypatch.setenv("QWEN_XAUTH", str(xauth_file))
        monkeypatch.setenv("DISPLAY", ":99")

        cert = tmp_path / "caido.crt"
        cert.write_text("CERT", encoding="utf-8")
        os.chmod(cert, 0o600)  # Unreadable by UID 10001

        logs = []
        cmd_aiml = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            caido_cert_path=cert,
            client_name="c1",
            ipc_vol="v1",
            flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=True,
            client_image=CLIENT_IMAGE_NAME,
            log_fn=lambda s, m: logs.append(m),
        )
        assert "AIMLAPI_API_KEY" in cmd_aiml
        assert "OPENAI_API_KEY" not in cmd_aiml
        assert f"{xauth_file}:/xauth:ro,z" in cmd_aiml
        assert "/ca.crt" not in " ".join(cmd_aiml)  # 0600 caido.crt skipped with warning
        assert any("caido.crt" in m for m in logs)

        cmd_ollama = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            caido_cert_path=cert,
            client_name="c2",
            ipc_vol="v2",
            flags={"provider": "ollama", "login": False, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "AIMLAPI_API_KEY" not in cmd_ollama
        assert "OPENAI_API_KEY" not in cmd_ollama

        # Directory/relative QWEN_XAUTH rejected
        xp, _, warns = validate_xauth_env(str(tmp_path), ":0")
        assert xp is None and warns

        # --login without QWEN_XAUTH emits headless warning
        monkeypatch.delenv("QWEN_XAUTH", raising=False)
        headless_logs = []
        build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            caido_cert_path=tmp_path / "missing.crt",
            client_name="c3",
            ipc_vol="v3",
            flags={"provider": "ollama", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            log_fn=lambda s, m: headless_logs.append(m),
        )
        assert any("headless" in m.lower() for m in headless_logs)

        # caido-login URL refinement & user_code preservation
        isolated_controller._parse_caido_login_text(
            "Open https://dashboard.caido.io/oauth?user_code=ABCD-1234"
        )
        assert isolated_controller.get_state()["caido_login"]["code"] == "ABCD-1234"
        isolated_controller._parse_caido_login_text("Some unrelated text WXYZ-9999 here")
        assert isolated_controller.get_state()["caido_login"]["code"] == "ABCD-1234"

    def test_shutdown_terminates_build_proc_and_refresh_health_checks_staleness(
        self, isolated_controller, monkeypatch
    ):
        """shutdown() terminates/waits _build_proc and refresh_health avoids clobbering changed provider."""
        events = []

        class _FakeBuildProc:
            def terminate(self):
                events.append("terminate")

            def wait(self, timeout=None):
                events.append("wait")
                return 0

            def kill(self):
                events.append("kill")

        isolated_controller._build_proc = _FakeBuildProc()
        isolated_controller.shutdown()
        assert "terminate" in events and "wait" in events

        # Fresh controller to test refresh_health staleness check
        isolated_controller._shutdown_event.clear()

        def slow_probe(*args, **kwargs):
            with isolated_controller._lock:
                isolated_controller._session["flags"]["provider"] = "openai"
            return {"ok": True, "provider": "ollama", "url": "http://127.0.0.1:11434", "model": "old", "detail": "stale"}

        monkeypatch.setattr(isolated_controller, "_probe_llm", slow_probe)
        monkeypatch.setattr(isolated_controller, "_probe_docker", lambda: {"ok": False, "detail": "skip"})
        monkeypatch.setattr(isolated_controller, "_probe_caido", lambda _d: {"ok": False, "detail": "skip"})
        health = isolated_controller.refresh_health()
        assert health["llm"].get("detail") != "stale"

    def test_max_logs_matches_frontend_and_ui_server_facade_reexports(self):
        assert MAX_LOGS == 1000
        assert ui_server.MAX_LOGS == 1000
        assert ui_server.AppController is AppController
        assert SHELL_IMAGE_NAME == "qwen-caido-shell:1"
