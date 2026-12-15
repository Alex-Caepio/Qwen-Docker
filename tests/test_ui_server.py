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

from tests.conftest import (
    REPO_ROOT,
    attach_mock_vnc,
    seed_running_session,
    wait_until,
)
import ui_server
from qwen_ui_server import (
    AppController,
    CLIENT_IMAGE_NAME,
    CSP_POLICY,
    CURATED_AIMLAPI_MODELS,
    DEFAULT_OPENAI_MODEL,
    EventBus,
    IMAGE_NAME,
    MAX_LOGS,
    MAX_MESSAGES,
    MAX_SSE_SUBSCRIBERS,
    MAX_TOOL_OUTPUT_CHARS,
    SECURITY_HEADERS,
    SHELL_IMAGE_NAME,
    TooManySubscribersError,
    build_arg_parser,
    build_safe_opener,
    create_http_server,
    validate_xauth_env,
)
from qwen_ui_server.docker_ops import (
    SessionResources,
    build_child_env,
    build_client_container_cmd,
    build_shell_container_cmd,
    cleanup_session_resources,
    ensure_profiles_volume,
)
from qwen_ui_server.host_probe import (
    _acl_grants_uid_read,
    ensure_scope_file,
)
from qwen_ui_server import docker_probe, llm_probe
from qwen_ui_server.llm_probe import fetch_llm_models, probe_llm


class _FakeProc:
    """Configurable subprocess.Popen double for session supervisor tests."""

    def __init__(
        self,
        cmd=None,
        *,
        stdout_lines: list[str] | tuple[str, ...] = (),
        stderr_lines: list[str] | tuple[str, ...] = (),
        rc: int | dict[str, int] = 0,
        poll_none_until_stopped: bool = False,
        on_spawn=None,
        **kwargs,
    ) -> None:
        if on_spawn is not None:
            on_spawn(cmd, kwargs)
        self.stdin = io.StringIO()
        self.stdout = io.StringIO("".join(stdout_lines))
        self.stderr = io.StringIO("".join(stderr_lines))
        self._rc = rc
        self._poll_none_until_stopped = poll_none_until_stopped
        self._done = False

    def _current_rc(self) -> int:
        return int(self._rc["rc"]) if isinstance(self._rc, dict) else int(self._rc)

    def wait(self, timeout=None) -> int:
        return self._current_rc()

    def poll(self) -> int | None:
        if self._poll_none_until_stopped and not self._done:
            return None
        return self._current_rc()

    def terminate(self) -> None:
        self._done = True

    def kill(self) -> None:
        self._done = True


@pytest.fixture
def isolated_controller(tmp_path):
    """Create an AppController isolated from repo SCOPE.md, serving real web/."""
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
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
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

    def test_json_500_handler_and_chunked_rejection(self, running_server, monkeypatch, capsys):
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

        captured = capsys.readouterr()
        assert "OSError: disk full" in captured.err
        err_logs = [entry for entry in ctrl.get_state()["logs"] if entry["source"] == "error"]
        assert any("HTTP 500 (POST /api/scope)" in entry["text"] and "disk full" in entry["text"] for entry in err_logs)

        with httpx.Client(trust_env=False) as client:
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
        t = threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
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
            # Set session API key for openai
            r_key = client.post(
                f"{base}/api/llm/key",
                json={"provider": "openai", "api_key": "sk-test-secret-123"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_key.status_code == 200

            # GET /api/llm/models with unconfirmed custom base_url MUST return 400
            r_get = client.get(
                f"{base}/api/llm/models?provider=openai&base_url=https://evil.invalid/v1",
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_get.status_code == 400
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

    def test_strict_flag_and_api_key_validation(self, isolated_controller):
        # Non-latin1 or whitespace API key rejected
        st, _ = isolated_controller.set_api_key("ключ-не-ascii")
        assert st == 400
        st2, _ = isolated_controller.set_api_key("sk-with space")
        assert st2 == 400

        # String "false" must NOT coerce to True in start_session
        ok, err = isolated_controller.start_session({"network": "false"})  # type: ignore[dict-item]
        assert not ok and err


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

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda *a, **kw: _FakeProc(
                stdout_lines=['{"event":"ready","tools":["bash"]}\n'],
                poll_none_until_stopped=True,
            ),
        )
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {"ok": True, "client_image": "qwen-caido-client:1", "shell_image": "qwen-caido-shell:1"},
        )

        results = []
        barrier = threading.Barrier(2)

        def _worker():
            barrier.wait()
            results.append(isolated_controller.start_session({"provider": "aimlapi"}))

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
        ok, err = isolated_controller.start_session({"provider": "aimlapi"})
        assert ok and err is None
        # Wait for session thread to finish handling TimeoutExpired
        wait_until(
            lambda: isolated_controller.get_state()["session"]["status"] == "error",
            timeout=3.0,
            message="Session did not transition to error after TimeoutExpired",
        )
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
        isolated_controller.set_api_key("sk-rpc-rollback-test", provider="aimlapi")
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

        assert isolated_controller.get_state()["session"]["flags"]["bypass_permissions"] is False
        st_byp, _ = isolated_controller.set_bypass_permissions(True)
        assert st_byp == 500
        assert isolated_controller.get_state()["session"]["flags"]["bypass_permissions"] is False

    def test_active_provider_only_keys_and_xauth(
        self, isolated_controller, tmp_path, monkeypatch
    ):
        """Env key isolation and QWEN_XAUTH validation."""
        xauth_file = tmp_path / "xauth.cookie"
        xauth_file.write_text("cookie", encoding="utf-8")
        os.chmod(xauth_file, 0o644)
        monkeypatch.setenv("QWEN_XAUTH", str(xauth_file))
        monkeypatch.setenv("DISPLAY", ":99")

        cmd_aiml_rpc = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c1",
            ipc_vol="v1",
            flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=True,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "AIMLAPI_API_KEY" not in cmd_aiml_rpc
        assert "OPENAI_API_KEY" not in cmd_aiml_rpc
        assert f"{xauth_file}:/xauth:ro,z" in cmd_aiml_rpc

        cmd_aiml_env = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c1-env",
            ipc_vol="v1",
            flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=True,
            client_image=CLIENT_IMAGE_NAME,
            pass_api_key_via_env=True,
        )
        assert "AIMLAPI_API_KEY" in cmd_aiml_env
        assert "OPENAI_API_KEY" not in cmd_aiml_env

        cmd_openai = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c2",
            ipc_vol="v2",
            flags={"provider": "openai", "login": False, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "AIMLAPI_API_KEY" not in cmd_openai
        assert "OPENAI_API_KEY" not in cmd_openai
        assert "OLLAMA_URL" not in cmd_openai
        assert "LLM_NUM_CTX" not in cmd_openai
        assert "LLM_NUM_PREDICT" not in cmd_openai

        with pytest.raises(ValueError, match="Неизвестный провайдер"):
            build_client_container_cmd(
                base_dir=REPO_ROOT,
                scope_path=tmp_path / "SCOPE.md",
                client_name="c-bad",
                ipc_vol="v-bad",
                flags={"provider": "ollama", "login": False, "security": "seccomp"},
                apparmor_loaded=False,
                apparmor_enabled=False,
                selinux_enforcing=False,
                client_image=CLIENT_IMAGE_NAME,
            )

        # Directory/relative QWEN_XAUTH rejected
        xp, _, warns = validate_xauth_env(str(tmp_path), ":0")
        assert xp is None and warns

        # --login without QWEN_XAUTH emits headless warning
        monkeypatch.delenv("QWEN_XAUTH", raising=False)
        headless_logs = []
        build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c3",
            ipc_vol="v3",
            flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            log_fn=lambda s, m: headless_logs.append(m),
        )
        assert any("headless" in m.lower() for m in headless_logs)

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
            return {"ok": True, "provider": "aimlapi", "url": "https://api.aimlapi.com/v1", "model": "old", "detail": "stale"}

        monkeypatch.setattr(isolated_controller, "_probe_llm", slow_probe)
        monkeypatch.setattr(isolated_controller, "_probe_docker", lambda: {"ok": False, "detail": "skip"})
        health = isolated_controller.refresh_health()
        assert health["llm"].get("detail") != "stale"

    def test_max_logs_matches_frontend_and_ui_server_facade_reexports(self):
        assert MAX_LOGS == 4000
        assert ui_server.MAX_LOGS == 4000
        assert ui_server.AppController is AppController
        assert SHELL_IMAGE_NAME == "qwen-caido-shell:1"


class TestStage1Hardening:
    """Regression tests for Stage 1 security, lock, phase, and cleanup fixes."""

    def test_shell_cmd_passes_seccomp_and_cleanup_closes_all_pipes(self, tmp_path):
        cmd_default = build_shell_container_cmd(
            shell_name="s1",
            ipc_vol="v1",
            net_mode="none",
            shell_image=SHELL_IMAGE_NAME,
        )
        expected_seccomp = f"seccomp={REPO_ROOT / 'seccomp.json'}"
        assert expected_seccomp in cmd_default
        assert cmd_default[cmd_default.index(expected_seccomp) - 1] == "--security-opt"

        cmd_no_seccomp = build_shell_container_cmd(
            shell_name="s2",
            ipc_vol="v2",
            net_mode="none",
            shell_image=SHELL_IMAGE_NAME,
            base_dir=tmp_path,
        )
        assert not any(arg.startswith("seccomp=") for arg in cmd_no_seccomp)

        (tmp_path / "seccomp.json").write_text("{}", encoding="utf-8")
        cmd_with_seccomp = build_shell_container_cmd(
            shell_name="s3",
            ipc_vol="v3",
            net_mode="none",
            shell_image=SHELL_IMAGE_NAME,
            base_dir=tmp_path,
        )
        expected_tmp_seccomp = f"seccomp={tmp_path / 'seccomp.json'}"
        assert expected_tmp_seccomp in cmd_with_seccomp
        assert cmd_with_seccomp[cmd_with_seccomp.index(expected_tmp_seccomp) - 1] == "--security-opt"

        class _BrokenCloseStream:
            closed = False

            def close(self):
                raise ValueError("already detached")

        fake_proc = types.SimpleNamespace(
            stdin=io.StringIO(),
            stdout=_BrokenCloseStream(),
            stderr=io.StringIO("err"),
            wait=lambda timeout=None: 0,
            terminate=lambda: None,
            kill=lambda: None,
        )
        cleanup_session_resources(fake_proc, None, None, None)
        assert fake_proc.stdin.closed
        assert fake_proc.stderr.closed

    def test_approval_deny_and_error_clear_waiting_approval_phase(self, isolated_controller):
        class _RecordingPipe:
            closed = False

            def __init__(self):
                self.lines = []

            def write(self, data):
                self.lines.append(data)
                return len(data)

            def flush(self):
                pass

        pipe = _RecordingPipe()
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "waiting_approval"
            isolated_controller._pending_approval = {
                "id": "call_deny",
                "name": "bash",
                "arguments": {"command": "id"},
            }
            isolated_controller._client_proc = types.SimpleNamespace(stdin=pipe)

        st, _ = isolated_controller.send_approval("call_deny", False)
        assert st == 200
        state = isolated_controller.get_state()
        assert state["pending_approval"] is None
        assert state["session"]["phase"] == "thinking"
        assert json.loads(pipe.lines[0]) == {
            "cmd": "approval",
            "id": "call_deny",
            "allow": False,
        }

        # Error while waiting_approval must clear pending_approval and return to idle.
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "approval_request",
                "id": "call_err",
                "name": "bash",
                "arguments": {"command": "ls"},
            },
        )
        assert isolated_controller.get_state()["session"]["phase"] == "waiting_approval"
        isolated_controller._handle_rpc_event(
            1, {"event": "error", "message": "provider crashed"}
        )
        state_err = isolated_controller.get_state()
        assert state_err["session"]["phase"] == "idle"
        assert state_err["pending_approval"] is None

    def test_set_bypass_during_starting_reconciled_on_ready(self, isolated_controller):
        class _RecordingPipe:
            closed = False

            def __init__(self):
                self.lines = []

            def write(self, data):
                self.lines.append(data)
                return len(data)

            def flush(self):
                pass

        pipe = _RecordingPipe()
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "starting"
            isolated_controller._session["flags"]["bypass_permissions"] = True
            isolated_controller._client_proc = types.SimpleNamespace(stdin=pipe)

        st, payload = isolated_controller.set_bypass_permissions(False)
        assert st == 200
        assert payload["session"]["flags"]["bypass_permissions"] is False
        assert pipe.lines == []

        isolated_controller._handle_rpc_event(
            1,
            {"event": "ready", "bypass_permissions": True, "tools": ["bash"]},
        )
        state = isolated_controller.get_state()
        assert state["session"]["status"] == "running"
        assert state["session"]["flags"]["bypass_permissions"] is False
        assert json.loads(pipe.lines[0]) == {"cmd": "set_bypass", "enabled": False}

    def test_api_key_overrides_scoped_per_provider_and_ollama_rejected(
        self, isolated_controller, monkeypatch
    ):
        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        with isolated_controller._lock:
            isolated_controller._session["flags"]["provider"] = "aimlapi"

        st1, _ = isolated_controller.set_api_key("aiml-secret-1")
        assert st1 == 200
        assert isolated_controller._effective_api_key("aimlapi") == ("aiml-secret-1", "session")
        assert isolated_controller._effective_api_key("openai") == ("", "none")
        assert isolated_controller._effective_api_key("ollama") == ("", "none")

        st2, _ = isolated_controller.set_api_key("openai-secret-2", provider="openai")
        assert st2 == 200
        assert isolated_controller._effective_api_key("aimlapi") == ("aiml-secret-1", "session")
        assert isolated_controller._effective_api_key("openai") == ("openai-secret-2", "session")
        assert isolated_controller._effective_api_key("ollama") == ("", "none")

        st_ol, _ = isolated_controller.set_api_key("not-allowed", provider="ollama")
        assert st_ol == 400
        st_ol_clear, _ = isolated_controller.set_api_key("", provider="ollama")
        assert st_ol_clear == 400

        st_clr, _ = isolated_controller.set_api_key("", provider="openai")
        assert st_clr == 200
        assert isolated_controller._effective_api_key("openai") == ("", "none")
        assert isolated_controller._effective_api_key("aimlapi") == ("aiml-secret-1", "session")

    def test_per_provider_key_visibility_and_refresh(
        self, isolated_controller, monkeypatch
    ):
        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        init_health = isolated_controller.get_state()["health"]
        assert "ollama" not in init_health
        init_llm = init_health["llm"]
        assert init_llm["provider"] == "aimlapi"
        assert init_llm["api_keys_set"] == {"aimlapi": False, "openai": False}
        assert init_llm["key_sources"] == {"aimlapi": "none", "openai": "none"}

        # Set key for openai while active provider is aimlapi.
        st1, p1 = isolated_controller.set_api_key("sk-openai-1", provider="openai")
        assert st1 == 200
        llm1 = p1["state"]["health"]["llm"]
        assert llm1["api_key_set"] is False
        assert llm1["key_source"] == "none"
        assert llm1["api_keys_set"] == {"aimlapi": False, "openai": True}
        assert llm1["key_sources"] == {"aimlapi": "none", "openai": "session"}

        st2, p2 = isolated_controller.set_api_key("sk-aiml-1", provider="aimlapi")
        assert st2 == 200
        llm2 = p2["state"]["health"]["llm"]
        assert llm2["api_key_set"] is True
        assert llm2["key_source"] == "session"
        assert llm2["api_keys_set"] == {"aimlapi": True, "openai": True}
        assert llm2["key_sources"] == {"aimlapi": "session", "openai": "session"}

        monkeypatch.setattr(
            isolated_controller,
            "_probe_llm",
            lambda: {
                "ok": True,
                "provider": "aimlapi",
                "url": "https://api.aimlapi.com/v1",
                "model": "aimlapi/qwen4-35b-a3b-uncensored",
                "api_key_set": True,
                "key_source": "session",
                "detail": "Доступен (ключ в памяти сессии)",
            },
        )
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {"ok": False, "detail": "skip"},
        )
        refreshed = isolated_controller.refresh_health()["llm"]
        assert refreshed["api_keys_set"] == {"aimlapi": True, "openai": True}
        assert refreshed["key_sources"] == {"aimlapi": "session", "openai": "session"}

        st3, p3 = isolated_controller.set_api_key("", provider="openai")
        assert st3 == 200
        llm3 = p3["state"]["health"]["llm"]
        assert llm3["api_keys_set"] == {"aimlapi": True, "openai": False}
        assert llm3["key_sources"] == {"aimlapi": "session", "openai": "none"}

    def test_closed_pipe_during_stop_session_emits_no_thread_warning(
        self, isolated_controller, monkeypatch
    ):
        class _BlockingStream:
            def __init__(self):
                self.closed = False
                self._gate = threading.Event()

            def __iter__(self):
                return self

            def __next__(self):
                self._gate.wait(timeout=2.0)
                if self.closed:
                    raise ValueError("I/O operation on closed file")
                raise StopIteration

            def close(self):
                self.closed = True
                self._gate.set()

        fake_proc = types.SimpleNamespace(
            stdin=io.StringIO(),
            stdout=_BlockingStream(),
            stderr=_BlockingStream(),
            wait=lambda timeout=None: 0,
            terminate=lambda: None,
            kill=lambda: None,
        )

        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, **kw: types.SimpleNamespace(
                returncode=0,
                stdout="vol-close\n" if cmd[:3] == ["docker", "volume", "create"] else "cid-1\n",
                stderr="",
            ),
        )
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: fake_proc)
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {"ok": True, "client_image": CLIENT_IMAGE_NAME, "shell_image": SHELL_IMAGE_NAME},
        )

        ok, err = isolated_controller.start_session({"provider": "aimlapi"})
        assert ok and err is None
        wait_until(
            lambda: isolated_controller._client_proc is fake_proc,
            timeout=2.0,
            message="_client_proc did not attach before stop_session",
        )
        assert isolated_controller._client_proc is fake_proc

        state = isolated_controller.stop_session()
        assert state["session"]["status"] == "stopped"
        assert fake_proc.stdout.closed and fake_proc.stderr.closed

    def test_rpc_warning_event_logged_and_redacted(self, isolated_controller):
        isolated_controller.set_api_key("sk-warn-secret-999", provider="openai")
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            with isolated_controller._lock:
                isolated_controller._session_gen = 1
            isolated_controller._handle_rpc_event(
                1,
                {
                    "event": "warning",
                    "message": "SCOPE.md truncated near sk-warn-secret-999",
                },
            )
            ev_name, payload_json = q.get(timeout=1.0)
            assert ev_name == "log"
            payload = json.loads(payload_json)
            assert payload["source"] == "warning"
            assert "SCOPE.md truncated" in payload["text"]
            assert "sk-warn-secret-999" not in payload["text"]
            assert any(
                entry["source"] == "warning" and "SCOPE.md truncated" in entry["text"]
                for entry in isolated_controller.get_state()["logs"]
            )
        finally:
            isolated_controller.remove_subscriber(q)

    def test_http_get_500_logs_traceback_without_leaking_query_token(
        self, running_server, monkeypatch, capsys
    ):
        _, ctrl, base = running_server
        monkeypatch.setattr(
            ctrl,
            "get_state",
            lambda: (_ for _ in ()).throw(RuntimeError("boom state")),
        )
        with httpx.Client(trust_env=False) as client:
            r_err = client.get(f"{base}/api/state?token={ctrl.token}")
            assert r_err.status_code == 500
            assert "error" in r_err.json()

        captured = capsys.readouterr()
        assert "RuntimeError: boom state" in captured.err
        err_logs = [entry for entry in ctrl._logs if entry["source"] == "error"]
        assert any("HTTP 500 (GET /api/state)" in entry["text"] and "boom state" in entry["text"] for entry in err_logs)
        assert all(ctrl.token not in entry["text"] for entry in err_logs)


class TestStage2SecurityHardening:
    """Regression tests for Stage 2 security hardening across server, docker_ops, probes, and CLI."""

    def test_bypass_default_false_in_cli_controller_and_docker_cmd(self, tmp_path):
        parser = build_arg_parser()
        assert parser.parse_args([]).bypass_permissions is False
        assert parser.parse_args(["--bypass-permissions"]).bypass_permissions is True
        assert parser.parse_args(["--bypass-permissions", "--no-bypass"]).bypass_permissions is False
        assert parser.parse_args(["--no-bypass", "--bypass-permissions"]).bypass_permissions is True

        ctrl = AppController(base_dir=tmp_path, token="tok")
        try:
            assert ctrl.get_state()["session"]["flags"]["bypass_permissions"] is False
        finally:
            ctrl.shutdown()

        cmd = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-def",
            ipc_vol="v-def",
            flags={"provider": "aimlapi", "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "--no-bypass" in cmd
        assert "--bypass-permissions" not in cmd
        with pytest.raises(SystemExit):
            parser.parse_args(["--provider", "ollama"])

    def test_start_session_requires_confirm_base_url_and_sanitizes_cli_url(
        self, running_server, monkeypatch, tmp_path
    ):
        _, ctrl, base = running_server
        monkeypatch.setattr(ctrl, "_stop_session_under_lifecycle_lock", lambda **kw: None)
        started = []
        monkeypatch.setattr(ctrl, "_run_session_thread", lambda gen, res: started.append(gen))

        with httpx.Client(trust_env=False) as client:
            r_unconf = client.post(
                f"{base}/api/session/start",
                json={"provider": "openai", "base_url": "https://custom.invalid/v1"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_unconf.status_code == 400
            assert "confirm_base_url" in r_unconf.json()["error"]
            assert started == []

            r_default = client.post(
                f"{base}/api/session/start",
                json={"provider": "openai", "base_url": "https://api.openai.com/v1"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_default.status_code == 200

            r_conf = client.post(
                f"{base}/api/session/start",
                json={
                    "provider": "openai",
                    "base_url": "https://custom.invalid/v1?token=secret#frag",
                    "confirm_base_url": True,
                },
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_conf.status_code == 200
            assert "confirm_base_url" not in r_conf.json()["state"]["session"]["flags"]

        cmd = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-url",
            ipc_vol="v-url",
            flags={
                "provider": "openai",
                "base_url": "https://user:pass@custom.invalid:8443/v1?api_key=leak#frag",
                "security": "seccomp",
            },
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        url_idx = cmd.index("--base-url")
        assert cmd[url_idx + 1] == "https://custom.invalid:8443/v1"

    def test_conditional_state_mounts_and_qwen_profiles_init(self, tmp_path, monkeypatch):
        # login=False -> tmpfs /state only
        cmd_anon = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-anon",
            ipc_vol="v1",
            flags={"provider": "aimlapi", "login": False, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "qwen-state:/state" not in cmd_anon
        assert "qwen-profiles:/state/profiles" not in cmd_anon
        assert "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m" in cmd_anon

        # login=True -> tmpfs /state + qwen-profiles:/state/profiles
        cmd_login = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-login",
            ipc_vol="v2",
            flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "qwen-state:/state" not in cmd_login
        assert "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m" in cmd_login
        assert "qwen-profiles:/state/profiles" in cmd_login

        # ensure_profiles_volume creates and chowns 10001:10001 when missing
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:3] == ["docker", "volume", "inspect"]:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="no such volume")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        ok, err = ensure_profiles_volume(CLIENT_IMAGE_NAME)
        assert ok and err == ""
        assert calls[0][:4] == ["docker", "volume", "inspect", "qwen-profiles"]
        assert calls[1][:4] == ["docker", "volume", "create", "qwen-profiles"]
        assert "--entrypoint" in calls[2] and "10001:10001" in calls[2]

    def test_require_apparmor_fail_closed_and_fallback_warnings(
        self, isolated_controller, tmp_path, monkeypatch
    ):
        with pytest.raises(RuntimeError):
            build_client_container_cmd(
                base_dir=REPO_ROOT,
                scope_path=tmp_path / "SCOPE.md",
                client_name="c-aa",
                ipc_vol="v-aa",
                flags={"provider": "aimlapi", "security": "auto", "require_apparmor": True},
                apparmor_loaded=False,
                apparmor_enabled=True,
                selinux_enforcing=False,
                client_image=CLIENT_IMAGE_NAME,
            )

        monkeypatch.setenv("QWEN_REQUIRE_APPARMOR", "1")
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {
                "ok": True,
                "apparmor_loaded": False,
                "apparmor_enabled": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
            },
        )
        ok, err = isolated_controller.start_session({"provider": "aimlapi"})
        assert ok and err is None
        wait_until(
            lambda: isolated_controller.get_state()["session"]["status"] == "error",
            timeout=2.0,
            message="Session did not transition to error for require_apparmor",
        )
        st = isolated_controller.get_state()["session"]
        assert st["status"] == "error"
        assert "require_apparmor" in (st["last_error"] or "")

        monkeypatch.delenv("QWEN_REQUIRE_APPARMOR", raising=False)
        warn_logs = []
        build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-warn",
            ipc_vol="v-w",
            flags={"provider": "aimlapi", "security": "auto", "require_apparmor": False},
            apparmor_loaded=False,
            apparmor_enabled=True,
            selinux_enforcing=False,
            client_image=IMAGE_NAME,
            log_fn=lambda s, m: warn_logs.append(m),
        )
        assert any("apparmor=unconfined" in m for m in warn_logs)
        assert any(IMAGE_NAME in m for m in warn_logs)

    def test_rpc_api_key_delivery_and_env_stripping(
        self, isolated_controller, monkeypatch
    ):
        monkeypatch.setenv("OPENAI_API_KEY", "sk-env-openai")
        monkeypatch.setenv("AIMLAPI_API_KEY", "sk-env-aiml")
        monkeypatch.setenv("LLM_API_KEY", "sk-env-llm")

        env_rpc = build_child_env(
            provider="openai",
            model="",
            base_url="",
            api_key_override="sk-ovr-openai",
        )
        assert "OPENAI_API_KEY" not in env_rpc
        assert "AIMLAPI_API_KEY" not in env_rpc
        assert "LLM_API_KEY" not in env_rpc

        env_legacy = build_child_env(
            provider="openai",
            model="",
            base_url="",
            api_key_override="sk-ovr-openai",
            pass_api_key_via_env=True,
        )
        assert env_legacy["OPENAI_API_KEY"] == "sk-ovr-openai"
        assert "AIMLAPI_API_KEY" not in env_legacy

        class _RecordingPipe:
            closed = False

            def __init__(self):
                self.lines = []

            def write(self, data):
                self.lines.append(data)
                return len(data)

            def flush(self):
                pass

        pipe = _RecordingPipe()
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "starting"
            isolated_controller._session["flags"]["provider"] = "openai"
            isolated_controller._client_proc = types.SimpleNamespace(stdin=pipe)

        isolated_controller._handle_rpc_event(1, {"event": "ready", "tools": ["bash"]})
        assert isolated_controller.get_state()["session"]["status"] == "running"
        assert json.loads(pipe.lines[0]) == {
            "cmd": "set_api_key",
            "provider": "openai",
            "api_key": "sk-env-openai",
        }

        st, _ = isolated_controller.set_api_key("sk-rotated-openai", provider="openai")
        assert st == 200
        assert json.loads(pipe.lines[1]) == {
            "cmd": "set_api_key",
            "provider": "openai",
            "api_key": "sk-rotated-openai",
        }

        isolated_controller._handle_rpc_event(
            1, {"event": "api_key_status", "api_key_set": True}
        )
        state = isolated_controller.get_state()
        assert state["health"]["llm"]["api_key_set"] is True
        assert any("API-ключ передан контейнеру сессии" in e["text"] for e in state["logs"])

    def test_posix_acl_readability_and_world_readable_xauth_warning(
        self, tmp_path, monkeypatch
    ):
        xauth_file = tmp_path / "xauth"
        xauth_file.write_text("cookie", encoding="utf-8")
        os.chmod(xauth_file, 0o600)

        scope_file = tmp_path / "SCOPE.md"
        scope_file.write_text("scope", encoding="utf-8")
        os.chmod(scope_file, 0o600)

        monkeypatch.setattr("qwen_ui_server.host_probe.shutil.which", lambda name: "/usr/bin/getfacl")
        monkeypatch.setattr(
            "qwen_ui_server.host_probe.subprocess.run",
            lambda cmd, **kw: types.SimpleNamespace(
                returncode=0,
                stdout="# file: f\nuser::rw-\nuser:10001:r--\nmask::r--\nother::---\n",
                stderr="",
            ),
        )

        xp, _, warns = validate_xauth_env(str(xauth_file), ":99")
        assert xp == str(xauth_file)
        assert not any("o+r" in w for w in warns)

        ensure_scope_file(scope_file)
        assert (scope_file.stat().st_mode & 0o777) == 0o600

        # Masked-out ACL effective permission must be rejected
        monkeypatch.setattr(
            "qwen_ui_server.host_probe.subprocess.run",
            lambda cmd, **kw: types.SimpleNamespace(
                returncode=0,
                stdout="user:10001:rwx\t\t#effective:---\nmask::---\n",
                stderr="",
            ),
        )
        xp_masked, _, _ = validate_xauth_env(str(xauth_file), ":99")
        assert xp_masked is None

        # World-readable o+r xauth works but emits warning
        os.chmod(xauth_file, 0o644)
        xp_world, _, world_warns = validate_xauth_env(str(xauth_file), ":99")
        assert xp_world == str(xauth_file)
        assert any("o+r" in w for w in world_warns)

    def test_http_host_validation_security_headers_send_error_content_length_and_bootstrap_code(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        port = ctrl.port

        # Verify CSP form-action + CORP + COOP
        assert "form-action 'self'" in CSP_POLICY
        assert SECURITY_HEADERS["Cross-Origin-Resource-Policy"] == "same-origin"
        assert SECURITY_HEADERS["Cross-Origin-Opener-Policy"] == "same-origin"

        # Untrusted Host header rejected with 403 JSON on GET and POST
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
            sock.sendall(b"GET /styles.css HTTP/1.1\r\nHost: evil.invalid:8765\r\nConnection: close\r\n\r\n")
            raw_host_get = sock.recv(4096).decode("utf-8", errors="replace")
        assert "403" in raw_host_get.splitlines()[0]

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
            sock.sendall(
                f"POST /api/scope HTTP/1.1\r\nHost: evil.invalid:{port}\r\nX-Qwen-Token: {ctrl.token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode("ascii")
            )
            raw_host_post = sock.recv(4096).decode("utf-8", errors="replace")
        assert "403" in raw_host_post.splitlines()[0]

        # Unsupported HTTP method -> JSON send_error with SECURITY_HEADERS
        with httpx.Client(trust_env=False) as client:
            r_put = client.put(f"{base}/api/state")
            assert r_put.status_code == 501
            assert "application/json" in r_put.headers.get("Content-Type", "")
            assert "error" in r_put.json()
            for hdr_name, hdr_val in SECURITY_HEADERS.items():
                assert r_put.headers.get(hdr_name) == hdr_val

            r_head = client.head(f"{base}/styles.css")
            assert r_head.status_code == 200
            assert r_head.content == b""
            assert int(r_head.headers.get("Content-Length", "0")) > 0
            for hdr_name, hdr_val in SECURITY_HEADERS.items():
                assert r_head.headers.get(hdr_name) == hdr_val

            r_head_sse = client.head(f"{base}/api/events", headers={"X-Qwen-Token": ctrl.token})
            assert r_head_sse.status_code == 405

            r_opt = client.options(f"{base}/")
            assert r_opt.status_code == 204
            for hdr_name, hdr_val in SECURITY_HEADERS.items():
                assert r_opt.headers.get(hdr_name) == hdr_val

        # Duplicate or non-ASCII-digit Content-Length rejected with 400
        for bad_hdrs in (
            "Content-Length: 2\r\nContent-Length: 2",
            "Content-Length: 1_0",
            "Content-Length: +2",
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.sendall(
                    f"POST /api/scope HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Qwen-Token: {ctrl.token}\r\n{bad_hdrs}\r\nConnection: close\r\n\r\n{{}}".encode("ascii")
                )
                resp_line = sock.recv(1024).decode("utf-8", errors="replace").splitlines()[0]
            assert "400" in resp_line

        # Single-use bootstrap code authenticates once, sets cookie, then expires/rejects replay
        code = ctrl.issue_bootstrap_code()
        with httpx.Client(trust_env=False) as client:
            r_code1 = client.get(f"{base}/?code={code}")
            assert r_code1.status_code == 200
            assert client.cookies.get("qwen_ui_token") == ctrl.cookie_token
        with httpx.Client(trust_env=False) as client2:
            r_code2 = client2.get(f"{base}/?code={code}")
            assert r_code2.status_code == 403

        expired_code = ctrl.issue_bootstrap_code(ttl_seconds=1.0)
        with ctrl._lock:
            ctrl._bootstrap_codes[expired_code] = time.monotonic() - 1.0
        assert ctrl.consume_bootstrap_code(expired_code) is False

        # CLI main browser launch uses ?code= instead of ?token=
        import signal

        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        opened_urls = []
        monkeypatch.setenv("QWEN_UI_STATE_FILE", "")
        monkeypatch.setattr("qwen_ui_server.cli._open_browser_async", lambda u: opened_urls.append(u))
        monkeypatch.setattr("qwen_ui_server.cli.create_http_server", lambda c, p: types.SimpleNamespace(
            serve_forever=lambda: None,
            server_close=lambda: None,
            shutdown=lambda: None,
        ))
        monkeypatch.setattr("qwen_ui_server.cli.AppController.refresh_health", lambda self: {})
        from qwen_ui_server.cli import main as cli_main

        try:
            rc = cli_main(["--no-start", "--port", "0"])
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
        assert rc == 0
        assert len(opened_urls) == 1
        assert "?code=" in opened_urls[0]
        assert "?token=" not in opened_urls[0]


class TestStage3ReliabilityAndPerf:
    """Tests for Stage 3 SSE atomicity, domain events, caps, RPC safety, and health coalescing."""

    def test_atomic_sse_snapshot_no_duplicate_delta_and_monotonic_seq(
        self, isolated_controller
    ):
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"

        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_start", "id": "m-stream"}
        )

        stop_flag = threading.Event()
        snapshots = []

        def producer():
            for idx in range(120):
                isolated_controller._handle_rpc_event(
                    1,
                    {
                        "event": "assistant_delta",
                        "id": "m-stream",
                        "delta": f"[{idx}]",
                    },
                )
                time.sleep(0.0005)
            stop_flag.set()

        t = threading.Thread(target=producer, daemon=True)
        t.start()
        try:
            while not stop_flag.is_set() and len(snapshots) < 25:
                q, snap = isolated_controller.subscribe_with_snapshot()
                snapshots.append((q, snap))
                time.sleep(0.001)
        finally:
            t.join(timeout=5.0)

        expected = "".join(f"[{idx}]" for idx in range(120))
        try:
            for q, snap in snapshots:
                snap_text = ""
                for msg in snap["messages"]:
                    if msg.get("id") == "m-stream":
                        snap_text = msg.get("content") or ""
                        break
                prev_seq = snap["state_seq"]
                queued_text = []
                while True:
                    try:
                        ev_name, payload_json = q.get_nowait()
                    except queue.Empty:
                        break
                    payload = json.loads(payload_json)
                    assert payload["state_seq"] > prev_seq
                    prev_seq = payload["state_seq"]
                    if ev_name == "assistant_delta":
                        queued_text.append(payload["delta"])
                assert snap_text + "".join(queued_text) == expected
        finally:
            for q, _ in snapshots:
                isolated_controller.remove_subscriber(q)

    def test_incremental_domain_events_caps_and_sse_subscriber_limit(
        self, running_server, monkeypatch
    ):
        srv, ctrl, base = running_server
        seed_running_session(ctrl, session_gen=1)

        q, _ = ctrl.subscribe_with_snapshot()
        try:
            ctrl.set_scope("## target.example\n")
            scope_events = []
            while not q.empty():
                scope_events.append(q.get_nowait())
            assert [e[0] for e in scope_events if e[0] != "log"] == ["scope"]

            ctrl.set_api_key("sk-openai-stage3", provider="openai")
            key_events = []
            while not q.empty():
                key_events.append(q.get_nowait())
            assert [e[0] for e in key_events if e[0] != "log"] == ["health"]

            ctrl._handle_rpc_event(1, {"event": "status", "state": "thinking"})
            ev_name, ev_json = q.get(timeout=1.0)
            assert ev_name == "session_status"
            assert json.loads(ev_json)["session"]["phase"] == "thinking"

            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assistant_start",
                    "id": "m-usage",
                },
            )
            ev_name, _ = q.get(timeout=1.0)
            assert ev_name == "message"

            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assistant",
                    "id": "m-usage",
                    "content": "done",
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7},
                    "finish_reason": "stop",
                },
            )
            ev_name, ev_json = q.get(timeout=1.0)
            assert ev_name == "message"
            msg_payload = json.loads(ev_json)["message"]
            assert msg_payload["usage"] == {"prompt_tokens": 11, "completion_tokens": 7}
            assert msg_payload["finish_reason"] == "stop"
            assert ctrl._streaming_msg_by_id == {}

            huge_output = "A " * ((MAX_TOOL_OUTPUT_CHARS // 2) + 2500)
            ctrl._handle_rpc_event(
                1,
                {
                    "event": "tool_result",
                    "id": "call-big",
                    "name": "bash",
                    "approved": True,
                    "output": huge_output,
                },
            )
            ev_name, ev_json = q.get(timeout=1.0)
            assert ev_name == "message"
            stored_tool = json.loads(ev_json)["message"]
            assert len(stored_tool["content"]) == MAX_TOOL_OUTPUT_CHARS
            assert stored_tool["content"].endswith("...[вывод инструмента обрезан]")
        finally:
            ctrl.remove_subscriber(q)

        # Verify MAX_MESSAGES retention bound using a small monkeypatched cap
        small_cap = 40
        monkeypatch.setattr("qwen_ui_server.controller.MAX_MESSAGES", small_cap)
        monkeypatch.setattr("qwen_ui_server.rpc_reducer.MAX_MESSAGES", small_cap)
        for idx in range(small_cap + 20):
            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assistant",
                    "id": f"cap-{idx}",
                    "content": f"msg-{idx}",
                },
            )
        msgs = ctrl.get_state()["messages"]
        assert len(msgs) == small_cap
        assert msgs[0]["id"] == "cap-20"
        assert msgs[-1]["id"] == f"cap-{small_cap + 19}"

        # Verify MAX_SSE_SUBSCRIBERS cap -> TooManySubscribersError & HTTP 503
        assert MAX_SSE_SUBSCRIBERS == 32
        monkeypatch.setattr(srv, "max_sse_subscribers", 2)
        q1, _ = ctrl.subscribe_with_snapshot(max_subscribers=2)
        q2, _ = ctrl.subscribe_with_snapshot(max_subscribers=2)
        try:
            with pytest.raises(TooManySubscribersError):
                ctrl.subscribe_with_snapshot(max_subscribers=2)
            with httpx.Client(trust_env=False) as client:
                r503 = client.get(
                    f"{base}/api/events", headers={"X-Qwen-Token": ctrl.token}
                )
            assert r503.status_code == 503
        finally:
            ctrl.remove_subscriber(q1)
            ctrl.remove_subscriber(q2)

    def test_head_with_bootstrap_code_does_not_consume_single_use_code(
        self, running_server
    ):
        _, ctrl, base = running_server
        code = ctrl.issue_bootstrap_code()
        with httpx.Client(trust_env=False) as client:
            r_head = client.head(f"{base}/?code={code}")
            assert r_head.status_code == 200
            assert r_head.content == b""
            assert "Set-Cookie" not in r_head.headers
            assert ctrl.has_bootstrap_code(code) is True

            r_get = client.get(f"{base}/?code={code}")
            assert r_get.status_code == 200
            assert client.cookies.get("qwen_ui_token") == ctrl.cookie_token
            assert ctrl.has_bootstrap_code(code) is False

        with httpx.Client(trust_env=False) as replay_client:
            r_replay = replay_client.get(f"{base}/?code={code}")
            assert r_replay.status_code == 403

    def test_generation_safe_rpc_cancel_turn_ready_handoff_rotation_and_redaction(
        self, running_server
    ):
        _, ctrl, base = running_server

        # 1. Stale generation failure during send_prompt must not roll back newer session gen
        class _SwitchGenOnWritePipe:
            closed = False

            def write(self, _data):
                with ctrl._lock:
                    ctrl._session_gen = 2
                    ctrl._session["status"] = "running"
                    ctrl._session["phase"] = "streaming"
                    ctrl._session["last_error"] = None
                    ctrl._messages = [{"id": "new-msg", "role": "user", "content": "new", "ts": "now"}]
                raise BrokenPipeError("stale pipe died")

            def flush(self):
                pass

        ctrl.set_api_key("sk-stale-test")
        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
            ctrl._client_proc = types.SimpleNamespace(stdin=_SwitchGenOnWritePipe())

        st_stale, _ = ctrl.send_prompt("old prompt")
        assert st_stale == 409
        new_state = ctrl.get_state()
        assert new_state["session"]["phase"] == "streaming"
        assert new_state["session"]["last_error"] is None
        assert [m["id"] for m in new_state["messages"]] == ["new-msg"]

        # 2. POST /api/chat/cancel routes to cancel_turn()
        written_cmds = []

        class _RecordingPipe:
            closed = False

            def write(self, data):
                written_cmds.append(json.loads(data))
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._client_proc = types.SimpleNamespace(stdin=_RecordingPipe())
            ctrl._session["phase"] = "streaming"

        with httpx.Client(trust_env=False) as client:
            r_cancel = client.post(
                f"{base}/api/chat/cancel",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_cancel.status_code == 200
            assert r_cancel.json()["ok"] is True

            with ctrl._lock:
                ctrl._session["phase"] = "idle"
            r_idle = client.post(
                f"{base}/api/chat/cancel",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_idle.status_code == 409

        assert written_cmds == [{"cmd": "cancel"}]

        # Cancelled RPC event clears pending approval and finalizes streaming messages
        ctrl._handle_rpc_event(2, {"event": "assistant_start", "id": "m-cancel"})
        ctrl._handle_rpc_event(2, {"event": "cancelled"})
        cancel_state = ctrl.get_state()
        assert cancel_state["session"]["phase"] == "idle"
        assert ctrl._streaming_msg_by_id == {}
        assert all(not m.get("streaming") for m in cancel_state["messages"])

        # 3. API key rotation during 'ready' handoff is synced before status='running'
        ctrl.set_api_key("sk-old-handoff", provider="openai")
        handoff_cmds = []

        class _RotateOnFirstKeyPipe:
            closed = False

            def write(self, data):
                cmd = json.loads(data)
                handoff_cmds.append(cmd)
                if len(handoff_cmds) == 1:
                    ctrl.set_api_key("sk-rotated-handoff", provider="openai")
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._session_gen = 3
            ctrl._session["status"] = "starting"
            ctrl._session["flags"]["provider"] = "openai"
            ctrl._client_proc = types.SimpleNamespace(stdin=_RotateOnFirstKeyPipe())

        ctrl._handle_rpc_event(3, {"event": "ready", "tools": ["bash"]})
        assert [c["api_key"] for c in handoff_cmds] == [
            "sk-old-handoff",
            "sk-rotated-handoff",
        ]
        assert ctrl.get_state()["session"]["status"] == "running"

        # 4. Mid-session key added via set_api_key is scrubbed by _redact_session_line
        scrubbed = ctrl._redact_session_line(
            "leak old=sk-old-handoff mid=sk-rotated-handoff startup=sk-boot-999",
            "sk-boot-999",
            (),
        )
        assert "sk-old-handoff" not in scrubbed
        assert "sk-rotated-handoff" not in scrubbed
        assert "sk-boot-999" not in scrubbed

    def test_refresh_health_coalescing_and_build_guards(
        self, isolated_controller, monkeypatch
    ):
        probe_calls = {"docker": 0, "llm": 0}
        entered_probe = threading.Event()
        release_probe = threading.Event()

        def fake_docker():
            probe_calls["docker"] += 1
            return {
                "ok": True,
                "image": CLIENT_IMAGE_NAME,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "image_exists": True,
                "image_stale": False,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "apparmor_restrict_userns": False,
                "unprivileged_userns_disabled": False,
                "selinux": False,
                "rootless": False,
                "building": False,
                "detail": "ok",
            }

        def slow_llm(**_kw):
            probe_calls["llm"] += 1
            entered_probe.set()
            release_probe.wait(timeout=2.0)
            return {
                "ok": True,
                "provider": "aimlapi",
                "url": "https://api.aimlapi.com/v1",
                "model": "aimlapi/qwen4-35b-a3b-uncensored",
                "api_key_set": True,
                "key_source": "session",
                "detail": "ok",
            }

        monkeypatch.setattr(isolated_controller, "_probe_docker", fake_docker)
        monkeypatch.setattr(isolated_controller, "_probe_llm", slow_llm)

        waiters_ready = threading.Event()
        waiter_count = {"n": 0}
        orig_cv_wait = isolated_controller._health_cv.wait

        def tracked_cv_wait(*args, **kwargs):
            waiter_count["n"] += 1
            if waiter_count["n"] >= 2:
                waiters_ready.set()
            return orig_cv_wait(*args, **kwargs)

        monkeypatch.setattr(isolated_controller._health_cv, "wait", tracked_cv_wait)

        results = []

        def run_refresh():
            results.append(isolated_controller.refresh_health())

        threads = [threading.Thread(target=run_refresh, daemon=True) for _ in range(3)]
        threads[0].start()
        assert entered_probe.wait(timeout=2.0)
        threads[1].start()
        threads[2].start()
        assert waiters_ready.wait(timeout=2.0)
        release_probe.set()
        for t in threads:
            t.join(timeout=3.0)

        assert len(results) == 3
        assert "ollama" not in results[0]
        assert "caido" not in results[0]
        assert probe_calls["docker"] == 1
        assert probe_calls["llm"] == 1

        # start_build blocked during active session or shutdown
        with isolated_controller._lock:
            isolated_controller._session["status"] = "running"
        st_run, _ = isolated_controller.start_build()
        assert st_run == 409

        with isolated_controller._lock:
            isolated_controller._session["status"] = "stopped"
        isolated_controller._shutdown_event.set()
        st_shut, _ = isolated_controller.start_build()
        assert st_shut == 503
        isolated_controller._shutdown_event.clear()

        # Aborted SessionResources skips volume/container creation in _run_session_thread
        aborted_vol_calls = []
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **kw: aborted_vol_calls.append(a[0])
            or types.SimpleNamespace(returncode=0, stdout="vol-1", stderr=""),
        )
        res = SessionResources(99)
        res.aborted = True
        with isolated_controller._lock:
            isolated_controller._session_gen = 99
        monkeypatch.setattr(
            isolated_controller, "_probe_docker", fake_docker
        )
        isolated_controller._run_session_thread(99, res)
        assert aborted_vol_calls == []

    def test_acl_group_uid_read_and_profiles_cap_drop_flags(self, tmp_path, monkeypatch):
        acl_file = tmp_path / "acl_target"
        acl_file.write_text("x", encoding="utf-8")
        monkeypatch.setattr(
            "qwen_ui_server.host_probe.shutil.which", lambda _name: "/usr/bin/getfacl"
        )
        acl_outputs = iter(
            [
                "group:10001:r-x\nother::---\n",
                "group:10001:r-x\t#effective:---\nmask::---\n",
                "group:10002:r-x\nother::---\n",
            ]
        )
        monkeypatch.setattr(
            "qwen_ui_server.host_probe.subprocess.run",
            lambda cmd, **kw: types.SimpleNamespace(
                returncode=0, stdout=next(acl_outputs), stderr=""
            ),
        )
        assert _acl_grants_uid_read(acl_file, 10001) is True
        assert _acl_grants_uid_read(acl_file, 10001) is False
        assert _acl_grants_uid_read(acl_file, 10001) is False

        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:3] == ["docker", "volume", "inspect"]:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="missing")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        ok, err = ensure_profiles_volume(CLIENT_IMAGE_NAME)
        assert ok and err == ""
        chown_cmd = calls[2]
        assert "--cap-drop" in chown_cmd and chown_cmd[chown_cmd.index("--cap-drop") + 1] == "ALL"
        assert "--cap-add" in chown_cmd and chown_cmd[chown_cmd.index("--cap-add") + 1] == "CHOWN"
        assert "no-new-privileges" in chown_cmd


class TestStage4DecompositionAndApiPolish:
    """Tests for Stage 4 modular decomposition, /styles/*.css, build no_cache, and API polish."""

    def test_module_reexports_and_dead_subscriber_removal(self, isolated_controller):
        assert not hasattr(AppController, "add_subscriber")
        assert isinstance(isolated_controller._event_bus, EventBus)
        assert ui_server.probe_docker is docker_probe.probe_docker
        assert llm_probe.probe_docker is docker_probe.probe_docker
        assert "requirements-shell.txt" in ui_server.WATCH_FILES

    def test_build_shell_container_commands(self, tmp_path):
        (tmp_path / "seccomp.json").write_text("{}", encoding="utf-8")
        shell_cmd = build_shell_container_cmd(
            shell_name="sh-1",
            ipc_vol="ipc-vol-1",
            net_mode="bridge",
            shell_image=SHELL_IMAGE_NAME,
            base_dir=tmp_path,
        )
        assert "serve-shell" in shell_cmd
        assert shell_cmd[shell_cmd.index("--network") + 1] == "bridge"
        assert "ipc-vol-1:/ipc" in shell_cmd
        assert "qwen-data:/data" in shell_cmd
        assert "--read-only" in shell_cmd
        assert shell_cmd[shell_cmd.index("--cap-drop") + 1] == "ALL"
        assert "no-new-privileges" in shell_cmd
        assert f"seccomp={tmp_path / 'seccomp.json'}" in shell_cmd

        # Without seccomp.json -> no --security-opt seccomp= flag
        (tmp_path / "seccomp.json").unlink()
        shell_cmd_plain = build_shell_container_cmd(
            shell_name="sh-2",
            ipc_vol="ipc-vol-2",
            net_mode="none",
            shell_image=SHELL_IMAGE_NAME,
            base_dir=tmp_path,
        )
        assert not any(str(a).startswith("seccomp=") for a in shell_cmd_plain)

    def test_styles_static_routing_and_traversal_rejection(
        self, running_server, tmp_path, monkeypatch
    ):
        _, ctrl, base = running_server
        (tmp_path / "styles").mkdir()
        (tmp_path / "styles" / "tokens.css").write_text(":root { --x: 1; }\n", encoding="utf-8")
        (tmp_path / "styles" / "Upper.css").write_text("body{}\n", encoding="utf-8")
        (tmp_path / "styles.css").write_text("/* legacy */\n", encoding="utf-8")
        (tmp_path / "secret.css").write_text("/* outside styles */\n", encoding="utf-8")
        monkeypatch.setattr(ctrl, "web_dir", tmp_path)

        with httpx.Client(trust_env=False) as client:
            r_tok = client.get(f"{base}/styles/tokens.css")
            assert r_tok.status_code == 200
            assert r_tok.headers.get("Content-Type") == "text/css; charset=utf-8"
            assert "--x: 1" in r_tok.text
            for hdr_name, hdr_val in SECURITY_HEADERS.items():
                assert r_tok.headers.get(hdr_name) == hdr_val

            r_legacy = client.get(f"{base}/styles.css")
            assert r_legacy.status_code == 200

            for bad_path in (
                "/styles/../secret.css",
                "/styles/Upper.css",
                "/styles/bad-name.css",
                "/styles/sub/tokens.css",
                "/styles/missing.css",
            ):
                r_bad = client.get(f"{base}{bad_path}")
                assert r_bad.status_code == 404

    def test_start_build_no_cache_conflicts_and_session_start_status_codes(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        build_cmds = []
        build_done = threading.Event()

        class _FakeStdout:
            def __init__(self):
                self.closed = False
                self._lines = ["Step 1/1\n"]

            def __iter__(self):
                return iter(self._lines)

            def close(self):
                self.closed = True

        class _FakeBuildProc:
            def __init__(self, cmd, **_kw):
                build_cmds.append(cmd)
                self.stdout = _FakeStdout()

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        monkeypatch.setattr("qwen_ui_server.runners.subprocess.Popen", _FakeBuildProc)
        orig_refresh = ctrl.refresh_health

        def _fake_refresh():
            build_done.set()
            return {}

        monkeypatch.setattr(ctrl, "refresh_health", _fake_refresh)

        with httpx.Client(trust_env=False) as client:
            # Invalid no_cache type -> 400
            r_bad = client.post(
                f"{base}/api/build",
                json={"no_cache": "yes"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_bad.status_code == 400

            # Valid POST /api/build with no_cache=true -> 200 and passes --no-cache
            r_ok = client.post(
                f"{base}/api/build",
                json={"no_cache": True},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["no_cache"] is True
            assert build_done.wait(timeout=2.0)
            assert len(build_cmds) == 2
            assert all("--no-cache" in cmd for cmd in build_cmds)

            # Session start during active build -> 409; build during active session -> 409
            with ctrl._lock:
                ctrl._health["docker"]["building"] = True
            r_conflict_start = client.post(
                f"{base}/api/session/start",
                json={"provider": "aimlapi"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_conflict_start.status_code == 409

            r_conflict_build = client.post(
                f"{base}/api/build",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_conflict_build.status_code == 409

            with ctrl._lock:
                ctrl._health["docker"]["building"] = False

            # Session start during shutdown -> 503
            ctrl._shutdown_event.set()
            r_shut_start = client.post(
                f"{base}/api/session/start",
                json={"provider": "aimlapi"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_shut_start.status_code == 503
            ctrl._shutdown_event.clear()
        monkeypatch.setattr(ctrl, "refresh_health", orig_refresh)

    def test_curated_aimlapi_sorting_scope_and_provider_switch_flag_reset(
        self, isolated_controller, monkeypatch
    ):
        models_payload = {
            "data": [
                {"id": "zeta-custom", "type": "openai/chat-completions"},
                {"id": CURATED_AIMLAPI_MODELS[-1], "type": "openai/chat-completions"},
                {"id": "alpha-custom", "type": "openai/chat-completions"},
                {"id": CURATED_AIMLAPI_MODELS[0], "type": "openai/chat-completions"},
            ]
        }
        monkeypatch.setattr(
            "qwen_ui_server.llm_probe.http_get_json",
            lambda *_a, **_kw: models_payload,
        )
        opener = build_safe_opener()
        st_aiml, res_aiml = fetch_llm_models(
            opener,
            provider="aimlapi",
            resolved_url="https://api.aimlapi.com/v1",
            api_key="sk-aiml-1",
        )
        assert st_aiml == 200
        assert res_aiml["models"] == [
            CURATED_AIMLAPI_MODELS[0],
            CURATED_AIMLAPI_MODELS[-1],
            "zeta-custom",
            "alpha-custom",
        ]

        st_oai, res_oai = fetch_llm_models(
            opener,
            provider="openai",
            resolved_url="https://api.openai.com/v1",
            api_key="sk-oai-1",
        )
        assert st_oai == 200
        assert res_oai["models"] == [
            "zeta-custom",
            CURATED_AIMLAPI_MODELS[-1],
            "alpha-custom",
            CURATED_AIMLAPI_MODELS[0],
        ]

        # Partial provider switch clears inherited stale model and base_url
        cur = {
            "provider": "aimlapi",
            "model": "aimlapi/qwen4-max",
            "base_url": "https://proxy-aiml.example/v1",
            "security": "auto",
            "bypass_permissions": False,
        }
        switched, err = isolated_controller._validate_session_flags(
            cur, {"provider": "openai"}
        )
        assert err is None and switched is not None
        assert switched["provider"] == "openai"
        assert switched["model"] == ""
        assert switched["base_url"] == ""

        # Rejected invalid provider ("ollama")
        bad_prov, bad_err = isolated_controller._validate_session_flags(
            cur, {"provider": "ollama"}
        )
        assert bad_prov is None and bad_err and "Неизвестный провайдер" in bad_err

        # Explicit model/base_url in same request is preserved
        explicit, err2 = isolated_controller._validate_session_flags(
            cur,
            {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "base_url": "https://proxy.example/v1",
            },
        )
        assert err2 is None and explicit is not None
        assert explicit["model"] == "gpt-4o-mini"
        assert explicit["base_url"] == "https://proxy.example/v1"

        # Switching away from openai resets DEFAULT_OPENAI_MODEL when unspecified
        cur_oai = dict(cur, provider="openai", model=DEFAULT_OPENAI_MODEL, base_url="")
        to_aiml, err3 = isolated_controller._validate_session_flags(
            cur_oai, {"provider": "aimlapi"}
        )
        assert err3 is None and to_aiml is not None
        assert to_aiml["model"] == ""

    def test_retry_rpc_event_logged_redacted_and_watch_files_complete(
        self, isolated_controller
    ):
        isolated_controller.set_api_key("sk-retry-secret-777", provider="openai")
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            with isolated_controller._lock:
                isolated_controller._session_gen = 1
            isolated_controller._handle_rpc_event(
                1,
                {
                    "event": "retry",
                    "attempt": 2,
                    "max_retries": 3,
                    "delay": 4.0,
                    "reason": "HTTP 429 key=sk-retry-secret-777",
                },
            )
            ev_name, payload_json = q.get(timeout=1.0)
            assert ev_name == "log"
            payload = json.loads(payload_json)
            assert payload["source"] == "warning"
            assert "попытка 2/3" in payload["text"]
            assert "ожидание 4.0с" in payload["text"]
            assert "HTTP 429" in payload["text"]
            assert "sk-retry-secret-777" not in payload["text"]

            isolated_controller._handle_rpc_event(1, {"event": "retry"})
            ev2_name, payload2_json = q.get(timeout=1.0)
            assert ev2_name == "log"
            assert json.loads(payload2_json)["text"] == "Повторный запрос LLM."
        finally:
            isolated_controller.remove_subscriber(q)

        qwen_client_files = {
            f"qwen_client/{p.name}"
            for p in (REPO_ROOT / "qwen_client").glob("*.py")
        }
        assert qwen_client_files.issubset(set(ui_server.WATCH_FILES))
        assert "requirements-shell.txt" in ui_server.WATCH_FILES


class TestWave1P0BackendFixes:
    """Regression tests for Wave 1 P0 network, build plan, probe, lifecycle, and RPC fixes."""

    def test_client_network_default_bridge_opt_in_host_and_loopback_rewrite(
        self, tmp_path, monkeypatch
    ):
        from qwen_ui_server.docker_ops import resolve_client_network, rewrite_loopback_url_for_bridge
        from qwen_ui_server.cli import main as cli_main

        monkeypatch.delenv("QWEN_CLIENT_NETWORK", raising=False)
        monkeypatch.delenv("OLLAMA_URL", raising=False)
        assert resolve_client_network() == "bridge"
        assert rewrite_loopback_url_for_bridge("http://127.0.0.1:11434/v1") == (
            "http://host.docker.internal:11434/v1",
            True,
        )
        assert rewrite_loopback_url_for_bridge("https://api.openai.com/v1") == (
            "https://api.openai.com/v1",
            False,
        )

        cmd_bridge = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-br",
            ipc_vol="v-br",
            flags={
                "provider": "openai",
                "base_url": "http://127.0.0.1:8000/v1",
                "security": "seccomp",
            },
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert cmd_bridge[cmd_bridge.index("--network") + 1] == "bridge"
        assert "--add-host=host.docker.internal:host-gateway" in cmd_bridge
        assert cmd_bridge[cmd_bridge.index("--base-url") + 1] == "http://host.docker.internal:8000/v1"

        cmd_host_flag = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-host",
            ipc_vol="v-host",
            flags={
                "provider": "openai",
                "base_url": "http://127.0.0.1:8000/v1",
                "host_network": True,
                "security": "seccomp",
            },
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert cmd_host_flag[cmd_host_flag.index("--network") + 1] == "host"
        assert "--add-host=host.docker.internal:host-gateway" not in cmd_host_flag
        assert cmd_host_flag[cmd_host_flag.index("--base-url") + 1] == "http://127.0.0.1:8000/v1"

        warnings: list[str] = []
        env_bridge = build_child_env(
            provider="openai",
            model="",
            base_url="http://localhost:8000/v1",
            api_key_override=None,
            warnings_out=warnings,
        )
        assert "OLLAMA_URL" not in env_bridge
        assert "LLM_NUM_CTX" not in env_bridge
        assert "LLM_NUM_PREDICT" not in env_bridge
        assert "CAIDO_URL" not in env_bridge
        assert env_bridge["LLM_BASE_URL"] == "http://host.docker.internal:8000/v1"
        assert "OLLAMA_URL" not in os.environ
        assert warnings

        env_host = build_child_env(
            provider="openai",
            model="",
            base_url="http://localhost:8000/v1",
            api_key_override=None,
            client_network="host",
        )
        assert env_host["LLM_BASE_URL"] == "http://localhost:8000/v1"

        with pytest.raises(ValueError, match="Неизвестный провайдер"):
            build_child_env(
                provider="ollama",
                model="",
                base_url="",
                api_key_override=None,
            )

        monkeypatch.setenv("QWEN_CLIENT_NETWORK", "invalid-net")
        with pytest.raises(ValueError):
            resolve_client_network()
        assert cli_main(["--no-open", "--no-start"]) == 2

    def test_build_plan_clean_host_targets_split_images_not_legacy_tag(self, monkeypatch):
        from qwen_ui_server.runners import BuildRunner

        monkeypatch.delenv("QWEN_IMAGE", raising=False)
        monkeypatch.delenv("QWEN_SHELL_IMAGE", raising=False)
        monkeypatch.delenv("QWEN_CLIENT_IMAGE", raising=False)
        monkeypatch.setattr("qwen_ui_server.host_probe.docker_image_created", lambda _img: None)

        assert BuildRunner.build_plan() == (
            ("shell", SHELL_IMAGE_NAME),
            ("client", CLIENT_IMAGE_NAME),
        )
        monkeypatch.setenv("QWEN_SHELL_IMAGE", "custom-shell:2")
        monkeypatch.setenv("QWEN_CLIENT_IMAGE", "custom-client:2")
        assert BuildRunner.build_plan() == (
            ("shell", "custom-shell:2"),
            ("client", "custom-client:2"),
        )
        monkeypatch.setenv("QWEN_IMAGE", "single-custom:9")
        assert BuildRunner.build_plan() == ((None, "single-custom:9"),)

    def test_build_and_start_session_mutual_exclusion_and_abort_volume_cleanup(
        self, isolated_controller, monkeypatch
    ):
        # 1. Start build while _lifecycle_lock is held -> 409
        assert isolated_controller._lifecycle_lock.acquire(blocking=False)
        try:
            st_b, _ = isolated_controller.start_build()
            assert st_b == 409
        finally:
            isolated_controller._lifecycle_lock.release()

        # 2. If building flips True during stop_session teardown, start_session_with_status returns 409
        def flip_building(*, reset_status=True):
            with isolated_controller._lock:
                isolated_controller._health["docker"]["building"] = True

        monkeypatch.setattr(
            isolated_controller, "_stop_session_under_lifecycle_lock", flip_building
        )
        st_s, msg_s = isolated_controller.start_session_with_status({})
        assert st_s == 409 and msg_s and "сборк" in msg_s.lower()
        with isolated_controller._lock:
            isolated_controller._health["docker"]["building"] = False

        # 3. Abort during shell container startup still cleans up ipc_vol
        cleaned: list[tuple[object, object, object, object]] = []

        def fake_cleanup(client_proc, client_name, shell_cid, ipc_vol, **_kw):
            cleaned.append((client_proc, client_name, shell_cid, ipc_vol))

        monkeypatch.setattr("qwen_ui_server.controller.cleanup_session_resources", fake_cleanup)
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {
                "ok": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "selinux": False,
            },
        )
        monkeypatch.setattr("qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False)

        res = SessionResources(55)
        with isolated_controller._lock:
            isolated_controller._session_gen = 55
            isolated_controller._session["flags"]["provider"] = "aimlapi"

        def fake_subproc_run(cmd, **_kw):
            if cmd[:3] == ["docker", "volume", "create"]:
                return types.SimpleNamespace(returncode=0, stdout="ipc-vol-abort-55\n", stderr="")
            if cmd[:2] == ["docker", "run"]:
                # Simulate stop_session popping res.ipc_volume while docker run -d is mid-flight
                with res._lock:
                    res.aborted = True
                    res.ipc_volume = None
                    res.shell_cid = None
                return types.SimpleNamespace(returncode=0, stdout="shell-cid-55\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("qwen_ui_server.controller.subprocess.run", fake_subproc_run)
        isolated_controller._run_session_thread(55, res)
        assert (None, None, "shell-cid-55", "ipc-vol-abort-55") in cleaned

        # 4. cleanup_session_resources joins registered reader_threads before closing pipes
        events: list[str] = []
        gate = threading.Event()

        class _Pipe:
            closed = False

            def close(self):
                events.append("close")
                self.closed = True

        def reader():
            gate.wait(timeout=1.0)
            events.append("reader_done")

        th = threading.Thread(target=reader, daemon=True)
        th.start()
        fake_proc = types.SimpleNamespace(
            stdin=_Pipe(),
            stdout=_Pipe(),
            stderr=_Pipe(),
            poll=lambda: 0,
            wait=lambda timeout=None: 0,
            terminate=lambda: None,
            kill=lambda: None,
        )
        gate.set()
        cleanup_session_resources(fake_proc, None, None, None, reader_threads=(th,))
        assert "reader_done" in events
        assert events.index("reader_done") < events.index("close")

    def test_rpc_reducer_drops_late_assistant_deltas_after_cancel_or_finalize(
        self, isolated_controller
    ):
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "streaming"

        isolated_controller._handle_rpc_event(1, {"event": "assistant_start", "id": "m1"})
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m1", "delta": "part1"}
        )
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "m1",
                "content": "part1",
                "tool_calls": [],
                "finish_reason": "cancelled",
            },
        )
        # Even before status=idle arrives, a late delta for finalized m1 must be ignored
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m1", "delta": "LATE1"}
        )
        isolated_controller._handle_rpc_event(1, {"event": "cancelled"})
        isolated_controller._handle_rpc_event(1, {"event": "status", "state": "idle"})
        # Late deltas after idle must not flip phase back to streaming or create ghost messages
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m1", "delta": "LATE2"}
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m-ghost", "delta": "GHOST"}
        )

        st = isolated_controller.get_state()
        assert st["session"]["phase"] == "idle"
        assert len(st["messages"]) == 1
        assert st["messages"][0]["content"] == "part1"
        assert st["messages"][0]["streaming"] is False


class TestWave2Fixes:
    def test_read_apparmor_profile_names_filters_complain(self, monkeypatch):
        import shutil
        import qwen_ui_server.host_probe as host_probe

        orig_read_text = Path.read_text

        def fake_read_text(path_obj, *args, **kwargs):
            if str(path_obj) == "/sys/kernel/security/apparmor/profiles":
                return (
                    "qwen-caido (enforce)\n"
                    "qwen-relaxed (complain)\n"
                    "qwen-unconfined (unconfined)\n"
                )
            return orig_read_text(path_obj, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", fake_read_text)
        assert host_probe.read_apparmor_profile_names() == {"qwen-caido"}

        def fail_sysfs(path_obj, *args, **kwargs):
            if str(path_obj) == "/sys/kernel/security/apparmor/profiles":
                raise OSError("no sysfs")
            return orig_read_text(path_obj, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", fail_sysfs)
        monkeypatch.setattr(shutil, "which", lambda _name: "/usr/sbin/aa-status")
        monkeypatch.setattr(os, "access", lambda *_a, **_kw: False)

        # Fallback 1: aa-status --json
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, **_kw: types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "profiles": {
                            "p-enf": "enforce",
                            "p-comp": "complain",
                            "p-implicit": "",
                        }
                    }
                ),
                stderr="",
            ),
        )
        assert host_probe.read_apparmor_profile_names() == {"p-enf", "p-implicit"}

        # Fallback 2: aa-status text
        def fake_text_run(cmd, **_kw):
            if "--json" in cmd:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="err")
            return types.SimpleNamespace(
                returncode=0,
                stdout=(
                    "1 profiles are loaded.\n"
                    "1 profiles are in enforce mode.\n"
                    "   p-enf\n"
                    "1 profiles are in complain mode.\n"
                    "   p-comp\n"
                ),
                stderr="",
            )

        monkeypatch.setattr(subprocess, "run", fake_text_run)
        assert host_probe.read_apparmor_profile_names() == {"p-enf"}

    def test_validate_xauth_rejects_remote_display_and_warns_x11_hijack(
        self, tmp_path, monkeypatch
    ):
        import qwen_ui_server.host_probe as host_probe

        xauth = tmp_path / "xauth"
        xauth.write_text("cookie", encoding="utf-8")
        os.chmod(xauth, 0o600)
        monkeypatch.setattr(host_probe, "is_container_readable", lambda *_a, **_kw: (True, False))

        path, sock, warns = validate_xauth_env(
            str(xauth), "remotehost:0", home_dir=str(tmp_path), x11_dir=tmp_path
        )
        assert path == str(xauth)
        assert sock is None
        assert any("локальным X11-дисплеем" in w for w in warns)
        assert any("перехват ввода" in w for w in warns)

    def test_is_container_readable_uid_gid_and_scope_preserves_0600_acl(
        self, tmp_path, monkeypatch
    ):
        import qwen_ui_server.host_probe as host_probe

        p = tmp_path / "f"
        p.write_text("x", encoding="utf-8")

        called_acl = False

        def no_acl(*_a, **_kw):
            nonlocal called_acl
            called_acl = True
            return False

        monkeypatch.setattr(host_probe, "_acl_grants_uid_read", no_acl)
        assert host_probe.is_container_readable(p, mode=0o600, st_uid=10001, st_gid=1000) == (
            True,
            False,
        )
        assert host_probe.is_container_readable(p, mode=0o040, st_uid=0, st_gid=10001) == (
            True,
            False,
        )
        assert not called_acl
        assert host_probe.is_container_readable(p, mode=0o600, st_uid=1000, st_gid=1000) == (
            False,
            False,
        )
        assert called_acl

        monkeypatch.setattr(host_probe, "_grant_uid_acl_read", lambda *_a, **_kw: True)
        monkeypatch.setattr(host_probe, "_acl_grants_uid_read", lambda *_a, **_kw: True)
        scope_file = tmp_path / "SCOPE.md"
        assert host_probe.ensure_scope_file(scope_file) is True
        assert (scope_file.stat().st_mode & 0o777) == 0o600

        with pytest.raises(ValueError):
            host_probe.write_scope_inplace(scope_file, "bad\x00content")
        link_scope = tmp_path / "LINK_SCOPE.md"
        link_scope.symlink_to(scope_file)
        with pytest.raises(OSError):
            host_probe.write_scope_inplace(link_scope, "ok")
        with pytest.raises(OSError):
            host_probe.ensure_scope_file(link_scope)

    def test_docker_ops_wave2_hardening(self, tmp_path, monkeypatch, isolated_controller):
        import qwen_ui_server.docker_ops as docker_ops

        calls = []

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:3] == ["docker", "volume", "inspect"]:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        ok, err = docker_ops.ensure_profiles_volume(
            CLIENT_IMAGE_NAME, volume_name="qwen-profiles-wave2"
        )
        assert ok and not err
        chown_cmd = [c for c in calls if "chown" in c][0]
        assert "--read-only" in chown_cmd
        net_idx = chown_cmd.index("--network")
        assert chown_cmd[net_idx + 1] == "none"

        xauth = tmp_path / "xauth"
        xauth.write_text("cookie", encoding="utf-8")
        monkeypatch.setattr(
            docker_ops,
            "validate_xauth_env",
            lambda *_a, **_kw: (str(xauth), "/tmp/.X11-unix/X0", []),
        )
        monkeypatch.setenv("QWEN_XAUTH", str(xauth))
        monkeypatch.setenv("DISPLAY", ":0")
        cmd = docker_ops.build_client_container_cmd(
            base_dir=tmp_path,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c1",
            ipc_vol="qwen-ipc-1",
            flags={"network": False, "security": "docker"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=True,
            client_image=CLIENT_IMAGE_NAME,
        )
        assert "/tmp/.X11-unix/X0:/tmp/.X11-unix/X0:ro" in cmd
        assert "/tmp/.X11-unix/X0:/tmp/.X11-unix/X0:ro,z" not in cmd

        # Session IPC volume creation uses randomized qwen-ipc- prefix
        seen_vols = []
        res = SessionResources(55)

        def fake_session_run(cmd, **_kw):
            if cmd[:3] == ["docker", "volume", "create"]:
                seen_vols.append(cmd[3])
                with res._lock:
                    res.aborted = True
                return types.SimpleNamespace(returncode=0, stdout=cmd[3], stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(
            "qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False
        )
        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {
                "ok": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "selinux": False,
            },
        )
        monkeypatch.setattr(subprocess, "run", fake_session_run)
        with isolated_controller._lock:
            isolated_controller._session_gen = 55
        isolated_controller._run_session_thread(55, res)
        assert len(seen_vols) == 1 and seen_vols[0].startswith("qwen-ipc-")

    def test_docker_probe_recursive_qwen_client_watch_and_dedup(self, tmp_path, monkeypatch):
        import qwen_ui_server.docker_probe as docker_probe

        pkg = tmp_path / "qwen_client" / "nested"
        pkg.mkdir(parents=True)
        (pkg / "deep.py").write_text("x = 1\n", encoding="utf-8")
        cache_dir = tmp_path / "qwen_client" / "__pycache__"
        cache_dir.mkdir(parents=True)
        (cache_dir / "deep.cpython-314.pyc").write_bytes(b"\x00")
        (tmp_path / "qwen_client" / "ignore.pyo").write_bytes(b"\x00")

        labels = {label for label, _ in docker_probe._iter_watch_paths(tmp_path)}
        assert "qwen_client/nested/deep.py" in labels
        assert not any("__pycache__" in lbl or lbl.endswith(".pyo") for lbl in labels)

        cap_calls = {"caps": 0, "aa": 0, "resolve": 0}
        monkeypatch.setattr(
            docker_probe,
            "detect_host_capabilities",
            lambda *_a, **_kw: cap_calls.__setitem__("caps", cap_calls["caps"] + 1)
            or {
                "apparmor_enabled": True,
                "apparmor_restrict_userns": False,
                "unprivileged_userns_disabled": False,
                "selinux_enforcing": False,
                "rootless": False,
            },
        )
        monkeypatch.setattr(
            docker_probe,
            "detect_apparmor_loaded",
            lambda: cap_calls.__setitem__("aa", cap_calls["aa"] + 1) or False,
        )
        monkeypatch.setattr(
            docker_probe,
            "resolve_apparmor_status",
            lambda *_a, **_kw: cap_calls.__setitem__("resolve", cap_calls["resolve"] + 1)
            or (False, False),
        )
        monkeypatch.setattr(
            docker_probe,
            "docker_image_created",
            lambda _img: "2026-01-01T00:00:00Z",
        )
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_a, **_kw: types.SimpleNamespace(returncode=0, stdout="[]", stderr=""),
        )
        docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=None)
        assert cap_calls == {"caps": 1, "aa": 0, "resolve": 1}

        cap_calls.update({"caps": 0, "aa": 0, "resolve": 0})
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_a, **_kw: types.SimpleNamespace(returncode=1, stdout="", stderr="err"),
        )
        docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=None)
        assert cap_calls == {"caps": 1, "aa": 1, "resolve": 0}

    def test_sse_resync_atomic_drain_and_event_bus_shutdown_full_queue(
        self, isolated_controller, running_server, monkeypatch
    ):
        bus = EventBus()
        q = bus.register()
        for idx in range(q.maxsize):
            q.put_nowait(("log", str(idx)))
        assert q.full()
        bus.shutdown()
        assert q.get_nowait() is None
        assert q.empty()

        sub_q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            sub_q.put_nowait(("log", '{"stale": true}'))
            sub_q.put_nowait(None)
            snap, saw_eof = isolated_controller.snapshot_and_drain(sub_q)
            assert saw_eof is True
            assert "state_seq" in snap
            assert sub_q.empty()
        finally:
            isolated_controller.remove_subscriber(sub_q)

        # HTTP /api/events handles resync -> atomic snapshot_and_drain -> EOF exit cleanly
        _, ctrl, base = running_server
        small_q: queue.Queue = queue.Queue(maxsize=4)
        small_q.put_nowait(("resync", json.dumps({"state_seq": 99})))
        small_q.put_nowait(("stale", "{}"))
        small_q.put_nowait(None)
        monkeypatch.setattr(
            ctrl,
            "subscribe_with_snapshot",
            lambda **_kw: (small_q, ctrl.get_state()),
        )
        with httpx.Client(trust_env=False) as client:
            with client.stream(
                "GET",
                f"{base}/api/events",
                headers={"X-Qwen-Token": ctrl.token},
                timeout=3.0,
            ) as resp:
                assert resp.status_code == 200
                body = resp.read().decode("utf-8")
        assert "event: snapshot" in body
        assert "event: resync" in body
        assert "event: state" in body
        assert "event: stale" not in body

    def test_scope_api_null_byte_400_and_set_scope_concurrency(
        self, running_server, capsys
    ):
        _, ctrl, base = running_server
        ctrl.set_scope("## Scope\n- https://a.example\n")
        with httpx.Client(trust_env=False) as client:
            r = client.post(
                f"{base}/api/scope",
                json={"content": "bad\x00byte"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r.status_code == 400
            assert "нулев" in r.json()["error"].lower()
        assert "ValueError" not in capsys.readouterr().err
        assert "https://a.example" in ctrl.get_scope()["content"]

        # Concurrent set_scope + get_scope preserves lock ordering without stale content
        errors = []

        def writer(idx: int):
            try:
                ctrl.set_scope(f"## Scope\n- https://target-{idx}.example\n")
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(exc)

        def reader():
            try:
                ctrl.get_scope()
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(exc)

        threads = [
            threading.Thread(target=writer if i % 2 == 0 else reader, args=((i,) if i % 2 == 0 else ()), daemon=True)
            for i in range(10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=3.0)
        assert not errors
        assert ctrl._scope["content"] == ctrl.scope_path.read_text(encoding="utf-8")

    def test_rpc_reducer_wave2_handoff_cancel_and_error(
        self, isolated_controller, monkeypatch
    ):
        # 1. _complete_ready_handoff fails session on set_bypass error
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "starting"
            isolated_controller._session["flags"]["bypass_permissions"] = False
        monkeypatch.setattr(
            isolated_controller,
            "_send_rpc_cmd",
            lambda *_a, **_kw: (False, "bypass failed"),
        )
        isolated_controller._rpc_reducer._complete_ready_handoff(
            1, {"bypass_permissions": False}, None, "aimlapi", None, True, False
        )
        st = isolated_controller.get_state()
        assert st["session"]["status"] == "error"
        assert st["session"]["last_error"] == "bypass failed"

        # 2. _complete_ready_handoff exhausts loop after 16 diverging overrides -> status=error
        with isolated_controller._lock:
            isolated_controller._session_gen = 2
            isolated_controller._session["status"] = "starting"
            isolated_controller._pending_bypass_override = None

        def flip_override(cmd, **_kw):
            with isolated_controller._lock:
                isolated_controller._pending_bypass_override = not bool(cmd.get("enabled"))
            return True, None

        monkeypatch.setattr(isolated_controller, "_send_rpc_cmd", flip_override)
        isolated_controller._rpc_reducer._complete_ready_handoff(
            2, {"bypass_permissions": False}, None, "aimlapi", None, True, False
        )
        st2 = isolated_controller.get_state()
        assert st2["session"]["status"] == "error"
        assert "лимит синхронизации" in (st2["session"]["last_error"] or "").lower()

        # 3. Pre-assistant_start cancelled pops dangling user message and emits state
        isolated_controller.set_api_key("sk-wave2-prompt", provider="aimlapi")
        with isolated_controller._lock:
            isolated_controller._session_gen = 3
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "idle"
            isolated_controller._messages.clear()
        monkeypatch.setattr(
            isolated_controller, "_send_rpc_cmd", lambda *_a, **_kw: (True, None)
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            code, _ = isolated_controller.send_prompt("unstarted prompt")
            assert code == 200
            while not q.empty():
                q.get_nowait()
            isolated_controller._handle_rpc_event(
                3, {"event": "cancelled", "before_turn": True}
            )
            ev_names = []
            while not q.empty():
                ev_names.append(q.get_nowait()[0])
            assert "state" in ev_names
            assert isolated_controller.get_state()["messages"] == []

            # 4. _on_error without id while streaming emits "state" and finalizes streaming msg
            isolated_controller._handle_rpc_event(3, {"event": "status", "state": "thinking"})
            isolated_controller._handle_rpc_event(
                3, {"event": "assistant_start", "id": "m-err"}
            )
            while not q.empty():
                q.get_nowait()
            isolated_controller._handle_rpc_event(
                3, {"event": "error", "message": "boom without id"}
            )
            err_names = []
            while not q.empty():
                err_names.append(q.get_nowait()[0])
            assert "state" in err_names
            msgs = isolated_controller.get_state()["messages"]
            assert msgs[0]["id"] == "m-err" and msgs[0]["streaming"] is False
            assert msgs[1]["role"] == "error"
        finally:
            isolated_controller.remove_subscriber(q)

    def test_refresh_health_per_provider_keys_and_parallel_probes(
        self, isolated_controller, monkeypatch
    ):
        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        st_k, _ = isolated_controller.set_api_key("sk-aiml-wave2-9999", provider="aimlapi")
        assert st_k == 200

        docker_started = threading.Event()
        llm_checked = threading.Event()
        release_docker = threading.Event()

        def blocking_docker():
            docker_started.set()
            assert release_docker.wait(timeout=2.0)
            return {
                "ok": True,
                "image": CLIENT_IMAGE_NAME,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "image_exists": True,
                "image_stale": False,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "apparmor_restrict_userns": False,
                "unprivileged_userns_disabled": False,
                "selinux": False,
                "rootless": False,
                "building": False,
                "detail": "ok",
            }

        def concurrent_llm(**_kw):
            assert docker_started.wait(timeout=2.0)
            llm_checked.set()
            release_docker.set()
            return {
                "ok": True,
                "provider": "aimlapi",
                "url": "https://api.aimlapi.com/v1",
                "model": "aimlapi/qwen4-35b-a3b-uncensored",
                "api_key_set": True,
                "key_source": "session",
                "detail": "ok",
            }

        monkeypatch.setattr(isolated_controller, "_probe_docker", blocking_docker)
        monkeypatch.setattr(isolated_controller, "_probe_llm", concurrent_llm)

        health = isolated_controller.refresh_health()
        assert llm_checked.is_set()
        assert set(health.keys()) == {"llm", "docker"}
        assert health["llm"]["api_key_set"] is True
        assert health["llm"]["key_source"] == "session"
        assert health["llm"]["api_keys_set"] == {"aimlapi": True, "openai": False}

    def test_http_get_json_closes_http_error_before_raising(self):
        import urllib.error
        import qwen_ui_server.llm_probe as llm_probe

        closed = {"done": False}
        err = urllib.error.HTTPError(
            "http://127.0.0.1:8000/v1/models", 500, "err", None, io.BytesIO(b"fail")
        )
        orig_close = err.close

        def tracked_close():
            closed["done"] = True
            orig_close()

        err.close = tracked_close  # type: ignore[method-assign]

        class FailOpener:
            def open(self, _req, timeout=5.0):
                raise err

        with pytest.raises(urllib.error.HTTPError):
            llm_probe.http_get_json(FailOpener(), "http://127.0.0.1:8000/v1/models")  # type: ignore[arg-type]
        assert closed["done"] is True


class TestWave3Fixes:
    def test_shared_http_client_and_qwen_common_dedup(self, isolated_controller):
        import qwen_common
        import qwen_ui_server.assessment_runner as assessment_runner
        import qwen_ui_server.constants as constants
        import qwen_ui_server.http_client as http_client
        import qwen_ui_server.llm_probe as llm_probe
        from qwen_ui_server.health_coordinator import HealthCoordinator
        from qwen_ui_server.session_supervisor import SessionSupervisor

        assert constants.is_loopback_host is qwen_common.is_loopback_host
        assert http_client.should_send_api_key is qwen_common.should_send_api_key
        assert llm_probe.build_safe_opener is http_client.build_safe_opener
        assert assessment_runner._NoRedirect is http_client.NoRedirectHandler
        assert isinstance(isolated_controller._health_coordinator, HealthCoordinator)
        assert isinstance(isolated_controller._session_supervisor, SessionSupervisor)

    def test_centralized_require_apparmor(self, tmp_path, monkeypatch):
        import qwen_ui_server.docker_ops as docker_ops

        monkeypatch.setenv("QWEN_REQUIRE_APPARMOR", "YES")
        assert docker_ops.env_require_apparmor() is True
        ctrl = AppController(base_dir=tmp_path, token="tok-w3")
        try:
            assert ctrl.get_state()["session"]["flags"]["require_apparmor"] is True
        finally:
            ctrl.shutdown()

    def test_http_origin_netloc_userinfo_duplicates_and_sec_fetch_site(self, running_server):
        _, ctrl, base = running_server
        port = ctrl.port
        with httpx.Client(trust_env=False) as client:
            r_boot = client.get(f"{base}/?token={ctrl.token}")
            assert r_boot.status_code == 200

            # Mixed-case localhost Origin works cleanly
            r_upper = client.post(
                f"{base}/api/scope",
                json={"content": "ok-upper"},
                headers={
                    "X-Qwen-CSRF": ctrl.csrf_token,
                    "Origin": f"http://LOCALHOST:{port}",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            assert r_upper.status_code == 200

            # Userinfo in Origin rejected with 403
            r_userinfo = client.post(
                f"{base}/api/scope",
                json={"content": "bad"},
                headers={
                    "X-Qwen-CSRF": ctrl.csrf_token,
                    "Origin": f"http://evil@127.0.0.1:{port}",
                },
            )
            assert r_userinfo.status_code == 403

            # Cross-site Sec-Fetch-Site on cookie-authenticated POST rejected with 403
            r_xsite = client.post(
                f"{base}/api/scope",
                json={"content": "bad"},
                headers={
                    "X-Qwen-CSRF": ctrl.csrf_token,
                    "Origin": base,
                    "Sec-Fetch-Site": "cross-site",
                },
            )
            assert r_xsite.status_code == 403

        # Duplicate Origin / X-Qwen-Token / Sec-Fetch-Site headers via raw socket -> 403
        for dup_hdr in (
            f"Origin: {base}\r\nOrigin: {base}",
            f"Referer: {base}/\r\nReferer: {base}/",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: same-origin",
            f"X-Qwen-Token: {ctrl.token}\r\nX-Qwen-Token: {ctrl.token}",
            f"X-Qwen-CSRF: {ctrl.csrf_token}\r\nX-Qwen-CSRF: {ctrl.csrf_token}",
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.sendall(
                    (
                        f"POST /api/scope HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"X-Qwen-Token: {ctrl.token}\r\n"
                        f"{dup_hdr}\r\n"
                        f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ).encode("ascii")
                )
                line = sock.recv(1024).decode("utf-8", errors="replace").splitlines()[0]
            assert "403" in line

        # Duplicate Sec-Fetch-Site on API GET -> 403
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
            sock.sendall(
                (
                    f"GET /api/state HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"X-Qwen-Token: {ctrl.token}\r\n"
                    "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            line = sock.recv(1024).decode("utf-8", errors="replace").splitlines()[0]
        assert "403" in line

    def test_http_timeout_408_head_models_405_and_sse_retry_id(
        self, running_server, monkeypatch
    ):
        from email.message import Message
        from qwen_ui_server.http_server import QwenUIHandler

        srv, ctrl, base = running_server
        # 1. _read_json_body TimeoutError -> 408
        handler = object.__new__(QwenUIHandler)
        handler.headers = Message()
        handler.headers["Content-Length"] = "10"

        class TimeoutRfile:
            def read(self, _n):
                raise TimeoutError("slowloris")

        handler.rfile = TimeoutRfile()
        obj, err, st = handler._read_json_body()
        assert obj is None and st == 408 and err

        # 2. HEAD /api/llm/models -> 405 without outbound probe
        monkeypatch.setattr(
            ctrl,
            "fetch_llm_models",
            lambda **_kw: (_ for _ in ()).throw(AssertionError("should not probe")),
        )
        with httpx.Client(trust_env=False) as client:
            r_head = client.head(
                f"{base}/api/llm/models", headers={"X-Qwen-Token": ctrl.token}
            )
            assert r_head.status_code == 405
            assert r_head.content == b""

            # 3. SSE emits retry: 2000 and id: frames, and 503 includes Retry-After
            q_eof: queue.Queue = queue.Queue(maxsize=4)
            q_eof.put_nowait(None)
            orig_sub = ctrl.subscribe_with_snapshot
            monkeypatch.setattr(
                ctrl,
                "subscribe_with_snapshot",
                lambda **_kw: (q_eof, ctrl.get_state()),
            )
            r_sse = client.get(
                f"{base}/api/events", headers={"X-Qwen-Token": ctrl.token}
            )
            assert r_sse.status_code == 200
            assert "retry: 2000\n" in r_sse.text
            assert "id: 1\nevent: snapshot\n" in r_sse.text

            monkeypatch.setattr(ctrl, "subscribe_with_snapshot", orig_sub)
            monkeypatch.setattr(srv, "max_sse_subscribers", 0)
            r_503 = client.get(
                f"{base}/api/events", headers={"X-Qwen-Token": ctrl.token}
            )
            assert r_503.status_code == 503
            assert r_503.headers.get("Retry-After") == "5"

    def test_cli_empty_base_url_and_default_port_bind_error(self, monkeypatch, capsys):
        import qwen_ui_server.cli as cli
        from qwen_ui_server.constants import DEFAULT_PORT

        monkeypatch.setenv("QWEN_UI_STATE_FILE", "")
        assert cli.main(["--base-url", "   "]) == 2
        assert "Base URL" in capsys.readouterr().err

        monkeypatch.setattr(
            cli,
            "create_http_server",
            lambda _ctrl, _port: (_ for _ in ()).throw(OSError("in use")),
        )
        rc = cli.main([])
        assert rc == 1
        err = capsys.readouterr().err
        assert f"127.0.0.1:{DEFAULT_PORT}" in err
        assert "None" not in err

    def test_read_apparmor_profile_names_accepts_kill_mode(self, monkeypatch):
        import shutil
        import qwen_ui_server.host_probe as host_probe

        orig_read_text = Path.read_text
        monkeypatch.setattr(
            Path,
            "read_text",
            lambda p, *a, **kw: (
                "qwen-enf (enforce)\nqwen-kill (kill)\nqwen-comp (complain)\n"
                if str(p) == "/sys/kernel/security/apparmor/profiles"
                else orig_read_text(p, *a, **kw)
            ),
        )
        assert host_probe.read_apparmor_profile_names() == {"qwen-enf", "qwen-kill"}

        def fail_sysfs(p, *a, **kw):
            if str(p) == "/sys/kernel/security/apparmor/profiles":
                raise OSError("no sysfs")
            return orig_read_text(p, *a, **kw)

        monkeypatch.setattr(Path, "read_text", fail_sysfs)
        monkeypatch.setattr(shutil, "which", lambda _n: "/usr/sbin/aa-status")
        monkeypatch.setattr(os, "access", lambda *_a, **_kw: False)
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, **_kw: types.SimpleNamespace(
                returncode=0,
                stdout=(
                    json.dumps({"profiles": {"p-k": "kill", "p-c": "complain"}})
                    if "--json" in cmd
                    else "1 profiles are in kill mode.\n   p-k\n"
                ),
                stderr="",
            ),
        )
        assert host_probe.read_apparmor_profile_names() == {"p-k"}


class TestAssessmentRpcCancelAndSseSync:
    """Tests for pipe-based assessment RPC, token rotation, cancel API, and sanitized SSE sync."""

    def test_docker_cmd_and_child_env_use_rpc_flag_and_never_pass_assessment_token(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "host-leak-token")
        monkeypatch.setenv("QWEN_ASSESSMENT_PORT", "9999")
        monkeypatch.setenv("QWEN_ASSESSMENT_RPC", "1")

        cmd_enabled = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-rpc",
            ipc_vol="v-rpc",
            flags={"provider": "aimlapi", "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            enable_assessment_tool=True,
        )
        assert "QWEN_ASSESSMENT_RPC=1" in cmd_enabled
        assert cmd_enabled[cmd_enabled.index("QWEN_ASSESSMENT_RPC=1") - 1] == "-e"
        assert "QWEN_ASSESSMENT_TOKEN" not in cmd_enabled
        assert "QWEN_ASSESSMENT_PORT" not in cmd_enabled

        cmd_disabled = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-norpc",
            ipc_vol="v-norpc",
            flags={"provider": "aimlapi", "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            enable_assessment_tool=False,
        )
        assert "QWEN_ASSESSMENT_RPC=1" not in cmd_disabled
        assert "QWEN_ASSESSMENT_TOKEN" not in cmd_disabled
        assert "QWEN_ASSESSMENT_PORT" not in cmd_disabled

        child_env = build_child_env(
            provider="aimlapi",
            model="",
            base_url="",
            api_key_override=None,
        )
        assert "QWEN_ASSESSMENT_TOKEN" not in child_env
        assert "QWEN_ASSESSMENT_PORT" not in child_env
        assert "QWEN_ASSESSMENT_RPC" not in child_env

    def test_session_supervisor_omits_token_from_popen_and_rotates_on_crash_and_exit(
        self, isolated_controller, monkeypatch
    ):
        captured: list[tuple[list[str], dict[str, str]]] = []
        stdout_lines: list[str] = ['{"event":"ready","tools":["bash"]}\n']
        rc_holder = {"rc": 0}

        monkeypatch.setattr(
            isolated_controller,
            "_probe_docker",
            lambda: {
                "ok": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "selinux": False,
            },
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.cleanup_session_resources",
            lambda *_a, **_kw: None,
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.run",
            lambda cmd, **_kw: types.SimpleNamespace(
                returncode=0,
                stdout="ipc-vol\n" if cmd[:3] == ["docker", "volume", "create"] else "shell-cid\n",
                stderr="",
            ),
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.Popen",
            lambda cmd, **kw: _FakeProc(
                cmd,
                stdout_lines=stdout_lines,
                rc=rc_holder,
                on_spawn=lambda c, k: captured.append((list(c), dict(k.get("env") or {}))),
                **kw,
            ),
        )

        # 1. Natural exit (rc=0) rotates _assessment_tool_token and never leaks it in Popen args/env
        tok_before = isolated_controller._assessment_tool_token
        assert isolated_controller.authorize_assessment_tool(tok_before)
        res = SessionResources(10)
        with isolated_controller._lock:
            isolated_controller._session_gen = 10
            isolated_controller._session["status"] = "starting"
            isolated_controller._session["flags"]["provider"] = "aimlapi"
        isolated_controller._run_session_thread(10, res)

        assert len(captured) == 1
        popen_cmd, popen_env = captured[0]
        assert "QWEN_ASSESSMENT_RPC=1" in popen_cmd
        assert "QWEN_ASSESSMENT_TOKEN" not in popen_cmd
        assert "QWEN_ASSESSMENT_PORT" not in popen_cmd
        assert "QWEN_ASSESSMENT_TOKEN" not in popen_env
        assert "QWEN_ASSESSMENT_PORT" not in popen_env
        assert isolated_controller.get_state()["session"]["status"] == "stopped"
        assert not isolated_controller.authorize_assessment_tool(tok_before)

        # 2. Crash exit (rc=1 -> _fail_session) rotates _assessment_tool_token
        tok_after_exit = isolated_controller._assessment_tool_token
        rc_holder["rc"] = 1
        res_crash = SessionResources(11)
        with isolated_controller._lock:
            isolated_controller._session_gen = 11
            isolated_controller._session["status"] = "starting"
        isolated_controller._run_session_thread(11, res_crash)
        assert isolated_controller.get_state()["session"]["status"] == "error"
        assert not isolated_controller.authorize_assessment_tool(tok_after_exit)

        # 3. Stale _fail_session does NOT rotate active token; matching gen DOES rotate
        tok_active = isolated_controller._assessment_tool_token
        isolated_controller._fail_session(9, "stale failure")
        assert isolated_controller.authorize_assessment_tool(tok_active)
        isolated_controller._fail_session(11, "current failure")
        assert not isolated_controller.authorize_assessment_tool(tok_active)

    def test_rpc_assessment_request_dispatches_async_and_validates_inputs(
        self, isolated_controller, monkeypatch
    ):
        written: list[dict] = []
        write_event = threading.Event()
        entered_assessment = threading.Event()
        release_assessment = threading.Event()

        class _RecordingPipe:
            closed = False

            def write(self, data):
                written.append(json.loads(data))
                write_event.set()
                return len(data)

            def flush(self):
                pass

        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"
            isolated_controller._client_proc = types.SimpleNamespace(stdin=_RecordingPipe())

        calls: list[tuple[dict, str]] = []

        def fake_run(body, *, source="ui"):
            calls.append((body, source))
            entered_assessment.set()
            release_assessment.wait(timeout=2.0)
            return 200, {"results": [{"scenario": "headers", "status": "clear", "detail": "ok"}], "findings": [], "requests": 1}

        monkeypatch.setattr(isolated_controller, "run_http_assessment", fake_run)

        # Invalid request_id / args are ignored without spawning or writing
        isolated_controller._handle_rpc_event(1, {"event": "assessment_request", "request_id": "", "args": {"url": "http://127.0.0.1"}})
        isolated_controller._handle_rpc_event(1, {"event": "assessment_request", "request_id": "req-bad", "args": "not-a-dict"})
        isolated_controller._handle_rpc_event(999, {"event": "assessment_request", "request_id": "req-stale", "args": {"url": "http://127.0.0.1"}})
        assert calls == []
        assert written == []

        # Valid request returns immediately without blocking caller thread
        t0 = time.monotonic()
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assessment_request",
                "request_id": "req-1",
                "args": {"mode": "http", "url": "http://127.0.0.1:8080/", "scenarios": ["headers"]},
            },
        )
        assert time.monotonic() - t0 < 0.2
        assert entered_assessment.wait(timeout=2.0)
        assert not write_event.is_set()
        release_assessment.set()
        assert write_event.wait(timeout=2.0)

        assert calls == [
            ({"mode": "http", "url": "http://127.0.0.1:8080/", "scenarios": ["headers"]}, "chat")
        ]
        assert written == [
            {
                "cmd": "assessment_result",
                "request_id": "req-1",
                "status": 200,
                "payload": {
                    "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                    "findings": [],
                    "requests": 1,
                },
            }
        ]

        # Generation mismatch during execution suppresses stale stdin write
        written.clear()
        write_event.clear()
        entered_assessment.clear()
        release_assessment.clear()
        send_attempted = threading.Event()
        orig_send_rpc = isolated_controller._send_rpc_cmd

        def tracked_send_rpc(*a, **kw):
            try:
                return orig_send_rpc(*a, **kw)
            finally:
                send_attempted.set()

        monkeypatch.setattr(isolated_controller, "_send_rpc_cmd", tracked_send_rpc)
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assessment_request",
                "request_id": "req-2",
                "args": {"mode": "http", "url": "http://127.0.0.1:8080/", "scenarios": ["headers"]},
            },
        )
        assert entered_assessment.wait(timeout=2.0)
        with isolated_controller._lock:
            isolated_controller._session_gen = 2
        release_assessment.set()
        assert send_attempted.wait(timeout=2.0)
        assert written == []

    def test_assessment_cancel_endpoint_and_cancel_turn_abort_active_assessment(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text("## Разрешённые цели\n- http://127.0.0.1:9999\n", encoding="utf-8")

        # Idle cancel returns cancelling=False
        with httpx.Client(trust_env=False) as client:
            r_idle = client.post(
                f"{base}/api/assessment/cancel",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_idle.status_code == 200
            assert r_idle.json() == {"ok": True, "cancelling": False}

        started = threading.Event()
        cancelled_observed = threading.Event()

        def fake_runner(body, scope_text, *, cancel_event=None):
            started.set()
            assert cancel_event is not None
            if cancel_event.wait(timeout=2.0):
                cancelled_observed.set()
            return {"results": [{"scenario": "headers", "status": "error", "detail": "cancelled"}], "findings": [], "requests": 0}

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", fake_runner)

        out: list[tuple[int, dict]] = []
        worker = threading.Thread(
            target=lambda: out.append(
                ctrl.run_http_assessment({"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]})
            ),
            daemon=True,
        )
        worker.start()
        assert started.wait(timeout=2.0)

        with httpx.Client(trust_env=False) as client:
            r_cancel = client.post(
                f"{base}/api/assessment/cancel",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_cancel.status_code == 200
            assert r_cancel.json() == {"ok": True, "cancelling": True}

        worker.join(timeout=2.0)
        assert cancelled_observed.is_set()
        assert not ctrl._assessment_lock.locked()
        assert out and out[0][0] == 200

        # cancel_turn() while running_tool also cancels active assessment; 409 idle does not
        ctrl._assessment_cancel_event.clear()
        with ctrl._lock:
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
        st_idle, _ = ctrl.cancel_turn()
        assert st_idle == 409
        assert not ctrl._assessment_cancel_event.is_set()

        class _Pipe:
            closed = False

            def write(self, data):
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._session["phase"] = "running_tool"
            ctrl._client_proc = types.SimpleNamespace(stdin=_Pipe())

        started.clear()
        cancelled_observed.clear()
        out.clear()
        worker2 = threading.Thread(
            target=lambda: out.append(
                ctrl.run_http_assessment(
                    {"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]},
                    source="chat",
                )
            ),
            daemon=True,
        )
        worker2.start()
        assert started.wait(timeout=2.0)
        st_turn, _ = ctrl.cancel_turn()
        assert st_turn == 200
        assert ctrl._assessment_cancel_event.is_set()
        worker2.join(timeout=2.0)
        assert cancelled_observed.is_set()
        assert not ctrl._assessment_lock.locked()

    def test_run_http_assessment_emits_sanitized_sse_and_logs(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com\n", encoding="utf-8"
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            def fake_api_runner(body, scope_text, *, cancel_event=None):
                return {
                    "results": [
                        {
                            "scenario": "jwt_none",
                            "status": "finding",
                            "detail": "Bearer hdr-secret-111 matched",
                        }
                    ],
                    "findings": [
                        {
                            "rule": "api.jwt-none",
                            "severity": "medium",
                            "title": "JWT alg=none",
                            "evidence": "Cookie sid=cookie-secret-222 leaked",
                            "recommendation": "Verify signature",
                        }
                    ],
                    "requests": 3,
                }

            monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", fake_api_runner)

            payload_in = {
                "mode": "api",
                "url": "https://alice:url-pass-333@app.example.com/v1/profile?token=qry-secret-444&view=full",
                "checks": ["jwt_none"],
                "authorization": "Bearer hdr-secret-111",
                "cookie": "sid=cookie-secret-222",
                "owner": {"authorization": "Bearer owner-secret-555", "cookie": "o=owner-ck-666"},
                "other": {"authorization": "Bearer other-secret-777", "cookie": "x=other-ck-888"},
                "body": "raw-body-secret-999",
                "json_body": '{"secret":"json-body-secret-000"}',
                "raw_request": "POST /v1/profile HTTP/1.1\r\nAuthorization: Bearer raw-req-secret\r\n\r\n{}",
            }
            st, _ = isolated_controller.run_http_assessment(payload_in, source="chat")
            assert st == 200

            drained: list[tuple[str, dict]] = []
            while True:
                try:
                    ev_name, data_json = q.get_nowait()
                except queue.Empty:
                    break
                drained.append((ev_name, json.loads(data_json)))

            started = [d for n, d in drained if n == "assessment_started"]
            finished = [d for n, d in drained if n == "assessment_finished"]
            logs = [d for n, d in drained if n == "log" and d.get("source") == "assessment"]
            assert len(started) == 1
            assert len(finished) == 1
            assert len(logs) == 2

            ev_start = started[0]
            ev_fin = finished[0]
            assert ev_start["run_id"] == ev_fin["run_id"]
            assert ev_start["source"] == "chat" and ev_fin["source"] == "chat"
            assert ev_start["mode"] == "api" and ev_fin["mode"] == "api"
            assert ev_start["checks"] == ["jwt_none"] and ev_fin["checks"] == ["jwt_none"]
            assert ev_start["status"] == "running"
            assert ev_fin["status"] == "completed"
            assert ev_fin["error"] is None
            assert ev_fin["requests"] == 3
            assert len(ev_start["timestamp"]) == 24 and ev_start["timestamp"].endswith("Z")
            assert len(ev_fin["timestamp"]) == 24 and ev_fin["timestamp"].endswith("Z")
            assert "https://***@app.example.com/v1/profile?token=***&view=full" == ev_start["url"]
            assert ev_fin["url"] == ev_start["url"]

            forbidden_keys = {
                "authorization",
                "cookie",
                "owner",
                "other",
                "body",
                "json_body",
                "raw_request",
                "comparison",
            }
            assert not (forbidden_keys & set(ev_start.keys()))
            assert not (forbidden_keys & set(ev_fin.keys()))

            serialized = json.dumps({"started": ev_start, "finished": ev_fin, "logs": logs})
            for secret_val in (
                "hdr-secret-111",
                "cookie-secret-222",
                "url-pass-333",
                "qry-secret-444",
                "owner-secret-555",
                "owner-ck-666",
                "other-secret-777",
                "other-ck-888",
                "raw-body-secret-999",
                "json-body-secret-000",
                "raw-req-secret",
            ):
                assert secret_val not in serialized

            # Input error emits assessment_started + assessment_finished(status="error")
            from qwen_ui_server.assessment_runner import AssessmentInputError

            monkeypatch.setattr(
                "qwen_ui_server.controller.run_assessment",
                lambda *_a, **_kw: (_ for _ in ()).throw(
                    AssessmentInputError("bad input Bearer hdr-secret-111")
                ),
            )
            st_err, _ = isolated_controller.run_http_assessment(
                {
                    "mode": "http",
                    "url": "https://app.example.com/",
                    "scenarios": ["headers"],
                    "authorization": "Bearer hdr-secret-111",
                },
                source="ui",
            )
            assert st_err == 400
            err_events: list[tuple[str, dict]] = []
            while True:
                try:
                    ev_name, data_json = q.get_nowait()
                except queue.Empty:
                    break
                if ev_name in ("assessment_started", "assessment_finished"):
                    err_events.append((ev_name, json.loads(data_json)))
            assert [n for n, _ in err_events] == ["assessment_started", "assessment_finished"]
            assert err_events[1][1]["status"] == "error"
            assert err_events[1][1]["source"] == "ui"
            assert err_events[1][1]["results"] == []
            assert err_events[1][1]["findings"] == []
            assert "hdr-secret-111" not in (err_events[1][1]["error"] or "")
        finally:
            isolated_controller.remove_subscriber(q)

    def test_sse_http_stream_delivers_assessment_events_and_cancelled_status(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- http://127.0.0.1:9999\n", encoding="utf-8"
        )
        ctrl._assessment_cancel_event.clear()

        def fake_runner(body, scope_text, *, cancel_event=None):
            assert cancel_event is not None
            cancel_event.set()
            return {
                "results": [{"scenario": "headers", "status": "error", "detail": "Проверка отменена"}],
                "findings": [],
                "requests": 1,
            }

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", fake_runner)

        frames: list[tuple[str, dict]] = []
        stream_ready = threading.Event()

        def _read_sse():
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                with client.stream("GET", f"{base}/api/events?token={ctrl.token}") as resp:
                    assert resp.status_code == 200
                    cur_event = ""
                    for line in resp.iter_lines():
                        if line.startswith("event: "):
                            cur_event = line[7:]
                        elif line.startswith("data: "):
                            if cur_event == "snapshot":
                                stream_ready.set()
                            elif cur_event in ("assessment_started", "assessment_finished"):
                                frames.append((cur_event, json.loads(line[6:])))
                                if cur_event == "assessment_finished":
                                    break

        reader = threading.Thread(target=_read_sse, daemon=True)
        reader.start()
        assert stream_ready.wait(timeout=2.0)

        st, _ = ctrl.run_http_assessment(
            {"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]},
            source="chat",
        )
        assert st == 200
        reader.join(timeout=3.0)
        assert [name for name, _ in frames] == ["assessment_started", "assessment_finished"]
        assert frames[0][1]["status"] == "running"
        assert frames[1][1]["status"] == "cancelled"
        assert frames[1][1]["error"] is None
        assert frames[1][1]["source"] == "chat"


class TestP1HostAssessmentEndpoints:
    """Tests for Wave 2 (P1) catalog, OpenAPI parse, chat rate limits, and SSE metadata."""

    def test_assessment_catalog_endpoint_and_rpc_handler(
        self, running_server, isolated_controller
    ):
        _, ctrl, base = running_server
        with httpx.Client(trust_env=False) as client:
            assert client.get(f"{base}/api/assessment/catalog").status_code == 403
            assert (
                client.get(
                    f"{base}/api/assessment/catalog?token={ctrl.token}"
                ).status_code
                == 403
            )
            assert (
                client.get(
                    f"{base}/api/assessment/catalog",
                    headers={
                        "X-Qwen-Token": ctrl.token,
                        "Origin": "https://evil.example",
                    },
                ).status_code
                == 403
            )

            r_hdr = client.get(
                f"{base}/api/assessment/catalog",
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_hdr.status_code == 200
            catalog = r_hdr.json()
            assert catalog["version"] == 2
            assert set(("PUT", "PATCH", "DELETE")).issubset(
                set(catalog["http"]["request_methods"])
            )
            for check_name in ("rate_limit", "ssrf_probe", "openapi_inventory"):
                assert check_name in catalog["api"]["checks"]
            assert "limits" in catalog

            # Cookie auth honors Sec-Fetch-Site same-origin vs cross-site
            assert client.get(f"{base}/?token={ctrl.token}").status_code == 200
            assert (
                client.get(
                    f"{base}/api/assessment/catalog",
                    headers={"Sec-Fetch-Site": "same-origin"},
                ).status_code
                == 200
            )
            assert (
                client.get(
                    f"{base}/api/assessment/catalog",
                    headers={"Sec-Fetch-Site": "cross-site"},
                ).status_code
                == 403
            )

        # RPC assessment_catalog_request -> assessment_catalog_result
        written: list[dict] = []

        class _Pipe:
            closed = False

            def write(self, data):
                written.append(json.loads(data))
                return len(data)

            def flush(self):
                pass

        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"
            isolated_controller._client_proc = types.SimpleNamespace(stdin=_Pipe())

        isolated_controller._handle_rpc_event(
            1, {"event": "assessment_catalog_request", "request_id": ""}
        )
        isolated_controller._handle_rpc_event(
            99, {"event": "assessment_catalog_request", "request_id": "stale-cat"}
        )
        assert written == []

        isolated_controller._handle_rpc_event(
            1, {"event": "assessment_catalog_request", "request_id": "cat-1"}
        )
        assert len(written) == 1
        assert written[0]["cmd"] == "assessment_catalog_result"
        assert written[0]["request_id"] == "cat-1"
        assert written[0]["status"] == 200
        assert written[0]["payload"] == isolated_controller.get_assessment_catalog()

    def test_openapi_parse_endpoint_spec_text_and_scoped_spec_url(
        self, running_server
    ):
        _, ctrl, base = running_server
        sample_spec = json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Orders API", "version": "1.2.0"},
                "paths": {
                    "/orders/{id}": {
                        "get": {"summary": "Get order"},
                        "put": {
                            "summary": "Update order",
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "status": {"type": "string", "example": "open"},
                                                "qty": {"type": "integer"},
                                            },
                                        }
                                    }
                                }
                            },
                        },
                    }
                },
            }
        )

        class _SpecHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/openapi.json":
                    data = sample_spec.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                return

        spec_srv = HTTPServer(("127.0.0.1", 0), _SpecHandler)
        spec_port = spec_srv.server_address[1]
        spec_thread = threading.Thread(
            target=spec_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        spec_thread.start()
        try:
            ctrl.scope_path.write_text(
                f"## Разрешённые цели\n- http://127.0.0.1:{spec_port}/\n",
                encoding="utf-8",
            )
            with httpx.Client(trust_env=False) as client:
                # Auth & bad input checks
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": sample_spec},
                    ).status_code
                    == 403
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={},
                        headers={"X-Qwen-Token": ctrl.token},
                    ).status_code
                    == 400
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": 123},
                        headers={"X-Qwen-Token": ctrl.token},
                    ).status_code
                    == 400
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": "not valid openapi: [unclosed"},
                        headers={"X-Qwen-Token": ctrl.token},
                    ).status_code
                    == 400
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": "{}", "spec_url": f"http://127.0.0.1:{spec_port}/openapi.json"},
                        headers={"X-Qwen-Token": ctrl.token},
                    ).status_code
                    == 400
                )

                # Valid spec_text with base_url
                r_text = client.post(
                    f"{base}/api/assessment/openapi-parse",
                    json={
                        "spec_text": sample_spec,
                        "base_url": f"http://127.0.0.1:{spec_port}",
                    },
                    headers={"X-Qwen-Token": ctrl.token},
                )
                assert r_text.status_code == 200
                parsed_text = r_text.json()
                assert parsed_text["spec_summary"]["title"] == "Orders API"
                assert sorted(parsed_text["methods"]) == ["GET", "PUT"]
                put_ep = [
                    ep for ep in parsed_text["endpoints"] if ep["method"] == "PUT"
                ][0]
                assert put_ep["url"].startswith(f"http://127.0.0.1:{spec_port}/orders/")
                assert put_ep["sample_body"]

                # Out-of-scope spec_url -> 400
                r_oos = client.post(
                    f"{base}/api/assessment/openapi-parse",
                    json={"spec_url": "https://outside.example.com/openapi.json"},
                    headers={"X-Qwen-Token": ctrl.token},
                )
                assert r_oos.status_code == 400

                # In-scope spec_url -> 200
                r_url = client.post(
                    f"{base}/api/assessment/openapi-parse",
                    json={"spec_url": f"http://127.0.0.1:{spec_port}/openapi.json"},
                    headers={"X-Qwen-Token": ctrl.token},
                )
                assert r_url.status_code == 200
                parsed_url = r_url.json()
                assert parsed_url["spec_summary"]["endpoint_count"] == 2
                assert isinstance(parsed_url["warnings"], list)
        finally:
            spec_srv.shutdown()
            spec_srv.server_close()
            spec_thread.join(timeout=2.0)

    def test_chat_assessment_rate_limit_429_leaves_ui_unaffected_and_resets_after_window(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- http://127.0.0.1:9999/\n", encoding="utf-8"
        )
        assert ctrl.chat_assessment_rpm == 12
        ctrl.chat_assessment_rpm = 2

        clock = [100.0]
        monkeypatch.setattr("qwen_ui_server.controller.time.monotonic", lambda: clock[0])

        calls: list[str] = []

        def fake_runner(body, scope_text, *, cancel_event=None):
            calls.append(body.get("url", ""))
            return {
                "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                "findings": [],
                "requests": 1,
                "method": "GET",
            }

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", fake_runner)
        payload = {"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]}

        with httpx.Client(trust_env=False) as client:
            for _ in range(2):
                r_ok = client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                )
                assert r_ok.status_code == 200

            # 3rd chat run in same 60s window hits 429 without running assessment
            r_limited = client.post(
                f"{base}/api/assessment/tool-run",
                json=payload,
                headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
            )
            assert r_limited.status_code == 429
            assert "лимит" in r_limited.json()["error"].lower()
            assert len(calls) == 2

            # UI runs remain completely unaffected
            r_ui = client.post(
                f"{base}/api/assessment/run",
                json=payload,
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_ui.status_code == 200
            assert len(calls) == 3

            # Still blocked at +59s, allowed again at +61s
            clock[0] = 159.0
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                ).status_code
                == 429
            )
            clock[0] = 161.0
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                ).status_code
                == 200
            )
            assert len(calls) == 4

    def test_assessment_finished_sse_includes_sanitized_p1_metadata_without_secrets(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            def fake_access_runner(body, scope_text, *, cancel_event=None):
                return {
                    "results": [{"scenario": "access", "status": "clear", "detail": "ok"}],
                    "findings": [],
                    "requests": 3,
                    "method": "PUT",
                    "comparison": [
                        {
                            "role": "owner",
                            "url": "https://alice:url-pass@app.example.com/v1/items/1?token=qry-secret&tab=info",
                            "method": "PUT",
                            "status": 200,
                            "bytes": 42,
                            "sha256": "abc123",
                            "body": '{"secret":"must-not-leak"}',
                            "authorization": "Bearer must-not-leak",
                        }
                    ],
                    "spec_summary": {
                        "format": "openapi-3.0",
                        "spec_version": "3.0.3",
                        "title": "App API Bearer custom-api-secret-111",
                        "api_version": "2.0.0",
                        "path_count": 4,
                        "endpoint_count": 7,
                        "server_urls": ["https://u:srv-pass@app.example.com/v2"],
                        "version_prefixes": ["v2"],
                        "raw_spec": "must-not-leak",
                    },
                }

            monkeypatch.setattr(
                "qwen_ui_server.controller.run_access_comparison", fake_access_runner
            )
            st, _ = isolated_controller.run_http_assessment(
                {
                    "mode": "access",
                    "access_kind": "object",
                    "url": "https://app.example.com/v1/items/1",
                    "custom_headers": {
                        "X-API-Key": "custom-api-secret-111",
                        "Accept": "application/json",
                    },
                    "setup_request": {
                        "url": "https://app.example.com/v1/login",
                        "authorization": "Bearer setup-secret-222",
                    },
                    "owner": {"authorization": "Bearer owner-tok-333"},
                    "other": {"authorization": "Bearer other-tok-444"},
                },
                source="chat",
            )
            assert st == 200

            finished = []
            while True:
                try:
                    ev_name, data_json = q.get_nowait()
                except queue.Empty:
                    break
                if ev_name == "assessment_finished":
                    finished.append(json.loads(data_json))

            assert len(finished) == 1
            ev = finished[0]
            assert ev["method"] == "PUT"
            assert ev["comparison"] == [
                {
                    "role": "owner",
                    "url": "https://***@app.example.com/v1/items/1?token=***&tab=info",
                    "method": "PUT",
                    "status": 200,
                    "bytes": 42,
                    "sha256": "abc123",
                }
            ]
            assert ev["spec_summary"]["format"] == "openapi-3.0"
            assert ev["spec_summary"]["server_urls"] == [
                "https://***@app.example.com/v2"
            ]
            assert "raw_spec" not in ev["spec_summary"]
            serialized = json.dumps(ev)
            for secret_val in (
                "must-not-leak",
                "url-pass",
                "qry-secret",
                "srv-pass",
                "custom-api-secret-111",
                "setup-secret-222",
                "owner-tok-333",
                "other-tok-444",
            ):
                assert secret_val not in serialized
        finally:
            isolated_controller.remove_subscriber(q)


class TestP2BridgeDiagnosticsAndIntegrationGaps:
    """Tests for Wave 3 (P2) diagnostics/OWASP/CWE SSE propagation and bridge/server gaps."""

    def test_assessment_lock_contention_409_ui_vs_chat_http_and_rpc(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- http://127.0.0.1:9999/\n", encoding="utf-8"
        )
        started = threading.Event()
        release = threading.Event()

        def blocking_runner(body, scope_text, *, cancel_event=None):
            started.set()
            assert release.wait(timeout=3.0)
            return {
                "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                "findings": [],
                "requests": 1,
                "method": "GET",
            }

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", blocking_runner)
        payload = {"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]}

        # 1) UI check active -> chat HTTP /api/assessment/tool-run & RPC pipe get 409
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

            written_rpc: list[dict] = []
            write_done = threading.Event()

            class _Pipe:
                closed = False

                def write(self, data):
                    written_rpc.append(json.loads(data))
                    write_done.set()
                    return len(data)

                def flush(self):
                    pass

            with ctrl._lock:
                ctrl._session_gen = 1
                ctrl._session["status"] = "running"
                ctrl._client_proc = types.SimpleNamespace(stdin=_Pipe())

            with httpx.Client(trust_env=False, timeout=2.0) as client:
                r_chat_409 = client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                )
            assert r_chat_409.status_code == 409
            assert "Другая проверка" in r_chat_409.json()["error"]
            assert len(ctrl._chat_assessment_timestamps) == 0

            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assessment_request",
                    "request_id": "rpc-409-while-ui",
                    "args": payload,
                },
            )
            assert write_done.wait(timeout=2.0)
            assert written_rpc == [
                {
                    "cmd": "assessment_result",
                    "request_id": "rpc-409-while-ui",
                    "status": 409,
                    "payload": {"error": "Другая проверка уже выполняется."},
                }
            ]
        finally:
            release.set()
            ui_thread.join(timeout=2.0)

        assert ui_results and ui_results[0][0] == 200
        assert not ctrl._assessment_lock.locked()

        # 2) Chat HTTP /api/assessment/tool-run active -> UI /api/assessment/run gets 409
        started.clear()
        release.clear()
        chat_results: list[tuple[int, dict]] = []

        def _run_chat_http():
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                r = client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                )
                chat_results.append((r.status_code, r.json()))

        chat_thread = threading.Thread(target=_run_chat_http, daemon=True)
        chat_thread.start()
        try:
            assert started.wait(timeout=2.0)
            with httpx.Client(trust_env=False, timeout=2.0) as client:
                r_ui_409 = client.post(
                    f"{base}/api/assessment/run",
                    json=payload,
                    headers={"X-Qwen-Token": ctrl.token},
                )
            assert r_ui_409.status_code == 409
            assert "Другая проверка" in r_ui_409.json()["error"]
        finally:
            release.set()
            chat_thread.join(timeout=2.0)

        assert chat_results and chat_results[0][0] == 200
        assert not ctrl._assessment_lock.locked()

        # 3) Chat RPC pipe assessment active -> UI /api/assessment/run gets 409
        started.clear()
        release.clear()
        written_ok: list[dict] = []
        write_ok_done = threading.Event()

        class _PipeOk:
            closed = False

            def write(self, data):
                written_ok.append(json.loads(data))
                write_ok_done.set()
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._session_gen = 2
            ctrl._session["status"] = "running"
            ctrl._client_proc = types.SimpleNamespace(stdin=_PipeOk())

        ctrl._handle_rpc_event(
            2,
            {"event": "assessment_request", "request_id": "rpc-active", "args": payload},
        )
        try:
            assert started.wait(timeout=2.0)
            with httpx.Client(trust_env=False, timeout=2.0) as client:
                r_ui_409_rpc = client.post(
                    f"{base}/api/assessment/run",
                    json=payload,
                    headers={"X-Qwen-Token": ctrl.token},
                )
            assert r_ui_409_rpc.status_code == 409
            assert "Другая проверка" in r_ui_409_rpc.json()["error"]
        finally:
            release.set()
        assert write_ok_done.wait(timeout=2.0)
        assert written_ok[0]["request_id"] == "rpc-active"
        assert written_ok[0]["status"] == 200
        assert not ctrl._assessment_lock.locked()

        with httpx.Client(trust_env=False, timeout=2.0) as client:
            r_ui_after = client.post(
                f"{base}/api/assessment/run",
                json=payload,
                headers={"X-Qwen-Token": ctrl.token},
            )
        assert r_ui_after.status_code == 200

    def test_cancel_turn_aborts_inflight_rpc_pipe_assessment_and_releases_lock(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- http://127.0.0.1:9999/\n", encoding="utf-8"
        )
        started = threading.Event()
        cancelled_seen = threading.Event()
        pipe_writes: list[dict] = []
        cancel_cmd_written = threading.Event()
        result_written = threading.Event()

        class _Pipe:
            closed = False

            def write(self, data):
                obj = json.loads(data)
                pipe_writes.append(obj)
                if obj.get("cmd") == "cancel":
                    cancel_cmd_written.set()
                elif obj.get("cmd") == "assessment_result":
                    result_written.set()
                return len(data)

            def flush(self):
                pass

        def slow_runner(body, scope_text, *, cancel_event=None):
            started.set()
            assert cancel_event is not None
            if cancel_event.wait(timeout=3.0):
                cancelled_seen.set()
            return {
                "results": [
                    {
                        "scenario": "headers",
                        "status": "error",
                        "detail": "Проверка отменена",
                        "diagnostics": {
                            "method": "GET",
                            "path": "/",
                            "status": None,
                            "content_type": "",
                            "bytes": 0,
                            "duration_ms": 1,
                            "owasp_api": "API8:2023",
                            "cwe": "CWE-693",
                        },
                    }
                ],
                "findings": [],
                "requests": 0,
            }

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", slow_runner)
        q, _ = ctrl.subscribe_with_snapshot()
        try:
            with ctrl._lock:
                ctrl._session_gen = 1
                ctrl._session["status"] = "running"
                ctrl._session["phase"] = "running_tool"
                ctrl._client_proc = types.SimpleNamespace(stdin=_Pipe())

            ctrl._handle_rpc_event(
                1,
                {
                    "event": "assessment_request",
                    "request_id": "rpc-inflight-1",
                    "args": {
                        "mode": "http",
                        "url": "http://127.0.0.1:9999/",
                        "scenarios": ["headers"],
                    },
                },
            )
            assert started.wait(timeout=2.0)
            assert ctrl._assessment_lock.locked()

            with httpx.Client(trust_env=False, timeout=2.0) as client:
                r_cancel = client.post(
                    f"{base}/api/chat/cancel",
                    json={},
                    headers={"X-Qwen-Token": ctrl.token},
                )
            assert r_cancel.status_code == 200
            assert r_cancel.json() == {"ok": True}
            assert cancel_cmd_written.wait(timeout=2.0)
            assert cancelled_seen.wait(timeout=2.0)
            assert result_written.wait(timeout=2.0)
            assert not ctrl._assessment_lock.locked()

            fin_events: list[dict] = []
            while True:
                try:
                    ev_name, data_json = q.get_nowait()
                except queue.Empty:
                    break
                if ev_name == "assessment_finished":
                    fin_events.append(json.loads(data_json))
            assert len(fin_events) == 1
            assert fin_events[0]["status"] == "cancelled"
            assert fin_events[0]["source"] == "chat"

            # Subsequent UI run is not stuck on lock or stale cancel event
            def next_ok_runner(body, scope_text, *, cancel_event=None):
                assert cancel_event is not None and not cancel_event.is_set()
                return {
                    "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                    "findings": [],
                    "requests": 1,
                }

            monkeypatch.setattr("qwen_ui_server.controller.run_assessment", next_ok_runner)
            with httpx.Client(trust_env=False, timeout=2.0) as client:
                r_next = client.post(
                    f"{base}/api/assessment/run",
                    json={"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]},
                    headers={"X-Qwen-Token": ctrl.token},
                )
            assert r_next.status_code == 200
        finally:
            ctrl.remove_subscriber(q)

    def test_assessment_tool_token_rotation_on_crash_exit_and_stop_session_http(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- http://127.0.0.1:9999/\n", encoding="utf-8"
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.run_assessment",
            lambda *_a, **_kw: {
                "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                "findings": [],
                "requests": 1,
            },
        )
        rc_holder = {"rc": 0}

        monkeypatch.setattr(
            ctrl,
            "_probe_docker",
            lambda: {
                "ok": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "selinux": False,
            },
        )
        monkeypatch.setattr("qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False)
        monkeypatch.setattr("qwen_ui_server.controller.cleanup_session_resources", lambda *_a, **_kw: None)
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.run",
            lambda cmd, **_kw: types.SimpleNamespace(
                returncode=0,
                stdout="ipc-vol\n" if cmd[:3] == ["docker", "volume", "create"] else "shell-cid\n",
                stderr="",
            ),
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.Popen",
            lambda cmd, **kw: _FakeProc(
                cmd,
                stdout_lines=['{"event":"ready","tools":["assessment_run"]}\n'],
                rc=rc_holder,
                **kw,
            ),
        )

        payload = {"mode": "http", "url": "http://127.0.0.1:9999/", "scenarios": ["headers"]}
        with httpx.Client(trust_env=False, timeout=2.0) as client:
            tok_1 = ctrl._assessment_tool_token
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_1},
                ).status_code
                == 200
            )

            # Natural exit (rc=0) rotates token and invalidates tok_1 over HTTP
            with ctrl._lock:
                ctrl._session_gen = 20
                ctrl._session["status"] = "starting"
            ctrl._run_session_thread(20, SessionResources(20))
            tok_2 = ctrl._assessment_tool_token
            assert tok_2 != tok_1
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_1},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_2},
                ).status_code
                == 200
            )

            # Crash exit (rc=1 -> _fail_session) rotates token and invalidates tok_2
            rc_holder["rc"] = 1
            with ctrl._lock:
                ctrl._session_gen = 21
                ctrl._session["status"] = "starting"
            ctrl._run_session_thread(21, SessionResources(21))
            tok_3 = ctrl._assessment_tool_token
            assert tok_3 != tok_2
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_2},
                ).status_code
                == 403
            )

            # POST /api/session/stop also rotates token
            r_stop = client.post(
                f"{base}/api/session/stop",
                json={},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_stop.status_code == 200
            tok_4 = ctrl._assessment_tool_token
            assert tok_4 != tok_3
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_3},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"{base}/api/assessment/tool-run",
                    json=payload,
                    headers={"X-Qwen-Assessment-Token": tok_4},
                ).status_code
                == 200
            )

    def test_assessment_finished_sse_propagates_sanitized_diagnostics_and_owasp_cwe(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )

        def fake_api_runner(body, scope_text, *, cancel_event=None):
            return {
                "results": [
                    {
                        "scenario": "mass_assignment",
                        "status": "finding",
                        "detail": "PATCH HTTP 200; GET HTTP 200",
                        "diagnostics": {
                            "method": "PATCH",
                            "path": "/api/orders?token=qry-secret-222#frag",
                            "status": 200,
                            "content_type": "Application/JSON; charset=utf-8",
                            "bytes": 160,
                            "duration_ms": 12,
                            "owasp_api": "API3:2023",
                            "cwe": "CWE-915",
                            "baseline_vs_probe": {
                                "baseline_status": 200,
                                "baseline_bytes": 100,
                                "probe_status": 200,
                                "probe_bytes": 160,
                                "added_keys": ["qwen_audit_marker", "token=key-secret-333"],
                                "removed_keys": ["old_field"],
                                "changed_keys": ["status"],
                                "raw_body": "body-secret-444",
                            },
                            "raw_headers": {"Authorization": "Bearer diag-secret-111"},
                        },
                    },
                    {
                        "scenario": "rate_limit",
                        "status": "error",
                        "detail": "Превышен лимит времени",
                        "diagnostics": {
                            "method": "GET",
                            "path": "/api/orders",
                            "status": None,
                            "content_type": "",
                            "bytes": 0,
                            "duration_ms": 5000,
                            "owasp_api": "API4:2023",
                            "cwe": "CWE-770",
                        },
                    },
                ],
                "findings": [
                    {
                        "rule": "api.mass-assignment",
                        "severity": "low",
                        "title": "Неожиданное поле сохранилось в объекте",
                        "evidence": "PATCH /api/orders: поле qwen_audit_marker сохранилось.",
                        "recommendation": "Применяйте список разрешённых полей.",
                        "owasp_api": "API3:2023",
                        "cwe": "CWE-915",
                        "raw_payload": "payload-secret-555",
                    }
                ],
                "requests": 2,
                "method": "PATCH",
            }

        monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", fake_api_runner)

        frames: list[dict] = []
        stream_ready = threading.Event()

        def _read_sse():
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                with client.stream("GET", f"{base}/api/events?token={ctrl.token}") as resp:
                    assert resp.status_code == 200
                    cur_event = ""
                    for line in resp.iter_lines():
                        if line.startswith("event: "):
                            cur_event = line[7:]
                        elif line.startswith("data: "):
                            if cur_event == "snapshot":
                                stream_ready.set()
                            elif cur_event == "assessment_finished":
                                frames.append(json.loads(line[6:]))
                                break

        reader = threading.Thread(target=_read_sse, daemon=True)
        reader.start()
        try:
            assert stream_ready.wait(timeout=2.0)
            st, _ = ctrl.run_http_assessment(
                {
                    "mode": "api",
                    "url": "https://app.example.com/api/orders",
                    "request_method": "PATCH",
                    "checks": ["mass_assignment", "rate_limit"],
                    "authorization": "Bearer hdr-secret-666",
                    "custom_headers": {"X-API-Key": "key-secret-333"},
                },
                source="chat",
            )
            assert st == 200
        finally:
            reader.join(timeout=3.0)

        assert len(frames) == 1
        ev = frames[0]
        assert len(ev["results"]) == 2
        diag0 = ev["results"][0]["diagnostics"]
        assert diag0 == {
            "method": "PATCH",
            "path": "/api/orders",
            "status": 200,
            "content_type": "application/json",
            "bytes": 160,
            "duration_ms": 12,
            "owasp_api": "API3:2023",
            "cwe": "CWE-915",
            "baseline_vs_probe": {
                "baseline_status": 200,
                "baseline_bytes": 100,
                "probe_status": 200,
                "probe_bytes": 160,
                "added_keys": ["qwen_audit_marker", "token=***"],
                "removed_keys": ["old_field"],
                "changed_keys": ["status"],
            },
        }
        diag1 = ev["results"][1]["diagnostics"]
        assert diag1["status"] is None
        assert diag1["owasp_api"] == "API4:2023"
        assert diag1["cwe"] == "CWE-770"

        assert len(ev["findings"]) == 1
        f0 = ev["findings"][0]
        assert f0["owasp_api"] == "API3:2023"
        assert f0["cwe"] == "CWE-915"
        assert "raw_payload" not in f0

        serialized = json.dumps(ev)
        for secret_val in (
            "diag-secret-111",
            "qry-secret-222",
            "key-secret-333",
            "body-secret-444",
            "payload-secret-555",
            "hdr-secret-666",
        ):
            assert secret_val not in serialized

    def test_malformed_json_and_non_object_bodies_on_assessment_endpoints(
        self, running_server
    ):
        _, ctrl, base = running_server
        ui_headers = {"X-Qwen-Token": ctrl.token, "Content-Type": "application/json"}
        tool_headers = {
            "X-Qwen-Assessment-Token": ctrl._assessment_tool_token,
            "Content-Type": "application/json",
        }
        bad_bodies = [b"{not-valid-json", b"[]", b'"scalar"', b"123", b"\xff\xfe\xfd"]

        with httpx.Client(trust_env=False, timeout=2.0) as client:
            for endpoint, hdrs in (
                ("/api/assessment/run", ui_headers),
                ("/api/assessment/openapi-parse", ui_headers),
                ("/api/assessment/cancel", ui_headers),
                ("/api/assessment/tool-run", tool_headers),
            ):
                for raw_body in bad_bodies:
                    resp = client.post(f"{base}{endpoint}", content=raw_body, headers=hdrs)
                    assert resp.status_code == 400, (endpoint, raw_body, resp.status_code)
                    data = resp.json()
                    assert isinstance(data.get("error"), str) and data["error"]

            assert not ctrl._assessment_lock.locked()
            assert (
                client.post(
                    f"{base}/api/assessment/cancel",
                    json={},
                    headers={"X-Qwen-Token": ctrl.token},
                ).status_code
                == 200
            )


class TestApiKeyOnlyProviders:
    """Verify Ollama removal, aimlapi default, mandatory API keys on probes/models/chat."""

    def test_removed_ollama_symbols_and_env_fallback(self, tmp_path, monkeypatch):
        from qwen_ui_server import constants as ui_constants

        for sym in ("MODEL", "MODEL_NAME", "DEFAULT_OLLAMA_URL"):
            assert not hasattr(ui_server, sym)
            assert not hasattr(ui_constants, sym)
        assert not hasattr(llm_probe, "probe_ollama")
        assert not hasattr(AppController, "_probe_ollama")

        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.delenv("LLM_PROVIDER", raising=False)
        ctrl_clean = AppController(base_dir=tmp_path, token="tok-clean")
        try:
            clean_state = ctrl_clean.get_state()
            assert clean_state["session"]["flags"]["provider"] == "aimlapi"
            assert "ollama" not in clean_state["health"]
            assert clean_state["health"]["llm"]["provider"] == "aimlapi"
            assert clean_state["health"]["llm"]["api_key_set"] is False
            assert "AIMLAPI_API_KEY" in clean_state["health"]["llm"]["detail"]
            assert not hasattr(ctrl_clean, "_staged_api_key")
        finally:
            ctrl_clean.shutdown()

        monkeypatch.setenv("LLM_PROVIDER", "ollama")

        ctrl = AppController(base_dir=tmp_path, token="tok-fallback")
        try:
            state = ctrl.get_state()
            assert state["session"]["flags"]["provider"] == "aimlapi"
            assert "ollama" not in state["health"]
            assert state["health"]["llm"]["provider"] == "aimlapi"
            assert state["health"]["llm"]["api_key_set"] is False
            assert "Неизвестный LLM_PROVIDER" in state["health"]["llm"]["detail"]
            assert any("LLM_PROVIDER" in log["text"] for log in state["logs"])
        finally:
            ctrl.shutdown()

    def test_probe_llm_and_fetch_models_require_api_key_without_http(self, monkeypatch):
        class _NeverCallOpener:
            def open(self, *_args, **_kwargs):
                raise AssertionError("Unauthenticated HTTP request must not be sent")

        opener = _NeverCallOpener()
        for prov, env_name in (("aimlapi", "AIMLAPI_API_KEY"), ("openai", "OPENAI_API_KEY")):
            probe_res = probe_llm(
                opener,  # type: ignore[arg-type]
                provider=prov,
                active_url=(
                    "https://api.aimlapi.com/v1"
                    if prov == "aimlapi"
                    else "https://api.openai.com/v1"
                ),
                active_model="m",
                api_key="",
                key_source="none",
            )
            assert probe_res["ok"] is False
            assert probe_res["api_key_set"] is False
            assert f"Не задан API-ключ {env_name}" == probe_res["detail"]

            st, models_res = fetch_llm_models(
                opener,  # type: ignore[arg-type]
                provider=prov,
                resolved_url=(
                    "https://api.aimlapi.com/v1"
                    if prov == "aimlapi"
                    else "https://api.openai.com/v1"
                ),
                api_key="",
            )
            assert st == 200
            assert models_res["ok"] is False
            assert models_res["provider"] == prov
            assert models_res["error"] == f"Не задан API-ключ {env_name}"
            if prov == "aimlapi":
                assert models_res["models"] == list(CURATED_AIMLAPI_MODELS)
            else:
                assert models_res["models"] == []

        assert llm_probe.fallback_models_for("openai", "https://api.openai.com/v1") == []
        assert llm_probe.fallback_models_for("aimlapi", "https://api.aimlapi.com/v1") == list(
            CURATED_AIMLAPI_MODELS
        )

    def test_ollama_rejected_across_http_and_chat_requires_key(
        self, running_server, monkeypatch
    ):
        _, ctrl, base = running_server
        monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        pipe_cmds: list[dict] = []

        class _RecordingPipe:
            closed = False

            def write(self, data):
                pipe_cmds.append(json.loads(data))
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._session_gen = 1
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
            ctrl._session["flags"]["provider"] = "aimlapi"
            ctrl._client_proc = types.SimpleNamespace(stdin=_RecordingPipe())

        with httpx.Client(trust_env=False) as client:
            # Ollama rejected everywhere
            r_start = client.post(
                f"{base}/api/session/start",
                json={"provider": "ollama"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_start.status_code == 400
            assert "Неизвестный провайдер" in r_start.json()["error"]

            r_get_models = client.get(
                f"{base}/api/llm/models?provider=ollama",
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_get_models.status_code == 400

            r_post_models = client.post(
                f"{base}/api/llm/models",
                json={"provider": "ollama"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_post_models.status_code == 400

            # Chat prompt rejected with HTTP 400 when active provider has no API key
            r_chat_no_key = client.post(
                f"{base}/api/chat/prompt",
                json={"text": "hello"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_chat_no_key.status_code == 400
            assert "AIMLAPI_API_KEY" in r_chat_no_key.json()["error"]
            assert ctrl.get_state()["messages"] == []
            assert pipe_cmds == []

            # Also rejected for openai when active provider is openai without OPENAI_API_KEY
            with ctrl._lock:
                ctrl._session["flags"]["provider"] = "openai"
            r_chat_oai_no_key = client.post(
                f"{base}/api/chat/prompt",
                json={"text": "hello"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_chat_oai_no_key.status_code == 400
            assert "OPENAI_API_KEY" in r_chat_oai_no_key.json()["error"]
            assert pipe_cmds == []

            # Setting key via Web UI endpoint unblocks chat prompt and syncs RPC key
            r_set_key = client.post(
                f"{base}/api/llm/key",
                json={"provider": "openai", "api_key": "sk-live-web-ui-123"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_set_key.status_code == 200
            r_chat_ok = client.post(
                f"{base}/api/chat/prompt",
                json={"text": "hello"},
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_chat_ok.status_code == 200
            assert pipe_cmds == [
                {
                    "cmd": "set_api_key",
                    "provider": "openai",
                    "api_key": "sk-live-web-ui-123",
                },
                {"cmd": "prompt", "text": "hello"},
            ]

    def test_bridge_network_and_rootless_note_without_ollama(self, tmp_path, monkeypatch):
        from qwen_ui_server.docker_ops import apply_bridge_network_urls

        env = {"OLLAMA_URL": "http://127.0.0.1:11434"}
        warns = apply_bridge_network_urls(
            env,
            client_network="bridge",
            active_provider="aimlapi",
        )
        assert env["OLLAMA_URL"] == "http://127.0.0.1:11434"
        assert "CAIDO_URL" not in env
        assert all("OLLAMA_URL" not in w for w in warns)

        monkeypatch.setattr(
            docker_probe.subprocess,
            "run",
            lambda *_a, **_kw: types.SimpleNamespace(returncode=0, stdout="[]\n", stderr=""),
        )
        monkeypatch.setattr(
            docker_probe,
            "detect_host_capabilities",
            lambda _opts=None: {
                "apparmor_enabled": False,
                "apparmor_restrict_userns": False,
                "unprivileged_userns_disabled": False,
                "selinux_enforcing": False,
                "rootless": True,
            },
        )
        monkeypatch.setattr(docker_probe, "docker_image_created", lambda _img: "2026-01-01T00:00:00Z")
        monkeypatch.setattr(
            docker_probe, "resolve_apparmor_status", lambda *_a, **_kw: (False, False)
        )
        info, _, _ = docker_probe.probe_docker(
            tmp_path, building=False, cached_apparmor_ok=False
        )
        assert "CAIDO_URL" not in info["detail"]
        assert "OLLAMA_URL" not in info["detail"]


class TestP0ServerAssessmentSecurityAndCancelFixes:
    """Regression tests for P0 cancellation, session-stop, and sanitization fixes."""

    def test_p0_cancel_race_post_completion_and_cancelled_payload(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com\n", encoding="utf-8"
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            def drain_events():
                out: list[tuple[str, dict]] = []
                while True:
                    try:
                        ev_name, raw = q.get_nowait()
                    except queue.Empty:
                        break
                    out.append((ev_name, json.loads(raw)))
                return out

            # A. Pre-registration cancel race: _assessment_lock acquired before _lock
            observed_cancelled: list[bool] = []

            def fake_runner_pre(_body, _scope, *, cancel_event=None):
                observed_cancelled.append(bool(cancel_event and cancel_event.is_set()))
                return {
                    "results": [{"scenario": "headers", "status": "cancelled", "detail": "Отменено"}],
                    "findings": [],
                    "requests": 0,
                }

            monkeypatch.setattr("qwen_ui_server.controller.run_assessment", fake_runner_pre)

            res_a: list[tuple[int, dict]] = []
            with isolated_controller._lock:
                worker_a = threading.Thread(
                    target=lambda: res_a.append(
                        isolated_controller.run_http_assessment(
                            {"mode": "http", "url": "https://app.example.com/", "scenarios": ["headers"]},
                            source="ui",
                        )
                    ),
                    daemon=True,
                )
                worker_a.start()
                wait_until(
                    isolated_controller._assessment_lock.locked,
                    timeout=2.0,
                    message="worker_a did not acquire _assessment_lock",
                )
                assert isolated_controller._cancel_active_assessment_unlocked() is True
            worker_a.join(timeout=2.0)

            assert observed_cancelled == [True]
            assert res_a and res_a[0][0] == 200
            assert res_a[0][1]["status"] == "cancelled"
            assert res_a[0][1]["cancelled"] is True
            assert not isolated_controller._assessment_lock.locked()
            fin_a = [d for n, d in drain_events() if n == "assessment_finished"]
            assert fin_a and fin_a[-1]["status"] == "cancelled"

            # B. Late cancel after runner returns (completed=True before assessment_finished)
            import qwen_ui_server.controller as ctrl_mod

            orig_sanitize = ctrl_mod._sanitize_assessment_output
            entered_sanitize = threading.Event()
            release_sanitize = threading.Event()

            def paused_sanitize(*args, **kwargs):
                entered_sanitize.set()
                assert release_sanitize.wait(timeout=2.0)
                return orig_sanitize(*args, **kwargs)

            monkeypatch.setattr(ctrl_mod, "_sanitize_assessment_output", paused_sanitize)
            monkeypatch.setattr(
                ctrl_mod,
                "run_assessment",
                lambda _b, _s, *, cancel_event=None: {
                    "results": [{"scenario": "headers", "status": "clear", "detail": "ok"}],
                    "findings": [],
                    "requests": 1,
                },
            )

            res_b: list[tuple[int, dict]] = []
            worker_b = threading.Thread(
                target=lambda: res_b.append(
                    isolated_controller.run_http_assessment(
                        {"mode": "http", "url": "https://app.example.com/", "scenarios": ["headers"]},
                        source="ui",
                    )
                ),
                daemon=True,
            )
            worker_b.start()
            assert entered_sanitize.wait(timeout=2.0)
            late_cancel = isolated_controller.cancel_http_assessment()
            assert late_cancel == {"ok": True, "cancelling": False}
            release_sanitize.set()
            worker_b.join(timeout=2.0)
            monkeypatch.setattr(ctrl_mod, "_sanitize_assessment_output", orig_sanitize)

            assert res_b and res_b[0][0] == 200
            assert "cancelled" not in res_b[0][1]
            assert res_b[0][1].get("status") != "cancelled"
            fin_b = [d for n, d in drain_events() if n == "assessment_finished"]
            assert fin_b and fin_b[-1]["status"] == "completed"

            # C. Chat RPC cancelled assessment includes status="cancelled" and cancelled=True
            written: list[dict] = []
            write_done = threading.Event()

            class _Pipe:
                closed = False

                def write(self, data):
                    written.append(json.loads(data))
                    write_done.set()
                    return len(data)

                def flush(self):
                    pass

            with isolated_controller._lock:
                isolated_controller._session_gen = 5
                isolated_controller._session["status"] = "running"
                isolated_controller._client_proc = types.SimpleNamespace(stdin=_Pipe())

            entered_c = threading.Event()

            def fake_runner_c(_b, _s, *, cancel_event=None):
                entered_c.set()
                assert cancel_event is not None and cancel_event.wait(timeout=2.0)
                return {
                    "results": [{"scenario": "headers", "status": "cancelled", "detail": "Отменено"}],
                    "findings": [],
                    "requests": 0,
                }

            monkeypatch.setattr(ctrl_mod, "run_assessment", fake_runner_c)
            isolated_controller._handle_rpc_event(
                5,
                {
                    "event": "assessment_request",
                    "request_id": "req-cancel-1",
                    "args": {"mode": "http", "url": "https://app.example.com/", "scenarios": ["headers"]},
                },
            )
            assert entered_c.wait(timeout=2.0)
            assert isolated_controller.cancel_http_assessment() == {"ok": True, "cancelling": True}
            assert write_done.wait(timeout=2.0)
            assert written[-1]["cmd"] == "assessment_result"
            assert written[-1]["request_id"] == "req-cancel-1"
            assert written[-1]["status"] == 200
            assert written[-1]["payload"]["status"] == "cancelled"
            assert written[-1]["payload"]["cancelled"] is True
        finally:
            isolated_controller.remove_subscriber(q)

    def test_p0_session_stop_and_fail_cancel_only_chat_assessment(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com\n", encoding="utf-8"
        )
        entered = threading.Event()
        cancelled_flags: list[bool] = []
        release_ui = threading.Event()

        def blocking_runner(_b, _s, *, cancel_event=None):
            entered.set()
            if _b.get("_is_ui_run"):
                release_ui.wait(timeout=2.0)
                cancelled_flags.append(bool(cancel_event and cancel_event.is_set()))
            else:
                was_set = bool(cancel_event and cancel_event.wait(timeout=2.0))
                cancelled_flags.append(was_set)
            return {"results": [], "findings": [], "requests": 0}

        monkeypatch.setattr("qwen_ui_server.controller.run_assessment", blocking_runner)

        # 1. stop_session cancels active chat assessment
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"

        chat_out: list[tuple[int, dict]] = []
        t_chat = threading.Thread(
            target=lambda: chat_out.append(
                isolated_controller.run_http_assessment(
                    {"mode": "http", "url": "https://app.example.com/", "scenarios": ["headers"]},
                    source="chat",
                )
            ),
            daemon=True,
        )
        t_chat.start()
        assert entered.wait(timeout=2.0)
        isolated_controller.stop_session()
        t_chat.join(timeout=2.0)
        assert cancelled_flags == [True]
        assert chat_out and chat_out[0][1].get("cancelled") is True
        assert not isolated_controller._assessment_lock.locked()

        # 2. _fail_session cancels active chat assessment for matching session_gen
        entered.clear()
        cancelled_flags.clear()
        with isolated_controller._lock:
            isolated_controller._session_gen = 2
            isolated_controller._session["status"] = "running"

        t_chat2 = threading.Thread(
            target=lambda: isolated_controller.run_http_assessment(
                {"mode": "http", "url": "https://app.example.com/", "scenarios": ["headers"]},
                source="chat",
            ),
            daemon=True,
        )
        t_chat2.start()
        assert entered.wait(timeout=2.0)
        isolated_controller._fail_session(2, "unexpected exit")
        t_chat2.join(timeout=2.0)
        assert cancelled_flags == [True]
        assert not isolated_controller._assessment_lock.locked()

        # 3. stop_session must NOT cancel a UI-triggered assessment
        entered.clear()
        cancelled_flags.clear()
        with isolated_controller._lock:
            isolated_controller._session_gen = 3
            isolated_controller._session["status"] = "running"

        ui_out: list[tuple[int, dict]] = []
        t_ui = threading.Thread(
            target=lambda: ui_out.append(
                isolated_controller.run_http_assessment(
                    {
                        "mode": "http",
                        "url": "https://app.example.com/",
                        "scenarios": ["headers"],
                        "_is_ui_run": True,
                    },
                    source="ui",
                )
            ),
            daemon=True,
        )
        t_ui.start()
        assert entered.wait(timeout=2.0)
        isolated_controller.stop_session()
        release_ui.set()
        t_ui.join(timeout=2.0)
        assert cancelled_flags == [False]
        assert ui_out and ui_out[0][0] == 200
        assert "cancelled" not in ui_out[0][1]

    def test_p0_run_http_assessment_sanitizes_http_return_error_and_setup_secrets(
        self, isolated_controller, monkeypatch
    ):
        from qwen_ui_server.assessment_runner import AssessmentInputError, _record_setup_secrets

        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com\n", encoding="utf-8"
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            def fake_api_runner(_body, _scope, *, cancel_event=None):
                _record_setup_secrets(
                    {"authorization": "Bearer {{tok}}"},
                    {"tok": "token", "flag": "ok"},
                    {"tok": "setup-tok-zzz", "flag": "true"},
                )
                return {
                    "results": [
                        {
                            "scenario": "jwt_none",
                            "status": "finding",
                            "detail": (
                                "user saw true token=raw-bearer-token-abc ck=ck-val-987654 "
                                "rk=rawreq-key-555 up=urlpw-111 qp=qsec-222 st=setup-tok-zzz"
                            ),
                        }
                    ],
                    "findings": [
                        {
                            "rule": "api.jwt-none",
                            "severity": "high",
                            "title": "Leak test",
                            "evidence": (
                                "hdr raw-bearer-token-abc cookie ck-val-987654 "
                                "setup-tok-zzz rawreq-key-555"
                            ),
                            "recommendation": "Keep user=true safe while redacting qsec-222",
                        }
                    ],
                    "requests": 2,
                    "raw_headers": {"Authorization": "raw-bearer-token-abc"},
                    "raw_body": "body-secret",
                    "raw_payload": {"nested": "secret"},
                }

            monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", fake_api_runner)

            long_view = "v" * 2400
            st, resp = isolated_controller.run_http_assessment(
                {
                    "mode": "api",
                    "url": (
                        f"https://bob:urlpw-111@app.example.com/v1/items"
                        f"?api_key=qsec-222&ok=user&pad={long_view}"
                    ),
                    "checks": ["jwt_none"],
                    "authorization": "Bearer raw-bearer-token-abc",
                    "cookie": "sid=ck-val-987654; theme=light",
                    "raw_request": "POST /v1/items HTTP/1.1\r\nX-Api-Key: rawreq-key-555\r\n\r\n{}",
                },
                source="ui",
            )
            assert st == 200
            assert "raw_headers" not in resp
            assert "raw_body" not in resp
            assert "raw_payload" not in resp
            serialized = json.dumps(resp)
            for secret_val in (
                "raw-bearer-token-abc",
                "ck-val-987654",
                "rawreq-key-555",
                "urlpw-111",
                "qsec-222",
                "setup-tok-zzz",
            ):
                assert secret_val not in serialized
            assert "user" in serialized
            assert "true" in serialized

            events = []
            while True:
                try:
                    ev_name, raw = q.get_nowait()
                except queue.Empty:
                    break
                events.append((ev_name, json.loads(raw)))
            started_ev = [d for n, d in events if n == "assessment_started"][-1]
            assert len(started_ev["url"]) <= 2048

            def failing_runner(_body, _scope, *, cancel_event=None):
                _record_setup_secrets(
                    {"authorization": "Bearer {{tok}}"},
                    {"tok": "token"},
                    {"tok": "err-setup-tok-444"},
                )
                raise AssessmentInputError(
                    "Invalid response token=err-setup-tok-444 auth=raw-bearer-token-abc ck=ck-val-987654"
                )

            monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", failing_runner)
            st_err, err_resp = isolated_controller.run_http_assessment(
                {
                    "mode": "api",
                    "url": "https://app.example.com/v1/items",
                    "checks": ["jwt_none"],
                    "authorization": "Bearer raw-bearer-token-abc",
                    "cookie": "sid=ck-val-987654",
                },
                source="ui",
            )
            assert st_err == 400
            for secret_val in ("err-setup-tok-444", "raw-bearer-token-abc", "ck-val-987654"):
                assert secret_val not in err_resp["error"]
        finally:
            isolated_controller.remove_subscriber(q)


class TestP1ServerAssessmentAndSyncFixes:
    """P1 regression tests for set_bypass, assessment_cancel RPC, metadata, reducer, and OpenAPI cancel."""

    def test_p1_set_bypass_preserves_pending_approval_when_allow_bypass_false(
        self, isolated_controller
    ):
        class _RecordingPipe:
            closed = False

            def __init__(self):
                self.lines = []

            def write(self, data):
                self.lines.append(data)
                return len(data)

            def flush(self):
                pass

        pipe = _RecordingPipe()
        with isolated_controller._lock:
            isolated_controller._session_gen = 1
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "idle"
            isolated_controller._client_proc = types.SimpleNamespace(stdin=pipe)

        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "approval_request",
                "id": "call_mut",
                "name": "assessment_run",
                "arguments": {"mode": "api"},
                "allow_bypass": False,
            },
        )
        st_byp, _ = isolated_controller.set_bypass_permissions(True)
        assert st_byp == 200
        state = isolated_controller.get_state()
        assert state["session"]["flags"]["bypass_permissions"] is True
        assert state["session"]["phase"] == "waiting_approval"
        assert state["pending_approval"] is not None
        assert state["pending_approval"]["id"] == "call_mut"
        assert state["pending_approval"]["allow_bypass"] is False
        assert json.loads(pipe.lines[-1]) == {"cmd": "set_bypass", "enabled": True}

        # Non-mutating / allow_bypass=True still clears pending_approval when enabled
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "approval_request",
                "id": "call_read",
                "name": "assessment_run",
                "arguments": {"mode": "http"},
                "allow_bypass": True,
            },
        )
        st_byp2, _ = isolated_controller.set_bypass_permissions(True)
        assert st_byp2 == 200
        state2 = isolated_controller.get_state()
        assert state2["pending_approval"] is None
        assert state2["session"]["phase"] == "running_tool"

    def test_p1_rpc_assessment_cancel_event_and_sse_metadata_sync(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )
        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            written: list[dict] = []
            write_done = threading.Event()

            class _Pipe:
                closed = False

                def write(self, data):
                    written.append(json.loads(data))
                    write_done.set()
                    return len(data)

                def flush(self):
                    pass

            with isolated_controller._lock:
                isolated_controller._session_gen = 7
                isolated_controller._session["status"] = "running"
                isolated_controller._client_proc = types.SimpleNamespace(stdin=_Pipe())

            entered = threading.Event()
            seen_cancel: list[bool] = []

            def fake_api_runner(_body, _scope, *, cancel_event=None):
                entered.set()
                assert cancel_event is not None and cancel_event.wait(timeout=2.0)
                seen_cancel.append(cancel_event.is_set())
                return {
                    "results": [{"scenario": "ssrf_probe", "status": "cancelled", "detail": "Отменено"}],
                    "findings": [
                        {
                            "rule": "api.ssrf-surface",
                            "severity": "low",
                            "title": "SSRF",
                            "evidence": "POST /items",
                            "recommendation": "Validate",
                            "method": "POST",
                        }
                    ],
                    "requests": 1,
                    "method": "POST",
                }

            monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", fake_api_runner)

            # Pre-queued cancel via "type" for request_id="req-pre" stays scoped to that request_id
            isolated_controller._handle_rpc_event(
                7, {"type": "assessment_cancel", "request_id": "req-wrong"}
            )
            isolated_controller._handle_rpc_event(
                7,
                {
                    "event": "assessment_request",
                    "request_id": "req-live",
                    "args": {
                        "mode": "api",
                        "url": "https://app.example.com/items",
                        "checks": ["ssrf_probe"],
                        "parameter": "cb",
                        "parameter_location": "query",
                        "field": "webhook",
                    },
                },
            )
            assert entered.wait(timeout=2.0)
            # Mismatched request_id must NOT cancel "req-live"
            isolated_controller._handle_rpc_event(
                7, {"event": "assessment_cancel", "request_id": "req-other"}
            )
            with isolated_controller._lock:
                active_run = isolated_controller._assessment_coordinator.active_assessment
            assert active_run is not None and not active_run["cancel_event"].is_set()
            assert not seen_cancel

            # Matching request_id cancels cleanly and syncs SSE metadata
            isolated_controller._handle_rpc_event(
                7, {"event": "assessment_cancel", "request_id": "req-live"}
            )
            assert write_done.wait(timeout=2.0)
            assert seen_cancel == [True]
            assert not isolated_controller._assessment_lock.locked()
            assert written[-1]["payload"]["status"] == "cancelled"
            assert written[-1]["payload"]["cancelled"] is True

            # Verify access metadata (other_url redacted, include_unauth, parameter, parameter_location, field) + finding method
            monkeypatch.setattr(
                "qwen_ui_server.controller.run_access_comparison",
                lambda _b, _s, *, cancel_event=None: {
                    "results": [{"scenario": "access", "status": "clear", "detail": "ok"}],
                    "findings": [],
                    "requests": 3,
                    "method": "GET",
                },
            )
            st_acc, _ = isolated_controller.run_http_assessment(
                {
                    "mode": "access",
                    "access_kind": "object",
                    "url": "https://app.example.com/items/1",
                    "other_url": "https://bob:other-pw-999@app.example.com/items/2?token=other-qsec-888&tab=1",
                    "include_unauth": True,
                    "parameter": "item_id",
                    "parameter_location": "query",
                    "owner": {"authorization": "Bearer o1"},
                    "other": {"authorization": "Bearer o2"},
                },
                source="chat",
            )
            assert st_acc == 200

            finished_events = []
            while True:
                try:
                    ev_name, raw = q.get_nowait()
                except queue.Empty:
                    break
                if ev_name == "assessment_finished":
                    finished_events.append(json.loads(raw))
            ev_api = finished_events[0]
            assert ev_api["parameter"] == "cb"
            assert ev_api["parameter_location"] == "query"
            assert ev_api["field"] == "webhook"
            assert ev_api["findings"][0]["method"] == "POST"

            ev_acc = finished_events[1]
            assert ev_acc["other_url"] == "https://***@app.example.com/items/2?token=***&tab=1"
            assert ev_acc["include_unauth"] is True
            assert ev_acc["parameter"] == "item_id"
            assert ev_acc["parameter_location"] == "query"
            assert "other-pw-999" not in json.dumps(ev_acc)
            assert "other-qsec-888" not in json.dumps(ev_acc)
        finally:
            isolated_controller.remove_subscriber(q)

    def test_p1_rpc_reducer_on_cancelled_cleans_trailing_unresolved_tool_calls(
        self, isolated_controller
    ):
        with isolated_controller._lock:
            isolated_controller._session_gen = 4
            isolated_controller._session["status"] = "running"
            isolated_controller._session["phase"] = "waiting_approval"
            isolated_controller._messages = [
                {"id": "u1", "role": "user", "content": "scan target", "ts": "2026-01-01T00:00:00Z"},
                {
                    "id": "a1",
                    "role": "assistant",
                    "content": "Running step 1",
                    "tool_calls": [
                        {"id": "tc_done", "type": "function", "function": {"name": "a", "arguments": "{}"}},
                        {"id": "tc_abort", "type": "function", "function": {"name": "b", "arguments": "{}"}},
                    ],
                    "streaming": False,
                    "ts": "2026-01-01T00:00:01Z",
                },
                {
                    "id": "tc_done",
                    "role": "tool",
                    "name": "a",
                    "approved": True,
                    "auto_approved": False,
                    "content": "ok",
                    "ts": "2026-01-01T00:00:02Z",
                },
                {
                    "id": "a2",
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "tc_orphan", "type": "function", "function": {"name": "c", "arguments": "{}"}},
                    ],
                    "streaming": False,
                    "ts": "2026-01-01T00:00:03Z",
                },
            ]
            isolated_controller._pending_approval = {
                "id": "tc_orphan",
                "name": "c",
                "arguments": {},
                "allow_bypass": False,
            }

        q, _ = isolated_controller.subscribe_with_snapshot()
        try:
            while not q.empty():
                q.get_nowait()
            isolated_controller._handle_rpc_event(
                4, {"event": "cancelled", "message": "Отменено"}
            )
            ev_names = []
            while not q.empty():
                ev_names.append(q.get_nowait()[0])
            assert "state" in ev_names
            state = isolated_controller.get_state()
            assert state["pending_approval"] is None
            assert state["session"]["phase"] == "idle"
            # Empty trailing assistant placeholder popped; user prompt kept; tc_abort stripped, tc_done kept
            assert [m["id"] for m in state["messages"]] == ["u1", "a1", "tc_done"]
            assert [tc["id"] for tc in state["messages"][1]["tool_calls"]] == ["tc_done"]
        finally:
            isolated_controller.remove_subscriber(q)

    def test_p1_controller_parse_openapi_forwards_cancel_event(
        self, isolated_controller, monkeypatch
    ):
        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )
        pre_cancel = threading.Event()
        pre_cancel.set()

        from qwen_ui_server import controller as ctrl_mod

        called = []

        def fake_fetch(spec_url, scope_text, *, base_url="", cancel_event=None):
            called.append((spec_url, cancel_event))
            if cancel_event is not None and cancel_event.is_set():
                raise ctrl_mod.AssessmentCancelled("Проверка отменена")
            return {"endpoints": [], "spec_summary": {}}

        monkeypatch.setattr(ctrl_mod, "fetch_and_parse_openapi_spec", fake_fetch)
        st, payload = isolated_controller.parse_openapi(
            {"spec_url": "https://app.example.com/openapi.json"},
            cancel_event=pre_cancel,
        )
        assert st == 499
        assert "отмен" in payload["error"].lower()
        assert called == [("https://app.example.com/openapi.json", pre_cancel)]


class TestP2ServerModularizationAndDiagnostics:
    """Regression tests for Stage P2-A controller decomposition and bounded state."""

    def test_p2_retired_secrets_bounded_deque_maxlen_512_and_dedup(
        self, isolated_controller
    ):
        import collections

        assert isinstance(isolated_controller._retired_secrets, collections.deque)
        assert isolated_controller._retired_secrets.maxlen == 512

        for idx in range(600):
            isolated_controller.set_api_key(f"sk-rot-secret-{idx:04d}-xyz", provider="aimlapi")

        assert len(isolated_controller._retired_secrets) == 512
        assert "sk-rot-secret-0000-xyz" not in isolated_controller._retired_secrets
        assert "sk-rot-secret-0598-xyz" in isolated_controller._retired_secrets

        redacted = isolated_controller.redact_text(
            "leak=sk-rot-secret-0598-xyz active=sk-rot-secret-0599-xyz"
        )
        assert "sk-rot-secret-0598-xyz" not in redacted
        assert "sk-rot-secret-0599-xyz" not in redacted

    def test_p2_assessment_coordinator_delegation_and_patch_hooks(
        self, isolated_controller, monkeypatch
    ):
        from qwen_ui_server import controller as ctrl_mod

        isolated_controller.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )
        seen = []

        def fake_api_runner(data, scope_text, *, cancel_event=None):
            seen.append((data.get("url"), scope_text))
            return {
                "results": [{"scenario": "json_exposure", "status": "clear", "detail": "GET HTTP 200"}],
                "findings": [],
                "requests": 1,
                "method": "GET",
            }

        monkeypatch.setattr(ctrl_mod, "run_api_assessment", fake_api_runner)
        tok = isolated_controller._assessment_tool_token
        assert isolated_controller.authorize_assessment_tool(tok) is True
        isolated_controller.chat_assessment_rpm = 5
        assert isolated_controller._assessment_coordinator.chat_assessment_rpm == 5

        st, res = isolated_controller.run_http_assessment(
            {"mode": "api", "url": "https://app.example.com/api/items", "checks": ["json_exposure"]},
            source="chat",
        )
        assert st == 200
        assert res["requests"] == 1
        assert len(seen) == 1
        assert "api" in isolated_controller.get_assessment_catalog()


def test_optional_scope_policy_and_local_private_ip_ssrf_defaults():
    from urllib.parse import urlsplit
    from qwen_ui_server import http_client, scope_policy

    # Public, loopback, and private IPs allowed by default without SCOPE.md opt-in
    validator = scope_policy.build_scope_ip_validator("")
    for host, ip_str in (
        ("93.184.216.34", "93.184.216.34"),
        ("localhost", "127.0.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
        ("10.0.0.5", "10.0.0.5"),
        ("172.16.5.4", "172.16.5.4"),
        ("192.168.1.50", "192.168.1.50"),
        ("fc00::1", "fc00::1"),
        ("internal.local", "192.168.1.50"),
    ):
        http_client.default_ip_validator(host, ip_str)
        validator(host, ip_str)

    # Cloud metadata, link-local, unspecified, multicast, reserved, and obfuscated IPs remain blocked
    for host, ip_str in (
        ("169.254.169.254", "169.254.169.254"),
        ("100.64.0.1", "100.64.0.1"),
        ("fd00:ec2::254", "fd00:ec2::254"),
        ("fe80::1", "fe80::1"),
        ("0.0.0.0", "0.0.0.0"),
        ("224.0.0.1", "224.0.0.1"),
        ("240.0.0.1", "240.0.0.1"),
        ("fec0::1", "fec0::1"),
        ("metadata.google.internal", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
    ):
        with pytest.raises(http_client.SSRFBlockedError):
            http_client.default_ip_validator(host, ip_str)
        with pytest.raises(http_client.SSRFBlockedError):
            validator(host, ip_str)

    # Plaintext credential host helper allows loopback & explicit private LAN IPs, rejects public/metadata/obfuscated
    assert http_client.is_local_or_private_http_host("localhost") is True
    assert http_client.is_local_or_private_http_host("192.168.1.50") is True
    assert http_client.is_local_or_private_http_host("10.1.2.3") is True
    assert http_client.is_local_or_private_http_host("fd12::1") is True
    assert http_client.is_local_or_private_http_host("fd00:ec2::254") is False
    assert http_client.is_local_or_private_http_host("0x7f000001") is False
    assert http_client.is_local_or_private_http_host("app.example.com") is False

    # Missing, empty, free-form, or empty-targets SCOPE.md allows valid paths & mutations
    tgt = urlsplit("http://192.168.1.50:3000/api/orders")
    for blank_scope in ("", "# Notes only\nTesting local app\n", "## Разрешённые цели\n# - http://other\n"):
        assert scope_policy.target_in_scope(tgt, blank_scope) is True
        assert scope_policy.mutation_allowed(tgt, blank_scope) is True

    # Traversal path rejected regardless of optional scope
    assert scope_policy.target_in_scope(urlsplit("http://192.168.1.50/api/../admin"), "") is False
    assert scope_policy.mutation_allowed(urlsplit("http://192.168.1.50/api/%2e%2e/admin"), "") is False

    # Populated ## Разрешённые цели works as optional allowlist for both reads and mutations
    restricted = "## Разрешённые цели\n- http://192.168.1.50:3000/api/\n"
    assert scope_policy.target_in_scope(tgt, restricted) is True
    assert scope_policy.mutation_allowed(tgt, restricted) is True
    assert scope_policy.target_in_scope(urlsplit("https://other.example.com/api"), restricted) is False
    assert scope_policy.mutation_allowed(urlsplit("https://other.example.com/api"), restricted) is False


def test_llm_tuning_env_forwarding_and_stripping(tmp_path, monkeypatch):
    """build_client_container_cmd and build_child_env forward LLM tuning vars while stripping forbidden env."""
    tuning_vars = {
        "LLM_HISTORY_LIMIT": "65536",
        "LLM_MAX_STEPS": "120",
        "LLM_MAX_TOKENS": "4096",
        "LLM_TIMEOUT": "600",
        "LLM_READ_TIMEOUT": "900",
        "LLM_TEMPERATURE": "0.6",
        "LLM_TOKEN_LIMIT": "16384",
    }
    for key, val in tuning_vars.items():
        monkeypatch.setenv(key, val)
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("LLM_NUM_CTX", "8192")
    monkeypatch.setenv("LLM_NUM_PREDICT", "1024")
    monkeypatch.setenv("CAIDO_URL", "http://127.0.0.1:8081")
    monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "secret-assess-tok")
    monkeypatch.setenv("AIMLAPI_API_KEY", "sk-aiml-unused")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-unused")

    for host_net in (False, True):
        cmd = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name=f"c-tune-{int(host_net)}",
            ipc_vol="v-tune",
            flags={"provider": "openai", "host_network": host_net, "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
        )
        for key in tuning_vars:
            idx = cmd.index(key)
            assert idx > 0 and cmd[idx - 1] == "-e"
        for stripped in (
            "OLLAMA_URL",
            "LLM_NUM_CTX",
            "LLM_NUM_PREDICT",
            "CAIDO_URL",
            "QWEN_ASSESSMENT_TOKEN",
            "AIMLAPI_API_KEY",
            "OPENAI_API_KEY",
        ):
            assert stripped not in cmd

    child_env = build_child_env(
        provider="openai",
        model="AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF",
        base_url="http://127.0.0.1:8080/v1",
        api_key_override="sk-session-only",
        pass_api_key_via_env=False,
        client_network="bridge",
    )
    for key, val in tuning_vars.items():
        assert child_env[key] == val
    for stripped in (
        "OLLAMA_URL",
        "LLM_NUM_CTX",
        "LLM_NUM_PREDICT",
        "CAIDO_URL",
        "QWEN_ASSESSMENT_TOKEN",
        "AIMLAPI_API_KEY",
        "OPENAI_API_KEY",
        "LLM_API_KEY",
    ):
        assert stripped not in child_env

    # Unset tuning vars are not injected synthetically into child_env.
    for key in ("LLM_TIMEOUT", "LLM_READ_TIMEOUT", "LLM_TEMPERATURE", "LLM_TOKEN_LIMIT"):
        monkeypatch.delenv(key, raising=False)
    child_env_unset = build_child_env(
        provider="openai",
        model="",
        base_url="",
        api_key_override=None,
    )
    for key in ("LLM_TIMEOUT", "LLM_READ_TIMEOUT", "LLM_TEMPERATURE", "LLM_TOKEN_LIMIT"):
        assert key not in child_env_unset


def test_session_supervisor_preserves_client_errors_and_ignores_slow_probe(
    isolated_controller, monkeypatch
):
    """Supervisor preserves RPC/handoff/OOM exit reasons and slow probe_llm does not stop active session."""
    monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(
        isolated_controller,
        "_probe_docker",
        lambda: {
            "ok": True,
            "client_image": CLIENT_IMAGE_NAME,
            "shell_image": SHELL_IMAGE_NAME,
            "apparmor_loaded": False,
            "apparmor_enabled": False,
            "selinux": False,
        },
    )
    monkeypatch.setattr(
        "qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False
    )
    monkeypatch.setattr(
        "qwen_ui_server.controller.cleanup_session_resources",
        lambda *_a, **_kw: None,
    )
    monkeypatch.setattr(
        "qwen_ui_server.controller.subprocess.run",
        lambda cmd, **_kw: types.SimpleNamespace(
            returncode=0,
            stdout="ipc-vol\n" if cmd[:3] == ["docker", "volume", "create"] else "shell-cid\n",
            stderr="",
        ),
    )

    # 1. Startup RPC error with empty stderr (rc=2 or rc=0 while starting) keeps exact error in last_error.
    for rc_val, gen in ((2, 101), (0, 102)):
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.Popen",
            lambda *_a, _rc=rc_val, **_kw: _FakeProc(
                stdout_lines=['{"event":"error","message":"LLM_TIMEOUT must be positive"}\n'],
                stderr_lines=[],
                rc=_rc,
            ),
        )
        res = SessionResources(gen)
        with isolated_controller._lock:
            isolated_controller._session_gen = gen
            isolated_controller._session["status"] = "starting"
            isolated_controller._session["last_error"] = None
        isolated_controller._run_session_thread(gen, res)
        st = isolated_controller.get_state()["session"]
        assert st["status"] == "error"
        assert "LLM_TIMEOUT must be positive" in (st["last_error"] or "")

    # 1b. Running-session RPC error followed by non-zero exit with empty stderr preserves RPC error.
    monkeypatch.setattr(
        "qwen_ui_server.controller.subprocess.Popen",
        lambda *_a, **_kw: _FakeProc(
            stdout_lines=[
                '{"event":"ready","tools":["bash"]}\n',
                '{"event":"error","message":"Runtime context overflow"}\n',
            ],
            stderr_lines=[],
            rc=1,
        ),
    )
    res_run_err = SessionResources(106)
    with isolated_controller._lock:
        isolated_controller._session_gen = 106
        isolated_controller._session["status"] = "starting"
        isolated_controller._session["flags"]["provider"] = "aimlapi"
        isolated_controller._session["last_error"] = None
    isolated_controller._run_session_thread(106, res_run_err)
    st_run_err = isolated_controller.get_state()["session"]
    assert st_run_err["status"] == "error"
    assert "Runtime context overflow" in (st_run_err["last_error"] or "")

    # 2. Handoff error (status="error") + clean rc=0 must NOT flip session to "stopped".
    def _fail_handoff_popen(*_a, **_kw):
        proc = _FakeProc(
            stdout_lines=['{"event":"ready","tools":["bash"]}\n'],
            stderr_lines=[],
            rc=0,
        )
        proc.stdin.close()
        return proc

    monkeypatch.setenv("OPENAI_API_KEY", "sk-handoff-fail")
    monkeypatch.setattr("qwen_ui_server.controller.subprocess.Popen", _fail_handoff_popen)
    tok_before = isolated_controller._assessment_tool_token
    res_handoff = SessionResources(103)
    with isolated_controller._lock:
        isolated_controller._session_gen = 103
        isolated_controller._session["status"] = "starting"
        isolated_controller._session["flags"]["provider"] = "openai"
        isolated_controller._session["last_error"] = None
    isolated_controller._run_session_thread(103, res_handoff)
    st_handoff = isolated_controller.get_state()["session"]
    assert st_handoff["status"] == "error"
    assert st_handoff["last_error"]
    assert not isolated_controller.authorize_assessment_tool(tok_before)

    # 3. Exit code 137 with empty stderr explains SIGKILL / possible memory limit.
    monkeypatch.setattr(
        "qwen_ui_server.controller.subprocess.Popen",
        lambda *_a, **_kw: _FakeProc(
            stdout_lines=['{"event":"ready","tools":["bash"]}\n'],
            stderr_lines=[],
            rc=137,
        ),
    )
    res_oom = SessionResources(104)
    with isolated_controller._lock:
        isolated_controller._session_gen = 104
        isolated_controller._session["status"] = "starting"
        isolated_controller._session["flags"]["provider"] = "aimlapi"
        isolated_controller._session["last_error"] = None
    isolated_controller._run_session_thread(104, res_oom)
    st_oom = isolated_controller.get_state()["session"]
    assert st_oom["status"] == "error"
    assert "137" in (st_oom["last_error"] or "")
    assert "SIGKILL" in (st_oom["last_error"] or "")

    # 4. Timeout in probe_llm during an active session never tears down the running session.
    class _TimeoutOpener:
        def open(self, *_args, **_kwargs):
            raise TimeoutError("timed out")

    isolated_controller.set_api_key("sk-aiml-probe-test", provider="aimlapi")
    with isolated_controller._lock:
        isolated_controller._session_gen = 105
        isolated_controller._session["status"] = "running"
        isolated_controller._session["last_error"] = None
        isolated_controller._opener = _TimeoutOpener()  # type: ignore[assignment]
    monkeypatch.setattr(isolated_controller, "_probe_docker", lambda: {"ok": True, "detail": "ok"})
    health = isolated_controller.refresh_health()
    assert health["llm"]["ok"] is False
    assert "timed out" in health["llm"]["detail"]
    assert isolated_controller.get_state()["session"]["status"] == "running"


def test_retention_deadline_watch_files_and_per_stage_staleness(tmp_path, monkeypatch):
    """Verify raised retention/deadline constants, host-only removal from WATCH_FILES, and per-stage staleness."""
    from qwen_ui_server.constants import DEFAULT_ASSESSMENT_DEADLINE_SECONDS

    assert MAX_MESSAGES == 2000
    assert MAX_LOGS == 4000
    assert DEFAULT_ASSESSMENT_DEADLINE_SECONDS == 60.0
    assert not any(p.startswith("qwen_ui_server/") for p in ui_server.WATCH_FILES)

    for rel in ("Dockerfile", "requirements-shell.txt", "requirements.txt", "qwen_common.py", "client.py", "shell.py", "start", "package.json", "package-lock.json"):
        p = tmp_path / rel
        p.write_text("# base\n", encoding="utf-8")
        os.utime(p, (1700000000, 1700000000))
    qc_dir = tmp_path / "qwen_client"
    qc_dir.mkdir()
    qc_cfg = qc_dir / "config.py"
    qc_cfg.write_text("# client newer than shell\n", encoding="utf-8")
    os.utime(qc_cfg, (1750000000, 1750000000))

    monkeypatch.setattr(
        docker_probe.subprocess,
        "run",
        lambda *_a, **_kw: types.SimpleNamespace(returncode=0, stdout="[]\n", stderr=""),
    )
    monkeypatch.setattr(
        docker_probe,
        "resolve_apparmor_status",
        lambda *_a, **_kw: (False, False),
    )
    # Shell built before qwen_client edit (1720M), client built after qwen_client edit (1780M) -> NOT stale!
    monkeypatch.setattr(
        docker_probe,
        "docker_image_created",
        lambda img: "2025-05-01T00:00:00Z" if "shell" in img else "2026-06-01T00:00:00Z",
    )
    # Use deterministic numeric timestamps via parse_iso_ts monkeypatch
    monkeypatch.setattr(
        docker_probe,
        "parse_iso_ts",
        lambda raw: 1720000000 if raw.startswith("2025") else 1780000000,
    )
    info_ok, _, _ = docker_probe.probe_docker(
        tmp_path, building=False, cached_apparmor_ok=False
    )
    assert info_ok["image_stale"] is False

    # Editing shell.py after shell build timestamp triggers staleness
    os.utime(tmp_path / "shell.py", (1730000000, 1730000000))
    info_stale, _, _ = docker_probe.probe_docker(
        tmp_path, building=False, cached_apparmor_ok=False
    )
    assert info_stale["image_stale"] is True
    assert "shell.py" in info_stale["detail"]


def test_shell_and_client_resource_limits_rm_and_tool_env_forwarding(
    tmp_path, monkeypatch
):
    """Verify --rm on shell, QWEN_*_MEMORY/SWAP/CPUS wiring, tool/shell env forwarding, and SSL_CERT_FILE mount."""
    for var in (
        "QWEN_SHELL_MEMORY",
        "QWEN_SHELL_MEMORY_SWAP",
        "QWEN_SHELL_CPUS",
        "QWEN_CLIENT_MEMORY",
        "QWEN_CLIENT_MEMORY_SWAP",
        "QWEN_CLIENT_CPUS",
        "SSL_CERT_FILE",
    ):
        monkeypatch.delenv(var, raising=False)

    shell_def = build_shell_container_cmd(
        shell_name="s-def",
        ipc_vol="v-def",
        net_mode="none",
        shell_image=SHELL_IMAGE_NAME,
    )
    assert "--rm" in shell_def
    assert shell_def[shell_def.index("--memory") + 1] == "2g"
    assert shell_def[shell_def.index("--memory-swap") + 1] == "2g"
    assert shell_def[shell_def.index("--cpus") + 1] == "2"
    for shell_var in (
        "QWEN_SHELL_TIMEOUT",
        "QWEN_SHELL_MAX_OUTPUT_BYTES",
        "QWEN_SHELL_RLIMIT_AS",
        "QWEN_SHELL_RLIMIT_FSIZE",
        "QWEN_SHELL_RLIMIT_NOFILE",
        "QWEN_SHELL_RLIMIT_NPROC",
    ):
        idx = shell_def.index(shell_var)
        assert idx > 0 and shell_def[idx - 1] == "-e"

    monkeypatch.setenv("QWEN_SHELL_MEMORY", "3g")
    monkeypatch.setenv("QWEN_SHELL_CPUS", "4")
    monkeypatch.setenv("QWEN_CLIENT_MEMORY", "6g")
    monkeypatch.setenv("QWEN_CLIENT_MEMORY_SWAP", "8g")
    monkeypatch.setenv("QWEN_CLIENT_CPUS", "3")
    ca_file = tmp_path / "custom-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    os.chmod(ca_file, 0o644)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))

    shell_ovr = build_shell_container_cmd(
        shell_name="s-ovr",
        ipc_vol="v-ovr",
        net_mode="none",
        shell_image=SHELL_IMAGE_NAME,
    )
    assert shell_ovr[shell_ovr.index("--memory") + 1] == "3g"
    assert shell_ovr[shell_ovr.index("--memory-swap") + 1] == "3g"
    assert shell_ovr[shell_ovr.index("--cpus") + 1] == "4"

    client_ovr = build_client_container_cmd(
        base_dir=REPO_ROOT,
        scope_path=tmp_path / "SCOPE.md",
        client_name="c-ovr",
        ipc_vol="v-ovr",
        flags={"provider": "aimlapi", "security": "seccomp"},
        apparmor_loaded=False,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image=CLIENT_IMAGE_NAME,
        enable_assessment_tool=True,
    )
    assert client_ovr[client_ovr.index("--memory") + 1] == "6g"
    assert client_ovr[client_ovr.index("--memory-swap") + 1] == "8g"
    assert client_ovr[client_ovr.index("--cpus") + 1] == "3"
    for cli_var in (
        "QWEN_TOOL_CALL_TIMEOUT",
        "QWEN_TOOL_OUTPUT_MAX_CHARS",
        "QWEN_MAX_ASSESSMENT_RUNS",
        "QWEN_ASSESSMENT_RPC_TIMEOUT",
    ):
        idx = client_ovr.index(cli_var)
        assert idx > 0 and client_ovr[idx - 1] == "-e"
    assert f"{ca_file.resolve()}:/etc/ssl/certs/qwen-custom-ca.pem:ro" in client_ovr
    assert "SSL_CERT_FILE=/etc/ssl/certs/qwen-custom-ca.pem" in client_ovr

    # Unreadable 0600 SSL_CERT_FILE is rejected with warning (unless running as root/ACL)
    ca_priv = tmp_path / "priv-ca.pem"
    ca_priv.write_text("SECRET\n", encoding="utf-8")
    os.chmod(ca_priv, 0o600)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_priv))
    if os.geteuid() != 0:
        ssl_logs = []
        client_priv = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="c-priv",
            ipc_vol="v-priv",
            flags={"provider": "aimlapi", "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            log_fn=lambda _s, m: ssl_logs.append(m),
        )
        assert not any("qwen-custom-ca.pem" in part for part in client_priv)
        assert any("SSL_CERT_FILE" in msg for msg in ssl_logs)


def test_probe_llm_timeout_and_active_phase_busy_handling(isolated_controller):
    """probe_llm/fetch_llm_models use 10s timeout and treat active-phase 503/timeout as ok=True busy."""
    import io
    import urllib.error

    seen_timeouts: list[float] = []

    class _RecordingOpener:
        def __init__(self, exc_factory):
            self._exc_factory = exc_factory

        def open(self, _req, timeout=None):
            seen_timeouts.append(timeout)
            raise self._exc_factory()

    # 1. fetch_llm_models passes timeout=10.0
    st, _ = fetch_llm_models(
        _RecordingOpener(lambda: TimeoutError("timed out")),  # type: ignore[arg-type]
        provider="openai",
        resolved_url="http://127.0.0.1:8080/v1",
        api_key="sk-local",
    )
    assert st == 200
    assert seen_timeouts == [10.0]

    # 2. Direct probe_llm: active phase tolerates 503 and TimeoutError / URLError(TimeoutError), rejects 401
    for exc_factory in (
        lambda: urllib.error.HTTPError(
            "http://127.0.0.1:8080/v1/models", 503, "Loading", None, io.BytesIO(b"busy")
        ),
        lambda: TimeoutError("timed out"),
        lambda: urllib.error.URLError(TimeoutError("read timed out")),
    ):
        for active_phase in ("thinking", "streaming", "running_tool"):
            res_busy = probe_llm(
                _RecordingOpener(exc_factory),  # type: ignore[arg-type]
                provider="openai",
                active_url="http://127.0.0.1:8080/v1",
                active_model="local-gguf",
                api_key="sk-local",
                key_source="session",
                session_phase=active_phase,
            )
            assert res_busy["ok"] is True
        res_idle = probe_llm(
            _RecordingOpener(exc_factory),  # type: ignore[arg-type]
            provider="openai",
            active_url="http://127.0.0.1:8080/v1",
            active_model="local-gguf",
            api_key="sk-local",
            key_source="session",
            session_phase="idle",
        )
        assert res_idle["ok"] is False

    res_auth = probe_llm(
        _RecordingOpener(
            lambda: urllib.error.HTTPError(
                "http://127.0.0.1:8080/v1/models", 401, "Unauthorized", None, io.BytesIO(b"")
            )
        ),  # type: ignore[arg-type]
        provider="openai",
        active_url="http://127.0.0.1:8080/v1",
        active_model="local-gguf",
        api_key="sk-bad",
        key_source="session",
        session_phase="thinking",
    )
    assert res_auth["ok"] is False

    # 3. HealthCoordinator passes active phase only when session status is running
    isolated_controller.set_api_key("sk-local", provider="openai")
    with isolated_controller._lock:
        isolated_controller._session["status"] = "running"
        isolated_controller._session["phase"] = "thinking"
        isolated_controller._session["flags"]["provider"] = "openai"
        isolated_controller._session["flags"]["base_url"] = "http://127.0.0.1:8080/v1"
        isolated_controller._opener = _RecordingOpener(lambda: TimeoutError("busy"))  # type: ignore[assignment]
    res_coord = isolated_controller._probe_llm()
    assert res_coord["ok"] is True


def test_start_session_invalidates_health_llm_on_model_change(
    isolated_controller, monkeypatch
):
    """start_session_with_status resets health.llm.ok when model changes."""
    monkeypatch.setattr(isolated_controller, "_stop_session_under_lifecycle_lock", lambda **_kw: None)
    monkeypatch.setattr(isolated_controller, "_run_session_thread", lambda *_a, **_kw: None)
    isolated_controller.set_api_key("sk-model-change", provider="openai")

    with isolated_controller._lock:
        isolated_controller._health["llm"].update(
            {
                "ok": True,
                "provider": "openai",
                "url": "https://api.openai.com/v1",
                "model": "gpt-4o-mini",
                "detail": "Доступен",
            }
        )

    st_same, _ = isolated_controller.start_session_with_status(
        {"provider": "openai", "model": "gpt-4o-mini"}
    )
    assert st_same == 200
    assert isolated_controller.get_state()["health"]["llm"]["ok"] is True

    st_changed, _ = isolated_controller.start_session_with_status(
        {"provider": "openai", "model": "gpt-4o"}
    )
    assert st_changed == 200
    llm_after = isolated_controller.get_state()["health"]["llm"]
    assert llm_after["ok"] is False
    assert llm_after["model"] == "gpt-4o"
    assert llm_after["detail"] == "Проверка не выполнялась"


def test_opt_in_bridge_uds_relay_helpers_and_cleanup(tmp_path):
    """Verify opt-in UDS helpers keep default host.docker.internal intact and rewrite only matching UDS ports."""
    from qwen_common import should_send_api_key
    from qwen_ui_server.docker_ops import (
        extract_loopback_target,
        rewrite_loopback_url_for_uds,
    )

    assert extract_loopback_target("https://api.openai.com/v1") is None
    assert extract_loopback_target("http://127.0.0.1:11434/v1") == (
        "TCP4:127.0.0.1:11434",
        11434,
        11434,
    )
    assert extract_loopback_target("http://localhost:8080/v1") == (
        "TCP:localhost:8080",
        8080,
        8080,
    )
    assert extract_loopback_target("http://[::1]:11434/v1") == (
        "TCP6:[::1]:11434",
        11434,
        11434,
    )
    assert extract_loopback_target("http://[::ffff:127.0.0.1]:8080/v1") == (
        "TCP4:127.0.0.1:8080",
        8080,
        8080,
    )
    assert extract_loopback_target("http://127.0.0.1/v1") == (
        "TCP4:127.0.0.1:80",
        80,
        18080,
    )

    assert rewrite_loopback_url_for_uds(
        "http://localhost:11434/v1", target_port=11434, listen_port=11434
    ) == ("http://127.0.0.1:11434/v1", True)
    assert rewrite_loopback_url_for_uds(
        "http://[::1]:80/v1", target_port=80, listen_port=18080
    ) == ("http://127.0.0.1:18080/v1", True)
    assert should_send_api_key("http://127.0.0.1:11434/v1") is True
    assert should_send_api_key("http://host.docker.internal:11434/v1") is False

    uds_dir = tmp_path / "uds"
    uds_dir.mkdir()
    cmd_uds = build_client_container_cmd(
        base_dir=REPO_ROOT,
        scope_path=tmp_path / "SCOPE.md",
        client_name="c-uds",
        ipc_vol="v-uds",
        flags={
            "provider": "openai",
            "base_url": "http://localhost:11434/v1",
            "security": "seccomp",
        },
        apparmor_loaded=False,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image=CLIENT_IMAGE_NAME,
        uds_socket_dir=uds_dir,
        uds_target_port=11434,
        uds_listen_port=11434,
    )
    assert f"{uds_dir}:/llm-uds:ro" in cmd_uds
    assert "QWEN_LLM_UDS_SOCKET=/llm-uds/llm.sock" in cmd_uds
    assert "QWEN_LLM_UDS_PORT=11434" in cmd_uds
    assert cmd_uds[cmd_uds.index("--base-url") + 1] == "http://127.0.0.1:11434/v1"

    warnings: list[str] = []
    env_uds = build_child_env(
        provider="openai",
        model="local",
        base_url="http://localhost:11434/v1",
        api_key_override=None,
        uds_target_port=11434,
        uds_listen_port=11434,
        warnings_out=warnings,
    )
    assert env_uds["LLM_BASE_URL"] == "http://127.0.0.1:11434/v1"
    assert warnings == []

    # SessionResources cleans up registered uds_relay
    closed = {"done": False}
    res = SessionResources(99)
    res.uds_relay = types.SimpleNamespace(close=lambda: closed.__setitem__("done", True))  # type: ignore[assignment]
    res.cleanup_once()
    assert closed["done"] is True


def test_wave3_llm_tuning_flags_validation_child_env_and_session_sync(
    isolated_controller, tmp_path, monkeypatch
):
    """Verify nullable LLM tuning flags validation, child_env mapping, UDS flag, and CLI args."""
    from qwen_common import DEFAULT_CLOUD_MAX_TOOL_STEPS, history_limit_for_provider
    from qwen_ui_server import cli, session_supervisor

    init_flags = isolated_controller.get_state()["session"]["flags"]
    for nullable_key in (
        "max_steps",
        "read_timeout",
        "max_tokens",
        "history_limit",
        "token_limit",
        "temperature",
    ):
        assert init_flags[nullable_key] is None
    assert init_flags["local_llm_uds"] is False
    assert init_flags["host_network"] is False

    valid_req = {
        "max_steps": 500,
        "read_timeout": 1800,
        "max_tokens": 32768,
        "history_limit": 262144,
        "token_limit": 65536,
        "temperature": 0.6,
        "local_llm_uds": True,
        "host_network": False,
    }
    validated, err = isolated_controller._validate_session_flags(init_flags, valid_req)
    assert err is None and validated is not None
    assert validated["max_steps"] == 500
    assert validated["read_timeout"] == 1800.0 and isinstance(validated["read_timeout"], float)
    assert validated["max_tokens"] == 32768
    assert validated["history_limit"] == 262144
    assert validated["token_limit"] == 65536
    assert validated["temperature"] == 0.6
    assert validated["local_llm_uds"] is True

    # Clearing via None or "" resets nullable fields back to None
    cleared, err_clr = isolated_controller._validate_session_flags(
        validated,
        {
            "max_steps": None,
            "read_timeout": "",
            "max_tokens": "  ",
            "history_limit": None,
            "token_limit": "",
            "temperature": None,
            "local_llm_uds": False,
        },
    )
    assert err_clr is None and cleared is not None
    for nullable_key in (
        "max_steps",
        "read_timeout",
        "max_tokens",
        "history_limit",
        "token_limit",
        "temperature",
    ):
        assert cleared[nullable_key] is None
    assert cleared["local_llm_uds"] is False

    # Boundary & type rejections
    invalid_cases = [
        {"max_steps": 0},
        {"max_steps": 2001},
        {"max_steps": True},
        {"max_steps": 12.5},
        {"max_steps": "300"},
        {"read_timeout": 9.9},
        {"read_timeout": 7200.1},
        {"read_timeout": False},
        {"read_timeout": float("nan")},
        {"read_timeout": float("inf")},
        {"max_tokens": 127},
        {"max_tokens": 262145},
        {"history_limit": 4095},
        {"history_limit": 10485761},
        {"token_limit": 511},
        {"token_limit": 2097153},
        {"temperature": -0.1},
        {"temperature": 2.1},
        {"temperature": "0.5"},
        {"local_llm_uds": "true"},
    ]
    for bad in invalid_cases:
        out, bad_err = isolated_controller._validate_session_flags(init_flags, bad)
        assert out is None and bad_err, f"Expected error for {bad!r}"

    # build_child_env mapping + host env fallback
    for var in (
        "LLM_MAX_STEPS",
        "LLM_READ_TIMEOUT",
        "LLM_MAX_TOKENS",
        "LLM_HISTORY_LIMIT",
        "LLM_TOKEN_LIMIT",
        "LLM_TEMPERATURE",
        "QWEN_LOCAL_LLM_UDS",
    ):
        monkeypatch.delenv(var, raising=False)

    env_set = build_child_env(
        provider="openai",
        model="gpt-4o-mini",
        base_url="",
        api_key_override=None,
        flags=validated,
    )
    assert env_set["LLM_MAX_STEPS"] == "500"
    assert env_set["LLM_READ_TIMEOUT"] == "1800.0"
    assert env_set["LLM_MAX_TOKENS"] == "32768"
    assert env_set["LLM_HISTORY_LIMIT"] == "262144"
    assert env_set["LLM_TOKEN_LIMIT"] == "65536"
    assert env_set["LLM_TEMPERATURE"] == "0.6"
    assert env_set["QWEN_LOCAL_LLM_UDS"] == "1"

    monkeypatch.setenv("LLM_MAX_STEPS", "222")
    monkeypatch.setenv("LLM_TEMPERATURE", "0.2")
    env_fallback = build_child_env(
        provider="openai",
        model="gpt-4o-mini",
        base_url="",
        api_key_override=None,
        flags=cleared,
    )
    assert env_fallback["LLM_MAX_STEPS"] == "222"
    assert env_fallback["LLM_TEMPERATURE"] == "0.2"
    assert env_fallback["LLM_HISTORY_LIMIT"] == str(history_limit_for_provider("openai"))
    assert "LLM_READ_TIMEOUT" not in env_fallback
    assert "LLM_TOKEN_LIMIT" not in env_fallback
    assert "QWEN_LOCAL_LLM_UDS" not in env_fallback

    # start_session_with_status syncs history_limit & max_steps
    monkeypatch.setattr(
        isolated_controller, "_stop_session_under_lifecycle_lock", lambda **_kw: None
    )
    monkeypatch.setattr(
        isolated_controller, "_run_session_thread", lambda *_a, **_kw: None
    )
    st, err_s = isolated_controller.start_session_with_status(
        {"provider": "openai", "history_limit": 65536, "max_steps": 450}
    )
    assert st == 200 and err_s is None
    sess_set = isolated_controller.get_state()["session"]
    assert sess_set["history_limit"] == 65536
    assert sess_set["max_steps"] == 450

    monkeypatch.delenv("LLM_MAX_STEPS", raising=False)
    st2, err_s2 = isolated_controller.start_session_with_status(
        {"history_limit": "", "max_steps": None}
    )
    assert st2 == 200 and err_s2 is None
    sess_clr = isolated_controller.get_state()["session"]
    assert sess_clr["history_limit"] == history_limit_for_provider("openai")
    assert sess_clr["max_steps"] == DEFAULT_CLOUD_MAX_TOOL_STEPS

    # local_llm_uds=True flag triggers start_loopback_uds_relay in run_session_thread
    ctrl_uds = AppController(base_dir=tmp_path, token="tok-uds")
    try:
        monkeypatch.delenv("QWEN_LOCAL_LLM_UDS", raising=False)
        monkeypatch.setattr(
            ctrl_uds,
            "_probe_docker",
            lambda: {
                "ok": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
                "apparmor_loaded": False,
                "apparmor_enabled": False,
                "selinux": False,
                "rootless": False,
            },
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.cleanup_session_resources", lambda *_a, **_kw: None
        )
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.run",
            lambda cmd, **_kw: types.SimpleNamespace(
                returncode=0,
                stdout="ipc-uds\n" if cmd[:3] == ["docker", "volume", "create"] else "sh-uds\n",
                stderr="",
            ),
        )
        uds_calls: list[tuple[str, int, int]] = []
        seen_child_envs: list[dict] = []

        class _FakeRelay:
            socket_dir = str(tmp_path / "uds-dir")
            target_port = 8080
            listen_port = 8080

            def close(self):
                pass

        def fake_uds_relay(target, *, target_port, listen_port, rootless=False):
            uds_calls.append((target, target_port, listen_port))
            return _FakeRelay()

        monkeypatch.setattr(session_supervisor, "start_loopback_uds_relay", fake_uds_relay)
        monkeypatch.setattr(
            "qwen_ui_server.controller.subprocess.Popen",
            lambda cmd, **kw: (
                seen_child_envs.append(dict(kw.get("env") or {}))
                or _FakeProc(stdout_lines=['{"event":"ready","tools":["bash"]}\n'], rc=0)
            ),
        )
        res_uds = SessionResources(201)
        with ctrl_uds._lock:
            ctrl_uds._session_gen = 201
            ctrl_uds._session["status"] = "starting"
            ctrl_uds._session["flags"].update(
                {
                    "provider": "openai",
                    "base_url": "http://127.0.0.1:8080/v1",
                    "local_llm_uds": True,
                    "host_network": False,
                    "max_steps": 120,
                }
            )
        ctrl_uds._run_session_thread(201, res_uds)
        assert uds_calls == [("TCP4:127.0.0.1:8080", 8080, 8080)]
        assert seen_child_envs[0]["QWEN_LOCAL_LLM_UDS"] == "1"
        assert seen_child_envs[0]["LLM_MAX_STEPS"] == "120"
    finally:
        ctrl_uds.shutdown()

    # CLI parser & validation
    assert cli.main(["--max-steps", "9999"]) == 2
    assert cli.main(["--temperature", "3.5"]) == 2
    parsed = cli.build_arg_parser().parse_args(
        ["--local-llm-uds", "--max-steps", "400", "--temperature", "0.5"]
    )
    assert parsed.local_llm_uds is True
    assert parsed.max_steps == 400
    assert parsed.temperature == 0.5


def test_wave3_rpc_events_reasoning_step_limit_retry_and_partial_error_preservation(
    isolated_controller, monkeypatch
):
    """Verify Wave 2 RPC events (reasoning_delta, step_progress, step_limit, retry, partial error)."""
    isolated_controller.set_api_key("sk-wave3-rpc", provider="aimlapi")
    monkeypatch.setattr(
        isolated_controller, "_send_rpc_cmd", lambda *_a, **_kw: (True, None)
    )
    init_sess = isolated_controller.get_state()["session"]
    assert init_sess["step"] == 0
    assert init_sess["step_limit_reached"] is False
    assert init_sess["max_steps"] >= 1

    with isolated_controller._lock:
        isolated_controller._session_gen = 1
        isolated_controller._session["status"] = "starting"

    q, _ = isolated_controller.subscribe_with_snapshot()
    try:
        # 1. ready syncs max_steps and resets step / step_limit_reached
        isolated_controller._handle_rpc_event(
            1, {"event": "ready", "max_steps": 150, "tools": ["bash"]}
        )
        while not q.empty():
            q.get_nowait()
        st_ready = isolated_controller.get_state()["session"]
        assert st_ready["status"] == "running"
        assert st_ready["max_steps"] == 150
        assert st_ready["step"] == 0
        assert st_ready["step_limit_reached"] is False

        # 2. step_progress updates step/max_steps and emits session_status
        isolated_controller._handle_rpc_event(
            1, {"event": "step_progress", "step": 3, "max_steps": 150}
        )
        ev_name, ev_json = q.get(timeout=1.0)
        assert ev_name == "session_status"
        ev_sess = json.loads(ev_json)["session"]
        assert ev_sess["step"] == 3 and ev_sess["max_steps"] == 150

        # 3. reasoning_delta without assistant_start creates msg, keeps phase="thinking"
        isolated_controller._handle_rpc_event(1, {"event": "status", "state": "thinking"})
        while not q.empty():
            q.get_nowait()
        isolated_controller._handle_rpc_event(
            1, {"event": "reasoning_delta", "id": "m-think", "delta": "First "}
        )
        ev_r1, pl_r1 = q.get(timeout=1.0)
        assert ev_r1 == "message"
        p1 = json.loads(pl_r1)
        assert p1["session"]["phase"] == "thinking"
        assert p1["message"]["reasoning"] == "First "
        assert p1["message"]["streaming"] is True

        # Subsequent reasoning_delta publishes SSE reasoning_delta
        isolated_controller._handle_rpc_event(
            1, {"event": "reasoning_delta", "id": "m-think", "delta": "thought"}
        )
        ev_r2, pl_r2 = q.get(timeout=1.0)
        assert ev_r2 == "reasoning_delta"
        p2 = json.loads(pl_r2)
        assert p2 == {"id": "m-think", "delta": "thought", "state_seq": p2["state_seq"]}
        assert isolated_controller.get_state()["session"]["phase"] == "thinking"

        # 4. retry before content streamed resets msg["reasoning"] and logs warning
        isolated_controller._handle_rpc_event(
            1, {"event": "retry", "attempt": 1, "max_retries": 3, "reason": "503"}
        )
        retry_events = []
        while not q.empty():
            retry_events.append(q.get_nowait())
        assert [e[0] for e in retry_events] == ["message", "log"]
        assert json.loads(retry_events[0][1])["message"]["reasoning"] == ""
        assert isolated_controller.get_state()["messages"][0]["reasoning"] == ""

        # 5. assistant saves reasoning, truncated, incomplete_stream
        isolated_controller._handle_rpc_event(
            1, {"event": "reasoning_delta", "id": "m-think", "delta": "Fresh thought"}
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m-think", "delta": "Answer"}
        )
        assert isolated_controller.get_state()["session"]["phase"] == "streaming"
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "m-think",
                "content": "Answer",
                "reasoning": "Fresh thought",
                "truncated": True,
                "incomplete_stream": True,
                "finish_reason": "length",
            },
        )
        m_done = isolated_controller.get_state()["messages"][0]
        assert m_done["reasoning"] == "Fresh thought"
        assert m_done["truncated"] is True
        assert m_done["incomplete_stream"] is True
        assert m_done["streaming"] is False

        # 6. step_limit after assistant notice (rpc.py order) attaches step_limit=True
        notice_text = "Достигнут лимит шагов за один запрос (150)."
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_start", "id": "step_limit_abc"}
        )
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "step_limit_abc",
                "content": notice_text,
                "tool_calls": [],
            },
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "step_limit", "steps": 150, "message": notice_text}
        )
        st_sl = isolated_controller.get_state()
        assert st_sl["session"]["step_limit_reached"] is True
        assert st_sl["messages"][-1]["id"] == "step_limit_abc"
        assert st_sl["messages"][-1]["step_limit"] is True

        # step_limit before assistant notice (reverse order) does not duplicate notice
        rev_notice = "Достигнут лимит шагов (150)."
        before_cnt = len(isolated_controller.get_state()["messages"])
        isolated_controller._handle_rpc_event(
            1, {"event": "step_limit", "steps": 150, "message": rev_notice}
        )
        isolated_controller._handle_rpc_event(
            1,
            {
                "event": "assistant",
                "id": "step_limit_rev",
                "content": rev_notice,
                "tool_calls": [],
            },
        )
        msgs_rev = isolated_controller.get_state()["messages"]
        assert len(msgs_rev) == before_cnt + 1
        assert msgs_rev[-1]["id"] == "step_limit_rev"
        assert msgs_rev[-1]["step_limit"] is True

        # send_prompt clears step_limit_reached and resets step
        isolated_controller._handle_rpc_event(1, {"event": "status", "state": "idle"})
        code, _ = isolated_controller.send_prompt("продолжай")
        assert code == 200
        st_after_prompt = isolated_controller.get_state()["session"]
        assert st_after_prompt["step_limit_reached"] is False
        assert st_after_prompt["step"] == 0

        # 7. _on_error: drops ONLY when content & reasoning empty & not partial; preserves partial!
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_start", "id": "m-empty-err"}
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "error", "id": "m-empty-err", "message": "boom", "partial": False}
        )
        ids_after_empty = [m.get("id") for m in isolated_controller.get_state()["messages"]]
        assert "m-empty-err" not in ids_after_empty

        # Preserved when reasoning is non-empty even if content is empty and partial=False
        isolated_controller._handle_rpc_event(1, {"event": "status", "state": "thinking"})
        isolated_controller._handle_rpc_event(
            1, {"event": "reasoning_delta", "id": "m-r-err", "delta": "Partial thinking"}
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "error", "id": "m-r-err", "message": "drop", "partial": False}
        )
        msgs_r_err = isolated_controller.get_state()["messages"]
        preserved_r = next(m for m in msgs_r_err if m.get("id") == "m-r-err")
        assert preserved_r["streaming"] is False
        assert preserved_r["interrupted"] is True
        assert preserved_r["reasoning"] == "Partial thinking"

        # Preserved when partial=True or content non-empty
        isolated_controller._handle_rpc_event(1, {"event": "status", "state": "thinking"})
        isolated_controller._handle_rpc_event(
            1, {"event": "assistant_delta", "id": "m-c-err", "delta": "Partial answer"}
        )
        isolated_controller._handle_rpc_event(
            1, {"event": "error", "id": "m-c-err", "message": "eof", "partial": True}
        )
        msgs_c_err = isolated_controller.get_state()["messages"]
        preserved_c = next(m for m in msgs_c_err if m.get("id") == "m-c-err")
        assert preserved_c["streaming"] is False
        assert preserved_c["interrupted"] is True
        assert preserved_c["content"] == "Partial answer"
    finally:
        isolated_controller.remove_subscriber(q)


def test_wave3_state_since_seq_and_sse_fast_disconnect_cleanup(running_server):
    """Verify GET /api/state?since_seq= delta short-circuit and fast SSE disconnect cleanup."""
    srv, ctrl, base = running_server
    with httpx.Client(trust_env=False) as client:
        r_full = client.get(
            f"{base}/api/state", headers={"X-Qwen-Token": ctrl.token}
        )
        assert r_full.status_code == 200
        seq = r_full.json()["state_seq"]

        r_same = client.get(
            f"{base}/api/state?since_seq={seq}",
            headers={"X-Qwen-Token": ctrl.token},
        )
        assert r_same.status_code == 200
        assert r_same.json() == {"unchanged": True, "state_seq": seq}

        r_old = client.get(
            f"{base}/api/state?since_seq={seq - 1}",
            headers={"X-Qwen-Token": ctrl.token},
        )
        assert r_old.status_code == 200
        assert "unchanged" not in r_old.json()
        assert "messages" in r_old.json()

        r_bad = client.get(
            f"{base}/api/state?since_seq=not-an-int",
            headers={"X-Qwen-Token": ctrl.token},
        )
        assert r_bad.status_code == 200
        assert "messages" in r_bad.json()

        # Mutating SCOPE.md on disk increments state_seq so since_seq returns full state
        ctrl.scope_path.write_text("## Updated\n", encoding="utf-8")
        r_scope_changed = client.get(
            f"{base}/api/state?since_seq={seq}",
            headers={"X-Qwen-Token": ctrl.token},
        )
        assert r_scope_changed.status_code == 200
        assert "unchanged" not in r_scope_changed.json()
        assert r_scope_changed.json()["scope"]["content"] == "## Updated\n"

    # Abruptly closed raw TCP SSE client releases subscriber slot within ~2-3s (not 10s)
    srv.max_sse_subscribers = 1
    sock = socket.create_connection(("127.0.0.1", ctrl.port), timeout=3.0)
    sock.sendall(
        (
            f"GET /api/events HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{ctrl.port}\r\n"
            f"X-Qwen-Token: {ctrl.token}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
    )
    buf = b""
    deadline = time.monotonic() + 2.0
    while b"event: snapshot" not in buf and time.monotonic() < deadline:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    assert b"event: snapshot" in buf
    assert len(ctrl._subscribers) == 1

    sock.close()
    wait_until(
        lambda: len(ctrl._subscribers) == 0,
        timeout=3.5,
        message="Disconnected SSE subscriber was not removed",
    )
    assert len(ctrl._subscribers) == 0

    # Slot is immediately reusable for a new subscriber
    with httpx.Client(trust_env=False) as client:
        with client.stream(
            "GET",
            f"{base}/api/events",
            headers={"X-Qwen-Token": ctrl.token},
            timeout=2.0,
        ) as resp:
            assert resp.status_code == 200


def test_browser_ws_constants_and_watch_files():
    from qwen_ui_server import constants as c

    assert c.MAX_BROWSER_WS_CLIENTS == 4
    assert c.MAX_WS_FRAME_BYTES == 16 * 1024 * 1024
    assert c.WS_TICKET_TTL_SECONDS == 30.0
    assert "qwen_client/browser_proxy.py" in c.CLIENT_WATCH_FILES
    assert "qwen_client/browser_proxy.py" in c.WATCH_FILES


def test_rpc_reducer_tracks_active_tool_and_browser_takeover_without_leaking_typed_text(
    isolated_controller,
):
    ctrl = isolated_controller
    with ctrl._lock:
        ctrl._session_gen = 1
        ctrl._session["status"] = "running"

    ctrl._handle_rpc_event(1, {"event": "browser_takeover_changed", "enabled": True})
    assert ctrl.get_state()["session"]["browser_takeover"] is True

    ctrl._handle_rpc_event(1, {"event": "status", "state": "waiting_takeover"})
    assert ctrl.get_state()["session"]["phase"] == "waiting_takeover"

    ctrl._handle_rpc_event(
        1,
        {
            "event": "tool_start",
            "id": "t1",
            "name": "browser_navigate",
            "arguments": {"url": "https://user:supersecret@app.test/login"},
            "auto_approved": True,
        },
    )
    active = ctrl.get_state()["session"]["active_tool"]
    assert active["name"] == "browser_navigate"
    assert "supersecret" not in active["target"]
    assert "app.test/login" in active["target"]

    # browser_type must never copy typed secret text into active_tool.target
    ctrl._handle_rpc_event(
        1,
        {
            "event": "tool_start",
            "id": "t2",
            "name": "browser_type",
            "arguments": {"element": "Password field", "text": "MyP@ssw0rd!"},
            "auto_approved": False,
        },
    )
    active2 = ctrl.get_state()["session"]["active_tool"]
    assert active2["name"] == "browser_type"
    assert "MyP@ssw0rd!" not in active2["target"]
    assert "Password field" in active2["target"]

    ctrl._handle_rpc_event(
        1,
        {
            "event": "tool_result",
            "id": "t2",
            "name": "browser_type",
            "approved": True,
            "output": "ok",
        },
    )
    assert ctrl.get_state()["session"]["active_tool"] is None

    # Error during waiting_takeover resets phase to idle
    ctrl._handle_rpc_event(1, {"event": "status", "state": "waiting_takeover"})
    ctrl._handle_rpc_event(1, {"event": "error", "message": "boom"})
    assert ctrl.get_state()["session"]["phase"] == "idle"


def test_controller_ws_tickets_socket_tracking_and_set_browser_takeover(
    isolated_controller, tmp_path
):
    from qwen_ui_server.docker_ops import VncSocketDir

    ctrl = isolated_controller
    st_stopped, _ = ctrl.issue_ws_ticket()
    assert st_stopped == 409

    fake_vnc = VncSocketDir(
        parent_dir=str(tmp_path),
        vnc_dir=str(tmp_path),
        socket_path=str(tmp_path / "vnc.sock"),
    )
    sent_cmds = []
    ctrl._send_rpc_cmd = lambda payload, **_kw: (sent_cmds.append(payload) or True, None)

    with ctrl._lock:
        ctrl._session_gen = 5
        ctrl._session["status"] = "running"
        ctrl._session["phase"] = "waiting_takeover"
        ctrl._session["browser_enabled"] = True
        ctrl._vnc_socket_dir = fake_vnc

    st_ok, body = ctrl.issue_ws_ticket(ttl_seconds=30.0)
    assert st_ok == 200 and body["ttl_seconds"] == 30
    ticket = body["ticket"]

    ok1, gen1 = ctrl.consume_ws_ticket(ticket)
    assert ok1 is True and gen1 == 5
    # Single-use: second consume fails
    assert ctrl.consume_ws_ticket(ticket) == (False, None)

    a, b = socket.socketpair()
    try:
        assert ctrl.register_ws_connection(5, a, max_clients=1) is True
        assert ctrl.register_ws_connection(5, b, max_clients=1) is False  # cap enforced

        # Seccomp / disabled live browser returns 409 when toggling takeover
        with ctrl._lock:
            ctrl._session["browser_enabled"] = False
        st_disabled, err_disabled = ctrl.set_browser_takeover(True)
        assert st_disabled == 409
        assert err_disabled.get("error")

        with ctrl._lock:
            ctrl._session["browser_enabled"] = True
        st_tk, tk_body = ctrl.set_browser_takeover(True)
        assert st_tk == 200
        assert sent_cmds[-1] == {"cmd": "set_browser_takeover", "enabled": True}
        assert tk_body["session"]["browser_takeover"] is True

        # cancel_turn works during waiting_takeover
        st_can, _ = ctrl.cancel_turn()
        assert st_can == 200

        with ctrl._lock:
            ctrl.close_all_ws_connections_unlocked()
        assert ctrl.is_ws_session_active(5) is True  # session_gen still 5 until bumped
    finally:
        a.close()
        b.close()


def test_session_supervisor_creates_vnc_dir_for_auto_skips_for_seccomp_and_cleans_up(
    isolated_controller, tmp_path, monkeypatch
):
    from qwen_ui_server import session_supervisor as ss
    from qwen_ui_server.constants import CLIENT_IMAGE_NAME, SHELL_IMAGE_NAME
    from qwen_ui_server.docker_ops import SessionResources, VncSocketDir

    (tmp_path / "browser-seccomp.json").write_text("{}", encoding="utf-8")
    ctrl = isolated_controller
    seen_cmds = []
    created_dirs = []

    def fake_create_vnc_dir(*, rootless=False):
        d = tmp_path / f"vnc-{len(created_dirs)}"
        d.mkdir()
        vd = VncSocketDir(
            parent_dir=str(d), vnc_dir=str(d), socket_path=str(d / "vnc.sock")
        )
        created_dirs.append(vd)
        return vd

    monkeypatch.setattr(
        ctrl,
        "_probe_docker",
        lambda: {
            "ok": True,
            "image_exists": True,
            "client_image": CLIENT_IMAGE_NAME,
            "shell_image": SHELL_IMAGE_NAME,
            "apparmor_loaded": False,
            "apparmor_enabled": False,
            "selinux": False,
            "rootless": False,
        },
    )
    monkeypatch.setattr(ss, "create_vnc_socket_dir", fake_create_vnc_dir)
    monkeypatch.setattr(
        "qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False
    )
    monkeypatch.setattr(
        "qwen_ui_server.docker_ops.docker_rm_force", lambda *_a, **_kw: (True, "")
    )
    monkeypatch.setattr(
        "qwen_ui_server.docker_ops.docker_volume_rm", lambda *_a, **_kw: (True, "")
    )
    monkeypatch.setattr(
        "qwen_ui_server.controller.subprocess.run",
        lambda cmd, **_kw: types.SimpleNamespace(
            returncode=0,
            stdout="ipc-v\n" if cmd[:3] == ["docker", "volume", "create"] else "sh-cid\n",
            stderr="",
        ),
    )

    class _FakeProc:
        def __init__(self, cmd, **_kw):
            seen_cmds.append(cmd)
            self.stdin = types.SimpleNamespace(
                closed=False, write=lambda _s: None, flush=lambda: None, close=lambda: None
            )
            self.stdout = iter(['{"event":"ready","tools":["bash"]}\n'])
            self.stderr = iter([])

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return 0

    monkeypatch.setattr("qwen_ui_server.controller.subprocess.Popen", _FakeProc)

    with ctrl._lock:
        ctrl._health["docker"].update(
            {
                "ok": True,
                "image_exists": True,
                "client_image": CLIENT_IMAGE_NAME,
                "shell_image": SHELL_IMAGE_NAME,
            }
        )
        ctrl._session["flags"]["security"] = "auto"
        ctrl._session_gen = 30
        ctrl._session["status"] = "starting"
    ctrl._run_session_thread(30, SessionResources(30))
    assert any("QWEN_VNC_SOCKET=/vnc/vnc.sock" in c for c in seen_cmds[0])
    assert len(created_dirs) == 1
    assert not Path(created_dirs[0].parent_dir).exists()

    seen_cmds.clear()
    with ctrl._lock:
        ctrl._session["flags"]["security"] = "seccomp"
        ctrl._session_gen = 31
        ctrl._session["status"] = "starting"
    ctrl._run_session_thread(31, SessionResources(31))
    assert all("QWEN_VNC_SOCKET=/vnc/vnc.sock" not in c for c in seen_cmds[0])
    assert len(created_dirs) == 1  # skipped in seccomp


def _make_ws_masked_frame(opcode: int, payload: bytes, *, fin: bool = True, masked: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    mask_bit = 0x80 if masked else 0x00
    n = len(payload)
    if n < 126:
        header = bytes([b0, mask_bit | n])
    elif n < 65536:
        header = bytes([b0, mask_bit | 126]) + n.to_bytes(2, "big")
    else:
        header = bytes([b0, mask_bit | 127]) + n.to_bytes(8, "big")
    if not masked:
        return header + payload
    mask = b"\x37\xfa\x21\x3d"
    masked_payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return header + mask + masked_payload


def _read_ws_frame(sock: socket.socket, buf: bytearray, *, timeout: float = 3.0) -> tuple[int, bytes]:
    sock.settimeout(timeout)
    while len(buf) < 2:
        chunk = sock.recv(4096)
        assert chunk, "Unexpected EOF waiting for WS frame header"
        buf.extend(chunk)
    b0, b1 = buf[0], buf[1]
    assert (b1 & 0x80) == 0, "Server WS frame must not be masked"
    opcode = b0 & 0x0F
    length = b1 & 0x7F
    pos = 2
    if length == 126:
        while len(buf) < 4:
            buf.extend(sock.recv(4096))
        length = int.from_bytes(buf[2:4], "big")
        pos = 4
    elif length == 127:
        while len(buf) < 10:
            buf.extend(sock.recv(4096))
        length = int.from_bytes(buf[2:10], "big")
        pos = 10
    while len(buf) < pos + length:
        chunk = sock.recv(4096)
        assert chunk, "Unexpected EOF waiting for WS frame payload"
        buf.extend(chunk)
    payload = bytes(buf[pos : pos + length])
    del buf[: pos + length]
    return opcode, payload


def _read_http_response_head(sock: socket.socket, *, timeout: float = 3.0) -> tuple[bytes, bytearray]:
    sock.settimeout(timeout)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        assert chunk, f"Unexpected EOF reading HTTP headers (got {buf!r})"
        buf.extend(chunk)
    sep = buf.index(b"\r\n\r\n")
    head = bytes(buf[:sep])
    rest = bytearray(buf[sep + 4 :])
    return head, rest


def test_http_server_browser_ws_takeover_ticket_head_and_cswh_guards(running_server, tmp_path):
    import base64

    _srv, ctrl, base = running_server
    with httpx.Client(trust_env=False) as client:
        # HEAD /api/browser/ws -> 405 with Allow: GET
        r_head = client.head(f"{base}/api/browser/ws")
        assert r_head.status_code == 405
        assert r_head.headers.get("allow") == "GET"

        # POST /api/browser/takeover validation + 409 when inactive
        r_bad = client.post(
            f"{base}/api/browser/takeover",
            json={"enabled": "yes"},
            headers={"X-Qwen-Token": ctrl.token, "Origin": base},
        )
        assert r_bad.status_code == 400

        r_inact = client.post(
            f"{base}/api/browser/takeover",
            json={"enabled": True},
            headers={"X-Qwen-Token": ctrl.token, "Origin": base},
        )
        assert r_inact.status_code == 409

        r_tick_inact = client.post(
            f"{base}/api/browser/ws-ticket",
            headers={"X-Qwen-Token": ctrl.token, "Origin": base},
        )
        assert r_tick_inact.status_code == 409

    # Activate browser session and check CSWSH / RFC 6455 header validation
    writes: list[str] = []

    class _Stdin:
        closed = False

        def write(self, data: str) -> None:
            writes.append(data)

        def flush(self) -> None:
            return

    attach_mock_vnc(
        ctrl,
        tmp_path,
        session_gen=55,
        client_proc=types.SimpleNamespace(stdin=_Stdin(), poll=lambda: None),
        socket_name="vnc.sock",
    )

    with httpx.Client(trust_env=False) as client:
        r_tk = client.post(
            f"{base}/api/browser/takeover",
            json={"enabled": True},
            headers={"X-Qwen-Token": ctrl.token, "Origin": base},
        )
        assert r_tk.status_code == 200
        assert any("set_browser_takeover" in w for w in writes)

        r_ticket = client.post(
            f"{base}/api/browser/ws-ticket",
            headers={"X-Qwen-Token": ctrl.token, "Origin": base},
        )
        assert r_ticket.status_code == 200
        ticket = r_ticket.json()["ticket"]

    ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")

    def _raw_upgrade(headers_extra: str, query: str) -> bytes:
        with socket.create_connection(("127.0.0.1", ctrl.port), timeout=3.0) as s:
            req = (
                f"GET /api/browser/ws{query} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{ctrl.port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"{headers_extra}"
                f"\r\n"
            ).encode("ascii")
            s.sendall(req)
            head, _ = _read_http_response_head(s)
            return head

    # Cross-origin rejected (403)
    assert b" 403 " in _raw_upgrade("Origin: http://evil.invalid\r\n", f"?ticket={ticket}").splitlines()[0]
    # Missing Origin rejected (403)
    assert b" 403 " in _raw_upgrade("", f"?ticket={ticket}").splitlines()[0]
    # Sec-Fetch-Site cross-site rejected (403)
    assert b" 403 " in _raw_upgrade(
        f"Origin: {base}\r\nSec-Fetch-Site: cross-site\r\n", f"?ticket={ticket}"
    ).splitlines()[0]
    # Bad Sec-WebSocket-Key rejected (400) without burning valid ticket
    with socket.create_connection(("127.0.0.1", ctrl.port), timeout=3.0) as s:
        s.sendall(
            (
                f"GET /api/browser/ws?ticket={ticket} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{ctrl.port}\r\n"
                f"Origin: {base}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: not-16-bytes\r\n\r\n"
            ).encode("ascii")
        )
        head, _ = _read_http_response_head(s)
        assert b" 400 " in head.splitlines()[0]

    # Invalid ticket rejected (403)
    assert b" 403 " in _raw_upgrade(f"Origin: {base}\r\n", "?ticket=bogus-ticket").splitlines()[0]
    # Valid ticket is still present after rejected 403/400 header checks; without UDS listener returns 503 after 2s wait
    assert b" 503 " in _raw_upgrade(f"Origin: {base}\r\n", f"?ticket={ticket}").splitlines()[0]

    with ctrl._lock:
        ctrl._client_proc = None
        ctrl._session["status"] = "stopped"
        ctrl._session["browser_enabled"] = False
        ctrl._vnc_socket_dir = None


def test_http_server_browser_ws_proxy_ticket_origin_drain_and_teardown(running_server, tmp_path):
    import base64
    import hashlib
    from qwen_ui_server.constants import SECURITY_HEADERS

    _srv, ctrl, base = running_server
    sock_path = tmp_path / "vnc.sock"
    server_uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_uds.bind(str(sock_path))
    server_uds.listen(4)

    received_by_uds: list[bytes] = []
    recv_cond = threading.Condition()
    uds_accepted = threading.Event()
    stop_uds = threading.Event()

    def _handle_uds_conn(c: socket.socket) -> None:
        try:
            c.sendall(b"RFB 003.008\n")
            c.settimeout(0.2)
            while not stop_uds.is_set():
                try:
                    data = c.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not data:
                    break
                with recv_cond:
                    received_by_uds.append(data)
                    recv_cond.notify_all()
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def _mock_x11vnc():
        conns = []
        conn_threads = []
        server_uds.settimeout(0.2)
        try:
            while not stop_uds.is_set():
                try:
                    c, _ = server_uds.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                conns.append(c)
                uds_accepted.set()
                t = threading.Thread(target=_handle_uds_conn, args=(c,), daemon=True)
                t.start()
                conn_threads.append(t)
        finally:
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass
            for t in conn_threads:
                t.join(timeout=1.0)

    uds_thread = threading.Thread(target=_mock_x11vnc, daemon=True)
    uds_thread.start()

    try:
        attach_mock_vnc(ctrl, tmp_path, session_gen=77, socket_name=sock_path.name)

        with httpx.Client(trust_env=False) as client:
            r1 = client.post(
                f"{base}/api/browser/ws-ticket",
                headers={"X-Qwen-Token": ctrl.token, "Origin": base},
            )
            assert r1.status_code == 200
            ticket1 = r1.json()["ticket"]

            r2 = client.post(
                f"{base}/api/browser/ws-ticket",
                headers={"X-Qwen-Token": ctrl.token, "Origin": base},
            )
            assert r2.status_code == 200
            ticket2 = r2.json()["ticket"]

        ws_key = base64.b64encode(b"abcdefghijklmnop").decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")

        # 1) Cookieless WebSocket upgrade + pipelined client WS binary frame in same TCP sendall
        ws_sock = socket.create_connection(("127.0.0.1", ctrl.port), timeout=4.0)
        try:
            pipelined_frame = _make_ws_masked_frame(0x2, b"RFB 003.008\n")
            upgrade_req = (
                f"GET /api/browser/ws?ticket={ticket1} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{ctrl.port}\r\n"
                f"Origin: {base}\r\n"
                f"Sec-Fetch-Site: same-origin\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: keep-alive, Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"\r\n"
            ).encode("ascii")
            ws_sock.sendall(upgrade_req + pipelined_frame)

            head_bytes, rest_buf = _read_http_response_head(ws_sock)
            head_text = head_bytes.decode("ascii", errors="replace")
            assert head_text.startswith("HTTP/1.1 101"), head_text
            headers_lower = {}
            for line in head_text.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers_lower[k.strip().lower()] = v.strip()
            assert headers_lower.get("sec-websocket-accept") == expected_accept
            for hk, hv in SECURITY_HEADERS.items():
                assert headers_lower.get(hk.lower()) == hv

            # Read server->client RFB handshake frame
            op, payload = _read_ws_frame(ws_sock, rest_buf)
            assert op == 0x2
            assert payload == b"RFB 003.008\n"

            # Pipelined client->UDS frame MUST have been drained and forwarded without deadlock
            with recv_cond:
                ok_rfb = recv_cond.wait_for(
                    lambda: b"RFB 003.008\n" in b"".join(received_by_uds),
                    timeout=2.0,
                )
            assert ok_rfb and b"RFB 003.008\n" in b"".join(received_by_uds)

            # Ping -> Pong roundtrip
            ws_sock.sendall(_make_ws_masked_frame(0x9, b"hb"))
            op_pong, pong_payload = _read_ws_frame(ws_sock, rest_buf)
            assert op_pong == 0xA and pong_payload == b"hb"

            # Reusing single-use ticket1 must fail with 403
            with socket.create_connection(("127.0.0.1", ctrl.port), timeout=2.0) as s_replay:
                s_replay.sendall(upgrade_req)
                replay_head, _ = _read_http_response_head(s_replay)
                assert b" 403 " in replay_head.splitlines()[0]

            # Unmasked client frame on ticket2 must trigger RFC 6455 close code 1002
            with socket.create_connection(("127.0.0.1", ctrl.port), timeout=3.0) as ws_unmasked:
                ws_unmasked.sendall(
                    (
                        f"GET /api/browser/ws?ticket={ticket2} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{ctrl.port}\r\n"
                        f"Origin: {base}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n\r\n"
                    ).encode("ascii")
                )
                u_head, u_buf = _read_http_response_head(ws_unmasked)
                assert b"101" in u_head.splitlines()[0]
                op0, p0 = _read_ws_frame(ws_unmasked, u_buf)
                assert op0 == 0x2 and p0 == b"RFB 003.008\n"
                ws_unmasked.sendall(_make_ws_masked_frame(0x2, b"bad", masked=False))
                op_c, p_c = _read_ws_frame(ws_unmasked, u_buf)
                assert op_c == 0x8 and len(p_c) >= 2
                assert int.from_bytes(p_c[:2], "big") == 1002

            # Ending session closes registered WS socket cleanly
            with ctrl._lock:
                ctrl._session["status"] = "stopped"
                ctrl._session["browser_enabled"] = False
                ctrl._vnc_socket_dir = None
                ctrl.close_all_ws_connections_unlocked()

            # Wait for proxy thread to unregister cleanly
            def _ws_empty() -> bool:
                with ctrl._lock:
                    return not ctrl._active_ws_sockets

            wait_until(_ws_empty, timeout=2.0, message="WS sockets still tracked after close")
            with ctrl._lock:
                assert len(ctrl._active_ws_sockets) == 0
        finally:
            ws_sock.close()
    finally:
        stop_uds.set()
        try:
            server_uds.close()
        except OSError:
            pass
        uds_thread.join(timeout=2.0)
        with ctrl._lock:
            ctrl._session["status"] = "stopped"
            ctrl._session["browser_enabled"] = False
            ctrl._vnc_socket_dir = None
            ctrl.close_all_ws_connections_unlocked()


def test_http_server_browser_ws_rfb_write_gate(running_server, tmp_path):
    """Server WS proxy gates RFB KeyEvent/PointerEvent/ClientCutText behind browser_takeover."""
    import base64
    import hashlib
    import struct

    _srv, ctrl, base = running_server
    sock_path = tmp_path / "vnc-gate.sock"
    server_uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_uds.bind(str(sock_path))
    server_uds.listen(4)

    received_by_uds: list[bytes] = []
    recv_cond = threading.Condition()
    stop_uds = threading.Event()

    def _handle_uds_conn(c: socket.socket) -> None:
        try:
            c.sendall(b"RFB 003.008\n")
            c.settimeout(0.2)
            while not stop_uds.is_set():
                try:
                    data = c.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not data:
                    break
                with recv_cond:
                    received_by_uds.append(data)
                    recv_cond.notify_all()
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def _mock_x11vnc():
        conns = []
        conn_threads = []
        server_uds.settimeout(0.2)
        try:
            while not stop_uds.is_set():
                try:
                    c, _ = server_uds.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                conns.append(c)
                t = threading.Thread(target=_handle_uds_conn, args=(c,), daemon=True)
                t.start()
                conn_threads.append(t)
        finally:
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass
            for t in conn_threads:
                t.join(timeout=1.0)

    uds_thread = threading.Thread(target=_mock_x11vnc, daemon=True)
    uds_thread.start()

    try:
        attach_mock_vnc(ctrl, tmp_path, session_gen=88, takeover=False, socket_name=sock_path.name)

        with httpx.Client(trust_env=False) as client:
            r1 = client.post(
                f"{base}/api/browser/ws-ticket",
                headers={"X-Qwen-Token": ctrl.token, "Origin": base},
            )
            assert r1.status_code == 200
            ticket = r1.json()["ticket"]

        ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")

        def _received_all() -> bytes:
            with recv_cond:
                return b"".join(received_by_uds)

        def _wait_for(needle: bytes) -> None:
            with recv_cond:
                matched = recv_cond.wait_for(
                    lambda: needle in b"".join(received_by_uds),
                    timeout=2.0,
                )
            assert matched and needle in _received_all()

        set_pf = b"\x00" + (b"\x00" * 18) + b"\x11"
        set_enc = struct.pack("!BBHi", 2, 0, 1, -223)
        fb_req_ro = struct.pack("!BBHHHH", 3, 1, 10, 20, 300, 200)
        key_blocked = struct.pack("!BBHI", 4, 1, 0, 0x4B455931)  # "KEY1"
        ptr_blocked = struct.pack("!BBHH", 5, 1, 0x5054, 0x5231)  # "PTR1"
        cut_blocked = struct.pack("!BBHI", 6, 0, 0, 9) + b"CUTBLOCK1"
        fb_req_after = struct.pack("!BBHHHH", 3, 1, 30, 40, 640, 480)

        with socket.create_connection(("127.0.0.1", ctrl.port), timeout=4.0) as ws_sock:
            ws_sock.sendall(
                (
                    f"GET /api/browser/ws?ticket={ticket} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{ctrl.port}\r\n"
                    f"Origin: {base}\r\n"
                    f"Sec-Fetch-Site: same-origin\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Version: 13\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n\r\n"
                ).encode("ascii")
            )
            head_bytes, rest_buf = _read_http_response_head(ws_sock)
            assert head_bytes.startswith(b"HTTP/1.1 101")
            assert expected_accept.encode("ascii") in head_bytes
            op, payload = _read_ws_frame(ws_sock, rest_buf)
            assert op == 0x2 and payload == b"RFB 003.008\n"

            # Handshake + batched read-only RFB messages + blocked inputs (including split KeyEvent)
            ws_sock.sendall(
                _make_ws_masked_frame(0x2, b"RFB 003.008\n\x01\x01")
                + _make_ws_masked_frame(0x2, set_pf + set_enc + fb_req_ro)
                + _make_ws_masked_frame(0x2, key_blocked[:4])
                + _make_ws_masked_frame(0x2, key_blocked[4:] + ptr_blocked + cut_blocked + fb_req_after)
            )
            _wait_for(fb_req_after)
            captured_ro = _received_all()
            assert b"RFB 003.008\n\x01\x01" in captured_ro
            assert set_pf in captured_ro
            assert set_enc in captured_ro
            assert fb_req_ro in captured_ro
            assert key_blocked not in captured_ro
            assert ptr_blocked not in captured_ro
            assert cut_blocked not in captured_ro

            # Enabling browser_takeover dynamically unlocks KeyEvent/PointerEvent/ClientCutText
            key_allowed = struct.pack("!BBHI", 4, 1, 0, 0x4B455932)  # "KEY2"
            ptr_allowed = struct.pack("!BBHH", 5, 2, 0x5054, 0x5232)  # "PTR2"
            cut_allowed = struct.pack("!BBHI", 6, 0, 0, 8) + b"CUTALLOW"
            with ctrl._lock:
                ctrl._session["browser_takeover"] = True
            ws_sock.sendall(_make_ws_masked_frame(0x2, key_allowed + ptr_allowed + cut_allowed))
            _wait_for(cut_allowed)
            captured_rw = _received_all()
            assert key_allowed in captured_rw
            assert ptr_allowed in captured_rw
            assert cut_allowed in captured_rw

            # Disabling takeover drops input again while keeping stream synchronized
            key_blocked_2 = struct.pack("!BBHI", 4, 1, 0, 0x4B455933)  # "KEY3"
            fb_req_final = struct.pack("!BBHHHH", 3, 1, 50, 60, 800, 600)
            with ctrl._lock:
                ctrl._session["browser_takeover"] = False
            ws_sock.sendall(_make_ws_masked_frame(0x2, key_blocked_2 + fb_req_final))
            _wait_for(fb_req_final)
            assert key_blocked_2 not in _received_all()

            # Unknown RFB opcode terminates WS cleanly with 1002
            ws_sock.sendall(_make_ws_masked_frame(0x2, b"\x7f\x00\x00\x00"))
            op_close, payload_close = _read_ws_frame(ws_sock, rest_buf)
            assert op_close == 0x8 and len(payload_close) >= 2
            assert int.from_bytes(payload_close[:2], "big") == 1002
    finally:
        stop_uds.set()
        try:
            server_uds.close()
        except OSError:
            pass
        uds_thread.join(timeout=2.0)
        with ctrl._lock:
            ctrl._session["status"] = "stopped"
            ctrl._session["browser_enabled"] = False
            ctrl._session["browser_takeover"] = False
            ctrl._vnc_socket_dir = None
            ctrl.close_all_ws_connections_unlocked()


def test_start_loopback_uds_relay_nested_0700_dir_and_stderr_drain(monkeypatch, tmp_path):
    """UDS relay nests llm.sock inside a 0700 parent dir on fallback and drains/closes stderr."""
    import stat
    from qwen_ui_server import docker_ops

    r_fd, w_fd = os.pipe()
    stderr_stream = os.fdopen(r_fd, "r", encoding="utf-8")
    os.write(w_fd, b"socat startup warning\n")
    fake_proc = types.SimpleNamespace(
        returncode=None,
        stdin=None,
        stdout=None,
        stderr=stderr_stream,
    )

    def _poll():
        return fake_proc.returncode

    def _terminate():
        fake_proc.returncode = 0
        try:
            os.close(w_fd)
        except OSError:
            pass

    fake_proc.poll = _poll
    fake_proc.terminate = _terminate
    fake_proc.wait = lambda timeout=None: 0
    fake_proc.kill = _terminate

    def _fake_popen(cmd, **_kwargs):
        unix_arg = cmd[1]
        sock_p = unix_arg.split("UNIX-LISTEN:", 1)[1].split(",", 1)[0]
        Path(sock_p).write_text("", encoding="utf-8")
        return fake_proc

    monkeypatch.setattr(docker_ops.shutil, "which", lambda _name: "/usr/bin/socat")
    monkeypatch.setattr(docker_ops.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(docker_ops, "_try_setfacl_uid_10001", lambda *_a, **_kw: False)

    relay = docker_ops.start_loopback_uds_relay(
        "TCP4:127.0.0.1:11434",
        target_port=11434,
        listen_port=11434,
        rootless=True,
    )
    try:
        assert Path(relay.parent_dir).is_dir()
        assert relay.socket_dir == os.path.join(relay.parent_dir, "uds")
        assert stat.S_IMODE(os.stat(relay.parent_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(relay.socket_dir).st_mode) == 0o711
        assert stat.S_IMODE(os.stat(relay.socket_path).st_mode) == 0o666
    finally:
        relay.close()

    assert not Path(relay.parent_dir).exists()
    assert stderr_stream.closed


def test_build_client_container_cmd_forwards_qwen_security(tmp_path, monkeypatch):
    """Client container env receives resolved QWEN_SECURITY matching isolation mode."""
    scope_file = tmp_path / "SCOPE.md"
    scope_file.write_text("", encoding="utf-8")
    (tmp_path / "browser-seccomp.json").write_text("{}", encoding="utf-8")
    no_seccomp_dir = tmp_path / "no-profile"
    no_seccomp_dir.mkdir()
    (no_seccomp_dir / "SCOPE.md").write_text("", encoding="utf-8")
    monkeypatch.setenv("QWEN_SECURITY", "stale-host-value")

    cmd_seccomp = build_client_container_cmd(
        client_name="c1",
        ipc_vol="ipc1",
        flags={"security": "seccomp", "provider": "aimlapi"},
        apparmor_loaded=True,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image="qwen-client:test",
        scope_path=scope_file,
        base_dir=tmp_path,
    )
    cmd_auto_unconfined = build_client_container_cmd(
        client_name="c2",
        ipc_vol="ipc2",
        flags={"security": "auto", "provider": "aimlapi"},
        apparmor_loaded=False,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image="qwen-client:test",
        scope_path=scope_file,
        base_dir=tmp_path,
    )
    cmd_auto_seccomp = build_client_container_cmd(
        client_name="c3",
        ipc_vol="ipc3",
        flags={"security": "auto", "provider": "aimlapi"},
        apparmor_loaded=False,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image="qwen-client:test",
        scope_path=no_seccomp_dir / "SCOPE.md",
        base_dir=no_seccomp_dir,
    )
    cmd_apparmor = build_client_container_cmd(
        client_name="c4",
        ipc_vol="ipc4",
        flags={"security": "auto", "provider": "aimlapi"},
        apparmor_loaded=True,
        apparmor_enabled=True,
        selinux_enforcing=False,
        client_image="qwen-client:test",
        scope_path=scope_file,
        base_dir=tmp_path,
    )
    assert "QWEN_SECURITY=seccomp" in cmd_seccomp
    assert "QWEN_SECURITY=unconfined" in cmd_auto_unconfined
    assert "QWEN_SECURITY=seccomp" in cmd_auto_seccomp
    assert "QWEN_SECURITY=apparmor" in cmd_apparmor

    child_env = build_child_env(
        provider="aimlapi",
        model="",
        base_url="",
        api_key_override=None,
    )
    assert "QWEN_SECURITY" not in child_env


def test_saved_key_endpoint_mismatch_never_falls_back_to_host_env(tmp_path, monkeypatch):
    """Saved API key target mismatch never leaks host env keys to a custom base_url."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-env-secret-999")
    ctrl = AppController(
        base_dir=tmp_path,
        state_file=None,
        initial_flags={"provider": "openai"},
    )
    try:
        st, _ = ctrl.set_api_key("sk-saved-default-openai", "openai", remember=False)
        assert st == 200
        with ctrl._lock:
            from qwen_ui_server.key_store import endpoint_id
            ctrl._saved_key_targets["openai"] = endpoint_id("https://api.openai.com/v1")

            assert ctrl._effective_api_key_unlocked(
                "openai", base_url="https://api.openai.com/v1"
            ) == ("sk-saved-default-openai", "saved")
            assert ctrl._effective_api_key_unlocked(
                "openai", base_url="https://evil-proxy.invalid/v1"
            ) == ("", "none")

            ctrl._session["flags"]["base_url"] = "https://evil-proxy.invalid/v1"
            keys_set, key_sources = ctrl._llm_key_maps_unlocked()
            assert keys_set["openai"] is False
            assert key_sources["openai"] == "other_url"
    finally:
        ctrl.shutdown()


def test_userns_disabled_falls_back_to_seccomp_and_explicit_ui_port_scope(tmp_path):
    """Disabled unprivileged userns falls back to seccomp in auto mode; explicit UI port leaves 8765 open."""
    from qwen_ui_server.docker_ops import resolve_security_mode
    from qwen_ui_server.http_client import (
        get_blocked_loopback_ports,
        resolve_and_validate_host,
        scoped_blocked_loopback_ports,
        SSRFBlockedError,
    )

    (tmp_path / "SCOPE.md").write_text("", encoding="utf-8")
    (tmp_path / "browser-seccomp.json").write_text("{}", encoding="utf-8")
    (tmp_path / "seccomp.json").write_text("{}", encoding="utf-8")

    # 1. Direct resolve_security_mode & SessionSupervisor caps propagation
    assert (
        resolve_security_mode(
            tmp_path, "auto", False, unprivileged_userns_disabled=True
        )
        == "seccomp"
    )
    assert (
        resolve_security_mode(
            tmp_path, "auto", True, unprivileged_userns_disabled=True
        )
        == "apparmor"
    )

    ctrl = AppController(base_dir=tmp_path, state_file=None)
    try:
        with ctrl._lock:
            ctrl._host_caps = {
                "apparmor_enabled": False,
                "apparmor_restrict_userns": False,
                "unprivileged_userns_disabled": True,
                "selinux_enforcing": False,
                "rootless": False,
            }
        assert ctrl._resolve_security_mode("auto", False) == "seccomp"
        cmd = ctrl.build_client_container_cmd(
            client_name="userns-client",
            ipc_vol="userns-ipc",
            flags={"security": "auto", "provider": "aimlapi"},
            apparmor_loaded=False,
            client_image="qwen-client:test",
        )
        assert "QWEN_SECURITY=seccomp" in cmd
        assert f"seccomp={tmp_path / 'seccomp.json'}" in cmd
        assert not any("apparmor=unconfined" in part for part in cmd)
    finally:
        ctrl.shutdown()

    # 2. Explicit UI port blocks ONLY that port, not unconditionally 8765
    with scoped_blocked_loopback_ports(9876):
        assert get_blocked_loopback_ports() == frozenset({9876})
        assert resolve_and_validate_host("127.0.0.1", 8765)
        with pytest.raises(SSRFBlockedError, match="порту UI"):
            resolve_and_validate_host("127.0.0.1", 9876)


def test_http_head_history_error_and_sse_half_closed_probe_recovery():
    """do_HEAD handles HistoryError with 500 JSON; SSE half-closed probe re-probes on subsequent idles."""
    from qwen_ui_server.chat_history import HistoryError
    from qwen_ui_server.http_server import QwenUIHandler

    # 1. do_HEAD returns 500 JSON when HistoryError is raised inside _handle_get
    sent_json: list[tuple[int, dict]] = []
    handler = QwenUIHandler.__new__(QwenUIHandler)
    handler.path = "/api/state"
    handler._is_valid_host = lambda: True
    handler._send_json = lambda code, body, **_kw: sent_json.append((code, body))
    handler._handle_get = lambda: (_ for _ in ()).throw(HistoryError("db locked"))
    handler.do_HEAD()
    assert sent_json == [(500, {"error": "db locked"})]

    # 2. _is_sse_client_disconnected continues probing peek==b"" even when probe_half_closed=True
    left, right = socket.socketpair()
    try:
        right.shutdown(socket.SHUT_WR)
        handler2 = QwenUIHandler.__new__(QwenUIHandler)
        handler2.connection = left
        writes = []
        handler2.wfile = types.SimpleNamespace(
            write=lambda data: writes.append(data),
            flush=lambda: None,
        )
        disc1, half1 = handler2._is_sse_client_disconnected(probe_half_closed=False)
        assert disc1 is False and half1 is True
        assert writes == [b":\n\n"]
        disc2, half2 = handler2._is_sse_client_disconnected(probe_half_closed=True)
        assert disc2 is False and half2 is True
        assert writes == [b":\n\n", b":\n\n"]
        right.close()

        def _broken_write(_data):
            raise BrokenPipeError("client closed")

        handler2.wfile = types.SimpleNamespace(write=_broken_write, flush=lambda: None)
        disc3, _ = handler2._is_sse_client_disconnected(probe_half_closed=True)
        assert disc3 is True
    finally:
        left.close()
        right.close()


def test_client_watch_files_dynamically_includes_all_qwen_client_py_modules():
    """CLIENT_WATCH_FILES discovers all non-pycache qwen_client Python files dynamically."""
    from qwen_ui_server.constants import BASE_DIR, CLIENT_WATCH_FILES, _discover_client_watch_files

    expected_py = {
        p.relative_to(BASE_DIR).as_posix()
        for p in (BASE_DIR / "qwen_client").rglob("*.py")
        if "__pycache__" not in p.parts and p.is_file()
    }
    assert expected_py.issubset(set(CLIENT_WATCH_FILES))
    assert set(_discover_client_watch_files(BASE_DIR)) == set(CLIENT_WATCH_FILES)


def test_wave3_loopback_empty_api_key_parity_for_prompt_probe_and_models(tmp_path, monkeypatch):
    """Empty API keys are permitted on loopback URLs (including *.localhost) and --local-llm-uds."""
    from qwen_ui_server.llm_probe import allows_empty_api_key_for_url, probe_llm

    assert allows_empty_api_key_for_url("http://127.0.0.1:11434/v1") is True
    assert allows_empty_api_key_for_url("http://localhost:8000/v1") is True
    assert allows_empty_api_key_for_url("http://vllm.localhost:8000/v1") is True
    assert allows_empty_api_key_for_url("http://[::1]:8000/v1") is True
    assert allows_empty_api_key_for_url("https://api.openai.com/v1", local_llm_uds=True) is True
    assert allows_empty_api_key_for_url("https://api.openai.com/v1", local_llm_uds=False) is False

    seen_auth_headers: list[str | None] = []

    class _FakeResp:
        status = 200

        def __init__(self, body: bytes):
            self._body = io.BytesIO(body)

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            self._body.close()

        def read(self, n=-1):
            return self._body.read(n)

    class _FakeOpener:
        def open(self, req, timeout=10.0):
            auth = next((v for k, v in req.header_items() if k.lower() == "authorization"), None)
            seen_auth_headers.append(auth)
            return _FakeResp(b'{"data":[{"id":"qwen2.5-coder"}]}')

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AIMLAPI_API_KEY", raising=False)
    ctrl = AppController(
        base_dir=tmp_path,
        token="wave3-loopback-tok",
        initial_flags={"provider": "openai", "base_url": "http://sub.localhost:8000/v1"},
        state_file=None,
        key_store=None,
    )
    try:
        ctrl._opener = _FakeOpener()
        # 1. Model fetch succeeds without Authorization header on loopback *.localhost
        st_m, pay_m = ctrl.fetch_llm_models()
        assert st_m == 200 and pay_m["ok"] is True
        assert pay_m["models"] == ["qwen2.5-coder"]
        assert seen_auth_headers[-1] is None

        # 2. probe_llm succeeds without key on loopback *.localhost and local_llm_uds
        pr = probe_llm(
            _FakeOpener(),
            provider="openai",
            active_url="http://sub.localhost:8000/v1",
            active_model="qwen2.5-coder",
            api_key="",
            key_source="none",
        )
        assert pr["ok"] is True
        assert seen_auth_headers[-1] is None

        pr_uds = probe_llm(
            _FakeOpener(),
            provider="openai",
            active_url="https://api.openai.com/v1",
            active_model="gpt-4o",
            api_key="",
            key_source="none",
            cur_flags={"local_llm_uds": True},
        )
        assert pr_uds["ok"] is True
        assert seen_auth_headers[-1] is None

        # 3. send_prompt permits empty API key on loopback base_url when session is running
        written_cmds: list[str] = []

        class _StdinPipe:
            closed = False

            def write(self, data: str):
                written_cmds.append(data)
                return len(data)

            def flush(self):
                pass

        with ctrl._lock:
            ctrl._session["status"] = "running"
            ctrl._session["phase"] = "idle"
            ctrl._client_proc = types.SimpleNamespace(stdin=_StdinPipe())

        st_p, pay_p = ctrl.send_prompt("hello local model")
        assert st_p == 200 and pay_p["ok"] is True
        assert any("hello local model" in c for c in written_cmds)

        # 4. Non-loopback URL without local_llm_uds STILL enforces non-empty API key
        with ctrl._lock:
            ctrl._session["phase"] = "idle"
            ctrl._session["flags"]["base_url"] = "https://api.openai.com/v1"
        st_rem, err_rem = ctrl.send_prompt("should require key")
        assert st_rem == 400 and "OPENAI_API_KEY" in err_rem["error"]
    finally:
        ctrl.shutdown()


def test_wave3_cli_login_vnc_guidance_and_docker_probe_coalescing(tmp_path, monkeypatch, capsys):
    """cli --login shows embedded VNC info unless seccomp disables it; startup/start coalesce Docker probe."""
    from qwen_ui_server import cli, health_coordinator, session_supervisor

    monkeypatch.delenv("QWEN_XAUTH", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)

    created_ctrls = []

    class _DummyCtrl:
        def __init__(self, **_kw):
            self.port = 0
            self.token = "tok"
            self._shutdown_event = threading.Event()
            self.refresh_called = threading.Event()
            created_ctrls.append(self)

        def refresh_health(self):
            self.refresh_called.set()
            return {}

        def start_session(self, _flags, **_kw):
            return True, None

        def get_state(self):
            return {"session": {"flags": {}}}

        def shutdown(self):
            self._shutdown_event.set()
            self.refresh_called.wait(timeout=1.0)

    class _DummyServer:
        server_address = ("127.0.0.1", 18765)

        def serve_forever(self):
            raise KeyboardInterrupt()

        def server_close(self):
            pass

    monkeypatch.setattr(cli, "AppController", _DummyCtrl)
    monkeypatch.setattr(cli, "create_http_server", lambda _c, _p: _DummyServer())
    monkeypatch.setattr(cli, "resolve_ui_state_file", lambda: None)

    # 1. --login with default sandbox prints embedded VNC info, not stale headless warning
    rc_app = cli.main(["--login", "--no-open", "--temporary", "--port", "0"])
    assert rc_app == 0
    err_app = capsys.readouterr().err
    assert "встроенный VNC-браузер" in err_app
    assert "встроенный VNC отключён" not in err_app

    # 2. --login with --security seccomp warns that embedded VNC is disabled
    rc_sec = cli.main(["--login", "--security", "seccomp", "--no-open", "--temporary", "--port", "0"])
    assert rc_sec == 0
    err_sec = capsys.readouterr().err
    assert "seccomp" in err_sec and "headless" in err_sec

    # 3. Docker probe coalescing: startup refresh_health + start_session share single probe within max_age
    docker_calls = []

    def _counting_docker_probe(_base_dir, *, building=False, cached_apparmor_ok=None):
        docker_calls.append(building)
        return (
            {"ok": False, "detail": "docker daemon test stop"},
            {"apparmor_loaded": False, "apparmor_enabled": False, "selinux_enforcing": False},
            True,
        )

    from qwen_ui_server import controller as ctrl_mod

    monkeypatch.setattr(health_coordinator, "probe_docker", _counting_docker_probe)
    monkeypatch.setattr(health_coordinator, "probe_llm", lambda *_a, **_kw: {"ok": True, "detail": "ok"})
    monkeypatch.setattr(
        ctrl_mod,
        "ensure_scope_file",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(ctrl_mod, "cleanup_session_resources", lambda *_a, **_kw: None)

    ctrl = AppController(base_dir=tmp_path, token="wave3-coalesce", state_file=None, key_store=None)
    try:
        ctrl.refresh_health()
        assert len(docker_calls) == 1
        ok, err = ctrl.start_session({"provider": "aimlapi"})
        assert ok and err is None
        wait_until(
            lambda: ctrl.get_state()["session"]["status"] == "error",
            timeout=3.0,
            message="Session did not reach error status",
        )
        assert ctrl.get_state()["session"]["status"] == "error"
        assert len(docker_calls) == 1
    finally:
        ctrl.shutdown()


def test_wave3_assessment_progress_sse_events_on_multi_check_runs(tmp_path, monkeypatch):
    """Multi-check HTTP/API runs emit assessment_progress SSE events; single-check runs do not."""
    from contextlib import contextmanager
    from qwen_ui_server import api_assessment, assessment_runner

    class _FakeResp:
        def __init__(self, status=200, headers=None, body=b'{"items":[{"id":1}]}'):
            self.status = status
            self.headers = dict(headers or {"Content-Type": "text/html"})
            self._body = io.BytesIO(body)

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            self._body.close()

        def read(self, n=-1):
            return self._body.read(n)

        def getcode(self):
            return self.status

    class _FakeClient:
        def open(self, _req, timeout=10.0):
            return _FakeResp(200, {"Content-Type": "text/html"}, b"<html>ok</html>")

    @contextmanager
    def _opener():
        yield _FakeClient()

    monkeypatch.setattr(assessment_runner, "_opener", _opener)
    monkeypatch.setattr(api_assessment, "_opener", _opener)

    ctrl = AppController(base_dir=tmp_path, token="wave3-sse-prog", state_file=None, key_store=None)
    ctrl.scope_path.write_text("## Разрешённые цели\n- https://staging.example.org/\n", encoding="utf-8")
    q, _ = ctrl.subscribe_with_snapshot()
    try:
        secret_tok = "sse-progress-secret-xyz987"
        # 1. Single-check run must not emit assessment_progress
        st1, _ = ctrl.run_http_assessment(
            {"mode": "http", "url": "https://staging.example.org/app", "scenarios": ["headers"]},
            source="ui",
        )
        assert st1 == 200
        single_evs = []
        while True:
            try:
                single_evs.append(q.get_nowait())
            except queue.Empty:
                break
        assert [n for n, _ in single_evs if n.startswith("assessment_")] == [
            "assessment_started",
            "assessment_finished",
        ]

        # 2. Multi-check HTTP run emits ordered assessment_progress frames without leaking secrets
        st2, _ = ctrl.run_http_assessment(
            {
                "mode": "http",
                "url": f"https://staging.example.org/app?q=1&token={secret_tok}",
                "parameter": "q",
                "scenarios": ["headers", "reflection"],
            },
            source="ui",
        )
        assert st2 == 200
        multi_evs = []
        while True:
            try:
                ev_n, raw_d = q.get_nowait()
                if ev_n.startswith("assessment_"):
                    multi_evs.append((ev_n, json.loads(raw_d)))
            except queue.Empty:
                break
        assert [n for n, _ in multi_evs] == [
            "assessment_started",
            "assessment_progress",
            "assessment_progress",
            "assessment_finished",
        ]
        p1, p2 = multi_evs[1][1], multi_evs[2][1]
        assert (p1["completed"], p1["total"], p1["check"]) == (1, 2, "headers")
        assert (p2["completed"], p2["total"], p2["check"]) == (2, 2, "reflection")
        assert secret_tok not in json.dumps(multi_evs)
    finally:
        ctrl.remove_subscriber(q)
        ctrl.shutdown()


def test_wave3_controller_helper_decomposition_preserves_hooks_and_crud(tmp_path, monkeypatch):
    """Controller delegation to llm_config_ops and session_state_ops preserves public CRUD and test hooks."""
    ctrl = AppController(
        base_dir=tmp_path / "app",
        token="wave3-decomp-tok",
        state_file=tmp_path / "app" / "ui_state.sqlite3",
        key_store=None,
    )
    try:
        # 1. set_api_key + fetch_llm_models preserve instance hooks
        st_k, res_k = ctrl.set_api_key("sk-decomp-key-123", provider="openai")
        assert st_k == 200 and res_k["ok"] is True
        hook_calls = []

        class _FailingOpener:
            def open(self, _req, timeout=10.0):
                hook_calls.append("opener")
                raise OSError("offline model probe")

        ctrl._opener = _FailingOpener()
        st_m, res_m = ctrl.fetch_llm_models(provider="openai")
        assert st_m == 200 and hook_calls == ["opener"] and res_m["ok"] is False

        # 2. Session save / list / rename / load / new_chat / delete round-trip cleanly
        with ctrl._lock:
            ctrl._append_message_unlocked({"id": "m1", "role": "user", "content": "First chat", "ts": "12:00"})
            ctrl._dirty = True
        st_s, res_s = ctrl.save_current_session("Session Alpha")
        assert st_s == 200
        sid1 = res_s["session"]["id"]

        st_n, _ = ctrl.new_chat()
        assert st_n == 200 and ctrl.get_state()["messages"] == []

        st_r, res_r = ctrl.rename_session(sid1, "Session Beta")
        assert st_r == 200 and res_r["session"]["title"] == "Session Beta"

        st_l, res_l = ctrl.load_session(sid1)
        assert st_l == 200 and len(res_l["state"]["messages"]) == 1

        st_d, res_d = ctrl.delete_session(sid1)
        assert st_d == 200 and all(s["id"] != sid1 for s in res_d["sessions"])
    finally:
        ctrl.shutdown()


def test_wave4_ws_vnc_proxy_extraction_and_handler_compat():
    from qwen_ui_server import http_server, ws_vnc_proxy

    assert http_server._RfbClientGate is ws_vnc_proxy.RfbClientGate
    assert http_server._WsProtocolError is ws_vnc_proxy.WsProtocolError
    assert http_server._ws_encode_frame is ws_vnc_proxy.ws_encode_frame
    assert http_server._ws_send_close is ws_vnc_proxy.ws_send_close
    assert http_server._ws_try_decode_frame is ws_vnc_proxy.ws_try_decode_frame
    assert callable(ws_vnc_proxy.validate_ws_upgrade_headers)
    assert callable(ws_vnc_proxy.connect_vnc_uds_with_wait)
    assert callable(ws_vnc_proxy.handle_browser_ws)


def test_wave4_read_json_body_slowloris_deadline():
    from email.message import Message
    from qwen_ui_server.http_server import QwenUIHandler

    handler = object.__new__(QwenUIHandler)
    handler.headers = Message()
    handler.headers["Content-Length"] = "20"

    class _SlowTrickleRfile:
        def read1(self, _n):
            time.sleep(0.025)
            return b"{"

    handler.rfile = _SlowTrickleRfile()
    obj, err, status = handler._read_json_body(timeout_seconds=0.06)
    assert obj is None and status == 408 and "тайм-аут" in (err or "").lower()


def test_wave4_heavy_endpoints_semaphore_returns_503_retry_after(running_server):
    srv, ctrl, base = running_server
    headers = {
        "Origin": base,
        "X-Qwen-Token": ctrl.token,
        "X-Qwen-CSRF": ctrl.csrf_token,
        "Content-Type": "application/json",
    }
    caps = {"attachments": 2, "openapi": 2, "assessment": 4}
    for slot, count in caps.items():
        sem = srv._heavy_semaphores[slot]
        for _ in range(count):
            assert sem.acquire(blocking=False) is True
    try:
        with httpx.Client(trust_env=False) as client:
            for endpoint in (
                "/api/chat/attachments",
                "/api/assessment/openapi-parse",
                "/api/assessment/run",
            ):
                resp = client.post(f"{base}{endpoint}", json={"noop": True}, headers=headers)
                assert resp.status_code == 503
                assert resp.headers.get("Retry-After") == "2"
    finally:
        for slot, count in caps.items():
            sem = srv._heavy_semaphores[slot]
            for _ in range(count):
                sem.release()


def test_wave4_cancel_turn_preserves_ui_assessment_while_cancelling_chat(tmp_path, monkeypatch):
    ctrl = AppController(base_dir=tmp_path, token="wave4-cancel-tok")
    ctrl.scope_path.write_text("", encoding="utf-8")
    started = threading.Event()
    release = threading.Event()
    outcomes = []

    def slow_api_assessment(data, scope_text, *, cancel_event=None, **kwargs):
        started.set()
        release.wait(timeout=3.0)
        return {
            "mode": "api",
            "url": data["url"],
            "method": "GET",
            "requests": 1,
            "findings": [],
            "results": [{"scenario": "json_exposure", "status": "clear"}],
            "summary": "clear",
            "cancelled": bool(cancel_event and cancel_event.is_set()),
        }

    monkeypatch.setattr("qwen_ui_server.controller.run_api_assessment", slow_api_assessment)
    try:
        # 1. UI assessment stays uncancelled when chat cancel_turn() runs
        th = threading.Thread(
            target=lambda: outcomes.append(
                ctrl.run_http_assessment(
                    {"mode": "api", "url": "https://staging.example.org/orders", "checks": ["json_exposure"]},
                    source="ui",
                )
            ),
            daemon=True,
        )
        th.start()
        assert started.wait(timeout=2.0)

        seed_running_session(ctrl, session_gen=None, phase="streaming")
        ctrl.cancel_turn()

        with ctrl._lock:
            active = ctrl._assessment_coordinator.active_assessment
            assert active is not None and active["source"] == "ui"
            assert not active["cancel_event"].is_set()
            assert not ctrl._assessment_cancel_event.is_set()

        release.set()
        th.join(timeout=2.0)
        assert outcomes and outcomes[0][0] == 200
        assert not outcomes[0][1].get("cancelled")

        # 2. Chat assessment IS still cancelled by cancel_turn()
        started.clear()
        release.clear()
        outcomes.clear()
        th_chat = threading.Thread(
            target=lambda: outcomes.append(
                ctrl.run_http_assessment(
                    {"mode": "api", "url": "https://staging.example.org/orders", "checks": ["json_exposure"]},
                    source="chat",
                )
            ),
            daemon=True,
        )
        th_chat.start()
        assert started.wait(timeout=2.0)
        ctrl.cancel_turn()
        with ctrl._lock:
            active_chat = ctrl._assessment_coordinator.active_assessment
            assert active_chat is not None and active_chat["source"] == "chat"
            assert active_chat["cancel_event"].is_set()
        release.set()
        th_chat.join(timeout=2.0)
        assert outcomes and outcomes[0][0] == 200
        assert outcomes[0][1]["cancelled"] is True
    finally:
        release.set()
        ctrl.shutdown()


def test_wave6_health_timeout_batched_docker_inspect_runtime_env_and_shutdown(
    isolated_controller, tmp_path, monkeypatch
):
    """HealthCoordinator bounds probe hangs; batched inspect halves subprocess calls; runtime env hints cover WSL2/Desktop."""
    from qwen_ui_server import docker_probe, host_probe

    # 1. AppController.is_shutting_down() + HealthCoordinator.refresh_health(timeout=...) non-blocking recovery
    assert isolated_controller.is_shutting_down() is False
    stuck_release = threading.Event()
    entered_stuck = threading.Event()

    def slow_docker():
        entered_stuck.set()
        stuck_release.wait(timeout=1.0)
        return {"ok": True, "image": "qwen-caido:1", "detail": "ok"}

    monkeypatch.setattr(isolated_controller, "_probe_docker", slow_docker)
    monkeypatch.setattr(
        isolated_controller,
        "_probe_llm",
        lambda: {"ok": True, "provider": "aimlapi", "url": "https://api.aimlapi.com/v1", "model": "m", "api_key_set": False, "key_source": "none", "detail": "ok"},
    )
    t0 = time.monotonic()
    try:
        timed_health = isolated_controller.refresh_health(timeout=0.05)
    finally:
        stuck_release.set()
    elapsed = time.monotonic() - t0
    assert entered_stuck.is_set()
    assert elapsed < 0.6
    assert timed_health["docker"]["ok"] is False
    assert "таймаут" in timed_health["docker"]["detail"].lower()
    assert isolated_controller._health_inflight is False

    # 2. Batched docker image inspect executes once across split resolution + timestamp probe (including exit=1 partial output)
    monkeypatch.delenv("QWEN_IMAGE", raising=False)
    monkeypatch.delenv("QWEN_CLIENT_IMAGE", raising=False)
    monkeypatch.delenv("QWEN_SHELL_IMAGE", raising=False)
    inspect_calls = []

    def fake_subprocess_run(cmd, **_kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            inspect_calls.append(cmd)
            return types.SimpleNamespace(
                returncode=1,  # fallback image absent while split client & shell exist
                stdout=f'["{CLIENT_IMAGE_NAME}"]\t2026-06-01T00:00:00Z\n["{SHELL_IMAGE_NAME}"]\t2026-06-01T00:00:00Z\n',
                stderr=f"Error: No such image: {IMAGE_NAME}",
            )
        if cmd[:2] == ["docker", "info"]:
            return types.SimpleNamespace(returncode=0, stdout='["name=seccomp"]', stderr="")
        raise AssertionError(f"Unexpected subprocess command: {cmd}")

    monkeypatch.setattr(host_probe.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(docker_probe.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(
        docker_probe,
        "detect_host_capabilities",
        lambda _opts=None: {
            "apparmor_enabled": False,
            "apparmor_restrict_userns": False,
            "unprivileged_userns_disabled": False,
            "selinux_enforcing": False,
            "rootless": False,
        },
    )
    monkeypatch.setattr(docker_probe, "detect_apparmor_loaded", lambda: False)
    monkeypatch.setattr(docker_probe, "resolve_apparmor_status", lambda *_a, **_kw: (False, False))
    (tmp_path / "browser-seccomp.json").write_text("{}", encoding="utf-8")

    # Verify host_probe.detect_runtime_env_hint distinguishes WSL2 and Docker Desktop
    import platform
    with monkeypatch.context() as mp:
        mp.setattr(host_probe.sys, "platform", "linux")
        mp.setattr(platform, "release", lambda: "5.15.153.1-microsoft-standard-WSL2")
        assert host_probe.detect_runtime_env_hint(["name=seccomp"]) == "wsl2"
        mp.setattr(host_probe.sys, "platform", "darwin")
        assert host_probe.detect_runtime_env_hint(["name=seccomp"]) == "docker-desktop"

    # WSL2 note
    monkeypatch.setattr(docker_probe, "detect_runtime_env_hint", lambda _opts=None: "wsl2")
    info_wsl, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert len(inspect_calls) == 1
    assert info_wsl["ok"] is True
    assert info_wsl["client_image"] == CLIENT_IMAGE_NAME
    assert info_wsl["shell_image"] == SHELL_IMAGE_NAME
    assert "WSL2" in info_wsl["detail"] and "browser-seccomp" in info_wsl["detail"]

    # Docker Desktop note
    monkeypatch.setattr(docker_probe, "detect_runtime_env_hint", lambda _opts=None: "docker-desktop")
    info_dd, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert "Docker Desktop" in info_dd["detail"] and "browser-seccomp" in info_dd["detail"]

    # Shutdown flips is_shutting_down()
    isolated_controller.shutdown()
    assert isolated_controller.is_shutting_down() is True


def test_wave7_dns_starvation_isolation_ttl_cache_and_coordinator_shutdown(
    isolated_controller, monkeypatch
):
    """Hung DNS lookups must not starve unrelated hosts when pool headroom remains, and coordinator honors shutdown."""
    import socket
    from qwen_ui_server import http_client

    gate = threading.Event()
    calls = {"slow": 0, "fast": 0}

    def fake_getaddrinfo(host, port, *_a, **_kw):
        if str(host).startswith("hung-"):
            calls["slow"] += 1
            gate.wait(timeout=1.5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))]
        calls["fast"] += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    try:
        # Exhaust 8 distinct hung lookups (old pool limit) -> fast lookup still resolves cleanly!
        threads = []
        for idx in range(8):
            t = threading.Thread(
                target=lambda i=idx: pytest.raises(
                    TimeoutError,
                    http_client.resolve_and_validate_host,
                    f"hung-{i}.invalid",
                    80,
                    timeout=0.05,
                ),
                daemon=True,
            )
            t.start()
            threads.append(t)
        fast = http_client.resolve_and_validate_host("fast.example.org", 80, timeout=0.5)
        assert fast[0][4][:2] == ("93.184.216.34", 80)
        assert calls["fast"] == 1
        for t in threads:
            t.join(timeout=1.0)
    finally:
        gate.set()

    # Inflight dedup shares 1 lookup slot across concurrent identical callers
    calls["dedup"] = 0
    dedup_entered = threading.Event()
    dedup_release = threading.Event()

    def slow_shared(host, port, *_a, **_kw):
        calls["dedup"] += 1
        dedup_entered.set()
        dedup_release.wait(timeout=1.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_shared)
    shared_out = []
    shared_threads = [
        threading.Thread(
            target=lambda: shared_out.append(
                http_client.resolve_and_validate_host("shared.example.org", 443, timeout=1.0)
            ),
            daemon=True,
        )
        for _ in range(4)
    ]
    for t in shared_threads:
        t.start()
    assert dedup_entered.wait(timeout=1.0)
    time.sleep(0.03)
    dedup_release.set()
    for t in shared_threads:
        t.join(timeout=1.0)
    assert len(shared_out) == 4
    assert calls["dedup"] == 1

    # Default resolver uses short-TTL _DNS_CACHE cleanly
    http_client._DNS_CACHE.clear()
    http_client._DNS_CACHE[("cached-host.example", 80)] = (
        time.monotonic() + 5.0,
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
    )
    monkeypatch.setattr(http_client.socket, "getaddrinfo", http_client._ORIG_GETADDRINFO)
    cached_res = http_client.resolve_and_validate_host("cached-host.example", 80, timeout=0.5)
    assert cached_res[0][4][:2] == ("93.184.216.34", 80)
    http_client._DNS_CACHE.clear()

    # AssessmentCoordinator uses ctrl.is_shutting_down() uniformly across assessment endpoints
    isolated_controller.shutdown()
    assert isolated_controller.run_http_assessment({"url": "https://staging.example.org/", "scenarios": ["headers"]})[0] == 503
    assert isolated_controller.run_http_replay({"url": "https://staging.example.org/"})[0] == 503
    assert isolated_controller.ingest_scan({"tool": "auto", "content": "{}"})[0] == 503
    assert isolated_controller.parse_openapi({"spec_text": "{}"})[0] == 503


def test_wave8_db_backup_auth_csrf_bounded_http_pool_sse_nonstarving_and_drain(
    tmp_path, monkeypatch
):
    """Verify /api/chat/db-backup auth/CSRF, bounded HTTP pool, SSE stream isolation, and graceful drain."""
    import sqlite3
    from qwen_ui_server import controller as ctrl_mod
    from qwen_ui_server.http_server import create_http_server

    # 1. JSON backend returns 409 for /api/chat/db-backup
    json_ctrl = AppController(base_dir=tmp_path / "json_srv", token="json-tok", state_file=tmp_path / "json_srv" / "ui_state.json")
    json_srv = create_http_server(json_ctrl, 0)
    json_thread = threading.Thread(target=json_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    json_thread.start()
    try:
        with httpx.Client(trust_env=False, timeout=2.0) as client:
            r_json = client.get(
                f"http://127.0.0.1:{json_ctrl.port}/api/chat/db-backup",
                headers={"X-Qwen-Token": json_ctrl.token},
            )
            assert r_json.status_code == 409
    finally:
        json_srv.shutdown()
        json_srv.server_close()
        json_thread.join(timeout=2.0)
        json_ctrl.shutdown()

    # 2. Live SQLite server with tiny 2-worker REST pool
    ctrl = AppController(
        base_dir=tmp_path / "sqlite_srv",
        token="wave8-tok",
        state_file=tmp_path / "sqlite_srv" / "ui_state.sqlite3",
    )
    ctrl.web_dir = REPO_ROOT / "web"
    ctrl._messages = [{"id": "m-w8", "role": "user", "content": "wave8 backup payload", "ts": "2026-12-14T19:55:00"}]
    ctrl._dirty = True
    assert ctrl.save_current_session("Wave8 Hot Backup")[0] == 200

    srv = create_http_server(ctrl, 0, max_workers=2)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{ctrl.port}"

    sse_clients: list[tuple] = []
    try:
        with httpx.Client(trust_env=False, timeout=3.0) as client:
            # Unauth rejected (403)
            assert client.get(f"{base}/api/chat/db-backup").status_code == 403

            # Cookie without X-Qwen-CSRF rejected (403)
            assert client.get(f"{base}/?token={ctrl.token}").status_code == 200
            r_cookie_only = client.get(
                f"{base}/api/chat/db-backup",
                headers={"Origin": base, "Sec-Fetch-Site": "same-origin"},
            )
            assert r_cookie_only.status_code == 403

            # Cookie + X-Qwen-CSRF succeeds (200)
            r_csrf = client.get(
                f"{base}/api/chat/db-backup",
                headers={
                    "Origin": base,
                    "Sec-Fetch-Site": "same-origin",
                    "X-Qwen-CSRF": ctrl.csrf_token,
                },
            )
            assert r_csrf.status_code == 200
            assert "qwen-history-backup.sqlite3" in r_csrf.headers.get("content-disposition", "")
            assert r_csrf.content.startswith(b"SQLite format 3\x00")
            snap_file = tmp_path / "downloaded.sqlite3"
            snap_file.write_bytes(r_csrf.content)
            with sqlite3.connect(snap_file) as db:
                row = db.execute("SELECT payload FROM bodies").fetchone()
                assert row is not None and "wave8 backup payload" in row[0]

            # Header X-Qwen-Token also succeeds
            r_tok = client.get(
                f"{base}/api/chat/db-backup",
                headers={"X-Qwen-Token": ctrl.token},
            )
            assert r_tok.status_code == 200 and r_tok.content.startswith(b"SQLite format 3\x00")

        # 3. 4 concurrent SSE streams (> max_workers=2) MUST NOT starve regular REST calls!
        for _ in range(4):
            sc = httpx.Client(trust_env=False, timeout=3.0)
            ctx = sc.stream("GET", f"{base}/api/events", headers={"X-Qwen-Token": ctrl.token})
            resp = ctx.__enter__()
            assert resp.status_code == 200
            first_chunk = next(resp.iter_lines())
            assert first_chunk is not None
            sse_clients.append((sc, ctx, resp))

        with httpx.Client(trust_env=False, timeout=1.5) as client:
            r_state = client.get(f"{base}/api/state", headers={"X-Qwen-Token": ctrl.token})
            assert r_state.status_code == 200
            assert r_state.json()["session"]["active_session_title"] == "Wave8 Hot Backup"

        # 4. Graceful shutdown drain waits for an active in-flight HTTP request and wakes SSE
        req_entered = threading.Event()
        req_release = threading.Event()

        def slow_replay(*_a, **_kw):
            req_entered.set()
            req_release.wait(timeout=3.0)
            return {
                "method": "GET",
                "url": "https://staging.example.org/",
                "status": 200,
                "headers": {},
                "body_preview": "ok",
                "body_bytes": 2,
                "truncated": False,
                "elapsed_ms": 1,
                "redirects": [],
                "diff": None,
            }

        monkeypatch.setattr(ctrl_mod, "run_http_replay", slow_replay)
        replay_res: list = []

        def _do_slow_replay():
            with httpx.Client(trust_env=False, timeout=5.0) as c_rep:
                r = c_rep.post(
                    f"{base}/api/assessment/replay",
                    json={"method": "GET", "url": "https://staging.example.org/"},
                    headers={"X-Qwen-Token": ctrl.token},
                )
                replay_res.append((r.status_code, r.headers.get("connection", ""), r.json()))

        rep_thread = threading.Thread(target=_do_slow_replay, daemon=True)
        rep_thread.start()
        try:
            assert req_entered.wait(timeout=2.0)

            drain_results: list[bool] = []
            drain_done = threading.Event()

            def _drain():
                drain_results.append(srv.drain_connections(timeout=2.0))
                drain_done.set()

            drain_thread = threading.Thread(target=_drain, daemon=True)
            drain_thread.start()
            wait_until(lambda: srv.is_draining, timeout=1.0)
            assert not drain_done.is_set()

            # New requests while draining receive 503 cleanly
            with httpx.Client(trust_env=False, timeout=1.5) as c_reject:
                r_503 = c_reject.get(f"{base}/api/state", headers={"X-Qwen-Token": ctrl.token})
                assert r_503.status_code == 503

            # Release the in-flight request -> completes 200 with Connection: close and drain finishes True!
            req_release.set()
            rep_thread.join(timeout=2.0)
            drain_thread.join(timeout=2.0)
            assert drain_done.is_set() and drain_results == [True]
            assert replay_res and replay_res[0][0] == 200
            assert replay_res[0][1].lower() == "close"
        finally:
            req_release.set()
            rep_thread.join(timeout=2.0)
    finally:
        for sc, ctx, _ in sse_clients:
            try:
                ctx.__exit__(None, None, None)
            except Exception:
                pass
            sc.close()
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)
        ctrl.shutdown()


def test_wave9_watch_sha256_parity_docker_probe_and_build_runner_labels(tmp_path, monkeypatch):
    """Verify qwen-ui watch_sha256 parity, inspect Config.Labels freshness logic, and BuildRunner --label args."""
    import hashlib
    import shutil
    from qwen_ui_server import constants as c
    from qwen_ui_server import docker_probe, host_probe
    from qwen_ui_server.runners import BuildRunner

    # 1. Parity with qwen-ui shell compute_watch_sha256 under LC_ALL=C and empty fallback
    assert c.compute_watch_sha256(tmp_path, ("missing.txt",)) == hashlib.sha256(b"\n").hexdigest()
    bash_bin = shutil.which("bash")
    if bash_bin and (REPO_ROOT / "qwen-ui").is_file():
        parity_script = (
            "set -euo pipefail\n"
            "source <(sed -n '/^qwen_hash_stream_sha256()/,/^image_watch_sha256_label()/p' qwen-ui | sed '$d')\n"
            "mapfile -t qf < <(find qwen_client -type f ! -path '*/__pycache__/*' ! -name '*.py[cod]' | LC_ALL=C sort)\n"
            "sw=(Dockerfile requirements-shell.txt qwen_common.py shell.py start)\n"
            "cw=(Dockerfile requirements-shell.txt requirements.txt qwen_common.py client.py start package.json)\n"
            "if [[ -f package-lock.json ]]; then cw+=(package-lock.json); fi\n"
            "cw+=(\"${qf[@]}\")\n"
            "compute_watch_sha256 \"${sw[@]}\"\n"
            "compute_watch_sha256 \"${cw[@]}\"\n"
        )
        res_sh = subprocess.run(
            [bash_bin, "-c", parity_script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        sh_shell, sh_client = [l.strip() for l in res_sh.stdout.splitlines() if l.strip()]
        py_shell = c.compute_watch_sha256(REPO_ROOT, c.discover_watch_files_for_target(REPO_ROOT, "shell"))
        py_client = c.compute_watch_sha256(REPO_ROOT, c.discover_watch_files_for_target(REPO_ROOT, "client"))
        assert py_shell == sh_shell
        assert py_client == sh_client

    # 2. Seed synthetic repo workspace in tmp_path (including __pycache__ noise that must be ignored)
    (tmp_path / "qwen_client" / "__pycache__").mkdir(parents=True, exist_ok=True)
    (tmp_path / "qwen_client" / "__pycache__" / "app.cpython-314.pyc").write_bytes(b"\x00\x01")
    (tmp_path / "qwen_client" / "app.py").write_text("# client v1\n", encoding="utf-8")
    (tmp_path / "browser-seccomp.json").write_text("{}", encoding="utf-8")
    for rel in (
        "Dockerfile",
        "requirements-shell.txt",
        "requirements.txt",
        "qwen_common.py",
        "shell.py",
        "client.py",
        "start",
        "package.json",
    ):
        (tmp_path / rel).write_text(f"# {rel}\n", encoding="utf-8")

    shell_sha = c.compute_watch_sha256(tmp_path, c.discover_watch_files_for_target(tmp_path, "shell"))
    client_sha = c.compute_watch_sha256(tmp_path, c.discover_watch_files_for_target(tmp_path, "client"))

    monkeypatch.delenv("QWEN_IMAGE", raising=False)
    monkeypatch.delenv("QWEN_CLIENT_IMAGE", raising=False)
    monkeypatch.delenv("QWEN_SHELL_IMAGE", raising=False)

    label_state = {"client": client_sha, "shell": shell_sha}
    inspect_calls = []

    def fake_run(cmd, **_kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            inspect_calls.append(cmd)
            out_lines = [
                f'["{CLIENT_IMAGE_NAME}"]\t2025-01-01T00:00:00Z\t{label_state["client"]}',
                f'["{SHELL_IMAGE_NAME}"]\t2025-01-01T00:00:00Z\t{label_state["shell"]}',
            ]
            return types.SimpleNamespace(returncode=1, stdout="\n".join(out_lines) + "\n", stderr="")
        if cmd[:2] == ["docker", "info"]:
            return types.SimpleNamespace(returncode=0, stdout='["name=seccomp"]', stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(host_probe.subprocess, "run", fake_run)
    monkeypatch.setattr(docker_probe.subprocess, "run", fake_run)
    monkeypatch.setattr(
        docker_probe,
        "detect_host_capabilities",
        lambda _opts=None: {
            "apparmor_enabled": False,
            "apparmor_restrict_userns": False,
            "unprivileged_userns_disabled": False,
            "selinux_enforcing": False,
            "rootless": False,
        },
    )
    monkeypatch.setattr(docker_probe, "detect_apparmor_loaded", lambda: False)
    monkeypatch.setattr(docker_probe, "resolve_apparmor_status", lambda *_a, **_kw: (False, False))

    # 2a. Matching Config.Labels["qwen.watch_sha256"] overrides newer host file mtimes cleanly in 1 inspect call
    for rel in c.discover_watch_files_for_target(tmp_path, None):
        fpath = tmp_path / rel
        if fpath.is_file():
            os.utime(fpath, (1890000000, 1890000000))
    info_match, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert len(inspect_calls) == 1
    assert info_match["ok"] is True
    assert info_match["image_stale"] is False
    assert "Образ актуален" in info_match["detail"]

    # 2b. Mismatched SHA-256 label triggers staleness even when edited file mtime is backdated < Created
    (tmp_path / "qwen_client" / "app.py").write_text("# client v2\n", encoding="utf-8")
    new_client_sha = c.compute_watch_sha256(tmp_path, c.discover_watch_files_for_target(tmp_path, "client"))
    assert new_client_sha != client_sha
    for rel in c.discover_watch_files_for_target(tmp_path, None):
        fpath = tmp_path / rel
        if fpath.is_file():
            os.utime(fpath, (1600000000, 1600000000))
    info_mismatch, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert info_mismatch["image_stale"] is True
    assert CLIENT_IMAGE_NAME in info_mismatch["detail"]
    assert "SHA-256" in info_mismatch["detail"]

    # 2c. Legacy missing/invalid labels fall back cleanly to mtime > created_ts
    label_state["client"] = "invalid-label"
    label_state["shell"] = ""
    info_legacy_ok, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert info_legacy_ok["image_stale"] is False

    os.utime(tmp_path / "shell.py", (1890000000, 1890000000))
    info_legacy_stale, _, _ = docker_probe.probe_docker(tmp_path, building=False, cached_apparmor_ok=False)
    assert info_legacy_stale["image_stale"] is True
    assert "shell.py" in info_legacy_stale["detail"]

    # 3. BuildRunner.run() stamps --label qwen.watch_sha256=<hash> on both shell & client builds
    build_cmds = []

    class _Stdout:
        closed = False
        def __iter__(self):
            return iter(["built\n"])
        def close(self):
            self.closed = True

    class _Proc:
        def __init__(self, cmd, **_kw):
            build_cmds.append(cmd)
            self.stdout = _Stdout()
        def poll(self):
            return 0
        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr("qwen_ui_server.runners.subprocess.Popen", _Proc)
    ctrl = AppController(base_dir=tmp_path, token="build-sha-tok")
    try:
        monkeypatch.setattr(ctrl, "refresh_health", lambda: {})
        runner = BuildRunner(ctrl)
        runner.run(builds=(("shell", SHELL_IMAGE_NAME), ("client", CLIENT_IMAGE_NAME)), no_cache=True)
        assert len(build_cmds) == 2
        assert "--label" in build_cmds[0] and f"qwen.watch_sha256={shell_sha}" in build_cmds[0]
        assert "--label" in build_cmds[1] and f"qwen.watch_sha256={new_client_sha}" in build_cmds[1]
    finally:
        ctrl.shutdown()



