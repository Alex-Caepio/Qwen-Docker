"""Real end-to-end integration tests for HTTP/SSE assessments and OS stdio pipe RPC."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

import pytest

from tests.conftest import REPO_ROOT
from qwen_ui_server import AppController
from qwen_ui_server.http_server import create_http_server


@dataclass
class _RecordedTargetState:
    requests: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    slow_entered: threading.Event = field(default_factory=threading.Event)
    slow_release: threading.Event = field(default_factory=threading.Event)
    persisted_role: str | None = None

    def record(self, *, method: str, path: str, query: str, auth: str, body: str) -> None:
        with self.lock:
            self.requests.append(
                {
                    "method": method,
                    "path": path,
                    "query": query,
                    "auth": auth,
                    "body": body,
                }
            )


def _start_target_server() -> tuple[ThreadingHTTPServer, threading.Thread, _RecordedTargetState, int]:
    """Start a local ThreadingHTTPServer simulating vulnerable API/access endpoints."""
    state = _RecordedTargetState()

    class _TargetHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _read_body_bytes(self) -> bytes:
            raw_len = self.headers.get("Content-Length") or "0"
            try:
                length = max(0, int(raw_len))
            except ValueError:
                length = 0
            return self.rfile.read(length) if length else b""

        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self, method: str) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            raw_body = self._read_body_bytes()
            body_text = raw_body.decode("utf-8", errors="replace")
            auth = self.headers.get("Authorization") or ""
            state.record(
                method=method,
                path=parsed.path,
                query=parsed.query,
                auth=auth,
                body=body_text,
            )

            if parsed.path == "/api/orders/search":
                try:
                    obj = json.loads(body_text) if body_text else {}
                except ValueError:
                    obj = {}
                q_val = obj.get("q") if isinstance(obj, dict) else None
                marker_val = obj.get("qwen_audit_marker") if isinstance(obj, dict) else None
                if isinstance(q_val, dict) and "$ne" in q_val:
                    self._send_json(200, {"items": [], "empty_hint": True})
                    return
                if isinstance(marker_val, str) and marker_val.startswith("audit-"):
                    if isinstance(obj, dict) and obj.get("role"):
                        with state.lock:
                            state.persisted_role = str(obj.get("role"))
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "q": q_val,
                            "qwen_audit_marker": marker_val,
                            "role": obj.get("role", "user") if isinstance(obj, dict) else "user",
                            "access_token": "tok-target-leak-55",
                        },
                    )
                    return
                self._send_json(
                    200,
                    {
                        "items": ["boot"],
                        "matched": "exact",
                        "access_token": "tok-target-leak-55",
                    },
                )
                return

            if parsed.path == "/api/accounts/1":
                if method in ("GET", ""):
                    # Intentionally expose the same record across owner, other, and unauth.
                    self._send_json(
                        200,
                        {
                            "id": 1,
                            "owner": "alice",
                            "email": "alice@example.invalid",
                            "balance": 500,
                        },
                    )
                else:
                    self._send_json(405, {"error": "Method not allowed"})
                return

            if parsed.path == "/api/accounts/2":
                if method == "GET":
                    self._send_json(
                        200,
                        {
                            "id": 2,
                            "owner": "bob",
                            "email": "bob@example.invalid",
                            "balance": 200,
                        },
                    )
                else:
                    self._send_json(405, {"error": "Method not allowed"})
                return

            if parsed.path == "/api/fast/orders":
                self._send_json(
                    200,
                    {
                        "id": 7,
                        "access_token": "tok-pipe-fast-321",
                    },
                )
                return

            if parsed.path == "/api/slow/orders":
                state.slow_entered.set()
                state.slow_release.wait(timeout=3.0)
                self._send_json(200, {"ok": True})
                return

            self._send_json(404, {"error": "Not found"})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_HEAD(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.record(
                method="HEAD",
                path=parsed.path,
                query=parsed.query,
                auth=self.headers.get("Authorization") or "",
                body="",
            )
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PATCH(self) -> None:
            self._handle("PATCH")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    srv.daemon_threads = True
    t = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    t.start()
    return srv, t, state, srv.server_address[1]


class _SseStreamReader:
    """Background HTTP SSE frame reader over a real socket connection."""

    def __init__(self, port: int, token: str) -> None:
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        self._conn.request(
            "GET",
            "/api/events",
            headers={
                "Host": f"127.0.0.1:{port}",
                "X-Qwen-Token": token,
            },
        )
        self._resp = self._conn.getresponse()
        if self._resp.status != 200:
            raise AssertionError(f"Expected 200 from /api/events, got {self._resp.status}")
        self._cond = threading.Condition()
        self.events: list[tuple[str, Any, str]] = []
        self.raw_chunks: list[str] = []
        self._closed = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        ev_name = "message"
        data_lines: list[str] = []
        try:
            while not self._closed:
                raw_line = self._resp.fp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace")
                with self._cond:
                    self.raw_chunks.append(line)
                stripped = line.rstrip("\r\n")
                if stripped == "":
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        try:
                            parsed = json.loads(raw_data)
                        except ValueError:
                            parsed = raw_data
                        with self._cond:
                            self.events.append((ev_name, parsed, raw_data))
                            self._cond.notify_all()
                    ev_name = "message"
                    data_lines = []
                    continue
                if stripped.startswith(":"):
                    continue
                if stripped.startswith("event:"):
                    ev_name = stripped[6:].strip()
                elif stripped.startswith("data:"):
                    data_lines.append(stripped[5:].lstrip())
        except (OSError, ValueError):
            pass

    def wait_for(self, predicate, timeout: float = 8.0) -> tuple[str, Any, str]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for ev in self.events:
                    if predicate(ev):
                        return ev
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    seen = [(e[0], e[1].get("status") if isinstance(e[1], dict) else None) for e in self.events]
                    raise AssertionError(f"Timed out waiting for SSE event; seen={seen}")
                self._cond.wait(timeout=remaining)

    def raw_text(self) -> str:
        with self._cond:
            return "".join(self.raw_chunks)

    def close(self) -> None:
        self._closed = True
        try:
            self._conn.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _http_post_json(port: int, token: str, csrf_token: str, path: str, body: dict) -> tuple[int, dict]:
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request(
            "POST",
            path,
            body=raw,
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
                "X-Qwen-Token": token,
                "X-Qwen-CSRF": csrf_token,
            },
        )
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(resp_body)
    finally:
        conn.close()


def test_http_sse_real_api_assessment_e2e(tmp_path):
    """Real HTTP API -> real run_api_assessment against ThreadingHTTPServer -> real SSE diagnostics/tags."""
    target_srv, target_thread, target_state, target_port = _start_target_server()
    ctrl = AppController(base_dir=tmp_path, token="e2e-ui-tok")
    # Empty SCOPE.md still permits loopback target and PATCH checks without ## Разрешённые изменения
    ctrl.scope_path.write_text("", encoding="utf-8")
    ui_srv = create_http_server(ctrl, 0)
    ui_thread = threading.Thread(
        target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    ui_thread.start()
    sse = _SseStreamReader(ctrl.port, ctrl.token)
    try:
        sse.wait_for(lambda ev: ev[0] == "snapshot")
        api_bearer = "Bearer e2e-api-bearer-secret-777"
        query_secret = "e2e-query-secret-999"
        status, payload = _http_post_json(
            ctrl.port,
            ctrl.token,
            ctrl.csrf_token,
            "/api/assessment/run",
            {
                "mode": "api",
                "url": f"http://127.0.0.1:{target_port}/api/orders/search?api_key={query_secret}",
                "checks": ["json_exposure", "nosql_operator", "mass_assignment"],
                "request_method": "PATCH",
                "parameter_location": "json",
                "body": '{"q":"shoes"}',
                "field": "q",
                "extra_fields": True,
                "authorization": api_bearer,
                "delay_ms": 0,
            },
        )
        assert status == 200, payload
        assert payload["method"] == "PATCH"
        rules = {f["rule"] for f in payload["findings"]}
        assert {"api.sensitive-fields", "api.nosql-operator", "api.mass-assignment"}.issubset(rules)

        # Target server received real unmocked HTTP PATCH probes + cleanup write.
        with target_state.lock:
            reqs = list(target_state.requests)
            persisted_role = target_state.persisted_role
        assert persisted_role == "admin"
        assert any(
            r["method"] == "PATCH"
            and r["auth"] == api_bearer
            and "$ne" in r["body"]
            for r in reqs
        )
        assert any(
            r["method"] == "PATCH" and r["body"] == '{"q": "shoes"}'
            for r in reqs
        )

        # SSE stream carries both started and finished events with diagnostics & retest metadata.
        _, started, _ = sse.wait_for(
            lambda ev: ev[0] == "assessment_started" and isinstance(ev[1], dict) and ev[1].get("mode") == "api"
        )
        run_id = started["run_id"]
        assert started["source"] == "ui"
        assert started["field"] == "q"
        assert started["parameter_location"] == "json"
        assert started["checks"] == ["json_exposure", "nosql_operator", "mass_assignment"]
        assert "api_key=***" in started["url"]

        _, finished, _ = sse.wait_for(
            lambda ev: (
                ev[0] == "assessment_finished"
                and isinstance(ev[1], dict)
                and ev[1].get("run_id") == run_id
            )
        )
        progress_evs = [
            ev[1]
            for ev in sse.events
            if ev[0] == "assessment_progress"
            and isinstance(ev[1], dict)
            and ev[1].get("run_id") == run_id
        ]
        assert len(progress_evs) == 3
        assert [(p["completed"], p["total"], p["check"]) for p in progress_evs] == [
            (1, 3, "json_exposure"),
            (2, 3, "nosql_operator"),
            (3, 3, "mass_assignment"),
        ]
        assert finished["status"] == "completed"
        assert finished["method"] == "PATCH"
        assert finished["field"] == "q"
        assert finished["parameter_location"] == "json"

        by_scen = {r["scenario"]: r for r in finished["results"]}
        nosql_diag = by_scen["nosql_operator"]["diagnostics"]
        assert nosql_diag["method"] == "PATCH"
        assert nosql_diag["path"] == "/api/orders/search"
        assert nosql_diag["status"] == 200
        assert nosql_diag["owasp_api"] == "API8:2023"
        assert nosql_diag["cwe"] == "CWE-943"
        bvp = nosql_diag["baseline_vs_probe"]
        assert bvp["baseline_status"] == 200
        assert bvp["probe_status"] == 200
        assert "empty_hint" in bvp["added_keys"]
        assert "matched" in bvp["removed_keys"]
        assert "items" in bvp["changed_keys"]

        finding_tags = {f["rule"]: (f.get("owasp_api"), f.get("cwe")) for f in finished["findings"]}
        assert finding_tags["api.mass-assignment"] == ("API3:2023", "CWE-915")
        assert finding_tags["api.nosql-operator"] == ("API8:2023", "CWE-943")

        raw_sse = sse.raw_text()
        raw_http = json.dumps(payload, ensure_ascii=False)
        for secret in ("e2e-api-bearer-secret-777", query_secret):
            assert secret not in raw_sse
            assert secret not in raw_http
    finally:
        ctrl.shutdown()
        sse.close()
        ui_srv.shutdown()
        ui_srv.server_close()
        ui_thread.join(timeout=2.0)
        target_srv.shutdown()
        target_srv.server_close()
        target_thread.join(timeout=2.0)


def test_http_sse_real_access_comparison_e2e(tmp_path):
    """Real HTTP API -> real run_access_comparison against ThreadingHTTPServer -> real SSE retest metadata."""
    target_srv, target_thread, target_state, target_port = _start_target_server()
    ctrl = AppController(base_dir=tmp_path, token="e2e-access-tok")
    # Loopback target permitted without ## Разрешённые локальные адреса; optional allowlist still works
    ctrl.scope_path.write_text(
        f"## Разрешённые цели\n- http://127.0.0.1:{target_port}/api/accounts/\n",
        encoding="utf-8",
    )
    ui_srv = create_http_server(ctrl, 0)
    ui_thread = threading.Thread(
        target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    ui_thread.start()
    sse = _SseStreamReader(ctrl.port, ctrl.token)
    try:
        sse.wait_for(lambda ev: ev[0] == "snapshot")
        owner_secret = "owner-e2e-secret-aaa111"
        other_secret = "other-e2e-secret-bbb222"
        q_sec_1 = "owner-query-sec-111"
        q_sec_2 = "other-query-sec-222"
        status, payload = _http_post_json(
            ctrl.port,
            ctrl.token,
            ctrl.csrf_token,
            "/api/assessment/run",
            {
                "mode": "access",
                "access_kind": "object",
                "url": f"http://127.0.0.1:{target_port}/api/accounts/1?token={q_sec_1}",
                "other_url": f"http://127.0.0.1:{target_port}/api/accounts/2?token={q_sec_2}",
                "include_unauth": True,
                "verb_tampering": False,
                "delay_ms": 0,
                "owner": {"authorization": f"Bearer {owner_secret}"},
                "other": {"authorization": f"Bearer {other_secret}"},
            },
        )
        assert status == 200, payload
        assert len(payload["comparison"]) >= 3
        assert any(f["rule"] == "active.access-comparison" for f in payload["findings"])

        with target_state.lock:
            reqs = list(target_state.requests)
        assert any(r["path"] == "/api/accounts/1" and owner_secret in r["auth"] for r in reqs)
        assert any(r["path"] == "/api/accounts/1" and other_secret in r["auth"] for r in reqs)
        assert any(r["path"] == "/api/accounts/1" and r["auth"] == "" for r in reqs)
        assert any(r["path"] == "/api/accounts/2" and other_secret in r["auth"] for r in reqs)

        _, finished, _ = sse.wait_for(
            lambda ev: (
                ev[0] == "assessment_finished"
                and isinstance(ev[1], dict)
                and ev[1].get("mode") == "access"
            )
        )
        assert finished["status"] == "completed"
        assert finished["access_kind"] == "object"
        assert finished["include_unauth"] is True
        assert f"http://127.0.0.1:{target_port}/api/accounts/2?token=***" == finished["other_url"]
        assert "token=***" in finished["url"]
        assert any(
            f.get("rule") == "active.access-comparison"
            and f.get("owasp_api") == "API1:2023"
            and f.get("cwe") == "CWE-639"
            for f in finished["findings"]
        )
        diag = finished["results"][0]["diagnostics"]
        assert diag["owasp_api"] == "API1:2023"
        assert diag["cwe"] == "CWE-639"
        assert diag["baseline_vs_probe"]["baseline_status"] == 200

        raw_sse = sse.raw_text()
        raw_http = json.dumps(payload, ensure_ascii=False)
        for secret in (owner_secret, other_secret, q_sec_1, q_sec_2):
            assert secret not in raw_sse
            assert secret not in raw_http
    finally:
        ctrl.shutdown()
        sse.close()
        ui_srv.shutdown()
        ui_srv.server_close()
        ui_thread.join(timeout=2.0)
        target_srv.shutdown()
        target_srv.server_close()
        target_thread.join(timeout=2.0)


_CHILD_PIPE_SCRIPT = r"""
import asyncio
import json
import sys

from tests.conftest import ensure_mcp_available
ensure_mcp_available()

from qwen_client import assessment_tools, rpc, rpc_protocol


async def _drive(fast_url: str, slow_url: str) -> dict:
    bypass_state = {"enabled": False}
    reader = rpc._AsyncLineReader(sys.stdin)
    dispatcher = rpc_protocol._AsyncStdinDispatcher(reader, bypass_state)
    tok = rpc_protocol.set_assessment_dispatcher(dispatcher)
    dispatcher.start()
    try:
        # 1. assessment_catalog_request over OS stdio pipe
        cat_text, cat_err = await assessment_tools.call_assessment_tool(
            "assessment_catalog", {}, ("rpc", 0), timeout=5.0
        )

        # 2. approval_request with allow_bypass=False (must ignore set_bypass, wait for approval)
        allow, via_bypass = await rpc_protocol._wait_for_approval(
            dispatcher,
            0,
            "call-pipe-nonbypass",
            "assessment_run",
            {"mode": "api", "url": fast_url, "checks": ["json_exposure"]},
            bypass_state,
            allow_bypass=False,
            return_via_bypass=True,
        )

        # 3. assessment_request against real local HTTP server
        fast_text, fast_err = await assessment_tools.call_assessment_tool(
            "assessment_run",
            {
                "mode": "api",
                "url": fast_url + "?api_key=child-pipe-secret-q77",
                "checks": ["json_exposure"],
                "authorization": "Bearer child-pipe-bearer-88",
                "delay_ms": 0,
            },
            ("rpc", 0),
            timeout=5.0,
        )

        # 4. assessment_cancel on client timeout -> unlocks host lock
        cancel_text, cancel_err = await assessment_tools.call_assessment_tool(
            "assessment_run",
            {
                "mode": "api",
                "url": slow_url,
                "checks": ["json_exposure", "rate_limit"],
                "delay_ms": 100,
            },
            ("rpc", 0),
            timeout=0.5,
        )

        # Wait for quit command from host before exiting cleanly
        cmd = await asyncio.wait_for(dispatcher.next_command(), timeout=5.0)
        return {
            "cat_err": cat_err,
            "cat_checks": json.loads(cat_text).get("api", {}).get("checks", []),
            "approval": [allow, via_bypass],
            "bypass_state": bypass_state["enabled"],
            "fast_err": fast_err,
            "fast_payload": json.loads(fast_text),
            "cancel_err": cancel_err,
            "cancel_text": cancel_text,
            "quit_event_set": dispatcher.quit_event.is_set(),
            "final_cmd": cmd,
        }
    finally:
        rpc_protocol.reset_assessment_dispatcher(tok)
        await dispatcher.close()
        reader.close()


summary = asyncio.run(_drive(sys.argv[1], sys.argv[2]))
print(json.dumps({"event": "e2e_child_summary", "summary": summary}, ensure_ascii=False), flush=True)
"""


def test_subprocess_os_pipe_rpc_assessment_and_cancel_e2e(tmp_path):
    """Real Python subprocess (_AsyncStdinDispatcher + assessment_tools) <-> AppController over OS pipes."""
    target_srv, target_thread, target_state, target_port = _start_target_server()
    ctrl = AppController(base_dir=tmp_path, token="e2e-pipe-tok", chat_assessment_rpm=20)
    # Missing SCOPE.md file on disk still permits local loopback target via OS pipes
    ui_srv = create_http_server(ctrl, 0)
    ui_thread = threading.Thread(
        target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    ui_thread.start()
    sse = _SseStreamReader(ctrl.port, ctrl.token)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            _CHILD_PIPE_SCRIPT,
            f"http://127.0.0.1:{target_port}/api/fast/orders",
            f"http://127.0.0.1:{target_port}/api/slow/orders",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
        cwd=str(REPO_ROOT),
        env=env,
    )

    with ctrl._lock:
        ctrl._session_gen = 1
        gen = ctrl._session_gen
        ctrl._client_proc = proc
        ctrl._session["status"] = "running"
        ctrl._session["phase"] = "idle"
        old_tool_token = ctrl._assessment_tool_token

    rpc_events: deque[dict[str, Any]] = deque()
    rpc_cond = threading.Condition()
    stderr_lines: list[str] = []

    def _pump_stdout() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            ev = json.loads(stripped)
            with rpc_cond:
                rpc_events.append(ev)
                rpc_cond.notify_all()
            if ev.get("event") != "e2e_child_summary":
                ctrl._handle_rpc_event(gen, ev)

    def _pump_stderr() -> None:
        assert proc.stderr is not None
        for raw_line in proc.stderr:
            stderr_lines.append(raw_line.rstrip("\r\n"))

    stdout_thread = threading.Thread(target=_pump_stdout, daemon=True)
    stderr_thread = threading.Thread(target=_pump_stderr, daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    def _wait_rpc(predicate, timeout: float = 8.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        with rpc_cond:
            while True:
                for ev in rpc_events:
                    if predicate(ev):
                        return ev
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(f"Timed out waiting for child RPC event; seen={list(rpc_events)}")
                rpc_cond.wait(timeout=rem)

    try:
        sse.wait_for(lambda ev: ev[0] == "snapshot")

        # 1. Catalog request travelled child stdout -> host -> child stdin.
        _wait_rpc(lambda ev: ev.get("event") == "assessment_catalog_request")

        # 2. Approval request with allow_bypass=False must reject implicit set_bypass(True) approval.
        app_ev = _wait_rpc(
            lambda ev: ev.get("event") == "approval_request" and ev.get("id") == "call-pipe-nonbypass"
        )
        assert app_ev["allow_bypass"] is False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            pa = ctrl.get_state().get("pending_approval")
            if pa and pa.get("id") == "call-pipe-nonbypass":
                break
            time.sleep(0.01)
        assert ctrl.get_state()["pending_approval"]["allow_bypass"] is False

        bypass_status, _ = ctrl.set_bypass_permissions(True)
        assert bypass_status == 200
        _wait_rpc(lambda ev: ev.get("event") == "bypass_changed" and ev.get("enabled") is True)
        # Keep pending until explicit approval arrives (allow_bypass=False guard).
        time.sleep(0.05)
        assert ctrl.get_state()["pending_approval"]["id"] == "call-pipe-nonbypass"

        appr_status, _ = ctrl.send_approval("call-pipe-nonbypass", True)
        assert appr_status == 200

        # 3. Chat assessment_request -> real target -> SSE source=="chat" -> child result.
        req_ev = _wait_rpc(
            lambda ev: (
                ev.get("event") == "assessment_request"
                and "/api/fast/orders" in str((ev.get("args") or {}).get("url") or "")
            )
        )
        _, fast_finished, _ = sse.wait_for(
            lambda ev: (
                ev[0] == "assessment_finished"
                and isinstance(ev[1], dict)
                and ev[1].get("source") == "chat"
                and "/api/fast/orders" in str(ev[1].get("url") or "")
            )
        )
        assert fast_finished["status"] == "completed"
        assert "api_key=***" in fast_finished["url"]
        assert any(f["rule"] == "api.sensitive-fields" for f in fast_finished["findings"])

        # 4. Client timeout emits assessment_cancel over OS pipe -> host cancels in-flight slow run.
        cancel_ev = _wait_rpc(lambda ev: ev.get("event") == "assessment_cancel")
        assert cancel_ev["request_id"] != req_ev["request_id"]
        assert target_state.slow_entered.wait(timeout=3.0)
        # Wait for host coordinator to process assessment_cancel before unblocking slow endpoint.
        cancel_deadline = time.monotonic() + 3.0
        while time.monotonic() < cancel_deadline:
            with ctrl._lock:
                active = ctrl._assessment_coordinator.active_assessment
                cancelled_already = active is not None and active["cancel_event"].is_set()
            if cancelled_already:
                break
            time.sleep(0.01)
        target_state.slow_release.set()

        _, slow_finished, _ = sse.wait_for(
            lambda ev: (
                ev[0] == "assessment_finished"
                and isinstance(ev[1], dict)
                and ev[1].get("source") == "chat"
                and ev[1].get("status") == "cancelled"
            )
        )
        assert slow_finished["error"] is None

        # Host assessment lock must be completely free for an immediate subsequent UI run.
        ui_status, ui_payload = _http_post_json(
            ctrl.port,
            ctrl.token,
            ctrl.csrf_token,
            "/api/assessment/run",
            {
                "mode": "api",
                "url": f"http://127.0.0.1:{target_port}/api/fast/orders",
                "checks": ["json_exposure"],
                "delay_ms": 0,
            },
        )
        assert ui_status == 200, ui_payload

        # 5. Clean quit round-trip and child self-verification summary.
        ok, quit_err = ctrl._send_rpc_cmd({"cmd": "quit"}, expected_gen=gen, expected_proc=proc)
        assert ok, quit_err
        summary_ev = _wait_rpc(lambda ev: ev.get("event") == "e2e_child_summary", timeout=5.0)
        rc = proc.wait(timeout=5.0)
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)

        assert rc == 0, f"Child stderr={stderr_lines}"
        assert not stderr_lines, f"Unexpected child stderr: {stderr_lines}"
        summary = summary_ev["summary"]
        assert summary["cat_err"] is False
        assert "mass_assignment" in summary["cat_checks"]
        assert summary["approval"] == [True, False]
        assert summary["bypass_state"] is True
        assert summary["fast_err"] is False
        assert summary["fast_payload"]["findings"][0]["rule"] == "api.sensitive-fields"
        assert summary["cancel_err"] is True
        assert "TimeoutError" in summary["cancel_text"]
        assert summary["quit_event_set"] is True
        assert summary["final_cmd"] is None

        raw_child = json.dumps(summary, ensure_ascii=False)
        for secret in ("child-pipe-secret-q77", "child-pipe-bearer-88"):
            assert secret not in raw_child
            assert secret not in sse.raw_text()

        # Verify SessionSupervisor clean stop rotates tool token without leaving running proc.
        with ctrl._lock:
            ctrl._client_proc = None
        ctrl.stop_session()
        assert ctrl._assessment_tool_token != old_tool_token
    finally:
        target_state.slow_release.set()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        ctrl.shutdown()
        sse.close()
        ui_srv.shutdown()
        ui_srv.server_close()
        ui_thread.join(timeout=2.0)
        target_srv.shutdown()
        target_srv.server_close()
        target_thread.join(timeout=2.0)


def test_wave4_cancel_turn_does_not_abort_concurrent_ui_assessment(tmp_path):
    """Real HTTP POST /api/chat/cancel cancels a running chat turn without aborting a live UI assessment."""
    import io

    class _FakeProc:
        def __init__(self) -> None:
            self.stdin = io.StringIO()

        def poll(self):
            return None

    target_srv, target_thread, target_state, target_port = _start_target_server()
    ctrl = AppController(base_dir=tmp_path, token="e2e-cancel-ui-tok")
    ctrl.scope_path.write_text("", encoding="utf-8")
    ui_srv = create_http_server(ctrl, 0)
    ui_thread = threading.Thread(
        target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    ui_thread.start()
    sse = _SseStreamReader(ctrl.port, ctrl.token)
    ui_results: list[tuple[int, dict]] = []
    fake_proc = _FakeProc()

    try:
        sse.wait_for(lambda ev: ev[0] == "snapshot")
        run_thread = threading.Thread(
            target=lambda: ui_results.append(
                _http_post_json(
                    ctrl.port,
                    ctrl.token,
                    ctrl.csrf_token,
                    "/api/assessment/run",
                    {
                        "mode": "api",
                        "url": f"http://127.0.0.1:{target_port}/api/slow/orders",
                        "checks": ["json_exposure"],
                        "delay_ms": 0,
                    },
                )
            ),
            daemon=True,
        )
        run_thread.start()
        assert target_state.slow_entered.wait(timeout=3.0)
        sse.wait_for(lambda ev: ev[0] == "assessment_started" and ev[1].get("source") == "ui")

        with ctrl._lock:
            ctrl._session.update(status="running", phase="streaming")
            ctrl._session_gen += 1
            ctrl._client_proc = fake_proc
            # Keep _send_rpc_cmd working without spawning docker
            gen = ctrl._session_gen

        cancel_st, _ = _http_post_json(
            ctrl.port, ctrl.token, ctrl.csrf_token, "/api/chat/cancel", {}
        )
        assert cancel_st == 200
        assert '"cmd": "cancel"' in fake_proc.stdin.getvalue()
        with ctrl._lock:
            active = ctrl._assessment_coordinator.active_assessment
            assert active is not None and active["source"] == "ui"
            assert not active["cancel_event"].is_set()
            assert not ctrl._assessment_cancel_event.is_set()
            assert ctrl._session_gen == gen

        target_state.slow_release.set()
        run_thread.join(timeout=5.0)
        assert ui_results and ui_results[0][0] == 200
        _, finished_ev, _ = sse.wait_for(
            lambda ev: (
                ev[0] == "assessment_finished"
                and isinstance(ev[1], dict)
                and ev[1].get("source") == "ui"
                and ev[1].get("status") == "completed"
            )
        )
        assert finished_ev["error"] is None
    finally:
        target_state.slow_release.set()
        with ctrl._lock:
            ctrl._client_proc = None
        ctrl.shutdown()
        sse.close()
        ui_srv.shutdown()
        ui_srv.server_close()
        ui_thread.join(timeout=2.0)
        target_srv.shutdown()
        target_srv.server_close()
        target_thread.join(timeout=2.0)
