"""Integration and security tests for HTTP Repeater (/api/assessment/replay) and scanner ingest (/api/assessment/ingest-scan)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import json
import threading
from urllib.parse import urlsplit

from qwen_ui_server import AppController
from qwen_ui_server.constants import MAX_RESPONSE_BYTES
from qwen_ui_server.http_server import create_http_server
from tests.assessment_test_helpers import local_http_server
from tests.ui_http import post_json


def _post_live(port: int, token: str, csrf: str, path: str, body: dict) -> tuple[int, dict]:
    import http.client

    raw = json.dumps(body).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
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
                "X-Qwen-CSRF": csrf,
            },
        )
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def test_http_replay_endpoint_diff_truncation_and_redirect_chain(tmp_path):
    """Repeater executes scoped requests, computes diffs, bounds 128 KiB bodies, and traces redirects safely."""
    seen_other_headers: list[dict[str, str]] = []
    seen_loop_headers: list[dict[str, str]] = []

    class _TargetA(BaseHTTPRequestHandler):
        def do_GET(self):
            sp = urlsplit(self.path)
            if sp.path == "/api/item":
                payload = json.dumps({"id": 7, "role": "viewer", "extra": "new"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Version", "v2")
                self.send_header("X-Echo-Auth", self.headers.get("Authorization", ""))
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if sp.path == "/huge":
                blob = b"A" * (MAX_RESPONSE_BYTES + 16384)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)
                return
            if sp.path == "/redir-meta":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data")
                self.end_headers()
                return
            if sp.path == "/redir-excluded":
                self.send_response(302)
                self.send_header("Location", "/admin/blocked")
                self.end_headers()
                return
            if sp.path == "/admin/blocked":
                raise AssertionError("Excluded redirect target must not be fetched")
            if sp.path == "/hop-back":
                seen_loop_headers.append({k.lower(): v for k, v in self.headers.items()})
                body = b'{"landed":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            sp = urlsplit(self.path)
            if sp.path == "/raw-echo":
                length = int(self.headers.get("Content-Length") or "0")
                raw_in = self.rfile.read(length).decode("utf-8", "replace")
                out = json.dumps({"received": json.loads(raw_in), "hdr": self.headers.get("X-Tenant", "")}).encode()
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            if sp.path == "/redir-cross":
                self.send_response(302)
                self.send_header("Location", other_base + "/bounce")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            return

    class _TargetB(BaseHTTPRequestHandler):
        def do_GET(self):
            seen_other_headers.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(307)
            self.send_header("Location", primary_base + "/hop-back")
            self.end_headers()

        def log_message(self, *_args):
            return

    with local_http_server(_TargetA) as (_sa, primary_base, _pa), local_http_server(_TargetB) as (_sb, other_base, _pb):
        ctrl = AppController(base_dir=tmp_path, token="replay-tok")
        ctrl.scope_path.write_text(
            f"## Разрешённые цели\n- {primary_base}/\n- {other_base}/\n"
            f"## Исключённые цели\n- {primary_base}/admin/\n",
            encoding="utf-8",
        )
        ui_srv = create_http_server(ctrl, 0)
        ui_thread = threading.Thread(
            target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        ui_thread.start()
        try:
            secret_tok = "Bearer replay-super-secret-888"
            secret_api = "api-key-secret-777"
            # 1. Replay GET + baseline diff + secret scrubbing across headers & body_diff
            st_diff, res_diff = _post_live(
                ctrl.port,
                ctrl.token,
                ctrl.csrf_token,
                "/api/assessment/replay",
                {
                    "method": "GET",
                    "url": f"{primary_base}/api/item",
                    "authorization": secret_tok,
                    "custom_headers": {"X-Api-Key": secret_api},
                    "baseline": {
                        "status": 403,
                        "headers": {"X-Version": "v1", "X-Old": "drop"},
                        "body_preview": json.dumps({"id": 7, "role": "guest"}),
                    },
                },
            )
            assert st_diff == 200
            assert res_diff["status"] == 200
            assert res_diff["truncated"] is False
            assert res_diff["redirects"] == []
            assert res_diff["diff"]["status_changed"] is True
            assert res_diff["diff"]["json_diff"] == {
                "added": ["extra"],
                "changed": ["role"],
                "removed": [],
            }
            assert any(c["header"].lower() == "x-version" and c["kind"] == "changed" for c in res_diff["diff"]["header_changes"])
            dumped = json.dumps(res_diff)
            assert "replay-super-secret-888" not in dumped
            assert "api-key-secret-777" not in dumped

            # 2. Raw HTTP/1.1 POST replay via handler
            raw_http = (
                f"POST /raw-echo HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{urlsplit(primary_base).port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 12\r\n"
                f"X-Tenant: acme\r\n\r\n"
                f'{{"ok": true}}'
            )
            st_raw, res_raw = post_json(
                ctrl,
                "/api/assessment/replay",
                {"url": f"{primary_base}/raw-echo", "raw_request": raw_http},
            )
            assert st_raw == 200 and res_raw["status"] == 201
            assert json.loads(res_raw["body_preview"]) == {"received": {"ok": True}, "hdr": "acme"}

            # 3. Oversized (> 128 KiB) body truncates safely at MAX_RESPONSE_BYTES
            st_big, res_big = post_json(
                ctrl,
                "/api/assessment/replay",
                {"method": "GET", "url": f"{primary_base}/huge"},
            )
            assert st_big == 200
            assert res_big["truncated"] is True
            assert res_big["body_bytes"] == MAX_RESPONSE_BYTES

            # 4. Cross-origin redirect drops sensitive headers permanently (even on bounce back to origin A!)
            st_redir, res_redir = post_json(
                ctrl,
                "/api/assessment/replay",
                {
                    "method": "POST",
                    "url": f"{primary_base}/redir-cross",
                    "json_body": {"x": 1},
                    "authorization": secret_tok,
                    "cookie": "sid=cookie-secret-999",
                    "custom_headers": {"X-Api-Key": secret_api, "X-Trace": "keep-trace"},
                    "inspect_redirects": True,
                },
            )
            assert st_redir == 200 and res_redir["status"] == 200
            assert len(res_redir["redirects"]) == 2
            assert res_redir["redirects"][0]["status"] == 302
            assert res_redir["redirects"][1]["status"] == 307
            assert "authorization" not in seen_other_headers[0]
            assert "cookie" not in seen_other_headers[0]
            assert "x-api-key" not in seen_other_headers[0]
            assert seen_other_headers[0].get("x-trace") == "keep-trace"
            assert "authorization" not in seen_loop_headers[0]
            assert "cookie" not in seen_loop_headers[0]
            assert "x-api-key" not in seen_loop_headers[0]

            # 5. Redirect to SSRF metadata or excluded path stops safely and marks blocked
            st_ssrf, res_ssrf = post_json(
                ctrl,
                "/api/assessment/replay",
                {"url": f"{primary_base}/redir-meta", "inspect_redirects": True},
            )
            assert st_ssrf == 200 and res_ssrf["status"] == 302
            assert res_ssrf["redirects"][0]["hop"] == 1
            assert "blocked" in res_ssrf["redirects"][0]

            st_excl, res_excl = post_json(
                ctrl,
                "/api/assessment/replay",
                {"url": f"{primary_base}/redir-excluded", "inspect_redirects": True},
            )
            assert st_excl == 200 and res_excl["status"] == 302
            assert "blocked" in res_excl["redirects"][0]
        finally:
            ctrl.shutdown()
            ui_srv.shutdown()
            ui_srv.server_close()
            ui_thread.join(timeout=2.0)


def test_scanner_ingest_nuclei_ffuf_httpx_scope_and_redaction(tmp_path):
    """POST /api/assessment/ingest-scan parses nuclei/ffuf/httpx offline, enforces SCOPE.md, and scrubs secrets."""
    ctrl = AppController(base_dir=tmp_path, token="ingest-tok")
    ctrl.scope_path.write_text(
        "## Разрешённые цели\n- https://staging.example.org/\n"
        "## Исключённые цели\n- https://staging.example.org/private/\n",
        encoding="utf-8",
    )

    nuclei_jsonl = "\n".join([
        json.dumps({
            "template-id": "swagger-api-exposure",
            "info": {
                "name": "Exposed Swagger UI",
                "severity": "medium",
                "tags": ["exposure", "swagger"],
                "classification": {"cwe-id": ["CWE-200"]},
                "description": "Found API docs",
            },
            "matched-at": "https://user:top-secret-pw@staging.example.org/swagger?api_key=leak-key-123",
            "matcher-name": "body-match",
            "curl-command": "curl -H 'Authorization: Bearer curl-secret-999' ...",
        }),
        json.dumps({
            "template-id": "excluded-panel",
            "info": {"name": "Excluded Admin", "severity": "high"},
            "matched-at": "https://staging.example.org/private/admin",
        }),
        json.dumps({
            "template-id": "out-of-scope-ssrf",
            "info": {"name": "Partner Host", "severity": "low"},
            "matched-at": "https://other.example.com/health",
        }),
    ])
    st_n, res_n = post_json(
        ctrl,
        "/api/assessment/ingest-scan",
        {"tool": "auto", "content": nuclei_jsonl, "asset_id": "asset-main"},
    )
    assert st_n == 200
    assert res_n["tool"] == "nuclei"
    assert res_n["parsed_items"] == 3
    assert res_n["skipped_out_of_scope"] == 2
    assert len(res_n["findings"]) == 1
    nf = res_n["findings"][0]
    assert nf["source"] == "scan"
    assert nf["rule"] == "scanner.nuclei"
    assert nf["severity"] == "medium"
    assert nf["owasp_api"] == "API9:2023"
    assert nf["cwe"] == "CWE-200"
    assert nf["asset_id"] == "asset-main"
    dumped_n = json.dumps(res_n)
    assert "top-secret-pw" not in dumped_n
    assert "leak-key-123" not in dumped_n
    assert "curl-secret-999" not in dumped_n

    ffuf_json = json.dumps({
        "commandline": "ffuf -u https://staging.example.org/FUZZ",
        "results": [
            {"url": "https://staging.example.org/.env", "status": 200, "length": 412, "words": 15},
            {"url": "https://staging.example.org/v1/status", "status": 200, "length": 18, "words": 2},
            {"url": "http://169.254.169.254/latest/meta-data", "status": 200, "length": 99, "words": 5},
        ],
    })
    st_f, res_f = post_json(ctrl, "/api/assessment/ingest-scan", {"tool": "auto", "content": ffuf_json})
    assert st_f == 200 and res_f["tool"] == "ffuf"
    assert res_f["parsed_items"] == 3 and res_f["skipped_out_of_scope"] == 1
    assert [f["severity"] for f in res_f["findings"]] == ["medium", "low"]
    assert res_f["findings"][0]["source"] == "scan"
    assert res_f["findings"][0]["cwe"] == "CWE-538"

    httpx_jsonl = "\n".join([
        json.dumps({"url": "https://staging.example.org/graphql", "status_code": 200, "title": "GraphiQL Console", "webserver": "nginx", "tech": ["GraphQL"]}),
        json.dumps({"url": "https://staging.example.org/dead", "failed": True}),
        json.dumps({"url": "https://outside.invalid/", "status_code": 200}),
    ])
    st_h, res_h = post_json(ctrl, "/api/assessment/ingest-scan", {"tool": "httpx", "content": httpx_jsonl})
    assert st_h == 200 and res_h["tool"] == "httpx"
    assert res_h["parsed_items"] == 2 and res_h["skipped_out_of_scope"] == 1
    assert res_h["findings"][0]["source"] == "scan"
    assert res_h["findings"][0]["rule"] == "scanner.httpx"
    assert res_h["findings"][0]["severity"] == "low"

    st_bad, _ = post_json(ctrl, "/api/assessment/ingest-scan", {"tool": "unknown", "content": "{}"})
    assert st_bad == 400
    st_ov, _ = post_json(ctrl, "/api/assessment/ingest-scan", {"tool": "auto", "content": "x" * (513 * 1024)})
    assert st_ov == 400
    ctrl.shutdown()


def test_wave8_replay_runs_concurrently_while_scan_holds_assessment_lock(tmp_path, monkeypatch):
    """POST /api/assessment/replay succeeds without waiting for or colliding with an active scan lock."""
    from qwen_ui_server import controller as ctrl_mod

    class _ReplayTarget(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"replay_ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    scan_entered = threading.Event()
    scan_release = threading.Event()

    def slow_scan(*_a, **_kw):
        scan_entered.set()
        scan_release.wait(timeout=3.0)
        return {"results": [], "findings": [], "requests": 1, "method": "GET"}

    monkeypatch.setattr(ctrl_mod, "run_assessment", slow_scan)

    with local_http_server(_ReplayTarget) as (_srv, target_base, _port):
        ctrl = AppController(base_dir=tmp_path, token="conc-replay-tok")
        ctrl.scope_path.write_text(
            f"## Разрешённые цели\n- {target_base}/\n", encoding="utf-8"
        )
        ui_srv = create_http_server(ctrl, 0)
        ui_thread = threading.Thread(
            target=ui_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        ui_thread.start()
        scan_out: list[tuple[int, dict]] = []
        scan_thread = threading.Thread(
            target=lambda: scan_out.append(
                _post_live(
                    ctrl.port,
                    ctrl.token,
                    ctrl.csrf_token,
                    "/api/assessment/run",
                    {"mode": "http", "url": f"{target_base}/scan", "scenarios": ["headers"]},
                )
            ),
            daemon=True,
        )
        try:
            scan_thread.start()
            assert scan_entered.wait(timeout=2.0)

            st_rep, res_rep = _post_live(
                ctrl.port,
                ctrl.token,
                ctrl.csrf_token,
                "/api/assessment/replay",
                {"method": "GET", "url": f"{target_base}/echo"},
            )
            assert st_rep == 200
            assert res_rep["status"] == 200
            assert '{"replay_ok":true}' in res_rep["body_preview"]
        finally:
            scan_release.set()
            scan_thread.join(timeout=2.0)
            ctrl.shutdown()
            ui_srv.shutdown()
            ui_srv.server_close()
            ui_thread.join(timeout=2.0)
        assert scan_out and scan_out[0][0] == 200
