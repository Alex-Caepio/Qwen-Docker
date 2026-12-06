"""Bounded API checks adapted from the book's test categories."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from email.message import Message
import io
import json
import threading
import time as real_time

import pytest

from qwen_ui_server import AppController
from qwen_ui_server import api_assessment
from qwen_ui_server.api_assessment import run_api_assessment
from qwen_ui_server.assessment_runner import AssessmentInputError


URL = "https://staging.example.org/api/items"
READBACK = "https://staging.example.org/api/items/test-1"
SCOPE = f"## Разрешённые цели\n- {URL}\n"
MUTATION_SCOPE = SCOPE + f"## Разрешённые изменения\n- {URL}\n"


def jwt_token():
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'sub': 'test-user'})}.signature"


class Response:
    def __init__(self, status=200, body=b"{}", content_type="application/json"):
        self.status = status
        self.headers = Message()
        if content_type:
            self.headers["Content-Type"] = content_type
        self.body = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.body.close()

    def getcode(self):
        return self.status

    def read(self, size):
        return self.body.read(size)


@pytest.fixture
def fake_http(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            assert timeout == 5.0
            calls.append(request)
            if request.get_method() == "GET" and request.full_url == READBACK:
                marker = next((json.loads(item.data)["qwen_audit_marker"] for item in calls
                               if item.data and "qwen_audit_marker" in json.loads(item.data)), "")
                return Response(body=json.dumps({"qwen_audit_marker": marker}).encode())
            if request.get_method() == "GET":
                if "query=query" in request.full_url:
                    return Response(body=b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
                if not request.headers.get("Authorization"):
                    return Response(status=401, body=b'{"error":"unauthorized"}')
                return Response(body=b'{"account":{"password_hash":"hidden-value"},"items":[]}')
            payload = json.loads(request.data)
            if "query" in payload:
                return Response(body=b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
            filter_val = payload.get("filter", {}).get("name")
            if filter_val == "test" or filter_val == {"$eq": "test"}:
                return Response(body=b'{"items":[{"id":1,"name":"test"}],"safe":"unchanged"}')
            if filter_val == {"$ne": "test"}:
                return Response(body=b'{"items":[]}')
            return Response(body=b'{"ok":true}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    return calls


def test_json_exposure_and_graphql_schema_do_not_store_values(fake_http):
    result = run_api_assessment({"url": URL, "checks": ["json_exposure", "graphql_schema"],
                                 "authorization": "Bearer hidden-token"}, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 2
    assert {item["rule"] for item in result["findings"]} == {
        "api.sensitive-fields", "api.graphql-introspection"
    }
    assert "hidden-value" not in json.dumps(result)
    assert "hidden-token" not in json.dumps(result)
    assert all(call.full_url == URL for call in fake_http)
    assert all(call.headers["Authorization"] == "Bearer hidden-token" for call in fake_http)


def test_graphql_post_requires_mutation_grant_and_get_works_read_only(fake_http):
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_api_assessment({"url": URL, "checks": ["graphql_schema"]}, SCOPE)
    assert fake_http == []

    result_get = run_api_assessment(
        {"url": URL, "checks": ["graphql_schema"], "request_method": "GET"},
        SCOPE,
    )
    assert result_get["requests"] == len(fake_http) == 1
    assert fake_http[0].get_method() == "GET"
    assert result_get["findings"][0]["rule"] == "api.graphql-introspection"

    english_mutation = f"## allowed targets\n- {URL}\n## allowed mutations\n- {URL}?tenant=acme\n"
    result_post = run_api_assessment(
        {"url": f"{URL}?id=5&tenant=acme", "checks": ["graphql_schema"]},
        english_mutation,
    )
    assert result_post["requests"] == 1
    assert len(fake_http) == 2
    assert fake_http[1].get_method() == "POST"
    assert result_post["findings"][0]["rule"] == "api.graphql-introspection"


def test_nosql_probe_requires_exact_mutation_grant_and_preserves_other_fields(fake_http):
    body = '{"filter":{"name":"test"},"safe":"unchanged"}'
    data = {"url": URL, "checks": ["nosql_operator"], "json_body": body, "field": "filter.name"}
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_api_assessment(data, SCOPE)
    assert fake_http == []
    result = run_api_assessment(data, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 3
    first, second, third = [json.loads(call.data) for call in fake_http]
    assert first["filter"]["name"] == "test"
    assert second["filter"]["name"] == {"$eq": "test"}
    assert third["filter"]["name"] == {"$ne": "test"}
    assert second["safe"] == "unchanged"
    assert result["findings"][0]["rule"] == "api.nosql-operator"
    assert "unchanged" not in json.dumps(result)


def test_jwt_probe_keeps_claims_but_removes_signature_and_session_cookie(fake_http):
    token = jwt_token()
    data = {"url": URL, "checks": ["jwt_none"], "authorization": f"Bearer {token}"}
    result = run_api_assessment(data, SCOPE)
    assert result["requests"] == len(fake_http) == 3
    original = fake_http[0].headers["Authorization"].split(" ", 1)[1]
    assert "Authorization" not in fake_http[1].headers
    changed = fake_http[2].headers["Authorization"].split(" ", 1)[1]
    assert original.split(".")[1] == changed.split(".")[1]
    assert changed.endswith(".")
    assert result["findings"][0]["rule"] == "api.jwt-none"
    assert token not in json.dumps(result)
    with pytest.raises(AssessmentInputError, match="Cookie"):
        run_api_assessment({**data, "cookie": "session=other"}, SCOPE)
    assert len(fake_http) == 3


def test_mass_assignment_requires_scoped_readback_and_reports_only_marker_name(fake_http):
    data = {"url": URL, "checks": ["mass_assignment"], "json_body": '{"name":"test"}',
            "readback_url": READBACK}
    with pytest.raises(AssessmentInputError):
        run_api_assessment({**data, "readback_url": "https://other.example.org/item"}, MUTATION_SCOPE)
    assert fake_http == []
    result = run_api_assessment(data, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 2
    assert result["findings"][0]["rule"] == "api.mass-assignment"
    marker = json.loads(fake_http[0].data)["qwen_audit_marker"]
    assert marker.startswith("audit-")
    assert marker not in json.dumps(result)
    assert fake_http[1].full_url == READBACK


def test_invalid_checks_and_body_fail_before_network(fake_http):
    cases = [
        {"url": URL, "checks": ["unknown"]},
        {"url": URL, "checks": [{"bad": 1}]},
        {"url": URL, "checks": ["json_exposure", "json_exposure"]},
        {"url": URL, "checks": ["nosql_operator"], "json_body": "{}", "field": "q"},
        {"url": URL, "checks": ["mass_assignment"], "json_body": "{}", "readback_url": READBACK},
        {"url": URL, "checks": ["jwt_none"], "authorization": "Bearer invalid"},
        {"url": "https://other.example.org/api/items", "checks": ["json_exposure"]},
    ]
    for data in cases:
        with pytest.raises(AssessmentInputError):
            run_api_assessment(data, SCOPE)
    assert fake_http == []


def test_all_checks_stay_within_bounded_request_budget(fake_http):
    result = run_api_assessment({
        "url": URL, "checks": list(api_assessment.API_CHECKS),
        "json_body": '{"filter":{"name":"test"}}', "field": "filter.name",
        "readback_url": READBACK, "authorization": f"Bearer {jwt_token()}",
    }, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 10
    assert len(result["results"]) == len(api_assessment.API_CHECKS)


def test_controller_uses_current_scope_for_api_mode(tmp_path, fake_http):
    controller = AppController(base_dir=tmp_path, token="api-test-token")
    try:
        payload = {"mode": "api", "url": URL, "checks": ["json_exposure"], "authorization": "Bearer tok"}
        status, _ = controller.run_http_assessment(payload)
        assert status == 400
        assert fake_http == []
        controller.scope_path.write_text(SCOPE, encoding="utf-8")
        status, result = controller.run_http_assessment(payload)
        assert status == 200
        assert result["requests"] == 1
    finally:
        controller.shutdown()


def test_raw_request_preserves_replay_headers_method_and_body(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            payload = json.loads(request.data)
            val = payload["filter"]["name"]
            if val == {"$ne": "test"}:
                return Response(body=b'{"items":[]}')
            return Response(body=b'{"items":[{"id":1}]}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    raw = (
        "POST /api/items HTTP/1.1\r\n"
        "Host: staging.example.org\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer " + jwt_token() + "\r\n"
        "X-CSRF-Token: csrf-secret\r\n"
        "X-Requested-With: XMLHttpRequest\r\n"
        "Accept: application/json\r\n"
        "\r\n"
        '{"filter":{"name":"test"},"extra":"yes"}'
    )
    res = run_api_assessment(
        {"url": URL, "checks": ["nosql_operator"], "raw_request": raw, "field": "filter.name"},
        MUTATION_SCOPE,
    )
    assert res["requests"] == len(calls) == 3
    assert all(call.get_method() == "POST" for call in calls)
    assert all(call.headers["X-csrf-token"] == "csrf-secret" for call in calls)
    assert all(call.headers["X-requested-with"] == "XMLHttpRequest" for call in calls)
    assert all(call.headers["Accept"] == "application/json" for call in calls)
    assert all(json.loads(call.data)["extra"] == "yes" for call in calls)
    assert res["findings"][0]["rule"] == "api.nosql-operator"
    assert "csrf-secret" not in json.dumps(res)


def test_jwt_none_unauth_control_mixed_case_post_and_volatile_json(monkeypatch):
    scenario = {"mode": "public"}

    def decode_alg(auth_header: str) -> str:
        if not auth_header:
            return ""
        part = auth_header.split(" ", 1)[1].split(".")[0]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("alg", "")

    calls = []

    class Client:
        def __init__(self):
            self.seq = 0

        def open(self, request, timeout):
            self.seq += 1
            calls.append(request)
            auth = request.headers.get("Authorization", "")
            alg = decode_alg(auth)
            if scenario["mode"] == "public":
                return Response(body=json.dumps({"ok": True, "timestamp": f"t{self.seq}"}).encode())
            if scenario["mode"] == "secure":
                if alg == "HS256":
                    return Response(body=b'{"user":"alice"}')
                return Response(status=401, body=b'{"error":"denied"}')
            if scenario["mode"] == "mixed_none_post":
                if not auth or alg == "none":
                    return Response(status=401, body=b'{"error":"denied"}')
                if alg in ("HS256", "None"):
                    return Response(body=json.dumps({
                        "user": "alice",
                        "request_id": f"r{self.seq}",
                        "trace_id": f"tr{self.seq}",
                        "nonce": f"n{self.seq}",
                        "date": f"d{self.seq}",
                    }).encode())
            return Response(status=401, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    token = jwt_token()

    # 1. Public endpoint returning 200 without Authorization must NOT false-positive
    res_pub = run_api_assessment(
        {"url": URL, "checks": ["jwt_none"], "authorization": f"Bearer {token}"},
        SCOPE,
    )
    assert res_pub["requests"] == 2
    assert res_pub["findings"] == []
    assert res_pub["results"][0]["status"] == "inconclusive"

    # 2. Properly rejected alg=none & alg=None returns "clear" (not "inconclusive" on 401 probe!)
    calls.clear()
    scenario["mode"] = "secure"
    res_sec = run_api_assessment(
        {"url": URL, "checks": ["jwt_none"], "authorization": f"Bearer {token}"},
        SCOPE,
    )
    assert res_sec["requests"] == 4
    assert res_sec["findings"] == []
    assert res_sec["results"][0]["status"] == "clear"

    # 3. POST raw_request with CSRF header + alg="None" bypass + volatile JSON keys
    calls.clear()
    scenario["mode"] = "mixed_none_post"
    raw_post = (
        "POST /api/items HTTP/1.1\r\n"
        "Host: staging.example.org\r\n"
        "Content-Type: application/json\r\n"
        f"Authorization: Bearer {token}\r\n"
        "X-CSRF-Token: tok-csrf\r\n"
        "\r\n"
        '{"ping":1}'
    )
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_api_assessment({"url": URL, "checks": ["jwt_none"], "raw_request": raw_post}, SCOPE)
    res_post = run_api_assessment({"url": URL, "checks": ["jwt_none"], "raw_request": raw_post}, MUTATION_SCOPE)
    assert res_post["requests"] == 4
    assert all(c.get_method() == "POST" and c.data == b'{"ping":1}' for c in calls)
    assert all(c.headers["X-csrf-token"] == "tok-csrf" for c in calls)
    assert res_post["results"][0]["status"] == "finding"
    assert res_post["findings"][0]["rule"] == "api.jwt-none"
    assert "alg=None" in res_post["findings"][0]["evidence"]


def test_nosql_differential_control_eliminates_fps_and_handles_volatile_json(monkeypatch):
    mode = {"kind": "ignore_field"}

    class Client:
        def __init__(self):
            self.seq = 0

        def open(self, request, timeout):
            self.seq += 1
            if mode["kind"] == "ignore_field":
                return Response(body=b'{"ok":true}')
            if mode["kind"] == "empty_list":
                return Response(body=b'{"items":[],"total":0}')
            if mode["kind"] == "empty_204":
                return Response(status=204, body=b"")
            payload = json.loads(request.data)
            val = payload["filter"]["name"]
            if val in ("test", {"$eq": "test"}):
                return Response(body=json.dumps({
                    "items": [{"id": 1, "name": "test"}],
                    "timestamp": f"ts-{self.seq}",
                    "request_id": f"req-{self.seq}",
                }).encode())
            return Response(body=json.dumps({"items": [], "timestamp": f"ts-{self.seq}"}).encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    data = {
        "url": URL,
        "checks": ["nosql_operator"],
        "json_body": '{"filter":{"name":"test"}}',
        "field": "filter.name",
    }

    res_ign = run_api_assessment(data, MUTATION_SCOPE)
    assert res_ign["requests"] == 3
    assert res_ign["findings"] == []
    assert res_ign["results"][0]["status"] == "clear"

    for empty_kind in ("empty_list", "empty_204"):
        mode["kind"] = empty_kind
        res_emp = run_api_assessment(data, MUTATION_SCOPE)
        assert res_emp["requests"] == 1
        assert res_emp["findings"] == []
        assert res_emp["results"][0]["status"] == "clear"

    mode["kind"] = "vuln_volatile"
    res_vuln = run_api_assessment(data, MUTATION_SCOPE)
    assert res_vuln["requests"] == 3
    assert res_vuln["results"][0]["status"] == "finding"
    assert res_vuln["findings"][0]["rule"] == "api.nosql-operator"


@pytest.mark.parametrize("code", [401, 403, 404, 405, 429])
def test_api_checks_report_inconclusive_for_blocked_or_rate_limited_http_statuses(monkeypatch, code):
    class Client:
        def open(self, request, timeout):
            return Response(status=code, body=b'{"error":"blocked"}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    result = run_api_assessment({
        "url": URL,
        "checks": list(api_assessment.API_CHECKS),
        "json_body": '{"filter":{"name":"test"}}',
        "field": "filter.name",
        "readback_url": READBACK,
        "authorization": f"Bearer {jwt_token()}",
    }, MUTATION_SCOPE)
    assert all(item["status"] == "inconclusive" for item in result["results"])
    assert result["findings"] == []


def test_api_assessment_cancel_timeout_fast_fail_and_5xx_error(monkeypatch):
    class SlowClient:
        def __init__(self):
            self.calls = 0

        def open(self, request, timeout):
            self.calls += 1
            if self.calls == 1:
                real_time.sleep(0.08)
            return Response(status=500, body=b"internal error")

    slow = SlowClient()

    @contextmanager
    def opener():
        yield slow

    monkeypatch.setattr(api_assessment, "_opener", opener)
    res_timeout = run_api_assessment(
        {"url": URL, "checks": ["json_exposure", "graphql_schema"]},
        MUTATION_SCOPE,
        deadline_seconds=0.05,
        request_deadline_seconds=0.04,
    )
    # 1st check hits deadline; 2nd fast-fails without another request
    assert slow.calls == 1
    assert [item["status"] for item in res_timeout["results"]] == ["error", "error"]
    assert res_timeout["results"][0]["detail"] == res_timeout["results"][1]["detail"]

    cancel_ev = threading.Event()
    cancel_ev.set()
    res_cancel = run_api_assessment(
        {"url": URL, "checks": ["json_exposure", "graphql_schema"]},
        MUTATION_SCOPE,
        cancel_event=cancel_ev,
    )
    assert res_cancel["requests"] == 0
    assert [item["status"] for item in res_cancel["results"]] == ["error", "error"]
    assert res_cancel["results"][0]["detail"] == "Проверка отменена"

    class Err500Client:
        def open(self, request, timeout):
            return Response(status=500, body=b"{}")

    @contextmanager
    def opener500():
        yield Err500Client()

    monkeypatch.setattr(api_assessment, "_opener", opener500)
    res_500 = run_api_assessment({"url": URL, "checks": ["json_exposure"]}, SCOPE)
    assert res_500["results"][0]["status"] == "error"


def test_api_assessment_real_http_server_and_dns_rebinding_blocked(monkeypatch):
    import socket
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"account":{"password_hash":"secret"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        local_url = f"http://127.0.0.1:{port}/api/items"
        res = run_api_assessment(
            {"url": local_url, "checks": ["json_exposure"], "authorization": "Bearer tok"},
            f"## Разрешённые цели\n- {local_url}\n",
        )
        assert res["requests"] == 1
        assert res["findings"][0]["rule"] == "api.sensitive-fields"
        assert "secret" not in json.dumps(res)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    res_rebind = run_api_assessment(
        {"url": URL, "checks": ["json_exposure", "graphql_schema"]},
        MUTATION_SCOPE,
    )
    assert [item["status"] for item in res_rebind["results"]] == ["error", "error"]
    assert res_rebind["results"][0]["detail"] == res_rebind["results"][1]["detail"]
    assert res_rebind["findings"] == []

